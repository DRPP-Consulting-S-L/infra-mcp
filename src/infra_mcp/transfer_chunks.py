"""Resumable, checksummed transfers through bounded JSON/SSH requests.

No network listener, privileged filesystem root, or unbounded in-memory content.
A single upload uses a hidden part and receipt beside its approved destination.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import time

CHUNK_BYTES = 32 * 1024
MAX_BYTES = 8 * 1024**3
_TRANSFER_ID = re.compile(r"[a-f0-9]{32}\Z")
_DIGEST = re.compile(r"[a-f0-9]{64}\Z")


class TransferError(ValueError):
    """Non-sensitive transfer failure; safe to map to an MCP error."""


def _digest_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _regular_owned(path: Path) -> os.stat_result:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or path.is_symlink():
        raise TransferError("transfer_not_regular")
    if os.name != "nt" and info.st_uid != os.geteuid():
        raise TransferError("transfer_owner_mismatch")
    return info


def _parts(path: Path, token: str) -> tuple[Path, Path]:
    if type(token) is not str or not _TRANSFER_ID.fullmatch(token):
        raise TransferError("invalid_transfer_id")
    if not path.parent.is_dir():
        raise TransferError("transfer_parent_missing")
    return (path.parent / (".infra-mcp-transfer-" + token + ".part"),
            path.parent / (".infra-mcp-transfer-" + token + ".json"))


def _write_metadata(path: Path, content: dict) -> None:
    temporary = path.with_name(path.name + ".pending")
    payload = json.dumps(content, sort_keys=True, separators=(",", ":")).encode("utf-8")
    fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _load(path: Path, token: str) -> tuple[Path, Path, dict]:
    part, meta = _parts(path, token)
    if not meta.exists():
        raise TransferError("transfer_not_found")
    if _regular_owned(meta).st_size > 4096:
        raise TransferError("invalid_transfer_receipt")
    record = json.loads(meta.read_text(encoding="utf-8"))
    if (type(record) is not dict or record.get("id") != token
            or record.get("path") != str(path)
            or type(record.get("size")) is not int
            or not 0 <= record["size"] <= MAX_BYTES
            or type(record.get("sha256")) is not str
            or not _DIGEST.fullmatch(record["sha256"])
            or type(record.get("overwrite")) is not bool
            or type(record.get("updated")) not in (int, float)):
        raise TransferError("invalid_transfer_receipt")
    if _regular_owned(part).st_size > record["size"]:
        raise TransferError("invalid_transfer_size")
    return part, meta, record


def upload_begin(path: Path, args: dict) -> dict:
    token = args.get("transfer_id")
    part, meta = _parts(path, token)
    total = args.get("size")
    expected = args.get("sha256")
    overwrite = args.get("overwrite", False)
    previous = args.get("expected_sha256")
    if (type(total) is not int or not 0 <= total <= MAX_BYTES
            or type(expected) is not str or not _DIGEST.fullmatch(expected)
            or type(overwrite) is not bool
            or previous is not None and (
                type(previous) is not str or not _DIGEST.fullmatch(previous))):
        raise TransferError("invalid_transfer_intent")
    if overwrite and previous is None:
        raise TransferError("expected_hash_required")
    if path.exists() and not overwrite:
        raise TransferError("destination_exists")
    # Refuse to consume a host's reserve space through unfinished uploads.
    if total > max(0, shutil.disk_usage(path.parent).free - 256 * 1024 * 1024):
        raise TransferError("insufficient_transfer_disk_space")
    record = {"id": token, "path": str(path), "size": total, "sha256": expected,
              "overwrite": overwrite, "expected_sha256": previous, "updated": time.time()}
    try:
        fd = os.open(part, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
    except FileExistsError:
        # Idempotent retry only for the exact same immutable intent.
        _, _, old = _load(path, token)
        if any(old.get(k) != record[k] for k in
               ("id", "path", "size", "sha256", "overwrite", "expected_sha256")):
            raise TransferError("transfer_intent_conflict")
        return {"transfer_id": token, "offset": part.stat().st_size, "size": total}
    try:
        os.close(fd)
        _write_metadata(meta, record)
    except BaseException:
        part.unlink(missing_ok=True)
        raise
    return {"transfer_id": token, "offset": 0, "size": total}


def upload_status(path: Path, args: dict) -> dict:
    token = args.get("transfer_id")
    part, _, record = _load(path, token)
    return {"transfer_id": token, "offset": part.stat().st_size,
            "size": record["size"], "sha256": record["sha256"]}


def upload_chunk(path: Path, args: dict) -> dict:
    token = args.get("transfer_id")
    part, meta, record = _load(path, token)
    offset = args.get("offset")
    encoded = args.get("data_base64")
    if (type(offset) is not int or offset < 0
            or type(encoded) is not str or len(encoded) > 44000):
        raise TransferError("invalid_transfer_chunk")
    try:
        block = base64.b64decode(encoded, validate=True)
    except (ValueError, base64.binascii.Error):
        raise TransferError("invalid_transfer_chunk") from None
    if not block or len(block) > CHUNK_BYTES or offset + len(block) > record["size"]:
        raise TransferError("invalid_transfer_chunk")
    # Windows defaults os.open() descriptors to text translation unless O_BINARY is set.
    # Chunk data contains arbitrary bytes; retry comparison must be byte-for-byte.
    fd = os.open(part, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise TransferError("invalid_transfer_file")
        existing = info.st_size
        if offset < existing and offset + len(block) <= existing:
            os.lseek(fd, offset, os.SEEK_SET)
            if os.read(fd, len(block)) != block:
                raise TransferError("transfer_retry_mismatch")
        elif offset == existing:
            os.lseek(fd, existing, os.SEEK_SET)
            if os.write(fd, block) != len(block):
                raise TransferError("short_transfer_write")
            os.fsync(fd)
            existing += len(block)
        else:
            raise TransferError("transfer_offset_conflict")
    finally:
        os.close(fd)
    record["updated"] = time.time()
    _write_metadata(meta, record)
    return {"transfer_id": token, "offset": existing, "size": record["size"]}


def upload_commit(path: Path, args: dict) -> dict:
    token = args.get("transfer_id")
    part, meta, record = _load(path, token)
    if part.stat().st_size != record["size"]:
        raise TransferError("transfer_incomplete")
    actual = _digest_file(part)
    if actual != record["sha256"]:
        raise TransferError("transfer_checksum_mismatch")
    previous = record["expected_sha256"]
    if record["overwrite"]:
        if not path.is_file() or path.is_symlink():
            raise TransferError("destination_changed")
        _regular_owned(path)
        if _digest_file(path) != previous:
            raise TransferError("destination_changed")
        original = path.stat()
        os.chmod(part, stat.S_IMODE(original.st_mode))
        os.replace(part, path)
    else:
        if path.exists():
            raise TransferError("destination_exists")
        # A hard link fails atomically if a competing writer creates destination.
        os.link(part, path)
        part.unlink()
    meta.unlink()
    return {"path": str(path), "bytes": record["size"], "sha256": actual,
            "transfer_id": token, "committed": True}


def upload_cancel(path: Path, args: dict) -> dict:
    token = args.get("transfer_id")
    part, meta, _ = _load(path, token)
    part.unlink()
    meta.unlink()
    return {"transfer_id": token, "cancelled": True}


def download_info(path: Path, args: dict) -> dict:
    if args:
        raise TransferError("download_info_takes_no_arguments")
    file_info = path.stat()
    if not path.is_file() or path.is_symlink():
        raise TransferError("download_not_regular")
    token = f'{file_info.st_dev}:{file_info.st_ino}:{file_info.st_size}:{file_info.st_mtime_ns}'
    return {"path": str(path), "size": file_info.st_size,
            "sha256": _digest_file(path), "version": token}


def download_chunk(path: Path, args: dict) -> dict:
    offset, limit, version = args.get("offset"), args.get("limit", CHUNK_BYTES), args.get("version")
    if (type(offset) is not int or offset < 0 or type(limit) is not int
            or not 1 <= limit <= CHUNK_BYTES or type(version) is not str
            or len(version) > 140):
        raise TransferError("invalid_download_request")
    info = path.stat()
    current = f'{info.st_dev}:{info.st_ino}:{info.st_size}:{info.st_mtime_ns}'
    if current != version or not path.is_file() or path.is_symlink():
        raise TransferError("download_version_changed")
    if offset > info.st_size:
        raise TransferError("download_offset_invalid")
    with path.open("rb") as source:
        source.seek(offset)
        block = source.read(limit)
    after = path.stat()
    if (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
        raise TransferError("download_version_changed")
    return {"offset": offset, "next_offset": offset + len(block),
            "size": info.st_size, "data_base64": base64.b64encode(block).decode("ascii"),
            "chunk_sha256": hashlib.sha256(block).hexdigest(),
            "eof": offset + len(block) == info.st_size}


def dispatch(operation: str, path: Path, args: dict) -> dict:
    if operation == "transfer_upload_begin":
        return upload_begin(path, args)
    if operation == "transfer_upload_status":
        return upload_status(path, args)
    if operation == "transfer_upload_chunk":
        return upload_chunk(path, args)
    if operation == "transfer_upload_commit":
        return upload_commit(path, args)
    if operation == "transfer_upload_cancel":
        return upload_cancel(path, args)
    if operation == "transfer_download_info":
        return download_info(path, args)
    if operation == "transfer_download_chunk":
        return download_chunk(path, args)
    raise TransferError("unknown_transfer_operation")
