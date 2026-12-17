"""Owner-maintained additive catalog, reloaded without restarting the MCP gateway.

The catalog can only grow at runtime. Previously published SSH identities,
host flags and recipe semantics cannot silently change while grants exist.
Only trusted, regular, root-owned configurations are consumed in production.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
import threading

class LiveCatalog:
    def __init__(self, inventory: Path, recipes: Path | None,
                 *, expected_owner: int = 0, max_bytes: int = 256 * 1024):
        self.inventory_path = Path(inventory)
        self.recipes_path = Path(recipes) if recipes is not None else None
        self.expected_owner = expected_owner
        self.max_bytes = max_bytes
        self.lock = threading.RLock()
        self.generation = 0
        self.digest = ""
        self.hosts = {}
        self.recipes = {}
        self.refresh()

    def _read(self, path: Path) -> bytes:
        # Reject symlinks and TOCTOU swaps. No service account may change
        # configuration itself; installation uses a root-owned atomic rename.
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode)
                    or info.st_uid != self.expected_owner
                    or stat.S_IMODE(info.st_mode) & 0o022
                    or info.st_size > self.max_bytes):
                raise PermissionError("untrusted_catalog_file")
            content = os.read(fd, self.max_bytes + 1)
            if len(content) > self.max_bytes:
                raise ValueError("catalog_file_exceeds_bound")
            return content
        finally:
            os.close(fd)

    def refresh(self) -> bool:
        # Fail closed when either source is missing, invalid or substituted.
        # No intermediate partially parsed state is ever published.
        with self.lock:
            inventory = self._read(self.inventory_path)
            recipes = self._read(self.recipes_path) if self.recipes_path else b'{"recipes":[]}'
            fingerprint = hashlib.sha256(inventory + b"\x00" + recipes).hexdigest()
            if fingerprint == self.digest:
                return False
            hosts = load_inventory_from_bytes(inventory)
            mapped = load_recipes_from_bytes(recipes, hosts)
            for key, original in self.hosts.items():
                if key not in hosts or hosts[key] != original:
                    raise ValueError("catalog_host_change_requires_separate_review")
            for key, original in self.recipes.items():
                if key not in mapped or mapped[key] != original:
                    raise ValueError("catalog_recipe_change_requires_new_id")
            self.hosts = hosts
            self.recipes = mapped
            self.digest = fingerprint
            self.generation += 1
            return True

    def public_state(self) -> dict:
        # Only non-secret metadata; no SSH targets, file paths or command args.
        return {"generation": self.generation,
                "fingerprint": self.digest,
                "hosts_count": len(self.hosts),
                "recipes_count": len(self.recipes)}


def load_inventory_from_bytes(raw: bytes):
    from .hosts import parse_inventory
    return parse_inventory(raw.decode("utf-8"))


def load_recipes_from_bytes(raw: bytes, hosts):
    from .recipes import parse_recipes
    return parse_recipes(raw.decode("utf-8"), hosts)
