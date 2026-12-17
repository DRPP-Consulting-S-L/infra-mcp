"""Local administrator CLI: grant/revoke privileges without GitHub Issues."""
from __future__ import annotations

import argparse
import ctypes
import os
from pathlib import Path
import secrets
import stat

from .hosts import load_inventory
from .policy import Mode
from .store import StateStore


def require_local_administrator()->None:
    if os.name=="nt":
        if not bool(ctypes.windll.shell32.IsUserAnAdmin()):
            raise PermissionError("Owner CLI requires Administrator elevation")
    elif os.geteuid()!=0:
        raise PermissionError("Owner CLI must run as root on the MCP gateway")


def read_key(path: Path)->bytes:
    info=path.stat()
    if os.name!="nt":
        mode=stat.S_IMODE(info.st_mode)
        credential_directory=os.environ.get("CREDENTIALS_DIRECTORY")
        systemd_credential=False
        if credential_directory:
            try:
                systemd_credential=(
                    path.resolve(strict=True).parent==Path(credential_directory).resolve(strict=True)
                    and stat.S_ISREG(info.st_mode) and info.st_uid==0
                    and mode==0o440
                )
            except OSError:
                systemd_credential=False
        if (mode & (stat.S_IRWXG|stat.S_IRWXO)) and not systemd_credential:
            raise PermissionError("Audit key must have mode 0600 or be a private systemd credential")
    data=path.read_bytes()
    if len(data)!=32:
        raise ValueError("Audit key must contain exactly 32 random bytes")
    return data


def create_key(path: Path)->None:
    require_local_administrator()
    path=path.resolve()
    if not path.parent.is_dir():
        raise ValueError("Secure key directory must exist")
    descriptor=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    try:
        with os.fdopen(descriptor,"wb") as out:
            out.write(secrets.token_bytes(32))
            out.flush()
            os.fsync(out.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    print("Audit key generated; bytes are not displayed")


def provisioned_store(state: Path,key: Path)->StateStore:
    return StateStore(state,read_key(key))


def owner_main(argv: list[str] | None=None)->None:
    parser=argparse.ArgumentParser(description="Infra MCP owner-only local administration")
    parser.add_argument("--state",type=Path,required=True)
    parser.add_argument("--audit-key",type=Path,required=True)
    subs=parser.add_subparsers(dest="operation",required=True)
    create=subs.add_parser("init-key")
    grant=subs.add_parser("grant")
    grant.add_argument("--principal",required=True)
    grant.add_argument("--host",required=True)
    grant.add_argument("--mode",choices=[x.value for x in Mode],required=True)
    grant.add_argument("--seconds",type=int,default=900)
    grant.add_argument("--inventory",type=Path,required=True)
    revoke=subs.add_parser("revoke")
    revoke.add_argument("--grant-id",required=True)
    subs.add_parser("audit-verify")
    args=parser.parse_args(argv)
    require_local_administrator()
    if args.operation=="init-key":
        create_key(args.audit_key)
        return
    store=provisioned_store(args.state,args.audit_key)
    if not store.verify_audit():
        raise RuntimeError("Audit chain not valid; refusing owner changes")
    if args.operation=="grant":
        hosts=load_inventory(args.inventory)
        if args.host not in hosts:
            raise ValueError("Unknown target host")
        identifier=store.issue_grant(args.principal,args.host,Mode(args.mode),
                                     issued_by="local_owner_admin",lifetime=args.seconds)
        print("Created grant: "+identifier)
    elif args.operation=="revoke":
        print("Revoked" if store.revoke_grant(args.grant_id,actor="local_owner_admin")
              else "Grant not found or already revoked")
    else:
        print("Audit chain verified")
