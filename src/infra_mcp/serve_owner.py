"""Run private owner portal (OIDC login) on loopback behind an HTTPS tunnel."""
from __future__ import annotations

import argparse
import os
from pathlib import Path

from .owner import read_key
from .owner_web import create_owner_app
from .store import StateStore


def run(argv: list[str] | None=None)->None:
    parser=argparse.ArgumentParser(description="Infra MCP owner approval portal")
    parser.add_argument("--state",required=True,type=Path)
    parser.add_argument("--audit-key",required=True,type=Path)
    parser.add_argument("--listen-port",type=int,default=8001)
    args=parser.parse_args(argv)
    env_names=[
        "INFRA_MCP_OAUTH_ISSUER",
        "INFRA_MCP_OWNER_OIDC_CLIENT_ID",
        "INFRA_MCP_OWNER_OIDC_CLIENT_SECRET",
        "INFRA_MCP_OWNER_BASE_URL",
        "INFRA_MCP_OWNER_SUBJECT",
    ]
    if any(not os.environ.get(key) for key in env_names):
        raise ValueError("Owner portal requires external OIDC and cookie configuration")
    credential_directory=os.environ.get("CREDENTIALS_DIRECTORY")
    cookie_path=os.environ.get("INFRA_MCP_COOKIE_SECRET_FILE")
    if not cookie_path and credential_directory:
        cookie_path=str(Path(credential_directory)/"cookie.secret")
    if not cookie_path:
        raise ValueError("Owner cookie secret must be provided by systemd credentials")
    key_path=Path(cookie_path)
    cookie_secret=key_path.read_text(encoding="utf-8").strip()
    store=StateStore(args.state,read_key(args.audit_key))
    if not store.verify_audit():
        raise RuntimeError("Audit integrity failure: owner approval portal is stopped")
    app=create_owner_app(
        store=store,
        oidc_issuer=os.environ["INFRA_MCP_OAUTH_ISSUER"],
        client_id=os.environ["INFRA_MCP_OWNER_OIDC_CLIENT_ID"],
        client_secret=os.environ["INFRA_MCP_OWNER_OIDC_CLIENT_SECRET"],
        base_url=os.environ["INFRA_MCP_OWNER_BASE_URL"],
        owner_subject=os.environ["INFRA_MCP_OWNER_SUBJECT"],
        cookie_secret=cookie_secret,
    )
    import uvicorn
    uvicorn.run(app,host="127.0.0.1",port=args.listen_port,proxy_headers=False,
                log_config=None)


if __name__=="__main__":
    run()
