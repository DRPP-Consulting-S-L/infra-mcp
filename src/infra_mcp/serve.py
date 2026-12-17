"""Configure a private Streamable HTTP resource server; no remote installation."""
from __future__ import annotations

import argparse
import os
import json
from pathlib import Path

from .engine import OperationEngine
from .hosts import load_inventory
from .live_catalog import LiveCatalog
from .oauth import IntrospectionVerifier
from .owner import read_key
from .recipes import load_recipes
from .remote import create_server, transport_security_for
from .store import StateStore
from .transport import SSHTransport
from .trusted_development import TrustedDevelopment


def run(argv: list[str] | None=None)->None:
    parser=argparse.ArgumentParser(description="Infra MCP HTTP OAuth resource server")
    parser.add_argument("--inventory",required=True,type=Path)
    parser.add_argument("--state",required=True,type=Path)
    parser.add_argument("--audit-key",required=True,type=Path)
    parser.add_argument("--listen-port",type=int,default=8000)
    parser.add_argument("--recipes",type=Path,help="Owner-managed fixed recipes JSON")
    parser.add_argument("--trusted-development",type=Path,
                        help="Root-owned standing workspace authorizations (Linux only)")
    parser.add_argument("--update-receipt",type=Path,
                        help="Read-only receipt from independent update service")
    parser.add_argument("--update-host-id",default="gateway-node",
                        help="Owner inventory host whose observe grant protects update status")
    args=parser.parse_args(argv)
    required=[
        "INFRA_MCP_OAUTH_ISSUER","INFRA_MCP_RESOURCE_URL",
        "INFRA_MCP_INTROSPECTION_URL","INFRA_MCP_INTROSPECTION_CLIENT_ID",
        "INFRA_MCP_INTROSPECTION_CLIENT_SECRET",
    ]
    if any(not os.environ.get(x) for x in required):
        raise ValueError("External OAuth configuration is required")
    store=StateStore(args.state,read_key(args.audit_key))
    if not store.verify_audit():
        raise RuntimeError("Audit chain verification failed; gateway not started")
    verifier=IntrospectionVerifier(
        endpoint=os.environ["INFRA_MCP_INTROSPECTION_URL"],
        client_id=os.environ["INFRA_MCP_INTROSPECTION_CLIENT_ID"],
        client_secret=os.environ["INFRA_MCP_INTROSPECTION_CLIENT_SECRET"],
        issuer=os.environ["INFRA_MCP_OAUTH_ISSUER"],
        resource=os.environ["INFRA_MCP_RESOURCE_URL"],
    )
    hosts=load_inventory(args.inventory)
    recipe_path=args.recipes or (Path(os.environ["INFRA_MCP_RECIPES"])
                                if os.environ.get("INFRA_MCP_RECIPES") else None)
    recipes=load_recipes(recipe_path,hosts) if recipe_path else {}
    # Trusted, append-only configuration is revalidated before each tool
    # operation. New projects/recipes do not require a gateway restart.
    # POSIX root ownership and O_NOFOLLOW are mandatory for hot reload.
    # Windows ACL handling needs a separate audited implementation: preserve
    # the previously supported static startup there instead of weakening the
    # Linux trust checks or breaking Windows hosts.
    catalog=(LiveCatalog(args.inventory,recipe_path)
             if os.name!="nt" else None)
    ssh_config=os.environ.get("INFRA_MCP_SSH_CONFIG")
    transport=SSHTransport(ssh_config_file=Path(ssh_config) if ssh_config else None)
    engine=OperationEngine(hosts,store,transport,recipes=recipes,catalog=catalog,
        trusted_development=TrustedDevelopment(args.trusted_development)
        if args.trusted_development else None, update_receipt=args.update_receipt,
        update_host_id=args.update_host_id)
    server=create_server(engine,verifier,issuer=verifier.issuer,
                         resource=verifier.resource,bind_port=args.listen_port,
                         owner_base_url=os.environ.get("INFRA_MCP_OWNER_BASE_URL"))
    marker = Path("/run/infra-mcp/release.json")
    if os.environ.get("INFRA_MCP_RELEASE_SHA256") and marker.parent.is_dir():
        # This runtime marker is useful only together with a fresh HTTP probe.
        temporary = marker.with_suffix(".tmp")
        temporary.write_text(json.dumps({"sha256": os.environ["INFRA_MCP_RELEASE_SHA256"],
                                         "pid": os.getpid()}), encoding="utf-8")
        temporary.chmod(0o644)  # public version metadata, readable by the separate updater
        os.replace(temporary, marker)
    server.run(transport="streamable-http",host="127.0.0.1",
               port=args.listen_port,stateless_http=True,json_response=True,
               transport_security=transport_security_for(verifier.resource))


if __name__=="__main__":
    run()
