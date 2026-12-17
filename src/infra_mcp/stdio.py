"""Local-only MCP stdio gateway exposing host discovery and fixed health probes.

No HTTPS listener, no arbitrary command tool and no remotely supplied identity.
The local OS process token supplies the principal; an explicit local-user
allowlist is still required. Stdout is reserved for JSON-RPC responses.
"""

import argparse
import asyncio
import ctypes
from ctypes import wintypes
import json
import os
import sys
from collections.abc import Awaitable, Callable
from typing import TextIO

from .hosts import Host, load_inventory
from .ssh_probe import ProbeResult, probe_host

PROTOCOL = "2025-06-18"
SUPPORTED = {"2024-11-05", "2025-03-26", "2025-06-18"}
MAX_LINE_BYTES = 1_048_576

TOOLS = [
    {
        "name": "list_hosts",
        "description": "List configured Windows and Linux hosts. Read-only.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "probe_host",
        "description": "Check SSH availability using only the fixed remote hostname command.",
        "inputSchema": {
            "type": "object",
            "properties": {"host_id": {"type": "string", "minLength": 1}},
            "required": ["host_id"],
            "additionalProperties": False,
        },
    },
]


def os_account() -> str:
    """Read the real process identity, not USER/USERNAME environment variables."""
    if os.name != "nt":
        import pwd
        return pwd.getpwuid(os.geteuid()).pw_name
    buf = ctypes.create_unicode_buffer(257)
    size = wintypes.DWORD(len(buf))
    if not ctypes.windll.advapi32.GetUserNameW(buf, ctypes.byref(size)):
        raise OSError("Cannot resolve local Windows identity")
    return buf.value


def _error(message_id, code, message):
    return {"jsonrpc": "2.0", "id": message_id,
            "error": {"code": code, "message": message}}


class Gateway:
    def __init__(
        self,
        hosts: dict[str, Host],
        allowed_local_users: frozenset[str],
        identity: Callable[[], str] = os_account,
        probe: Callable[[Host], Awaitable[ProbeResult]] = probe_host,
    ):
        if not allowed_local_users or not all(
            isinstance(user, str) and user.strip() for user in allowed_local_users
        ):
            raise ValueError("An explicit local OS-user allowlist is required")
        self.hosts = dict(hosts)
        self.allowed_local_users = allowed_local_users
        self.identity = identity
        self.probe = probe

    async def handle(self, request: object) -> dict | None:
        if type(request) is not dict:
            return _error(None, -32600, "Invalid JSON-RPC request")
        method = request.get("method")
        rid = request.get("id")
        if request.get("jsonrpc") != "2.0" or not isinstance(method, str):
            return _error(rid, -32600, "Invalid JSON-RPC request")
        if method.startswith("notifications/"):
            return None
        if "id" not in request:
            return None
        if method == "initialize":
            params = request.get("params", {})
            desired = params.get("protocolVersion") if type(params) is dict else None
            return {"jsonrpc": "2.0", "id": rid, "result": {
                "protocolVersion": desired if isinstance(desired, str) and desired in SUPPORTED else PROTOCOL,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "infra-mcp", "version": "0.1.0a0"},
            }}
        if method == "ping":
            return {"jsonrpc": "2.0", "id": rid, "result": {}}
        try:
            account = self.identity()
        except (OSError, KeyError):
            return _error(rid, -32001, "Local identity unavailable")
        if account.casefold() not in {x.casefold() for x in self.allowed_local_users}:
            return _error(rid, -32001, "Local OS account not authorized")
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
        if method == "tools/call":
            params = request.get("params")
            if type(params) is not dict or set(params) - {"name", "arguments"}:
                return _error(rid, -32602, "Invalid tool arguments")
            name = params.get("name")
            args = params.get("arguments", {})
            if type(args) is not dict:
                return _error(rid, -32602, "Invalid tool arguments")
            if name == "list_hosts":
                if args:
                    return _error(rid, -32602, "list_hosts expects no arguments")
                values = [{"id": h.id, "platform": h.platform.value} for h in
                          sorted(self.hosts.values(), key=lambda h: h.id)]
                result = {"hosts": values}
            elif name == "probe_host":
                if set(args) != {"host_id"} or type(args["host_id"]) is not str:
                    return _error(rid, -32602, "probe_host requires host_id")
                host = self.hosts.get(args["host_id"])
                if host is None:
                    return _error(rid, -32602, "Unknown host id")
                result = (await self.probe(host)).as_dict()
            else:
                return _error(rid, -32602, "Unknown tool")
            return {"jsonrpc": "2.0", "id": rid, "result": {
                "content": [{"type": "text", "text": json.dumps(result, sort_keys=True)}],
                "isError": False,
            }}
        return _error(rid, -32601, "Unknown method")


async def serve(gateway: Gateway, inp: TextIO, out: TextIO) -> None:
    for line in inp:
        if len(line.encode("utf-8")) > MAX_LINE_BYTES:
            response = _error(None, -32700, "Message too large")
        else:
            try:
                request = json.loads(line)
            except (ValueError, UnicodeError):
                response = _error(None, -32700, "Invalid JSON")
            else:
                response = await gateway.handle(request)
        if response is not None:
            out.write(json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n")
            out.flush()


def main() -> None:
    parser = argparse.ArgumentParser(description="Infra MCP local stdio gateway (read-only)")
    parser.add_argument("--inventory", required=True, help="Local JSON host inventory")
    parser.add_argument("--allow-local-user", action="append", required=True,
                        help="OS account allowed to use this local MCP process")
    args = parser.parse_args()
    gateway = Gateway(
        load_inventory(__import__("pathlib").Path(args.inventory)),
        frozenset(args.allow_local_user),
    )
    asyncio.run(serve(gateway, sys.stdin, sys.stdout))


if __name__ == "__main__":
    main()
