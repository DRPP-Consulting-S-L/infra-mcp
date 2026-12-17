"""Owner-managed, versioned operation recipes (never supplied by MCP callers)."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from .hosts import Host, Platform

_IDENTIFIER=re.compile(r"[a-z][a-z0-9_-]{0,63}\Z")


@dataclass(frozen=True)
class Recipe:
    id: str
    hosts: frozenset[str]
    platform: Platform
    command: str = ""
    workspace: str | None = None
    spec: dict | None = None
    owner_admin: bool = False


def parse_recipes(source: str,hosts: dict[str,Host])->dict[str,Recipe]:
    document=json.loads(source)
    if type(document) is not dict or set(document)!={"recipes"}:
        raise ValueError("Only a recipes array is accepted")
    if type(document["recipes"]) is not list:
        raise ValueError("Invalid recipes")
    result={}
    for item in document["recipes"]:
        if type(item) is not dict or set(item) not in (
            {"id","hosts","platform","command"},
            {"id","hosts","platform","command","owner_admin"},
            {"id","hosts","platform","workspace","spec"},
        ):
            raise ValueError("Invalid recipe fields")
        identifier=item["id"]
        if not isinstance(identifier,str) or not _IDENTIFIER.fullmatch(identifier):
            raise ValueError("Invalid recipe id")
        targets=item["hosts"]
        if type(targets) is not list or not targets or not all(
            isinstance(v,str) and v in hosts for v in targets
        ):
            raise ValueError("Unrecognized recipe host")
        platform=Platform(item["platform"])
        if any(hosts[x].platform is not platform for x in targets):
            raise ValueError("Recipe platform mismatch")
        command=item.get("command", "")
        owner_admin=item.get("owner_admin",False)
        workspace=item.get("workspace")
        spec=item.get("spec")
        if workspace is not None:
            if (platform is not Platform.LINUX or not isinstance(workspace,str)
                    or not _IDENTIFIER.fullmatch(workspace)
                    or not isinstance(spec,dict) or spec.get("kind") not in {
                        "recipe","list","read","write","replace","search","git_status","git_diff","git_head"}):
                raise ValueError("Invalid workspace recipe; arbitrary commands require unrestricted")
        elif not isinstance(command,str) or not command or len(command)>32768 or "\x00" in command:
            raise ValueError("Invalid recipe command")
        if type(owner_admin) is not bool:
            raise ValueError("invalid_owner_admin_flag")
        if owner_admin:
            raise ValueError("owner_admin_recipes_require_independent_owner_policy")
        if identifier in result:
            raise ValueError("Duplicate recipe")
        result[identifier]=Recipe(identifier,frozenset(targets),platform,command,workspace,spec,owner_admin)
    return result


def load_recipes(path: Path,hosts: dict[str,Host])->dict[str,Recipe]:
    return parse_recipes(path.read_text(encoding="utf-8"),hosts)
