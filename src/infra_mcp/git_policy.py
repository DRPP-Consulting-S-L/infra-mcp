"""Fail-closed input policy for an owner-scoped, nonroot Git workspace broker.

This module builds *plans*, never launches Git or enables network access.
The host executor must separately enforce process identity, egress, immutable
repository credentials, cgroups, request leases and idempotency.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
from urllib.parse import urlsplit

_NAME = re.compile(r"[a-z][a-z0-9_-]{0,47}\Z")
_SHA = re.compile(r"[0-9a-f]{40}\Z")
_OWNER = re.compile(r"[A-Za-z0-9-]{1,39}\Z")
_REPO = re.compile(r"[A-Za-z0-9._-]{1,100}\Z")
_BRANCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,119}\Z")


def canonical_github_remote(raw: str) -> str:
    """Accept only a canonical HTTPS origin, without authority ambiguity."""
    if not isinstance(raw, str):
        raise ValueError("git_remote_invalid")
    parsed = urlsplit(raw)
    if (parsed.scheme != "https" or parsed.netloc != "github.com"
            or parsed.username is not None or parsed.password is not None
            or parsed.port is not None or parsed.query or parsed.fragment):
        raise ValueError("git_remote_not_allowed")
    if not parsed.path.startswith("/") or not parsed.path.endswith(".git"):
        raise ValueError("git_remote_not_canonical")
    parts = parsed.path[1:-4].split("/")
    if (len(parts) != 2 or not _OWNER.fullmatch(parts[0])
            or not _REPO.fullmatch(parts[1])
            or parts[1] in {".", ".."}):
        raise ValueError("git_remote_not_canonical")
    canonical = "https://github.com/" + parts[0] + "/" + parts[1] + ".git"
    if raw != canonical:
        raise ValueError("git_remote_not_canonical")
    return canonical


def checked_branch(raw: str, *, push: bool = False) -> str:
    if not isinstance(raw, str):
        raise ValueError("git_ref_invalid")
    prefix = "refs/heads/"
    if not raw.startswith(prefix):
        raise ValueError("git_ref_not_branch")
    branch = raw[len(prefix):]
    if (not _BRANCH.fullmatch(branch) or ".." in branch or "//" in branch
            or "@{" in branch or branch.endswith((".", "/", ".lock"))
            or any(part.startswith(".") or part.endswith(".") for part in branch.split("/"))
            or any(part.endswith(".lock") for part in branch.split("/"))):
        raise ValueError("git_ref_unsafe")
    # Developer sessions may publish only branches under a dedicated prefix.
    if push and not branch.startswith("automation/"):
        raise PermissionError("git_push_scope_denied")
    return raw


def checked_commit(raw: str) -> str:
    if not isinstance(raw, str) or not _SHA.fullmatch(raw):
        raise ValueError("git_commit_full_sha_required")
    return raw


def checked_worktree_name(raw: str) -> str:
    if not isinstance(raw, str) or not _NAME.fullmatch(raw):
        raise ValueError("git_worktree_name_invalid")
    return raw


@dataclass(frozen=True)
class GitWorkspaceScope:
    """Validated from a root-owned catalog by the dedicated dev identity."""

    repository: Path
    worktrees: Path
    remote: str

    def validate(self) -> None:
        canonical_github_remote(self.remote)
        for directory in (self.repository, self.worktrees):
            if (not directory.is_absolute() or directory.is_symlink()
                    or directory.resolve() != directory or not directory.is_dir()):
                raise PermissionError("git_workspace_root_untrusted")
        if self.worktrees.parent != self.repository:
            raise PermissionError("git_worktree_must_be_under_repository")
        # Ownership and root-owned catalog authenticity are checked by the
        # installed workspace dispatcher, not inferred from these paths.

    def destination(self, name: str) -> Path:
        self.validate()
        path = self.worktrees / checked_worktree_name(name)
        if path.exists() or path.is_symlink():
            raise FileExistsError("git_worktree_already_exists")
        return path

    def plan_fetch(self, *, configured_remote: str, branch: str) -> tuple[str, ...]:
        """Return exact refspec without force, tags, submodules or raw argv."""
        self.validate()
        if canonical_github_remote(configured_remote) != self.remote:
            raise PermissionError("git_remote_not_owner_approved")
        checked_branch(branch)
        suffix = branch[len("refs/heads/"):]
        return ("/usr/bin/git", "-C", str(self.repository), "fetch",
                "--no-tags", "--no-recurse-submodules", "--",
                self.remote, branch + ":refs/remotes/owner/" + suffix)

    def plan_worktree(self, *, name: str, commit: str) -> tuple[str, ...]:
        dest = self.destination(name)
        checked_commit(commit)
        return ("/usr/bin/git", "-C", str(self.repository),
                "worktree", "add", "--detach", str(dest), commit)

    def plan_push(self, *, branch: str, configured_remote: str) -> tuple[str, ...]:
        self.validate()
        if canonical_github_remote(configured_remote) != self.remote:
            raise PermissionError("git_remote_not_owner_approved")
        checked_branch(branch, push=True)
        return ("/usr/bin/git", "-C", str(self.repository), "push",
                "--porcelain", "--", self.remote, branch + ":" + branch)
