"""Linux development jobs. Installed beside the forced-command dispatcher.

The supervisor and its state stay OUTSIDE the unprivileged Bubblewrap namespace.
Only one explicitly selected repository is mounted writable in each job.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import selectors
import subprocess
import sys
import time
import tempfile
from contextlib import ExitStack
from pathlib import Path

ID = re.compile(r"[a-z][a-z0-9_-]{0,63}\Z")
JOB = re.compile(r"[0-9a-f]{32}\Z")
MAX_LOG = 256 * 1024
LOG_PAGE = 16384
MAX_FILE = 8 * 1024 * 1024
GIT_WORKTREES = Path('/srv/infra-mcp-git-worktrees')


def pinned_source(spec):
    """Read a completed broker marker; never accept a caller-selected path."""
    import grp
    import pwd
    import stat
    if (type(spec) is not dict or set(spec) !=
            {'kind', 'recipe', 'sync_job_id', 'branch', 'commit'} or
            spec['kind'] != 'pinned_recipe' or
            spec['recipe'] not in {'tests', 'compile', 'git-check'} or
            type(spec['sync_job_id']) is not str or not JOB.fullmatch(spec['sync_job_id']) or
            type(spec['commit']) is not str or not re.fullmatch('[0-9a-f]{40}', spec['commit']) or
            type(spec['branch']) is not str or len(spec['branch']) > 255):
        raise ValueError('invalid_pinned_recipe')
    broker = pwd.getpwnam('infra-mcp-git-sync').pw_uid
    clients = grp.getgrnam('infra-mcp-git-clients').gr_gid
    if broker == 0 or broker == os.geteuid() or clients != os.getegid():
        raise PermissionError('pinned_source_identity_invalid')
    job = GIT_WORKTREES / ('sync-' + spec['sync_job_id'])
    target = job / 'checkout'
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in target.parts[1:]:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                          os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = nxt
            info = os.fstat(fd)
            if info.st_uid not in {0, broker} or info.st_mode & 0o022:
                raise PermissionError('pinned_source_untrusted')
        info = os.fstat(fd)
        if info.st_uid != broker or info.st_gid != clients:
            raise PermissionError('pinned_source_untrusted')
    finally:
        os.close(fd)
    fd = os.open(job / '.sync-receipt.json', os.O_RDONLY | os.O_NOFOLLOW |
                 os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != broker or
                info.st_gid != clients or stat.S_IMODE(info.st_mode) != 0o640 or
                info.st_size > 4096):
            raise PermissionError('pinned_source_receipt_untrusted')
        raw = os.read(fd, 4097)
        after = os.fstat(fd)
        if (len(raw) != info.st_size or
                (info.st_mtime_ns, info.st_ctime_ns) !=
                (after.st_mtime_ns, after.st_ctime_ns)):
            raise PermissionError('pinned_source_receipt_changed')
        marker = json.loads(raw)
    finally:
        os.close(fd)
    expected = {'status': 'pinned_isolated_checkout_ready', 'commit': spec['commit'],
                'branch': spec['branch'], 'workspace': str(target),
                'owner_checkout_modified': False}
    if marker != expected:
        raise PermissionError('pinned_source_receipt_mismatch')
    return str(target), str(job)


def pinned_command(recipe):
    if recipe == 'tests':
        return ['/usr/bin/python3', '-B', 'scripts/ci_verify.py']
    if recipe == 'compile':
        return ['/usr/bin/python3', '-B', '-c',
                'from pathlib import Path; '
                'p=sorted(p for d in ("src","tests","scripts") for p in Path(d).rglob("*.py")); '
                'assert len(p)<=4096; '
                '[compile(f.read_bytes(),str(f),"exec") for f in p]; '
                'print("COMPILE_OK",len(p))']
    if recipe == 'git-check':
        return ['/usr/bin/git', '--no-optional-locks', '-c', 'core.fsmonitor=false',
                'status', '--porcelain=v1', '--untracked-files=all']
    raise ValueError('invalid_pinned_recipe')


def checked_config(cfg, name):
    if os.name != "posix" or os.geteuid() == 0:
        raise PermissionError("workspace_requires_nonroot_linux_identity")
    item = cfg.get("workspaces", {}).get(name)
    if not ID.fullmatch(name) or not isinstance(item, dict):
        raise ValueError("workspace_not_configured")
    import pwd
    if pwd.getpwuid(os.geteuid()).pw_name != item["user"]:
        raise PermissionError("workspace_identity_mismatch")
    if os.getgroups() != [os.getgid()] and set(os.getgroups()) - {os.getgid()}:
        raise PermissionError("workspace_supplementary_groups_forbidden")
    root, state = Path(item["root"]), Path(item["state"])
    for path in (root, state):
        if not path.is_absolute() or path.is_symlink() or path.resolve() != path:
            raise ValueError("workspace_path_invalid")
        if not path.is_dir() or path.stat().st_uid != os.geteuid():
            raise PermissionError("workspace_path_owner_invalid")
    if root == state or root in state.parents or state in root.parents:
        raise ValueError("workspace_state_must_be_separate")
    disk_limit = item.get("disk_limit_bytes")
    if type(disk_limit) is not int or not 1 <= disk_limit <= 10 * 1024**3:
        raise ValueError("workspace_disk_limit_required")
    storage = os.statvfs(root)
    if storage.f_blocks * storage.f_frsize > disk_limit:
        raise PermissionError("workspace_storage_not_bounded")
    return item


PRIVATE_ETC = {
    "hosts": b"127.0.0.1 localhost\n::1 localhost\n",
    "nsswitch.conf": b"hosts: files\npasswd: files\ngroup: files\n",
}


def private_etc():
    # Numeric kernel identity only; never copy the host account database.
    uid, gid = os.geteuid(), os.getegid()
    return {**PRIVATE_ETC,
            "passwd": f"sandbox:x:{uid}:{gid}:Sandbox:/tmp:/usr/sbin/nologin\n".encode(),
            "group": f"sandbox:x:{gid}:\n".encode()}


def checked_python_dependencies(raw):
    if not isinstance(raw, str) or not re.fullmatch(
            r"/opt/infra-mcp-test-deps/[0-9a-f]{64}", raw):
        raise ValueError("invalid_python_dependencies_path")
    root = Path(raw)
    # Freeze every ancestor and entry, not just the top directory. Symlinks
    # could expose host files and writable children could inject Python code.
    for path in [*reversed(root.parents), root, *root.rglob("*")]:
        info = path.lstat()
        import stat
        if (path.is_symlink() or info.st_uid != 0 or info.st_mode & 0o022
                or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))):
            raise PermissionError("untrusted_python_dependencies")
    if not root.is_dir():
        raise PermissionError("python_dependencies_directory_required")
    return root


def sandbox(root, command, *, read_only=False, runtime_fds, python_dependencies=None,
            git_metadata_root=None):
    if set(runtime_fds) != set(PRIVATE_ETC) | {"passwd", "group"}:
        raise ValueError("private_runtime_required")
    argv = ["/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session",
            "--cap-drop", "ALL", "--clearenv", "--setenv", "PATH", "/toolchain/bin:/usr/bin:/bin",
            "--setenv", "HOME", "/tmp", "--setenv", "LANG", "C.UTF-8",
            "--setenv", "GIT_CONFIG_NOSYSTEM", "1", "--ro-bind", "/usr", "/usr"]
    for name in ("bin", "sbin", "lib", "lib64"):
        path = Path("/" + name)
        if path.is_symlink():
            argv += ["--symlink", os.readlink(path), str(path)]
        elif path.exists():
            argv += ["--ro-bind", str(path), str(path)]
    toolchain = Path("/opt/infra-dev-toolchain")
    if toolchain.is_dir():
        info = toolchain.stat()
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise PermissionError("toolchain_permissions_invalid")
        argv += ["--ro-bind", str(toolchain), "/toolchain"]
    argv += ["--tmpfs", "/etc"]
    for name in (*PRIVATE_ETC, "passwd", "group"):
        argv += ["--ro-bind-data", str(runtime_fds[name]), "/etc/" + name]
    argv += ["--remount-ro", "/etc"]
    if python_dependencies is not None:
        dependencies = checked_python_dependencies(python_dependencies)
        argv += ["--ro-bind", str(dependencies), "/python-deps"]
    if git_metadata_root is not None:
        # Worktree Git metadata refers to its original absolute mirror path.
        # This path is computed and revalidated outside the namespace only.
        if (not read_only or str(Path(git_metadata_root) / 'checkout') != root or
                not re.fullmatch(re.escape(str(GIT_WORKTREES)) + '/sync-[0-9a-f]{32}',
                                 git_metadata_root)):
            raise PermissionError('pinned_metadata_path_invalid')
        argv += ['--ro-bind', git_metadata_root, git_metadata_root,
                 '--setenv', 'PYTHONPATH', '/workspace/src:/workspace/tests:/python-deps',
                 '--setenv', 'PYTHONDONTWRITEBYTECODE', '1',
                 '--setenv', 'GIT_CONFIG_GLOBAL', '/dev/null',
                 '--setenv', 'GIT_TERMINAL_PROMPT', '0',
                 '--setenv', 'GIT_CONFIG_COUNT', '2',
                 '--setenv', 'GIT_CONFIG_KEY_0', 'safe.directory',
                 '--setenv', 'GIT_CONFIG_VALUE_0', '/workspace',
                 '--setenv', 'GIT_CONFIG_KEY_1', 'safe.directory',
                 '--setenv', 'GIT_CONFIG_VALUE_1', root]
    argv += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
             "--ro-bind" if read_only else "--bind", root, "/workspace",
             "--chdir", "/workspace",
             "--ro-bind", str(Path(__file__).resolve()), "/infra_workspace.py", "--"]
    return argv + command


def launch_sandbox(root, command, *, read_only=False, python_dependencies=None,
                   git_metadata_root=None):
    # Only fixed bytes cross the namespace. No host /etc file is opened.
    # Bubblewrap consumes and closes these descriptors before executing code.
    with ExitStack() as stack:
        descriptors = {}
        for name, data in private_etc().items():
            stream = stack.enter_context(tempfile.TemporaryFile())
            stream.write(data)
            stream.seek(0)
            descriptors[name] = stream.fileno()
        return subprocess.Popen(
            sandbox(root, command, read_only=read_only, runtime_fds=descriptors,
                    python_dependencies=python_dependencies,
                    git_metadata_root=git_metadata_root),
            pass_fds=tuple(descriptors.values()),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def memory_receipt(limits):
    result = {}
    for name in ("memory.peak", "memory.events"):
        try:
            value = (limits / name).read_text()
            result[name] = (int(value) if name == "memory.peak" else
                            {k: int(v) for k, v in (line.split() for line in value.splitlines())})
        except (OSError, ValueError):
            result[name] = None
    return result


def pids_receipt(limits):
    """Read cgroup v2 task counts, including threads; never infer PID OOM from exit code."""
    result = {}
    for name in ("pids.current", "pids.peak", "pids.max", "pids.events"):
        try:
            raw = (limits / name).read_text().strip()
            if name == "pids.events":
                result[name] = {
                    key: int(value) for key, value in
                    (line.split() for line in raw.splitlines())
                }
            elif raw == "max":
                result[name] = "max"
            else:
                result[name] = int(raw)
        except (OSError, ValueError):
            result[name] = None
    return result


def pids_ancestor_receipts(limits):
    """Numeric ancestor limits only; omit host cgroup names and other process metadata."""
    root = Path("/sys/fs/cgroup")
    if not limits.is_relative_to(root):
        return []
    output = []
    parent = limits.parent
    for depth in range(1, 13):
        if parent == root or not parent.is_relative_to(root):
            break
        current = pids_receipt(parent)
        output.append({"depth": depth, "current": current["pids.current"],
                       "max": current["pids.max"],
                       "events": current["pids.events"]})
        parent = parent.parent
    return output


def payload_string(value, field):
    """Explicit payload normalisation: JSON scalars only, never a Path."""
    if isinstance(value, Path):
        value = str(value)
    if not isinstance(value, str) or not value.startswith("/"):
        raise ValueError("invalid_payload_" + field)
    return value


def atomic_json(path, value):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(value, allow_nan=False), encoding="utf-8")
    os.replace(tmp, path)


def control(args, cfg):
    """Called only over the forced-command protocol, never from the sandbox."""
    name = args.get("workspace", "")
    item = checked_config(cfg, name)
    op = args.get("action")
    if op == "describe":
        return {"workspace": name, "recipes": sorted(item.get("recipes", {})),
                "network": False, "root": item["root"], "limits": {
                    "memory_bytes": 1073741824, "cpu_percent": 100,
                    "processes": 64, "seconds": 3600, "file_bytes": MAX_FILE}}
    job_id = args.get("job_id", "")
    if not JOB.fullmatch(job_id):
        raise ValueError("invalid_workspace_job")
    folder = Path(item["state"]) / job_id
    unit = "infra-dev-" + job_id
    if op == "git_sync":
        # Never use the no-network Bubblewrap runner to fetch Git objects.
        # The owner must provision both this opt-in AND an independent
        # nonroot fixed-origin Git egress/credential policy. No shell/argv.
        if item.get("managed_git_sync") is not True or item.get("allow_unrestricted") is not False:
            raise PermissionError("managed_git_sync_not_provisioned")
        spec = args.get("sync")
        if type(spec) is not dict or set(spec) != {"branch", "commit"}:
            raise ValueError("invalid_git_sync_request")
        from .git_sync_client import request_pinned_checkout
        return request_pinned_checkout(
            {"branch": spec["branch"], "commit": spec["commit"], "job_id": job_id})
    if op == "start":
        uid = os.getuid()
        env = {"PATH": "/usr/bin:/bin", "XDG_RUNTIME_DIR": f"/run/user/{uid}",
               "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/user/{uid}/bus"}
        spec = args["spec"]
        if not isinstance(spec, dict) or len(json.dumps(spec)) > 48000:
            raise ValueError("invalid_workspace_spec")
        kind = spec.get("kind")
        pinned = None
        if kind == 'pinned_recipe':
            if (item.get('managed_git_checks') is not True or
                    item.get('allow_unrestricted') is not False):
                raise PermissionError('managed_git_checks_not_provisioned')
            storage = os.statvfs(item['state'])
            if storage.f_blocks * storage.f_frsize > item['disk_limit_bytes']:
                raise PermissionError('workspace_state_storage_not_bounded')
            pinned = pinned_source(spec)
            command = pinned_command(spec['recipe'])
        elif kind == "recipe":
            recipe = item.get("recipes", {}).get(spec.get("recipe"))
            if not recipe:
                raise PermissionError("workspace_recipe_not_configured")
            command = recipe
        elif kind == "command":
            if not item.get("allow_unrestricted", False):
                raise PermissionError("workspace_unrestricted_not_enabled")
            command = spec.get("argv")
        elif kind in {"list", "read", "write", "replace", "search"}:
            command = ["/usr/bin/python3", "-I", "/infra_workspace.py", "--file",
                       base64.b64encode(json.dumps(spec).encode()).decode()]
        elif kind == "git_status":
            command = ["/usr/bin/git", "--no-optional-locks", "-c",
                       "core.fsmonitor=false", "status", "--short", "--branch"]
        elif kind == "git_diff":
            command = ["/usr/bin/git", "--no-optional-locks", "diff",
                       "--no-ext-diff", "--no-textconv", "--", "."]
        elif kind == "git_head":
            command = ["/usr/bin/git", "--no-optional-locks", "rev-parse", "HEAD"]
        else:
            raise ValueError("invalid_workspace_kind")
        if (not isinstance(command, list) or not 1 <= len(command) <= 128
                or any(not isinstance(x, str) or not x or "\x00" in x for x in command)):
            raise ValueError("invalid_workspace_argv")
        payload = {"root": payload_string(item["root"], "root"),
                   "command": command, "spec": spec}
        if pinned is not None:
            payload['root'], payload['git_metadata_root'] = pinned
        if "python_dependencies" in item:
            payload["python_dependencies"] = str(checked_python_dependencies(item["python_dependencies"]))
        folder.mkdir(mode=0o700, exist_ok=True)
        request = folder / "request.json"
        if request.exists():
            if json.loads(request.read_text()) != payload:
                raise ValueError("workspace_idempotency_conflict")
            return {"job_id": job_id, "accepted": True}
        atomic_json(request, payload)
        (folder / "lease").write_text(str(time.time() + 20))
        result = subprocess.run(["/usr/bin/systemd-run", "--user", "--quiet",
            "--unit=" + unit, "--collect", "--property=MemoryMax=1G",
            "--property=MemorySwapMax=0", "--property=CPUQuota=100%",
            "--property=TasksMax=64", "--property=RuntimeMaxSec=3600",
            "--property=LimitFSIZE=8388608", "--property=KillMode=control-group",
            "--property=NoNewPrivileges=yes", "/usr/bin/python3", "-I",
            str(Path(__file__).resolve()), "--supervise", str(folder)],
            check=False, env=env, capture_output=True, timeout=10)
        if result.returncode:
            atomic_json(folder / "result.json", {"state": "failed", "exit_code": None,
                        "reason": "sandbox_unit_start_failed"})
            raise OSError("sandbox_unit_start_failed")
        return {"job_id": job_id, "accepted": True}
    if not (folder / "request.json").is_file():
        raise ValueError("workspace_job_missing")
    if op == "renew":
        (folder / "lease").write_text(str(time.time() + 20))
        return {"renewed": True}
    if op == "cancel":
        # Stop the entire cgroup, including forked/detached children.
        uid = os.getuid()
        env = {"PATH": "/usr/bin:/bin", "XDG_RUNTIME_DIR": f"/run/user/{uid}",
               "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/user/{uid}/bus"}
        result = subprocess.run(["/usr/bin/systemctl", "--user", "stop", unit],
                                check=False, env=env, capture_output=True, timeout=15)
        if result.returncode and not (folder / "result.json").exists():
            raise OSError("workspace_stop_unconfirmed")
        if not (folder / "result.json").exists():
            atomic_json(folder / "result.json", {"state": "cancelled", "exit_code": None})
        return {"cancelled": True}
    if op in {"status", "logs"}:
        result_path = folder / "result.json"
        result = json.loads(result_path.read_text()) if result_path.exists() else {"state": "running"}
        if not result_path.exists():
            uid = os.getuid()
            env = {"PATH": "/usr/bin:/bin", "XDG_RUNTIME_DIR": f"/run/user/{uid}",
                   "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/user/{uid}/bus"}
            active = subprocess.run(["/usr/bin/systemctl", "--user", "is-active", unit],
                                    check=False, env=env, capture_output=True, timeout=5)
            if active.returncode:
                result = {"state": "unknown", "reason": "unit_ended_without_receipt"}
        # A running job may be cancelled before its final result.json is written.
        # Read only the sanitized, atomic counters left by its supervisor.
        resources = folder / "resources.json"
        if resources.is_file():
            try:
                result["resources"] = json.loads(resources.read_text())
            except (OSError, ValueError):
                result["resources"] = {"unavailable": True}
        if op == "logs":
            offset = args.get("offset", 0)
            limit = args.get("limit", LOG_PAGE)
            if (type(offset) is not int or not 0 <= offset <= MAX_LOG
                    or type(limit) is not int or not 1 <= limit <= LOG_PAGE):
                raise ValueError("invalid_log_page")
            for stream in ("stdout", "stderr"):
                path = folder / stream
                if path.exists():
                    with path.open("rb") as reader:
                        reader.seek(offset)
                        data = reader.read(limit)
                    result[stream] = data.decode("utf-8", "replace")
                    result[stream + "_next_offset"] = offset + len(data)
                else:
                    result[stream] = ""
                    result[stream + "_next_offset"] = offset
            result["offset"] = offset
            result["page_limit"] = limit
        return {"job_id": job_id, **result}
    raise ValueError("workspace_action_not_allowed")


def supervise(folder):
    # Validate effective kernel limits before any project code is launched.
    try:
        cgroup = next(line.split(":", 2)[2] for line in Path("/proc/self/cgroup").read_text().splitlines()
                      if line.startswith("0::"))
        if ".." in Path(cgroup).parts:
            raise ValueError("invalid_cgroup")
        limits = Path("/sys/fs/cgroup") / cgroup.lstrip("/")
        memory = int((limits / "memory.max").read_text())
        tasks = int((limits / "pids.max").read_text())
        quota, period = map(int, (limits / "cpu.max").read_text().split())
        if memory > 1073741824 or tasks > 64 or quota > period:
            raise ValueError("resource_limit_not_effective")
    except (OSError, ValueError, StopIteration):
        atomic_json(folder / "result.json", {"state": "failed", "exit_code": None,
                                             "reason": "resource_limits_unverified"})
        return
    spec = json.loads((folder / "request.json").read_text())
    kind = spec.get("spec", {}).get("kind")
    pinned_options = {}
    pinned_evidence = {}
    if kind == 'pinned_recipe':
        root, metadata = pinned_source(spec['spec'])
        if (spec['root'] != root or spec.get('git_metadata_root') != metadata or
                spec['command'] != pinned_command(spec['spec']['recipe'])):
            raise PermissionError('pinned_job_payload_changed')
        pinned_options['git_metadata_root'] = metadata
        pinned_evidence = {key: spec['spec'][key]
                           for key in ('commit', 'branch', 'sync_job_id')}
    memory_before = memory_receipt(limits)
    pids_before = pids_receipt(limits)
    ancestors_before = pids_ancestor_receipts(limits)
    sampled_peak = pids_before["pids.current"] or 0
    with (folder / "stdout").open("wb") as out, (folder / "stderr").open("wb") as err:
        process = launch_sandbox(spec["root"], spec["command"],
                      python_dependencies=spec.get("python_dependencies"),
                      read_only=kind in {"list", "read", "search", "git_status", "git_diff", "git_head", "pinned_recipe"},
                      **pinned_options)
        selector = selectors.DefaultSelector()
        counts = {"stdout": 0, "stderr": 0}
        selector.register(process.stdout, selectors.EVENT_READ, ("stdout", out))
        selector.register(process.stderr, selectors.EVENT_READ, ("stderr", err))
        reason = "completed"
        deadline = time.monotonic() + 3500
        last_probe = 0.0
        while selector.get_map():
            now = time.monotonic()
            if now - last_probe >= 1.0:
                live = pids_receipt(limits)
                sampled_peak = max(sampled_peak, live["pids.current"] or 0)
                try:
                    atomic_json(folder / "resources.json", {
                        "pids_live": live,
                        "pids_ancestors_live": pids_ancestor_receipts(limits),
                        "pids_sampled_peak_current": sampled_peak,
                        "sampled_at_unix": time.time(),
                    })
                except OSError:
                    # Telemetry failure must never change sandbox confinement.
                    pass
                last_probe = now
            try:
                lease = float((folder / "lease").read_text())
            except (OSError, ValueError):
                lease = 0
            if time.time() >= lease or time.monotonic() >= deadline:
                reason = "lease_expired" if time.time() >= lease else "timeout"
                process.kill()  # bwrap --die-with-parent + PID namespace kills descendants
            for key, _ in selector.select(0.5):
                chunk = os.read(key.fileobj.fileno(), 4096)
                if not chunk:
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
                    continue
                stream, output = key.data
                remaining = max(0, MAX_LOG - counts[stream])
                output.write(chunk[:remaining])
                output.flush()
                counts[stream] += len(chunk)
        code = process.wait()
    atomic_json(folder / "result.json", {
        **pinned_evidence,
        "state": "succeeded" if code == 0 else "failed", "exit_code": code,
        "reason": reason, "truncated": any(n > MAX_LOG for n in counts.values()),
        "memory_before": memory_before, "memory_after": memory_receipt(limits),
        "memory_limit_bytes": memory,
        "pids_before": pids_before, "pids_after": pids_receipt(limits),
        "pids_ancestors_before": ancestors_before,
        "pids_ancestors_after": pids_ancestor_receipts(limits),
        "pids_sampled_peak_current": sampled_peak})


def file_operation(spec):
    """Runs inside the namespace; no host configuration/state/secrets are mounted."""
    root = Path("/workspace")
    raw = spec.get("path", ".")
    if not isinstance(raw, str) or Path(raw).is_absolute() or ".." in Path(raw).parts:
        raise ValueError("relative_workspace_path_required")
    path = root / raw
    if any(p.is_symlink() for p in [path, *list(path.parents)[:-1]]):
        raise PermissionError("symlink_path_forbidden")
    if ".git" in Path(raw).parts and spec["kind"] in {"write", "replace"}:
        raise PermissionError("git_metadata_edit_forbidden")
    kind = spec["kind"]
    if kind == "list":
        entries = sorted(path.iterdir())
        return {"entries": [{"name": p.name, "directory": p.is_dir(), "symlink": p.is_symlink()}
                            for p in entries[:200]], "truncated": len(entries) > 200}
    if kind == "search":
        needle = spec.get("text")
        if not isinstance(needle, str) or not 1 <= len(needle) <= 256:
            raise ValueError("invalid_search_text")
        hits, scanned = [], 0
        for parent, dirs, files in os.walk(path, followlinks=False):
            dirs[:] = [d for d in sorted(dirs) if d not in {".git", "node_modules", ".venv"}
                       and not (Path(parent) / d).is_symlink()]
            for name in sorted(files):
                candidate = Path(parent) / name
                scanned += 1
                if scanned > 2000 or len(hits) >= 100:
                    return {"matches": hits, "truncated": True}
                if candidate.is_symlink() or not candidate.is_file() or candidate.stat().st_size > MAX_FILE:
                    continue
                for number, line in enumerate(candidate.read_text(errors="replace").splitlines(), 1):
                    if needle in line:
                        column = line.index(needle)
                        start = max(0, column - 80)
                        hits.append({"path": str(candidate.relative_to(root)), "line": number,
                                     "column": column + 1, "text": line[start:start+256]})
                        if len(hits) >= 100:
                            break
        return {"matches": hits, "truncated": False}
    if kind == "read":
        # Read the complete file from a single descriptor snapshot; atomic
        # writers publish with os.replace(). No lock file is created, so
        # read-only observe jobs can use a read-only bind mount.
        if not path.is_file():
            raise FileNotFoundError("workspace_file_not_found")
        if path.stat().st_size > MAX_FILE:
            raise ValueError("file_too_large")
        data = path.read_bytes()
        offset = spec.get("offset", 0)
        if type(offset) is not int or offset < 0:
            raise ValueError("invalid_offset")
        return {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
                "offset": offset,
                "base64": base64.b64encode(data[offset:offset+8192]).decode()}
    import fcntl
    lock = root / ".infra-dev-edit.lock"
    with lock.open("a+b") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        if path.exists() and (not path.is_file() or path.stat().st_size > MAX_FILE):
            raise ValueError("file_size_or_type_invalid")
        data = path.read_bytes() if path.exists() else b""
        digest = hashlib.sha256(data).hexdigest() if path.exists() else None
        if spec.get("expected_sha256") != digest:
            raise ValueError("content_changed")
        if kind == "write":
            chunk = base64.b64decode(spec["base64"], validate=True)
            offset = spec.get("offset", 0)
            if type(offset) is not int or not 0 <= offset <= len(data) or len(chunk) > 16384:
                raise ValueError("invalid_write_chunk")
            data = data[:offset] + chunk + (data[offset+len(chunk):] if not spec.get("truncate", False) else b"")
        elif kind == "replace":
            before, after = spec["before"].encode(), spec["after"].encode()
            if not before or data.count(before) != 1:
                raise ValueError("patch_context_not_unique")
            data = data.replace(before, after, 1)
        else:
            raise ValueError("invalid_file_operation")
        if len(data) > MAX_FILE:
            raise ValueError("file_too_large")
        import tempfile
        fd, temporary = tempfile.mkstemp(dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as output:
                output.write(data)
                output.flush()
                os.fsync(output.fileno())
            if path.exists():
                os.chmod(temporary, path.stat().st_mode & 0o777)
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
        return {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}


def deploy_artifact(root, action):
    """Publish one lab artifact and preserve its actual prior existence/content."""
    folder = root / ".deploy"
    if folder.is_symlink():
        raise ValueError("deployment_symlink_forbidden")
    folder.mkdir(exist_ok=True)
    lock = folder / ".operation-lock"
    lock.mkdir()  # Concurrent deployment fails closed; crash lock needs owner review.
    try:
        artifact, previous, metadata = folder / "app.py", folder / "previous.bin", folder / "previous.json"
        if any(path.is_symlink() for path in (artifact, previous, metadata, root / "app.py")):
            raise ValueError("deployment_symlink_forbidden")
        if action == "deploy":
            data = (root / "app.py").read_bytes()
            if len(data) > MAX_FILE:
                raise ValueError("file_too_large")
            compile(data, "app.py", "exec")
            existed = artifact.exists()
            previous.write_bytes(artifact.read_bytes() if existed else b"")
            atomic_json(metadata, {"existed": existed,
                "sha256": hashlib.sha256(previous.read_bytes()).hexdigest()})
            temporary = folder / "next.bin"
            temporary.write_bytes(data)
            os.replace(temporary, artifact)
        elif action == "rollback":
            checkpoint = json.loads(metadata.read_text())
            data = previous.read_bytes()
            if hashlib.sha256(data).hexdigest() != checkpoint["sha256"]:
                raise ValueError("rollback_hash_mismatch")
            if checkpoint["existed"]:
                temporary = folder / "next.bin"
                temporary.write_bytes(data)
                os.replace(temporary, artifact)
            else:
                artifact.unlink(missing_ok=True)
        else:
            raise ValueError("invalid_deployment_action")
        return {"action": action, "exists": artifact.exists(), "sha256":
            hashlib.sha256(artifact.read_bytes()).hexdigest() if artifact.exists() else None}
    finally:
        lock.rmdir()


if __name__ == "__main__":
    if sys.argv[1] == "--supervise":
        supervise(Path(sys.argv[2]))
    elif sys.argv[1] == "--file":
        print(json.dumps(file_operation(json.loads(base64.b64decode(sys.argv[2])))))
    elif sys.argv[1] in {"--deploy", "--rollback"}:
        print(json.dumps(deploy_artifact(Path.cwd(), sys.argv[1][2:])))
