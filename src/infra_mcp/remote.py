"""Authenticated HTTPS Streamable HTTP MCP gateway.

Requires the official MCP SDK, external OAuth authorization server, and
a locally provisioned owner-admin StateStore. Tool callers can never issue
grants, bypass per-host policy or choose another principal.
"""
from __future__ import annotations

import base64
import hashlib
from urllib.parse import urlparse

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.runner import ServerRunner
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl

from .engine import OperationEngine
from .oauth import IntrospectionVerifier
from .policy import Action, Mode


def transport_security_for(public_resource: str) -> TransportSecuritySettings:
    """Restrict Host/Origin to the configured public domain and loopback.

    Reverse proxies preserve the public Host. Disabling Host checks would
    allow DNS-rebinding bypasses on a localhost-bound management gateway.
    """
    uri=urlparse(public_resource)
    if uri.scheme!="https" or not uri.hostname or uri.username or uri.password:
        raise ValueError("Expected an HTTPS MCP resource URL")
    if uri.fragment or uri.query:
        raise ValueError("MCP resource URL cannot contain query or fragment")
    host=uri.hostname
    allowed=[host,host+":*", "127.0.0.1", "127.0.0.1:*",
             "localhost", "localhost:*", "[::1]", "[::1]:*"]
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=allowed,
        allowed_origins=["https://"+host, "https://"+host+":*"],
    )


async def _authorized(action):
    """Expected policy denials become MCP tool errors, not server crash logs."""
    try:
        return await action
    except PermissionError:
        raise ToolError("Not authorized for this host or operation") from None


def _principal()->str:
    token=get_access_token()
    if token is None or not token.subject:
        raise PermissionError("Authenticated OAuth principal required")
    return str(token.subject)


_READ_ONLY_TOOLS={
    "list_hosts", "probe_host", "host_capabilities", "read_file", "file_info", "read_file_range", "search_files", "terminal_read", "list_directory", "list_processes",
    "privilege_request_status", "list_recipes", "job_status", "job_logs", "job_list",
    "service_logs", "list_services", "system_info", "resource_usage", "docker_status",
    "workspace_describe", "list_workspaces", "catalog_status", "workspace_readonly",
    "workspace_editable_status",
    "self_update_status",
}
_DESTRUCTIVE_TOOLS={
    "write_file", "edit_block", "terminal_start", "terminal_input", "terminal_stop", "create_directory", "move_file", "delete_file", "set_file_permissions",
    "process_action", "service_action", "run_recipe", "execute", "file_transfer", "terminal", "job_cancel",
    "workspace_start", "workspace_job", "workspace_git_sync",
}
# Mutating but non-destructive: they create a new artefact and refuse to
# overwrite existing work. Kept separate so readOnlyHint is never used to
# smooth over real effects (workspace_export stages the slot index and writes
# export receipts, workspace_clone_from_sync materialises a new slot).
_WRITE_TOOLS={
    "workspace_clone_from_sync", "workspace_export",
    # Creates a pending approval request; it grants nothing by itself.
    "request_privileges",
}


def _tool_effects(tool_name):
    """Explicit effect class: "read", "write" or "destructive".

    An unclassified tool is deliberately reported as destructive (the
    conservative profile) so a newly added tool can never be advertised to the
    client as harmless before somebody reviews it. tests/test_tool_effects.py
    enforces exhaustive classification of every registered tool.
    """
    if tool_name in _READ_ONLY_TOOLS and tool_name in (_DESTRUCTIVE_TOOLS | _WRITE_TOOLS):
        raise ValueError("tool_effect_conflict:" + str(tool_name))
    if tool_name in _READ_ONLY_TOOLS:
        return "read"
    if tool_name in _DESTRUCTIVE_TOOLS:
        return "destructive"
    if tool_name in _WRITE_TOOLS:
        return "write"
    return "destructive"


def _chatgpt_annotations(tool_name: str) -> dict[str,bool]:
    """Describe the real effects so ChatGPT can enforce plan/action policy."""
    effects = _tool_effects(tool_name)
    return {
        "readOnlyHint": effects == "read",
        "destructiveHint": effects == "destructive",
        # Operations target only owner-provisioned inventory entries.
        "openWorldHint": False,
    }


_original_dispatcher_serialize=ServerRunner._serialize
def _serialize_with_chatgpt_extensions(self,method,version,result):
    wire=_original_dispatcher_serialize(self,method,version,result)
    if method=="tools/list" and isinstance(wire.get("tools"),list):
        for tool in wire["tools"]:
            tool["annotations"]=_chatgpt_annotations(tool["name"])
            schemes=[{
                "type":"oauth2","scopes":["infra:mcp"]
            }]
            tool["securitySchemes"]=schemes
            tool["_meta"]={**(tool.get("_meta") or {}),
                           "securitySchemes":schemes}
    return wire


# The SDK's spec serializer validates tools/list and drops OAuth extensions.
# Add ChatGPT's documented fields only after its normal MCP validation.
if not getattr(ServerRunner,"_infra_mcp_chatgpt_extensions",False):
    ServerRunner._serialize=_serialize_with_chatgpt_extensions
    ServerRunner._infra_mcp_chatgpt_extensions=True


def create_server(engine: OperationEngine, verifier: IntrospectionVerifier,
                  *, issuer: str, resource: str, bind_host: str="127.0.0.1",
                  bind_port: int=8000, owner_base_url: str | None=None)->MCPServer:
    if bind_host not in {"127.0.0.1","::1","localhost"}:
        raise ValueError("HTTP MCP binds locally; terminate TLS at authenticated proxy")
    if not 1<=bind_port<=65535:
        raise ValueError("Invalid bind port")
    approval_url=None
    if owner_base_url is not None:
        owner=urlparse(owner_base_url)
        if (owner.scheme!="https" or not owner.hostname or owner.username or owner.password
                or owner.path not in ("","/") or "?" in owner_base_url or "#" in owner_base_url
                or any(c.isspace() or ord(c)<32 or ord(c)==127 for c in owner_base_url)):
            raise ValueError("Owner portal requires an HTTPS origin without credentials")
        try:
            _=owner.port
        except ValueError:
            raise ValueError("Invalid owner portal port") from None
        approval_url=owner_base_url.rstrip("/")+"/requests"
    server=MCPServer(
        "Infra MCP",
        token_verifier=verifier,
        auth=AuthSettings(
            issuer_url=AnyHttpUrl(issuer),
            resource_server_url=AnyHttpUrl(resource),
            required_scopes=["infra:mcp"],
            validate_token_resource=True,
        ),
    )

    @server.tool()
    async def list_hosts()->dict:
        """List hosts allowed by your active permissions."""
        return {"hosts":engine.hosts_for(_principal())}

    @server.tool()
    async def list_workspaces()->dict:
        """Discover owner-authorized development workspaces and their host IDs."""
        return {"workspaces":engine.workspaces_for(_principal())}

    @server.tool()
    async def self_update_status()->dict:
        """Read the independent gateway update receipt; never starts or approves an update."""
        try:
            return engine.self_update_status(_principal())
        except (OSError, ValueError, PermissionError):
            raise ToolError("Update receipt unavailable or not authorized") from None

    @server.tool()
    async def catalog_status()->dict:
        """Show safe configuration generation and whether hot reload is active."""
        return engine.catalog_state(_principal())

    @server.tool()
    async def probe_host(host_id: str)->dict:
        """Read-only SSH host availability probe."""
        return await _authorized(engine.probe(_principal(),host_id))

    @server.tool()
    async def host_capabilities(host_id: str,role: str="observe")->dict:
        """Read a role only with the corresponding owner-approved grant."""
        return await _authorized(engine.agent_capabilities(_principal(),host_id,role))

    @server.tool()
    async def read_file(host_id: str,path: str,max_bytes: int=65536)->dict:
        """Read at most 64 KiB from an authorized remote file, base64 encoded."""
        data=await _authorized(engine.read_file(_principal(),host_id,path,max_bytes))
        return {"host_id":host_id,"path":path,"base64":base64.b64encode(data).decode(),
                "size":len(data)}

    @server.tool()
    async def list_directory(host_id: str,path: str)->dict:
        """Read at most 200 directory entries from an authorized host."""
        try:
            return await engine.list_directory(_principal(),host_id,path)
        except PermissionError:
            # Return a structured denial rather than an opaque SDK exception;
            # never return policy internals or the requested filesystem path.
            return {"host_id":host_id,"ok":False,"error":"PERMISSION_DENIED"}

    @server.tool()
    async def file_info(host_id: str, path: str)->dict:
        """Stat a path under the host's approved read roots; includes SHA-256 for small files."""
        return await _authorized(engine.desktop_read(_principal(), host_id, "file_info", path=path))

    @server.tool()
    async def read_file_range(host_id: str, path: str, offset: int=0,
                              length: int=65536)->dict:
        """Read any 64 KiB byte range of an approved file, base64 encoded."""
        if type(offset) is not int or offset < 0 or type(length) is not int or not 1 <= length <= 65536:
            raise ValueError("Invalid file offset or length")
        return await _authorized(engine.desktop_read(
            _principal(), host_id, "read_file_range", path=path,
            offset=offset, length=length))

    @server.tool()
    async def search_files(host_id: str, path: str, pattern: str,
                           search_type: str="files", max_results: int=100,
                           ignore_case: bool=True, include_hidden: bool=False)->dict:
        """Recursive name/glob or content/regex search, capped at 4000 files per request."""
        if (type(pattern) is not str or not 1 <= len(pattern) <= 256
                or search_type not in {"files", "content"}
                or type(max_results) is not int or not 1 <= max_results <= 200):
            raise ValueError("Invalid search parameters")
        return await _authorized(engine.desktop_read(
            _principal(), host_id, "search_files", path=path, pattern=pattern,
            search_type=search_type, max_results=max_results,
            ignore_case=ignore_case, include_hidden=include_hidden))

    @server.tool()
    async def edit_block(host_id: str, path: str, old_string: str,
                         new_string: str, expected_sha256: str,
                         expected_replacements: int=1)->dict:
        """Atomic, compare-and-swap text replacement on an approved host write root."""
        if len(old_string.encode("utf-8")) > 16384 or len(new_string.encode("utf-8")) > 16384:
            raise ValueError("Edit fragments must not exceed 16 KiB each")
        return await _authorized(engine.desktop_edit(
            _principal(), host_id, path, old_string, new_string,
            expected_sha256, expected_replacements))

    @server.tool()
    async def list_processes(host_id: str,limit: int=100)->dict:
        """List up to 200 processes for an observe-authorized host; command lines are omitted."""
        return await _authorized(engine.processes(_principal(),host_id,limit))

    @server.tool()
    async def write_file(host_id: str,path: str,data_base64: str,
                         overwrite: bool=False,expected_sha256: str | None=None)->dict:
        """Atomically write at most 16 KiB under a configured write root; an expected hash prevents lost updates."""
        if not isinstance(data_base64,str) or len(data_base64)>21848:
            raise ValueError("Maximum remote write size is 16384 bytes")
        try:
            data=base64.b64decode(data_base64,validate=True)
        except (ValueError,base64.binascii.Error) as exc:
            raise ValueError("Invalid base64 data") from exc
        return await _authorized(engine.write_file(_principal(),host_id,path,data,overwrite,expected_sha256))

    @server.tool()
    async def file_transfer(host_id: str,operation: str,arguments: dict)->dict:
        """Resumable upload/download using 32 KiB checksummed chunks.

        operations: upload_begin/status/chunk/commit/cancel and
        download_info/chunk. Writes require admin grant, reads observe grant.
        Each operation is confined to host-configured roots.
        """
        return await _authorized(engine.file_transfer(
            _principal(),host_id,operation,arguments))

    @server.tool()
    async def create_directory(host_id: str,path: str)->dict:
        """Create one directory inside a target's approved write roots (admin grant)."""
        return await _authorized(engine.file_admin(_principal(),host_id,"mkdir",path=path))

    @server.tool()
    async def move_file(host_id: str,path: str,destination: str,expected_sha256: str,
                        overwrite: bool=False,expected_destination_sha256: str | None=None)->dict:
        """Move a file in approved write roots after checking its hash; replacement also checks the destination hash."""
        return await _authorized(engine.file_admin(_principal(),host_id,"move",path=path,
                                                   destination=destination,expected_sha256=expected_sha256,
                                                   overwrite=overwrite,
                                                   expected_destination_sha256=expected_destination_sha256))

    @server.tool()
    async def delete_file(host_id: str,path: str,expected_sha256: str)->dict:
        """Delete a file inside approved write roots only when its current SHA-256 matches."""
        return await _authorized(engine.file_admin(_principal(),host_id,"delete_file",path=path,
                                                   expected_sha256=expected_sha256))

    @server.tool()
    async def set_file_permissions(host_id: str,path: str,mode: int)->dict:
        """Set bounded POSIX mode on Linux or the supported Windows read-only file attribute."""
        return await _authorized(engine.file_admin(_principal(),host_id,"chmod",path=path,mode=mode))

    @server.tool()
    async def service_action(host_id: str,service: str,action: str,
                             idempotency_key: str="")->dict:
        """Inspect service status or queue an idempotent start/stop/restart job with an admin grant."""
        return await _authorized(engine.service(_principal(),host_id,service,action,idempotency_key))

    @server.tool()
    async def list_services(host_id: str)->dict:
        """Discover services approved for read-only monitoring on one host."""
        return await _authorized(engine.list_services(_principal(),host_id))

    @server.tool()
    async def service_logs(host_id: str,service: str,limit: int=100)->dict:
        """Read bounded recent logs for one named service without command-line data."""
        return await _authorized(engine.service_logs(_principal(),host_id,service,limit))

    @server.tool()
    async def process_action(host_id: str,pid: int)->dict:
        """Request graceful termination of one process using the separate admin SSH identity."""
        return await _authorized(engine.process_action(_principal(),host_id,pid))

    @server.tool()
    async def system_info(host_id: str)->dict:
        """Read operating system and host identity details."""
        return await _authorized(engine.system_read(_principal(),host_id,"system_info"))

    @server.tool()
    async def resource_usage(host_id: str)->dict:
        """Read bounded CPU, memory, disk and network counters."""
        return await _authorized(engine.system_read(_principal(),host_id,"resource_usage"))

    @server.tool()
    async def docker_status(host_id: str,limit: int=100)->dict:
        """List bounded Docker container status without changing containers."""
        return await _authorized(engine.system_read(_principal(),host_id,"docker_status",limit=limit))

    @server.tool()
    async def request_privileges(host_id: str,mode: str,lifetime_seconds: int=900,
                                 reason: str="") -> dict:
        """Request host-specific privileges. Only the separate owner portal can approve."""
        principal=_principal()
        engine.refresh_catalog()
        if host_id not in engine.hosts:
            raise ValueError("Unknown host")
        try:
            requested=Mode(mode)
        except ValueError as exc:
            raise ValueError("Unknown permission mode") from exc
        # No hostname-specific privilege policy: the owner approves a timed
        # grant and the engine enforces the required SSH execution identity.
        if engine.hosts[host_id].workspace_only and requested not in {
                Mode.OBSERVE, Mode.MANAGED}:
            raise ToolError("Workspace-only hosts allow observe or managed only")
        request_id=engine.store.request_privilege(
            principal,host_id,requested,lifetime=lifetime_seconds,reason=reason)
        result={"request_id":request_id,"state":"pending_owner_approval",
                "expires_in_seconds":900}
        if approval_url:
            result["approval_url"]=approval_url
        return result

    @server.tool()
    async def privilege_request_status(request_id: str)->dict:
        """Check your own request: pending, approved, denied, expired or revoked."""
        try:
            result=engine.store.privilege_status(request_id,_principal())
        except PermissionError:
            raise ToolError("Privilege grant integrity check failed") from None
        if result is None:
            raise ToolError("Privilege request not found")
        if approval_url and result["state"]=="pending_owner_approval":
            result["approval_url"]=approval_url
        return result

    @server.tool()
    async def list_recipes()->dict:
        """List administrator-provisioned recipes allowed for your hosts."""
        return {"recipes":engine.list_recipes(_principal())}

    @server.tool()
    async def run_recipe(host_id: str,recipe_id: str,idempotency_key: str)->dict:
        """Run an owner-provisioned recipe on an authorized host."""
        job_id=await _authorized(engine.run_recipe(_principal(),host_id,recipe_id,idempotency_key))
        return {"job_id":job_id,"state":"accepted","host_id":host_id}

    @server.tool()
    async def terminal(host_id: str,operation: str,arguments: dict)->dict:
        """Persistent terminal: open, input, read, resize or close.

        Requires an owner-approved unrestricted grant on every call. Output
        is paged by cursor; input is base64 and idempotent. POSIX uses a PTY;
        Windows uses persistent PowerShell pipes. Sessions expire automatically.
        """
        return await _authorized(engine.terminal(
            _principal(),host_id,operation,arguments))

    @server.tool()
    async def execute(host_id: str,command: str,idempotency_key: str)->dict:
        """Start an arbitrary remote command when explicitly granted unrestricted."""
        job_id=await _authorized(engine.start(_principal(),host_id,command,idempotency_key))
        return {"job_id":job_id,"state":"accepted","host_id":host_id}

    @server.tool()
    async def terminal_start(host_id: str, command: str, cwd: str,
                             idempotency_key: str)->dict:
        """Start a persistent interactive process on a trusted host; owner-approved unrestricted grant."""
        if (not isinstance(command, str) or not 1 <= len(command) <= 32768
                or not isinstance(idempotency_key, str) or not 1 <= len(idempotency_key) <= 128):
            raise ValueError("Invalid terminal command or idempotency key")
        return await _authorized(engine.desktop_terminal_legacy(
            _principal(), host_id, "terminal_start", command=command,
            cwd=cwd, idempotency_key=idempotency_key))

    @server.tool()
    async def terminal_read(host_id: str, session_id: str,
                            offset: int=0, length: int=16384)->dict:
        """Read paginated output and live state of a persistent terminal session."""
        result = await _authorized(engine.desktop_terminal_legacy(
            _principal(), host_id, "terminal_read", session_id=session_id,
            offset=offset, length=length))
        result["text"] = base64.b64decode(result.pop("base64"), validate=True).decode(
            "utf-8", "replace")
        return result

    @server.tool()
    async def terminal_input(host_id: str, session_id: str, text: str,
                             idempotency_key: str)->dict:
        """Send UTF-8 text to the stdin of a persistent process, exactly once per key."""
        if (not isinstance(text, str) or len(text.encode("utf-8")) > 8192
                or not isinstance(idempotency_key, str) or not 1 <= len(idempotency_key) <= 128):
            raise ValueError("Invalid terminal input")
        return await _authorized(engine.desktop_terminal_legacy(
            _principal(), host_id, "terminal_input", session_id=session_id,
            base64=base64.b64encode(text.encode("utf-8")).decode(),
            idempotency_key=idempotency_key))

    @server.tool()
    async def terminal_stop(host_id: str, session_id: str)->dict:
        """Stop a persistent terminal session and its child process group."""
        return await _authorized(engine.desktop_terminal_legacy(
            _principal(), host_id, "terminal_stop", session_id=session_id))

    @server.tool()
    async def workspace_describe(host_id: str,workspace: str)->dict:
        """Describe a development workspace with a current observe grant."""
        return await _authorized(engine.workspace_describe(_principal(),host_id,workspace))

    @server.tool()
    async def workspace_readonly(host_id: str,workspace: str,spec: dict,
                                 idempotency_key: str)->dict:
        """Run a scoped, read-only lab inspection (list/read/search/Git diagnostics).
        Uses the observe grant; cannot build, edit, deploy or execute commands.
        Job receipts can be retrieved with job_status or job_logs.
        """
        principal=_principal()
        readonly={"list","read","search","git_status","git_diff","git_head"}
        if (type(spec) is not dict or type(spec.get("kind")) is not str
                or spec["kind"] not in readonly):
            if not isinstance(idempotency_key,str) or not 1<=len(idempotency_key)<=128:
                raise ValueError("Invalid idempotency key")
            host=engine.require(principal,host_id,Action.READ)
            if host.workspace_only and workspace!=host.id:
                raise PermissionError("Workspace does not belong to this host")
            audit_receipt=engine.store.audit(
                "workspace_readonly_rejected", principal=principal, host=host_id,
                workspace_sha256=hashlib.sha256(workspace.encode("utf-8")).hexdigest(),
                spec_kind=spec.get("kind") if isinstance(spec,dict) and isinstance(
                    spec.get("kind"),str) else "invalid",
                request_key_sha256=hashlib.sha256(
                    idempotency_key.encode("utf-8")).hexdigest(),
                reason="read_only_spec_required",
            )
            return {
                "accepted":False,
                "error_code":"READ_ONLY_OPERATION_REQUIRED",
                "message":"workspace_readonly only accepts list, read, search, git_status, git_diff, or git_head.",
                "audit_receipt":audit_receipt,
            }
        return await _authorized(engine.workspace_start(
            principal,host_id,workspace,spec,idempotency_key))

    @server.tool()
    async def workspace_git_sync(host_id: str, workspace: str, branch: str,
                                 commit: str, idempotency_key: str)->dict:
        """Fetch one exact owner-allowlisted GitHub branch HEAD into a NEW worktree.

        Requires a time-limited owner-approved managed grant and a separately
        provisioned nonroot host Git sync broker. No caller-supplied URL,
        filesystem path, credential, shell, flags or host network inside the
        ordinary sandbox. A missing owner opt-in is an explicit denial.
        """
        return await _authorized(engine.workspace_git_sync(
            _principal(), host_id, workspace, branch, commit, idempotency_key))

    @server.tool()
    async def workspace_clone_from_sync(host_id: str, workspace: str,
                                        sync_job_id: str, slot: str,
                                        idempotency_key: str) -> dict:
        """Create an editable workspace from an already verified Git sync.

        The commit and branch come from the signed dispatcher receipt of
        sync_job_id, never from the caller. The slot is a pre-provisioned,
        quota-bounded directory with its own identity. No network, Docker,
        sudo or arbitrary shell is available inside it.
        """
        return await _authorized(engine.workspace_clone_from_sync(
            _principal(), host_id, workspace, sync_job_id, slot, idempotency_key))

    @server.tool()
    async def workspace_export(host_id: str, workspace: str, slot: str,
                               patch_offset: int = 0, patch_limit: int = 65536,
                               idempotency_key: str = "") -> dict:
        """Export the unpublished changes of an editable workspace.

        Returns base commit, resulting Git tree SHA-256, per-file manifest with
        content hashes and one bounded fragment of the patch (max 64 KiB) with
        its own SHA-256. Repeated calls with the same offset are idempotent and
        verifiable; iterate offsets until patch_complete is true.
        """
        return await _authorized(engine.workspace_export(
            _principal(), host_id, workspace, slot, patch_offset, patch_limit,
            idempotency_key))

    @server.tool()
    async def workspace_editable_status(host_id: str, workspace: str, slot: str,
                                        idempotency_key: str = "") -> dict:
        """Report slot state: base commit, branch, changed files, bytes and quota.

        Keeps unpublished work visible across sessions so it is never discarded
        automatically.
        """
        return await _authorized(engine.workspace_editable_status(
            _principal(), host_id, workspace, slot, idempotency_key))

    @server.tool()
    async def workspace_start(host_id: str,workspace: str,spec: dict,
                              idempotency_key: str)->dict:
        """Start a confined development job. Managed permits fixed recipes and file operations; command argv requires explicit unrestricted. File paths are repository relative."""
        return await _authorized(engine.workspace_start(
            _principal(),host_id,workspace,spec,idempotency_key))

    @server.tool()
    async def workspace_job(job_id: str,action: str="status",
                            offset: int=0,limit: int=16384)->dict:
        """Read status, paged bounded logs or cancel a confined job; current grant required."""
        return await _authorized(engine.workspace_job(
            _principal(),job_id,action,offset,limit))

    @server.tool()
    async def job_status(job_id: str)->dict:
        """View the state of your own job."""
        if engine.is_workspace_job(job_id):
            return await _authorized(engine.workspace_job(_principal(),job_id))
        return engine.job(_principal(),job_id)

    @server.tool()
    async def job_logs(job_id: str)->dict:
        """Retrieve bounded stdout and stderr of your own job."""
        if engine.is_workspace_job(job_id):
            return await _authorized(engine.workspace_job(_principal(),job_id,"logs"))
        return engine.job(_principal(),job_id,include_output=True)

    @server.tool()
    async def job_list(limit: int=20)->dict:
        """List your own recent execution receipts."""
        return {"jobs":engine.jobs(_principal(),limit)}

    @server.tool()
    async def job_cancel(job_id: str)->dict:
        """Cancel your own active SSH operation without retry."""
        return await _authorized(engine.cancel(_principal(),job_id))

    # The MCP SDK's Tool model drops unknown fields. Replace only tools/list's
    # serializer so ChatGPT receives the required per-tool OAuth declaration.
    lowlevel=server._lowlevel_server
    entry=lowlevel.get_request_handler("tools/list")
    if entry is None:
        raise RuntimeError("MCP SDK has no tools/list handler")

    # Keep the SDK's ordinary tools/list handler; the serialization boundary
    # above adds ChatGPT extensions after core MCP result validation.

    return server
