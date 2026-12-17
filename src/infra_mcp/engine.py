"""Operations and async job scheduling with durable receipts and no auto-retry."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import secrets

from .hosts import Host
from .policy import Action
from .recipes import Recipe
from .store import StateStore
from .transport import SSHTransport, decode_file_result


class OperationEngine:
    async def _workspace_remote(self, host, **arguments):
        if host.platform.value != "linux" or not host.development_ssh_user:
            raise PermissionError("Dedicated Linux development identity is not configured")
        receipt = await self._remote(host, "workspace_control", arguments,
                                     identity=host.development_ssh_user)
        if receipt.returncode != 0 or receipt.timeout or receipt.truncated:
            raise OSError("Workspace operation failed: " + self._remote_failure(receipt))
        return json.loads(receipt.stdout)

    @staticmethod
    def _remote_failure(receipt):
        """Surface the dispatcher's structured error instead of empty stderr.

        The forced-command dispatcher reports failures as
        {"ok": false, "error": "<code>"} on stdout and leaves stderr empty, so
        the generic transport message used to erase the only diagnostic.
        """
        code = ""
        raw = (getattr(receipt, "stdout", "") or "").strip()
        if raw:
            try:
                payload = json.loads(raw)
            except ValueError:
                payload = None
            if isinstance(payload, dict) and payload.get("ok") is False:
                candidate = payload.get("error")
                if isinstance(candidate, str) and candidate:
                    code = candidate
        stderr = (getattr(receipt, "stderr", "") or "").strip()[:400]
        detail = " | ".join(part for part in (code, stderr) if part)
        return detail or "no dispatcher detail"

    async def workspace_describe(self, principal, host_id, workspace):
        host = self.require(principal, host_id, Action.READ, workspace=workspace,
                            operation="describe")
        if host.workspace_only and workspace != host.id:
            raise PermissionError("Workspace does not belong to this host")
        return await self._workspace_remote(host, workspace=workspace, action="describe")

    async def workspace_git_sync(self, principal, host_id, workspace,
                                 branch, commit, request_key):
        """One immutable reviewed head into a NEW isolated worktree.

        Only managed on a dedicated nonroot workspace. The owner-provisioned
        host dispatcher independently checks its Git allowlist and egress
        controls. Network access never passes into the ordinary sandbox.
        """
        from .git_policy import checked_branch, checked_commit
        checked_branch(branch)
        checked_commit(commit)
        if type(request_key) is not str or not 1 <= len(request_key) <= 128:
            raise ValueError("invalid_git_sync_idempotency_key")
        host = self.require(principal, host_id, Action.RECIPE, workspace=workspace,
                            operation="git_sync")
        if (not host.workspace_only or workspace != host.id or
                not host.development_ssh_user):
            raise PermissionError("git_sync_requires_dedicated_managed_host")
        raw = json.dumps([workspace, branch, commit], separators=(",", ":"))
        job_id, fresh = self.store.reserve_job(
            secrets.token_hex(16), principal, host_id, request_key,
            hashlib.sha256(raw.encode()).hexdigest())
        if not fresh:
            receipt = self.store.get_job(job_id, principal)
            return {"job_id": job_id, "state": receipt["state"],
                    "fresh": False, "no_automatic_retry": True}
        self.store.audit("workspace_git_sync_intent", principal=principal,
                         host=host_id, commit=commit,
                         branch_sha256=hashlib.sha256(branch.encode()).hexdigest(),
                         job_id=job_id)
        self.store.update_job(job_id, "running")
        try:
            receipt = await self._workspace_remote(
                host, workspace=workspace, action="git_sync", job_id=job_id,
                sync={"branch": branch, "commit": commit})
            if (type(receipt) is not dict or
                    receipt.get("status") != "pinned_isolated_checkout_ready" or
                    receipt.get("commit") != commit or
                    receipt.get("branch") != branch or
                    receipt.get("owner_checkout_modified") is not False):
                raise OSError("git_sync_receipt_unconfirmed")
            self.require(principal, host_id, Action.RECIPE, workspace=workspace,
                         operation="git_sync")
        except Exception as exc:
            # The worker may have created a partial checkout before failure,
            # therefore uncertainty ALWAYS remains unknown, not retryable.
            # Persist only a small static diagnostic, never exception text.
            import re as _re
            safe_codes = {
                "git_sync_branch_not_owner_approved",
                "managed_git_sync_not_provisioned",
                "git_sync_owner_policy_invalid",
                "git_sync_socket_untrusted",
                "git_sync_socket_parent_untrusted",
                "git_sync_socket_not_owner_activated",
                "git_sync_reader_identity_not_provisioned",
                "git_sync_fixed_cgroup_required",
                "git_sync_dedicated_nonroot_required",
                "git_sync_unbounded_workspace_volume",
                "git_sync_head_changed",
                "git_sync_budget_exhausted",
                "git_sync_receipt_unconfirmed",
                "git_sync_transport_denied",
                "git_sync_credential_helper_pin_mismatch",
                "git_sync_cgroup_limits_required",
                "git_sync_policy_untrusted",
                "git_sync_policy_invalid",
                "git_sync_worker_unavailable",
                "fixed_git_operation_failed",
            }
            raw = str(exc)
            code = next((item for item in safe_codes
                         if _re.search(r"(?<![a-z0-9_])" + _re.escape(item) +
                                       r"(?![a-z0-9_])", raw)), None)
            self.store.update_job(job_id, "unknown", reason="git_sync_unconfirmed",
                                  stderr=("diagnostic:" + code if code else "diagnostic:unavailable"))
            self.store.audit("git_sync_unconfirmed", principal=principal,
                             host=host_id, job_id=job_id,
                             diagnostic_code=code or "unavailable")
            raise
        self.store.update_job(job_id, "succeeded", exit_code=0,
                              reason="pinned_checkout_verified",
                              stdout=json.dumps(receipt, sort_keys=True))
        return {"job_id": job_id, "fresh": True, **receipt}

    async def _editable_sync_source(self, principal, host_id, sync_job_id):
        """Recibo del broker ya verificado; nunca un SHA o ruta del agente."""
        import re as _re
        if type(sync_job_id) is not str or not _re.fullmatch(r"[0-9a-f]{32}", sync_job_id):
            raise ValueError("invalid_sync_job_id")
        parent = self.store.get_job(sync_job_id, principal)
        if (parent is None or parent["host_id"] != host_id or
                parent["state"] != "succeeded" or
                parent["reason"] != "pinned_checkout_verified"):
            raise PermissionError("pinned_checkout_receipt_required")
        try:
            source = json.loads(parent["stdout"])
            from .git_policy import checked_branch, checked_commit
            checked_branch(source["branch"])
            checked_commit(source["commit"])
            if (source["status"] != "pinned_isolated_checkout_ready" or
                    source["owner_checkout_modified"] is not False):
                raise ValueError("unconfirmed_checkout")
        except (ValueError, KeyError, TypeError):
            raise PermissionError("pinned_checkout_receipt_required") from None
        return source

    @staticmethod
    def _editable_slot(slot):
        import re as _re
        if type(slot) is not str or not _re.fullmatch(r"edit-[1-9][0-9]{0,2}", slot):
            raise ValueError("invalid_editable_slot")
        return slot

    def _require_editable_owner(self, principal, host_id, workspace, slot):
        """Authorize an existing slot without ever binding it.

        Ownership is created only by an authorized clone (or by the explicit
        evidence-based migration). A read, an export or a start on somebody
        else's slot is refused; an unbound slot is refused too instead of being
        adopted by first use.
        """
        owner = self.store.editable_slot_owner(host_id, workspace, slot)
        if owner is None:
            raise PermissionError("editable_slot_unbound")
        if owner != principal:
            raise PermissionError("editable_slot_owned_by_other_principal")
        return owner

    async def workspace_clone_from_sync(self, principal, host_id, workspace,
                                        sync_job_id, slot, request_key):
        """Materializa un checkout verificado en un slot editable aislado."""
        self._editable_slot(slot)
        if type(request_key) is not str or not 1 <= len(request_key) <= 128:
            raise ValueError("invalid_editable_idempotency_key")
        host = self.require(principal, host_id, Action.RECIPE, workspace=workspace,
                            operation="clone_from_sync")
        if (not host.workspace_only or workspace != host.id or
                not host.development_ssh_user):
            raise PermissionError("editable_requires_dedicated_managed_host")
        # The slot is bound to its owner here and only here: an authorized clone.
        _owner, slot_binding = self.store.claim_editable_slot(
            host_id, workspace, slot, principal)
        source = await self._editable_sync_source(principal, host_id, sync_job_id)
        raw = json.dumps([workspace, slot, source["branch"], source["commit"]],
                         separators=(",", ":"))
        job_id, fresh = self.store.reserve_job(
            secrets.token_hex(16), principal, host_id, request_key,
            hashlib.sha256(raw.encode()).hexdigest())
        if not fresh:
            receipt = self.store.get_job(job_id, principal)
            return {"job_id": job_id, "state": receipt["state"], "fresh": False,
                    "no_automatic_retry": True}
        self.store.audit("workspace_clone_from_sync_intent", principal=principal,
                         host=host_id, commit=source["commit"], slot=slot, job_id=job_id)
        self.store.update_job(job_id, "running")
        try:
            receipt = await self._workspace_remote(
                host, workspace=workspace, action="clone_from_sync", job_id=job_id,
                sync={"branch": source["branch"], "commit": source["commit"],
                      "sync_job_id": sync_job_id, "slot": slot})
            if (type(receipt) is not dict or receipt.get("state") != "ready" or
                    receipt.get("base_commit") != source["commit"] or
                    receipt.get("slot") != slot or
                    receipt.get("schema") != "infra-mcp-editable-v1"):
                raise OSError("editable_clone_receipt_unconfirmed")
        except Exception as error:
            self.store.update_job(job_id, "unknown", reason="editable_clone_unconfirmed",
                                  stderr=str(error)[:2000])
            raise
        self.store.update_job(job_id, "succeeded", exit_code=0,
                              reason="editable_workspace_ready",
                              stdout=json.dumps(receipt, sort_keys=True))
        return {"job_id": job_id, "fresh": True, "slot": slot,
                "slot_binding": slot_binding, **receipt}

    async def workspace_export(self, principal, host_id, workspace, slot,
                               patch_offset, patch_limit, request_key):
        """Diff, manifiesto y arbol con hashes; entrega troceada del parche."""
        self._editable_slot(slot)
        if type(patch_offset) is not int or not 0 <= patch_offset <= 4 * 1024 * 1024:
            raise ValueError("invalid_patch_offset")
        if type(patch_limit) is not int or not 1 <= patch_limit <= 65536:
            raise ValueError("invalid_patch_limit")
        if type(request_key) is not str or not 1 <= len(request_key) <= 128:
            raise ValueError("invalid_export_idempotency_key")
        host = self.require(principal, host_id, Action.RECIPE, workspace=workspace,
                            operation="export")
        if (not host.workspace_only or workspace != host.id or
                not host.development_ssh_user):
            raise PermissionError("export_requires_dedicated_managed_host")
        slot_owner = self._require_editable_owner(principal, host_id, workspace, slot)
        raw = json.dumps([workspace, slot, patch_offset, patch_limit],
                         separators=(",", ":"))
        job_id, fresh = self.store.reserve_job(
            secrets.token_hex(16), principal, host_id, request_key,
            hashlib.sha256(raw.encode()).hexdigest())
        if not fresh:
            receipt = self.store.get_job(job_id, principal)
            return {"job_id": job_id, "state": receipt["state"], "fresh": False,
                    "no_automatic_retry": True}
        self.store.audit("workspace_export_intent", principal=principal, host=host_id,
                         slot=slot, job_id=job_id)
        self.store.update_job(job_id, "running")
        try:
            receipt = await self._workspace_remote(
                host, workspace=workspace, action="export", job_id=job_id,
                export={"slot": slot, "patch_offset": patch_offset,
                        "patch_limit": patch_limit})
            if (type(receipt) is not dict or
                    receipt.get("schema") != "infra-mcp-editable-export-v1" or
                    not isinstance(receipt.get("tree_sha"), str) or
                    len(receipt["tree_sha"]) != 40 or
                    receipt.get("slot") != slot or
                    not isinstance(receipt.get("patch_chunk_sha256"), str)):
                raise OSError("editable_export_receipt_unconfirmed")
        except Exception as error:
            self.store.update_job(job_id, "unknown", reason="editable_export_unconfirmed",
                                  stderr=str(error)[:2000])
            raise
        self.store.update_job(job_id, "succeeded", exit_code=0,
                              reason="editable_export_ready",
                              stdout=json.dumps({k: v for k, v in receipt.items()
                                                 if k != "patch_b64"}, sort_keys=True))
        return {"job_id": job_id, "fresh": True, "slot_owner": slot_owner, **receipt}

    async def workspace_editable_status(self, principal, host_id, workspace, slot,
                                        request_key):
        """Estado y cuota de un slot: permite conservar trabajo sin publicar."""
        self._editable_slot(slot)
        if type(request_key) is not str or not 1 <= len(request_key) <= 128:
            raise ValueError("invalid_editable_status_key")
        host = self.require(principal, host_id, Action.READ, workspace=workspace,
                            operation="editable_status")
        if (not host.workspace_only or workspace != host.id or
                not host.development_ssh_user):
            raise PermissionError("editable_requires_dedicated_managed_host")
        # A status read must never adopt a slot: ownership is bound by clone.
        slot_owner = self._require_editable_owner(principal, host_id, workspace, slot)
        raw = json.dumps([workspace, slot], separators=(",", ":"))
        job_id, fresh = self.store.reserve_job(
            secrets.token_hex(16), principal, host_id, request_key,
            hashlib.sha256(raw.encode()).hexdigest())
        if not fresh:
            return {"job_id": job_id, "fresh": False}
        result = await self._workspace_remote(
            host, workspace=workspace, action="editable_status", job_id=job_id,
            editable={"slot": slot})
        self.store.update_job(job_id, "succeeded", exit_code=0,
                              reason="editable_status_read",
                              stdout=json.dumps(result, sort_keys=True))
        return {"job_id": job_id, "fresh": True, "slot_owner": slot_owner, **result}

    async def workspace_start(self, principal, host_id, workspace, spec, request_key):
        if isinstance(spec, dict) and "editable" in spec:
            self._editable_slot(spec["editable"])
        if not isinstance(spec, dict) or spec.get("kind") not in {
            "recipe", "command", "list", "read", "write", "replace", "search",
            "git_status", "git_diff", "git_head", "pinned_recipe"
        }:
            raise ValueError("Invalid workspace specification")
        action = (Action.SHELL if spec["kind"] == "command" else
                  Action.READ if spec["kind"] in {"list", "read", "search", "git_status", "git_diff", "git_head"}
                  else Action.RECIPE)
        operation = ("recipe:" + str(spec.get("recipe", ""))
                     if spec["kind"] == "recipe" else spec["kind"])
        if spec['kind'] == 'pinned_recipe':
            operation = 'pinned_recipe:' + str(spec.get('recipe', ''))
        host = self.require(principal, host_id, action, workspace=workspace,
                            operation=operation)
        if host.workspace_only and workspace != host.id:
            raise PermissionError("Workspace does not belong to this host")
        if not host.development_ssh_user:
            raise PermissionError("Development identity is not configured")
        if isinstance(spec, dict) and "editable" in spec:
            # Only an already-bound slot is usable here; a read-like start does
            # not create ownership.
            self._require_editable_owner(principal, host_id, workspace, spec["editable"])
        if spec["kind"] == "pinned_recipe":
            if (not host.workspace_only or set(spec) != {"kind", "recipe", "sync_job_id"}
                    or spec["recipe"] not in {"tests", "compile", "git-check"}):
                raise ValueError("invalid_pinned_recipe")
            parent = self.store.get_job(spec["sync_job_id"], principal)
            if (parent is None or parent["host_id"] != host_id or
                    parent["state"] != "succeeded" or
                    parent["reason"] != "pinned_checkout_verified"):
                raise PermissionError("pinned_checkout_receipt_required")
            try:
                source = json.loads(parent["stdout"])
                from .git_policy import checked_branch, checked_commit
                checked_branch(source["branch"])
                checked_commit(source["commit"])
                if (source["status"] != "pinned_isolated_checkout_ready" or
                        source["owner_checkout_modified"] is not False):
                    raise ValueError("unconfirmed_checkout")
            except (ValueError, KeyError, TypeError):
                raise PermissionError("pinned_checkout_receipt_required") from None
            spec = {**spec, "branch": source["branch"], "commit": source["commit"]}
        request = json.dumps([workspace, spec], sort_keys=True, separators=(",", ":"))
        if len(request.encode()) > 48000:
            raise ValueError("Workspace request too large")
        job_id, fresh = self.store.reserve_job(secrets.token_hex(16), principal, host_id,
            request_key, hashlib.sha256(request.encode()).hexdigest())
        if not fresh:
            return {"job_id": job_id, "fresh": False}
        with self.store.lock, self.store.conn:
            self.store.conn.execute("INSERT INTO workspace_jobs VALUES(?,?,?)",
                                    (job_id, workspace, action.value))
            self.store.conn.execute("INSERT INTO workspace_job_scopes VALUES(?,?)",
                                    (job_id, operation))
        try:
            result = await self._workspace_remote(host, workspace=workspace, action="start",
                                                  spec=spec, job_id=job_id)
        except Exception as error:
            self.store.update_job(job_id, "unknown", reason="workspace_start_unconfirmed",
                                  stderr=str(error)[:2000])
            raise
        self.store.update_job(job_id, "running")
        self.tasks[job_id] = asyncio.create_task(
            self._watch_workspace(principal, host, workspace, job_id, action, operation))
        return result

    async def _watch_workspace(self, principal, host, workspace, job_id, action, operation=None):
        try:
            while True:
                self.refresh_catalog()
                allowed, _ = self.authorization(principal, self.hosts[host.id], action,
                                                 workspace=workspace, operation=operation)
                if not allowed:
                    await self._workspace_remote(host, workspace=workspace, job_id=job_id,
                                                 action="cancel")
                    self.store.update_job(job_id, "cancelled", reason="grant_ended")
                    return
                result = await self._workspace_remote(host, workspace=workspace, job_id=job_id,
                                                      action="status")
                state = result.get("state", "unknown")
                if state != "running":
                    self.store.update_job(job_id, state, exit_code=result.get("exit_code"),
                                          reason=result.get("reason", "completed"))
                    return
                await self._workspace_remote(host, workspace=workspace, job_id=job_id,
                                             action="renew")
                await asyncio.sleep(5)
        except (OSError, ValueError, PermissionError):
            self.store.update_job(job_id, "unknown", reason="workspace_lease_not_renewed")
        finally:
            self.tasks.pop(job_id, None)

    async def workspace_job(self, principal, job_id, action="status",
                            offset=0, limit=16384):
        if action not in {"status", "logs", "cancel"}:
            raise ValueError("Workspace job action must be status, logs or cancel")
        if (type(offset) is not int or not 0 <= offset <= 262144
                or type(limit) is not int or not 1 <= limit <= 16384
                or (action != "logs" and (offset != 0 or limit != 16384))):
            raise ValueError("Invalid workspace log pagination")
        job = self.job(principal, job_id)
        with self.store.lock:
            row = self.store.conn.execute("SELECT * FROM workspace_jobs WHERE job_id=?",
                                          (job_id,)).fetchone()
        if row is None:
            raise ValueError("Not a workspace job")
        with self.store.lock:
            scope = self.store.conn.execute(
                "SELECT operation FROM workspace_job_scopes WHERE job_id=?", (job_id,)).fetchone()
        host = self.require(principal, job["host_id"], Action(row["action"]),
                            workspace=row["workspace"],
                            operation=scope["operation"] if scope else None)
        request={"workspace": row["workspace"], "job_id": job_id, "action": action}
        if action=="logs":
            request.update(offset=offset,limit=limit)
        result = await self._workspace_remote(host, **request)
        if action == "cancel":
            task = self.tasks.pop(job_id, None)
            if task:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
            self.store.update_job(job_id, "cancelled", reason="owner_principal_requested")
        self.store.audit("workspace_job", principal=principal, host=host.id,
                          job_id=job_id, operation=action,
                          output_sha256=hashlib.sha256(json.dumps(result,sort_keys=True).encode()).hexdigest())
        return result

    def __init__(self,hosts: dict[str,Host],store: StateStore,transport: SSHTransport,
                 recipes: dict[str,Recipe] | None=None, catalog=None, trusted_development=None,
                 update_receipt=None, update_host_id="gateway-node"):
        self.hosts=dict(hosts)
        self.recipes=dict(recipes or {})
        self.catalog=catalog
        self.trusted_development=trusted_development
        self.update_receipt=update_receipt
        self.update_host_id=update_host_id
        self.store=store
        self.transport=transport
        self.tasks:dict[str,asyncio.Task]={}
        self.store.mark_interrupted()

    def self_update_status(self, principal):
        # The update receipt is gateway-local metadata: installed release, last
        # update and its attestation hashes, health and rollback state. It holds
        # no host data, so any authenticated principal may read it; writing and
        # approving updates stays with the separate updater identity.
        if not isinstance(principal, str) or not principal.strip():
            raise PermissionError("Authenticated OAuth principal required")
        if self.update_receipt is None:
            return {"state": "not_configured"}
        import os
        import stat
        fd = os.open(self.update_receipt, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > 16384 or info.st_mode & 0o022:
                raise PermissionError("untrusted_update_receipt")
            receipt = json.loads(os.read(fd, 16385))
        finally:
            os.close(fd)
        return {name: receipt[name] for name in (
            "schema", "state", "sequence", "request_sha256", "before", "after",
            "started", "finished", "reason") if name in receipt}

    def refresh_catalog(self) -> None:
        if self.catalog is not None:
            try:
                self.catalog.refresh()
            except (OSError, ValueError, PermissionError) as error:
                self.store.audit("catalog_rejected", reason=type(error).__name__)
                raise RuntimeError("Owner catalog unavailable or invalid") from None
            if self.catalog.generation != getattr(self, "_catalog_generation", 0):
                self.hosts=self.catalog.hosts
                self.recipes=self.catalog.recipes
                self._catalog_generation=self.catalog.generation
                self.store.audit("catalog_activated", generation=self.catalog.generation,
                                 fingerprint=self.catalog.digest)

    def authorization(self, principal, host, action, *, workspace=None, operation=None):
        if self.trusted_development and host.workspace_only and (
                workspace == host.id or action is Action.READ):
            try:
                allowed, reason = self.trusted_development.authorize(
                    principal, host, workspace or host.id, action, operation=operation)
                if allowed:
                    return allowed, reason
            except (OSError, ValueError, TypeError, KeyError):
                self.store.audit("development_policy_rejected", host=host.id)
                return False, "development_policy_invalid"
        return self.store.authorize(principal, host.id, action)

    def require(self,principal: str,host_id: str,action: Action, *, workspace=None,
                operation=None) -> Host:
        self.refresh_catalog()
        if host_id not in self.hosts:
            raise ValueError("Unknown host")
        allowed,reason=self.authorization(principal,self.hosts[host_id],action,
                                          workspace=workspace, operation=operation)
        if self.hosts[host_id].workspace_only and action in {Action.ADMIN, Action.SHELL}:
            allowed,reason=False,"workspace_host_blocks_admin_shell"
        host = self.hosts[host_id]
        # Apply the same host-independent controls to legacy and universal
        # inventories. Privileges require an owner grant plus a provisioned,
        # dedicated SSH identity; no named-host exception exists.
        if action is Action.ADMIN and not host.admin_ssh_user:
            allowed,reason=False,"admin_identity_not_configured"
        elif action is Action.SHELL and not host.unrestricted_ssh_user:
            allowed,reason=False,"unrestricted_identity_not_configured"
        self.store.audit("decision",principal=principal,host=host_id,action=action.value,
                         allowed=allowed,reason=reason,workspace=workspace,operation=operation)
        if not allowed:
            raise PermissionError(reason)
        return self.hosts[host_id]

    async def _remote(self,host,operation,arguments,*,identity=None):
        if host.workspace_only and operation != "workspace_control":
            raise PermissionError("Dedicated development host cannot access general host operations")
        try:
            receipt=await self.transport.run_operation(host,operation,arguments,identity=identity)
        except (OSError,ValueError,TypeError,RuntimeError):
            self.store.audit("remote_error",host=host.id,operation=operation,reason="transport_exception")
            raise
        self.store.audit("remote_result",host=host.id,operation=operation,
                         exit_code=receipt.returncode,timeout=receipt.timeout)
        return receipt

    def catalog_state(self,principal: str) -> dict:
        self.refresh_catalog()
        if self.catalog is None:
            return {"hot_reload": False, "generation": 0}
        permitted = self.hosts_for(principal)
        return {"hot_reload": True, "generation": self.catalog.generation,
                "catalog_fingerprint": self.catalog.digest,
                "authorized_hosts": len(permitted)}

    def workspaces_for(self,principal: str) -> list[dict]:
        self.refresh_catalog()
        workspaces=[]
        for host in sorted(self.hosts.values(), key=lambda item:item.id):
            allowed,_=self.authorization(principal,host,Action.READ,operation="discover")
            if not allowed:
                continue
            # Ordinary physical host workspaces are derived from its fixed,
            # owner-provisioned recipe assignments; never guess disk roots.
            names=({host.id} if host.workspace_only else
                   {recipe.workspace for recipe in self.recipes.values()
                    if host.id in recipe.hosts and recipe.workspace is not None})
            for name in sorted(names):
                workspaces.append({"host_id":host.id, "workspace":name,
                                   "mode":"dedicated" if host.workspace_only else "lab"})
        return workspaces

    def hosts_for(self,principal: str) -> list[dict]:
        self.refresh_catalog()
        result=[]
        for host_id,host in sorted(self.hosts.items()):
            allowed,_=self.authorization(principal,host,Action.READ,operation="discover")
            if allowed:
                result.append({"id":host.id,"platform":host.platform.value})
        self.store.audit("host_list",principal=principal,count=len(result))
        return result

    async def probe(self,principal: str,host_id: str) -> dict:
        host=self.require(principal,host_id,Action.READ)
        receipt=await self._remote(host,"probe_host",{})
        result={}
        try: result=json.loads(receipt.stdout) if receipt.returncode==0 else {}
        except ValueError: pass
        if not isinstance(result,dict):
            return {"host_id":host_id,"reachable":False,"hostname":None,"reason":"invalid_response"}
        return {"host_id":host_id,"reachable":receipt.returncode==0 and not receipt.timeout,
                "hostname":result.get("hostname") if receipt.returncode==0 else None,
                "reason":"timeout" if receipt.timeout else "ok" if receipt.returncode==0 else "ssh_failed"}

    async def read_file(self,principal: str,host_id: str,path: str,limit: int=65536) -> bytes:
        host=self.require(principal,host_id,Action.READ)
        if type(limit) is not int or limit<1 or limit>65536:
            raise ValueError("Maximum remote read size is 65536 bytes")
        receipt=await self._remote(host,"read_file",{"path":path,"max_bytes":limit})
        data=decode_file_result(receipt)
        if len(data)>limit:
            raise OSError("Remote file response exceeded the requested limit")
        self.store.audit("file_read",principal=principal,host=host_id,
                         path_sha=hashlib.sha256(path.encode()).hexdigest(),size=len(data))
        return data

    async def list_directory(self,principal: str,host_id: str,path: str)->dict:
        host=self.require(principal,host_id,Action.READ)
        try:
            receipt=await self._remote(host,"list_directory",{"path":path,"limit":200})
        except (OSError, ValueError, TypeError, RuntimeError):
            # Transport exceptions are already audited in _remote. Do not
            # disclose SSH command lines, targets or private filesystem data.
            self.store.audit("directory_denied", principal=principal, host=host_id,
                             error_code="INTERNAL_ERROR",
                             path_sha=hashlib.sha256(path.encode()).hexdigest())
            return {"host_id": host_id, "ok": False, "error": "INTERNAL_ERROR"}
        if receipt.timeout or receipt.returncode!=0 or receipt.truncated:
            # Only dispatcher-owned identifiers are passed through SSH; never
            # include raw SSH diagnostics or filesystem paths in MCP errors.
            codes = {
                "not_found": "PATH_NOT_FOUND",
                "path_outside_approved_roots": "OUTSIDE_ALLOWED_ROOT",
                "operation_denied_by_host": "PERMISSION_DENIED",
                "observe_identity_not_enabled": "PERMISSION_DENIED",
            }
            code = ("TIMEOUT" if receipt.timeout else
                    codes.get(receipt.stderr, "INTERNAL_ERROR"))
            self.store.audit("directory_denied", principal=principal, host=host_id,
                             error_code=code,
                             path_sha=hashlib.sha256(path.encode()).hexdigest())
            return {"host_id": host_id, "ok": False, "error": code}
        try:
            rows=json.loads(receipt.stdout)
        except (ValueError,TypeError) as exc:
            raise OSError("Invalid remote directory response") from exc
        if (not isinstance(rows,list) or len(rows)>200 or any(
            type(row) is not dict or not isinstance(row.get("name"),str) for row in rows
        )):
            raise OSError("Invalid remote directory response")
        result=[{"name":row["name"],"dir":bool(row.get("is_directory")),"size":row.get("size")}
                for row in rows]
        self.store.audit("directory_listed",principal=principal,host=host_id,
                         path_sha=hashlib.sha256(path.encode()).hexdigest(),count=len(result))
        return {"host_id":host_id,"entries":result}

    async def desktop_read(self, principal: str, host_id: str,
                           operation: str, **arguments) -> dict:
        """Read-only desktop-style operations constrained by host read_roots."""
        if operation not in {"file_info", "read_file_range", "search_files"}:
            raise ValueError("unsupported_desktop_read")
        host = self.require(principal, host_id, Action.READ)
        receipt = await self._remote(host, operation, arguments)
        self.store.audit("desktop_read", principal=principal, host=host_id,
                         operation=operation,
                         path_sha=hashlib.sha256(str(arguments.get("path", "")).encode()).hexdigest(),
                         exit_code=receipt.returncode, timeout=receipt.timeout)
        if receipt.timeout or receipt.returncode != 0 or receipt.truncated:
            raise OSError("Remote desktop read failed")
        try:
            result = json.loads(receipt.stdout)
        except (ValueError, TypeError) as exc:
            raise OSError("Invalid remote desktop response") from exc
        if type(result) is not dict:
            raise OSError("Invalid remote desktop response")
        return {"host_id": host_id, **result}

    async def desktop_edit(self, principal: str, host_id: str, path: str,
                           old_string: str, new_string: str,
                           expected_sha256: str, expected_replacements: int = 1) -> dict:
        """CAS-backed atomic text edit under an approved write root."""
        host = self.require(principal, host_id, Action.ADMIN)
        if not host.admin_ssh_user:
            raise PermissionError("Dedicated admin SSH identity is not configured")
        arguments = {"path": path, "old_string": old_string, "new_string": new_string,
                     "expected_sha256": expected_sha256,
                     "expected_replacements": expected_replacements}
        receipt = await self._remote(host, "edit_block", arguments,
                                     identity=host.admin_ssh_user)
        self.store.audit("desktop_edit", principal=principal, host=host_id,
                         path_sha=hashlib.sha256(path.encode()).hexdigest(),
                         expected_sha256=expected_sha256, exit_code=receipt.returncode,
                         timeout=receipt.timeout)
        if receipt.timeout or receipt.returncode != 0 or receipt.truncated:
            raise OSError("Remote desktop edit failed; inspect file before retrying")
        try:
            result = json.loads(receipt.stdout)
        except (ValueError, TypeError) as exc:
            raise OSError("Invalid edit receipt") from exc
        if (type(result) is not dict or result.get("replacements") != expected_replacements
                or not isinstance(result.get("sha256"), str)):
            raise OSError("Invalid edit receipt")
        return {"host_id": host_id, **result}

    async def desktop_terminal_legacy(self, principal: str, host_id: str,
                       operation: str, **arguments) -> dict:
        """Persistent terminal RPC, scoped to a verified OAuth principal."""
        if operation not in {"terminal_start", "terminal_read",
                             "terminal_input", "terminal_stop"}:
            raise ValueError("Invalid terminal operation")
        host = self.require(principal, host_id, Action.SHELL)
        if not host.unrestricted_ssh_user:
            raise PermissionError("Dedicated unrestricted SSH identity is not configured")
        arguments["owner_hash"] = hashlib.sha256(principal.encode("utf-8")).hexdigest()
        receipt = await self._remote(host, operation, arguments,
                                     identity=host.unrestricted_ssh_user)
        self.store.audit("desktop_terminal", principal=principal, host=host_id,
                         operation=operation, exit_code=receipt.returncode,
                         timeout=receipt.timeout)
        if receipt.timeout or receipt.returncode != 0 or receipt.truncated:
            raise OSError("Terminal operation failed; inspect session state before retrying")
        try:
            result = json.loads(receipt.stdout)
        except (ValueError, TypeError) as exc:
            raise OSError("Invalid terminal response") from exc
        if type(result) is not dict:
            raise OSError("Invalid terminal response")
        return {"host_id": host_id, **result}

    async def processes(self,principal: str,host_id: str,limit: int=100)->dict:
        if type(limit) is not int or not 1<=limit<=200:
            raise ValueError("Process list limit must be between 1 and 200")
        host=self.require(principal,host_id,Action.READ)
        receipt=await self._remote(host,"list_processes",{"limit":limit})
        if receipt.timeout or receipt.returncode!=0 or receipt.truncated:
            raise OSError("Remote process listing failed")
        try:
            processes=json.loads(receipt.stdout)
        except (json.JSONDecodeError,TypeError) as exc:
            raise OSError("Invalid remote process listing") from exc
        if not isinstance(processes,list) or len(processes)>limit or any(type(row) is not dict for row in processes):
            raise OSError("Invalid remote process listing")
        self.store.audit("process_listed",principal=principal,host=host_id,
                         count=len(processes))
        return {"host_id":host_id,"processes":processes,"count":len(processes)}

    async def write_file(self,principal: str,host_id: str,path: str,data: bytes,
                         overwrite: bool=False,expected_sha256: str | None=None)->dict:
        if not isinstance(data,bytes) or len(data)>16*1024:
            raise ValueError("Maximum remote write size is 16384 bytes")
        host=self.require(principal,host_id,Action.ADMIN)
        if not host.admin_ssh_user:
            raise PermissionError("Dedicated admin SSH identity is not configured")
        receipt=await self._remote(host,"write_file",{
            "path":path,"content_base64":base64.b64encode(data).decode("ascii"),
            "overwrite":overwrite,"expected_sha256":expected_sha256
        },identity=host.admin_ssh_user)
        self.store.audit("file_write",principal=principal,host=host_id,
                         path_sha=hashlib.sha256(path.encode()).hexdigest(),
                         data_sha=hashlib.sha256(data).hexdigest(),size=len(data),
                         exit_code=receipt.returncode,timeout=receipt.timeout)
        if receipt.timeout or receipt.returncode!=0:
            raise OSError("Remote file write failed; inspect host before retrying")
        try: result=json.loads(receipt.stdout)
        except ValueError as exc: raise OSError("Invalid remote write response") from exc
        expected_hash=hashlib.sha256(data).hexdigest()
        if result.get("bytes")!=len(data) or result.get("sha256")!=expected_hash:
            raise OSError("Remote write receipt did not match requested content")
        return {"host_id":host_id,"bytes":len(data),"sha256":expected_hash}

    async def service(self,principal: str,host_id: str,name: str,operation: str,
                      request_key: str="")->dict:
        level=Action.READ if operation=="status" else Action.ADMIN
        host=self.require(principal,host_id,level)
        identity=None
        if level is Action.ADMIN:
            if not host.admin_ssh_user:
                raise PermissionError("Dedicated admin SSH identity is not configured")
            identity=host.admin_ssh_user
            if not request_key and operation in {"start","stop"}:
                # These actions are naturally repeatable for older connectors
                # whose cached schema predates the optional idempotency key.
                request_key=secrets.token_hex(16)
            if not request_key:
                raise ValueError("An idempotency key is required for service changes")
            job_id=await self._queue_job(principal,host,"service_action",
                                         {"service":name,"action":operation},request_key,
                                         identity=identity)
            return {"host_id":host_id,"job_id":job_id,"state":"accepted"}
        receipt=await self._remote(host,"service_action",
                                                   {"service":name,"action":operation},
                                                   identity=identity)
        self.store.audit("service",principal=principal,host=host_id,operation=operation,
                         service=name,code=receipt.returncode)
        try: result=json.loads(receipt.stdout) if receipt.returncode==0 else {}
        except ValueError: result={}
        return {"exit_code":result.get("exit_code",receipt.returncode),
                "stdout":result.get("stdout",""),"stderr":result.get("stderr",receipt.stderr),
                "timeout":receipt.timeout}

    async def file_admin(self,principal: str,host_id: str,operation: str,**arguments)->dict:
        host=self.require(principal,host_id,Action.ADMIN)
        if not host.admin_ssh_user:
            raise PermissionError("Dedicated admin SSH identity is not configured")
        receipt=await self._remote(host,operation,arguments,identity=host.admin_ssh_user)
        self.store.audit("file_admin",principal=principal,host=host_id,operation=operation,
                         path_sha=hashlib.sha256(str(arguments.get("path","")).encode()).hexdigest(),
                         destination_sha=hashlib.sha256(str(arguments.get("destination","")).encode()).hexdigest(),
                         exit_code=receipt.returncode)
        if receipt.timeout or receipt.returncode!=0:
            raise OSError("Remote file operation failed")
        try: result=json.loads(receipt.stdout)
        except ValueError as exc: raise OSError("Invalid remote file operation response") from exc
        return {"host_id":host_id,"result":result}

    async def agent_capabilities(self, principal: str, host_id: str,
                                 role: str = "observe") -> dict:
        """Inspect one owner-authorized SSH role, never an ungranted identity."""
        actions = {"observe": Action.READ, "admin": Action.ADMIN,
                   "unrestricted": Action.SHELL}
        if type(role) is not str or role not in actions:
            raise ValueError("invalid_agent_role")
        host = self.require(principal, host_id, actions[role])
        identity = (host.ssh_user if role == "observe" else
                    host.admin_ssh_user if role == "admin" else
                    host.unrestricted_ssh_user)
        if not identity:
            raise PermissionError("agent_ssh_role_not_configured")
        receipt = await self._remote(host, "capabilities", {}, identity=identity)
        if receipt.timeout or receipt.returncode != 0 or receipt.truncated:
            raise OSError("agent_capabilities_unavailable")
        try:
            result = json.loads(receipt.stdout)
        except ValueError as exc:
            raise OSError("invalid_agent_capabilities") from exc
        if (type(result) is not dict or
                result.get("schema") != "infra-mcp-agent-capabilities-v1" or
                result.get("platform") != host.platform.value or
                result.get("role") != role):
            raise OSError("invalid_agent_capabilities")
        self.store.audit("agent_capabilities", principal=principal,
                         host=host_id, role=role)
        return {"host_id": host_id, **result}

    async def file_transfer(self, principal: str, host_id: str,
                            operation: str, arguments: dict) -> dict:
        """Bounded resumable transfer; role determined by fixed operation name."""
        allowed = {
            "upload_begin", "upload_status", "upload_chunk",
            "upload_commit", "upload_cancel", "download_info", "download_chunk",
        }
        if type(operation) is not str or operation not in allowed:
            raise ValueError("invalid_transfer_operation")
        if type(arguments) is not dict:
            raise ValueError("invalid_transfer_arguments")
        write = operation.startswith("upload_")
        role = Action.ADMIN if write else Action.READ
        host = self.require(principal, host_id, role)
        identity = host.admin_ssh_user if write else host.ssh_user
        if not identity:
            raise PermissionError("transfer_ssh_role_not_configured")
        receipt = await self._remote(
            host, "transfer_" + operation, arguments, identity=identity)
        self.store.audit("file_transfer", principal=principal, host=host_id,
                         operation=operation, code=receipt.returncode,
                         timeout=receipt.timeout)
        if receipt.timeout or receipt.returncode != 0 or receipt.truncated:
            raise OSError("file_transfer_failed")
        try:
            result = json.loads(receipt.stdout)
        except ValueError as exc:
            raise OSError("invalid_transfer_receipt") from exc
        if type(result) is not dict:
            raise OSError("invalid_transfer_receipt")
        return {"host_id": host_id, **result}

    async def terminal(self, principal: str, host_id: str,
                       operation: str, arguments: dict) -> dict:
        """Operate one persistent terminal under a time-limited unrestricted grant."""
        if (type(operation) is not str
                or operation not in {"open", "input", "read", "resize", "close"}
                or type(arguments) is not dict):
            raise ValueError("invalid_terminal_operation")
        host = self.require(principal, host_id, Action.SHELL)
        if not host.unrestricted_ssh_user:
            raise PermissionError("unrestricted_identity_not_configured")
        receipt = await self._remote(
            host, "terminal_" + operation, arguments,
            identity=host.unrestricted_ssh_user)
        self.store.audit("terminal_operation", principal=principal, host=host_id,
                         operation=operation, code=receipt.returncode,
                         timeout=receipt.timeout)
        if receipt.timeout or receipt.returncode != 0 or receipt.truncated:
            raise OSError("terminal_operation_failed")
        try:
            result = json.loads(receipt.stdout)
        except ValueError as exc:
            raise OSError("invalid_terminal_receipt") from exc
        if type(result) is not dict:
            raise OSError("invalid_terminal_receipt")
        return {"host_id": host_id, **result}

    async def system_read(self,principal: str,host_id: str,operation: str,**arguments)->dict:
        host=self.require(principal,host_id,Action.READ)
        identity = None
        receipt=await self._remote(host,operation,arguments,identity=identity)
        if receipt.timeout or receipt.returncode!=0 or receipt.truncated:
            # The dispatcher can intentionally disable Docker on unprivileged
            # targets. This is a capability result, not a gateway crash. Only
            # vetted codes cross the MCP boundary; never expose raw SSH stderr.
            docker_errors={
                "docker_unsupported_platform": "UNSUPPORTED_PLATFORM",
                "docker_not_configured": "DOCKER_NOT_CONFIGURED",
                "docker_socket_not_rootless": "ROOTLESS_SOCKET_NOT_ACCESSIBLE",
                "docker_unavailable": "DOCKER_UNAVAILABLE",
            }
            if operation=="docker_status" and not receipt.timeout and not receipt.truncated:
                reason=docker_errors.get(receipt.stderr)
                if receipt.stderr=="docker_requires_configured_rootless_socket":
                    reason=("UNSUPPORTED_PLATFORM" if host.platform.value=="windows"
                            else "DOCKER_NOT_CONFIGURED")
                if reason:
                    self.store.audit("system_read",principal=principal,host=host_id,
                                     operation=operation,available=False,reason=reason)
                    return {"host_id":host_id,"available":False,"reason":reason}
            raise OSError("Remote system query failed")
        try: result=json.loads(receipt.stdout)
        except ValueError as exc: raise OSError("Invalid remote system response") from exc
        self.store.audit("system_read",principal=principal,host=host_id,operation=operation)
        if operation=="docker_status" and isinstance(result,dict):
            return {"host_id":host_id,"available":True,**result}
        return {"host_id":host_id,**result} if isinstance(result,dict) else {
            "host_id":host_id,"result":result}


    async def process_action(self,principal: str,host_id: str,pid: int)->dict:
        host=self.require(principal,host_id,Action.ADMIN)
        if not host.admin_ssh_user:
            raise PermissionError("Dedicated admin SSH identity is not configured")
        receipt=await self._remote(host,"process_action",{"pid":pid},identity=host.admin_ssh_user)
        if receipt.timeout or receipt.returncode!=0:
            raise OSError("Remote process action failed")
        self.store.audit("process_action",principal=principal,host=host_id,pid=pid)
        try: result=json.loads(receipt.stdout)
        except ValueError as exc: raise OSError("Invalid remote process response") from exc
        return {"host_id":host_id,"result":result}

    async def list_services(self,principal: str,host_id: str)->dict:
        return await self.system_read(principal,host_id,"list_services")

    async def service_logs(self,principal: str,host_id: str,name: str,limit: int=100)->dict:
        host=self.require(principal,host_id,Action.READ)
        receipt=await self._remote(host,"service_logs",{"service":name,"limit":limit})
        if receipt.timeout or receipt.returncode!=0:
            raise OSError("Remote service log query failed")
        self.store.audit("service_logs",principal=principal,host=host_id,service=name,limit=limit)
        try: result=json.loads(receipt.stdout)
        except ValueError as exc: raise OSError("Invalid remote log response") from exc
        return {"host_id":host_id,"result":result}

    def list_recipes(self,principal: str)->list[dict]:
        self.refresh_catalog()
        allowed=[]
        for recipe in sorted(self.recipes.values(),key=lambda r:r.id):
            for host_id in sorted(recipe.hosts):
                # Discovery does not execute code. Expose recipe IDs only for
                # hosts this principal is currently allowed to observe.
                ok,_=self.authorization(principal,self.hosts[host_id],Action.READ,
                                        operation="discover")
                if ok:
                    allowed.append({"recipe_id":recipe.id,"host_id":host_id})
        return allowed

    async def run_recipe(self,principal: str,host_id: str,recipe_id: str,
                         request_key: str)->str:
        self.refresh_catalog()
        recipe=self.recipes.get(recipe_id)
        if recipe is None or host_id not in recipe.hosts:
            raise ValueError("Recipe not provisioned for this host")
        is_safe_read=(recipe.workspace is not None and isinstance(recipe.spec,dict)
                      and recipe.spec.get("kind") in
                      {"list","read","search","git_status","git_diff","git_head"})
        action=(Action.ADMIN if recipe.owner_admin else
                Action.READ if is_safe_read else Action.RECIPE)
        operation = None
        if recipe.workspace is not None and isinstance(recipe.spec, dict):
            operation = ("recipe:" + str(recipe.spec.get("recipe", ""))
                         if recipe.spec.get("kind") == "recipe" else recipe.spec.get("kind"))
        host=self.require(principal,host_id,action,workspace=recipe.workspace,
                          operation=operation)
        if recipe.owner_admin and (host.workspace_only or not host.admin_ssh_user):
            raise PermissionError("Separate owner maintenance identity is not configured")
        if host.platform is not recipe.platform:
            raise ValueError("Recipe platform mismatch")
        if recipe.workspace is not None:
            result = await self.workspace_start(principal,host_id,recipe.workspace,
                                                recipe.spec,request_key)
            return result["job_id"]
        return await self._queue_job(principal,host,"run_recipe",{
            "recipe_id":recipe.id,"command_sha256":hashlib.sha256(recipe.command.encode("utf-8")).hexdigest()
        },request_key,identity=host.admin_ssh_user if recipe.owner_admin else None)

    async def start(self,principal: str,host_id: str,command: str,request_key: str)->str:
        if not isinstance(command,str) or not command or len(command)>32768 or "\x00" in command:
            raise ValueError("Invalid command")
        host=self.require(principal,host_id,Action.SHELL)
        if not host.unrestricted_ssh_user:
            raise PermissionError("Dedicated unrestricted SSH identity is not configured")
        return await self._queue_job(principal,host,"execute",{"command":command},request_key,
                                     identity=host.unrestricted_ssh_user)

    async def _queue_job(self,principal: str,host: Host,operation: str,arguments: dict,
                         request_key: str,identity: str | None=None)->str:
        host_id=host.id
        request=json.dumps({"operation":operation,"arguments":arguments},sort_keys=True,separators=(",",":"))
        if not request or len(request)>64*1024:
            raise ValueError("Invalid remote operation")
        command_hash=hashlib.sha256(request.encode("utf-8")).hexdigest()
        job_id,fresh=self.store.reserve_job(secrets.token_hex(16),principal,host_id,
                                            request_key,command_hash)
        if not fresh:
            return job_id
        self.tasks[job_id]=asyncio.create_task(self._execute(job_id,host,operation,arguments,identity))
        return job_id

    async def _execute(self,job_id: str,host: Host,operation: str,arguments: dict,
                       identity: str | None)->None:
        self.store.update_job(job_id,"running")
        try:
            result=await self._remote(host,operation,arguments,identity=identity)
        except asyncio.CancelledError:
            self.store.update_job(job_id,"unknown",reason="transport_cancelled_remote_state_unknown")
            raise
        except (OSError,ValueError,TypeError,RuntimeError):
            self.store.update_job(job_id,"unknown",reason="ssh_execution_exception")
        else:
            output={"exit_code":result.returncode,"stdout":result.stdout,"stderr":result.stderr}
            try:
                decoded=json.loads(result.stdout)
                if isinstance(decoded,dict) and "exit_code" in decoded:
                    output=decoded
            except (ValueError,TypeError):
                pass
            if result.timeout:
                state="timeout"
            else:
                state="succeeded" if result.returncode==0 and output.get("exit_code",0)==0 else "failed"
            self.store.update_job(job_id,state,exit_code=output.get("exit_code",result.returncode),
                                  reason="completed" if not result.timeout else "timeout",
                                  stdout=str(output.get("stdout","")),stderr=str(output.get("stderr","")),
                                  truncated=result.truncated)
        finally:
            self.tasks.pop(job_id,None)

    def job(self,principal: str,job_id: str,include_output: bool=False)->dict:
        result=self.store.get_job(job_id,principal)
        if result is None:
            raise ValueError("Job does not exist for this principal")
        if not include_output:
            result.pop("stdout",None)
            result.pop("stderr",None)
        return result

    def jobs(self,principal: str,limit: int=20)->list[dict]:
        return [self.job(principal,row["id"]) for row in self.store.list_jobs(principal,limit)]

    async def cancel(self,principal: str,job_id: str)->dict:
        if self.is_workspace_job(job_id):
            return await self.workspace_job(principal,job_id,"cancel")
        job=self.job(principal,job_id)
        if job["state"] not in {"queued","running"}:
            return {"job_id":job_id,"cancelled":False,"reason":"not_running"}
        task=self.tasks.get(job_id)
        if task is None:
            return {"job_id":job_id,"cancelled":False,"reason":"not_active_in_this_instance"}
        task.cancel()
        await asyncio.gather(task,return_exceptions=True)
        return {"job_id":job_id,"cancelled":False,"state":"unknown",
                "reason":"remote_operation_may_still_be_running"}

    def is_workspace_job(self, job_id):
        with self.store.lock:
            return self.store.conn.execute(
                "SELECT 1 FROM workspace_jobs WHERE job_id=?", (job_id,)).fetchone() is not None
