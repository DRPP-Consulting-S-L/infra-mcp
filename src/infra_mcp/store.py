"""Persistent authorizations, idempotent jobs and tamper-evident audit.

Keep this SQLite database and the HMAC key outside the git checkout. Only the
owner-admin CLI issues grants. MCP clients cannot grant themselves rights.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from .policy import Action, Mode

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS grants (
    id TEXT PRIMARY KEY, principal TEXT NOT NULL, host_id TEXT NOT NULL,
    mode TEXT NOT NULL, issued_by TEXT NOT NULL, created REAL NOT NULL,
    expires REAL NOT NULL, revoked REAL, proof TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS grants_scope
    ON grants (principal,host_id,expires);
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY, principal TEXT NOT NULL, host_id TEXT NOT NULL,
    command_hash TEXT NOT NULL, request_key TEXT NOT NULL,
    state TEXT NOT NULL, started REAL, finished REAL,
    exit_code INTEGER, reason TEXT, stdout TEXT NOT NULL DEFAULT '',
    stderr TEXT NOT NULL DEFAULT '', truncated INTEGER NOT NULL DEFAULT 0,
    created REAL NOT NULL, UNIQUE(principal,host_id,request_key)
);
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY, principal TEXT NOT NULL, host_id TEXT NOT NULL,
    mode TEXT NOT NULL, reason TEXT NOT NULL, lifetime INTEGER NOT NULL,
    created REAL NOT NULL, expires REAL NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending', decided_by TEXT, decided REAL,
    grant_id TEXT
);
CREATE INDEX IF NOT EXISTS approvals_pending ON approvals(status,expires);
CREATE TABLE IF NOT EXISTS workspace_jobs (
    job_id TEXT PRIMARY KEY REFERENCES jobs(id),
    workspace TEXT NOT NULL, action TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    created REAL NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL,
    previous TEXT NOT NULL, digest TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS workspace_job_scopes (
    job_id TEXT PRIMARY KEY REFERENCES workspace_jobs(job_id),
    operation TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS editable_slot_owners (
    host_id TEXT NOT NULL,
    workspace TEXT NOT NULL,
    slot TEXT NOT NULL,
    principal TEXT NOT NULL,
    claimed REAL NOT NULL,
    PRIMARY KEY(host_id, workspace, slot)
);
"""


class StateStore:
    def __init__(self, path: Path, audit_key: bytes):
        if not isinstance(audit_key, bytes) or len(audit_key) < 32:
            raise ValueError("Audit HMAC key needs at least 32 random bytes")
        self.key = audit_key
        self.path = Path(path)
        if not self.path.parent.is_dir():
            raise ValueError("Data directory must be provisioned in advance")
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False, timeout=10)
        self.conn.row_factory = sqlite3.Row
        with self.lock:
            self.conn.executescript(SCHEMA)
            self.conn.commit()

    def close(self) -> None:
        """Close the SQLite connection before OS-level release or teardown."""
        with self.lock:
            self.conn.close()

    def _grant_proof(self, identifier: str, principal: str, host: str, mode: str,
                     issuer: str, created: float, expires: float,
                     revoked: float | None = None) -> str:
        document=json.dumps([identifier,principal,host,mode,issuer,created,expires,revoked],
                            separators=(",",":"),ensure_ascii=True).encode("ascii")
        return hmac.new(self.key,b"grant-v1:"+document,hashlib.sha256).hexdigest()

    def _audit(self, kind: str, data: dict[str, Any]) -> dict[str, Any]:
        # Reserve SQLite's write lock before selecting the previous digest:
        # two gateway processes must never create the same audit-chain parent.
        if not self.conn.in_transaction:
            self.conn.execute("BEGIN IMMEDIATE")
        value = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        row = self.conn.execute("SELECT digest FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        previous = row["digest"] if row else "0" * 64
        raw = (previous + "|" + kind + "|" + value).encode("utf-8")
        digest = hmac.new(self.key, raw, hashlib.sha256).hexdigest()
        cursor = self.conn.execute(
            "INSERT INTO audit(created,kind,payload,previous,digest) VALUES(?,?,?,?,?)",
            (time.time(), kind, value, previous, digest),
        )
        return {"sequence": cursor.lastrowid, "sha256": digest}

    def audit(self, kind: str, **data: Any) -> dict[str, Any]:
        with self.lock, self.conn:
            return self._audit(kind, data)

    def verify_audit(self) -> bool:
        with self.lock:
            previous = "0" * 64
            for row in self.conn.execute("SELECT * FROM audit ORDER BY seq ASC"):
                raw = (previous + "|" + row["kind"] + "|" + row["payload"]).encode("utf-8")
                digest = hmac.new(self.key, raw, hashlib.sha256).hexdigest()
                if row["previous"] != previous or not hmac.compare_digest(row["digest"], digest):
                    return False
                previous = digest
            return True

    def issue_grant(self, principal: str, host_id: str, mode: Mode,
                    *, issued_by: str, lifetime: int) -> str:
        if not principal or not host_id or not issued_by or not isinstance(mode, Mode):
            raise ValueError("Invalid grant identity")
        if not 0 < lifetime <= 86400:
            raise ValueError("Grant lifetime must be 1..86400 seconds")
        identifier = secrets.token_hex(16)
        now = time.time()
        with self.lock, self.conn:
            proof=self._grant_proof(identifier,principal,host_id,mode.value,
                                    issued_by,now,now+lifetime)
            self.conn.execute(
                "INSERT INTO grants VALUES(?,?,?,?,?,?,?,NULL,?)",
                (identifier, principal, host_id, mode.value, issued_by,
                 now, now+lifetime,proof),
            )
            self._audit("grant_issued", {"id": identifier, "principal": principal,
                        "host": host_id, "mode": mode.value, "issuer": issued_by,
                        "expires": int(now+lifetime)})
        return identifier

    def active_grants(self)->list[dict[str,Any]]:
        with self.lock:
            return [dict(row) for row in self.conn.execute(
                "SELECT id,principal,host_id,mode,issued_by,created,expires "
                "FROM grants WHERE revoked IS NULL AND expires>? "
                "ORDER BY expires ASC LIMIT 200",(time.time(),))]

    def revoke_grant(self, identifier: str, *, actor: str) -> bool:
        with self.lock, self.conn:
            row=self.conn.execute("SELECT * FROM grants WHERE id=?", (identifier,)).fetchone()
            if row is None or row["revoked"] is not None:
                return False
            original=self._grant_proof(row["id"],row["principal"],row["host_id"],
                row["mode"],row["issued_by"],row["created"],row["expires"],None)
            if not hmac.compare_digest(row["proof"],original):
                raise PermissionError("Grant integrity check failed")
            revoked=time.time()
            proof=self._grant_proof(row["id"],row["principal"],row["host_id"],
                row["mode"],row["issued_by"],row["created"],row["expires"],revoked)
            self.conn.execute(
                "UPDATE grants SET revoked=?,proof=? WHERE id=? AND revoked IS NULL",
                (revoked,proof,identifier),
            )
            self._audit("grant_revoked", {"id": identifier, "actor": actor})
            return True

    def authorize(self, principal: str, host_id: str, action: Action) -> tuple[bool, str]:
        levels = {m: index for index, m in enumerate(Mode)}
        needed = {Action.READ: Mode.OBSERVE, Action.RECIPE: Mode.MANAGED,
                  Action.ADMIN: Mode.ADMIN, Action.SHELL: Mode.UNRESTRICTED}[action]
        with self.lock:
            grants = self.conn.execute(
                "SELECT * FROM grants WHERE principal=? AND host_id=? "
                "AND revoked IS NULL AND expires>? ORDER BY expires DESC",
                (principal, host_id, time.time()),
            ).fetchall()
        if not grants:
            return False, "no_active_grant"
        valid=[]
        for grant in grants:
            expected=self._grant_proof(grant["id"],grant["principal"],grant["host_id"],
                grant["mode"],grant["issued_by"],grant["created"],grant["expires"],
                grant["revoked"])
            if not hmac.compare_digest(expected,grant["proof"]):
                raise PermissionError("Grant integrity check failed")
            valid.append(grant)
        if not any(levels[Mode(g["mode"])] >= levels[needed] for g in valid):
            return False, "insufficient_mode"
        return True, "authorized"

    def reserve_job(self, job_id: str, principal: str, host_id: str,
                    request_key: str, command_hash: str) -> tuple[str, bool]:
        if not request_key or len(request_key) > 128 or len(job_id) != 32:
            raise ValueError("Invalid idempotency key or job identifier")
        with self.lock, self.conn:
            existing = self.conn.execute(
                "SELECT id,command_hash FROM jobs WHERE principal=? AND host_id=? AND request_key=?",
                (principal, host_id, request_key),
            ).fetchone()
            if existing:
                if existing["command_hash"] != command_hash:
                    raise ValueError("Idempotency key reused for a different operation")
                return str(existing["id"]), False
            self.conn.execute(
                "INSERT INTO jobs(id,principal,host_id,command_hash,request_key,state,created) "
                "VALUES(?,?,?,?,?,'queued',?)",
                (job_id,principal,host_id,command_hash,request_key,time.time()),
            )
            self._audit("job_queued", {"id":job_id,"principal":principal,
                                       "host":host_id,"command_hash":command_hash})
            return job_id, True

    def update_job(self, identifier: str, state: str, *, exit_code: int | None=None,
                   reason: str | None=None, stdout: str="", stderr: str="",
                   truncated: bool=False) -> None:
        if state not in {"running","succeeded","failed","cancelled","timeout","unknown"}:
            raise ValueError("Invalid state")
        now = time.time()
        with self.lock, self.conn:
            self.conn.execute(
                "UPDATE jobs SET state=?,started=CASE WHEN ?='running' THEN ? ELSE started END,"
                "finished=CASE WHEN ?='running' THEN finished ELSE ? END,"
                "exit_code=?,reason=?,stdout=?,stderr=?,truncated=? WHERE id=?",
                (state,state,now,state,now,exit_code,reason,stdout,stderr,int(truncated),identifier),
            )
            self._audit("job_state", {"id":identifier,"state":state,
                                      "exit_code":exit_code,"reason":reason,
                                      "stdout_sha":hashlib.sha256(stdout.encode()).hexdigest(),
                                      "stderr_sha":hashlib.sha256(stderr.encode()).hexdigest(),
                                      "truncated":bool(truncated)})

    def get_job(self, identifier: str, principal: str) -> dict[str, Any] | None:
        with self.lock:
            row = self.conn.execute(
                "SELECT * FROM jobs WHERE id=? AND principal=?", (identifier,principal)
            ).fetchone()
            return dict(row) if row else None

    def list_jobs(self, principal: str, limit: int=20) -> list[dict[str, Any]]:
        limit = max(1,min(limit,100))
        with self.lock:
            return [dict(x) for x in self.conn.execute(
                "SELECT * FROM jobs WHERE principal=? ORDER BY created DESC LIMIT ?",
                (principal,limit)
            )]

    def claim_editable_slot(self, host_id: str, workspace: str, slot: str,
                            principal: str) -> tuple[str, str]:
        """Bind an editable slot to exactly one owning principal.

        The binding is gateway state, never caller-supplied: the first
        authorized use records the owner and every later call from a different
        principal is refused. Returns (owner, state) with state "existing" for
        an already-bound slot or "bound" when this call created the binding.
        """
        if (not isinstance(host_id, str) or not host_id or
                not isinstance(workspace, str) or not workspace or
                not isinstance(slot, str) or not slot or
                not isinstance(principal, str) or not principal):
            raise ValueError("Invalid editable slot binding")
        with self.lock, self.conn:
            row = self.conn.execute(
                "SELECT principal FROM editable_slot_owners "
                "WHERE host_id=? AND workspace=? AND slot=?",
                (host_id, workspace, slot)).fetchone()
            if row is not None:
                if row["principal"] != principal:
                    raise PermissionError("editable_slot_owned_by_other_principal")
                return str(row["principal"]), "existing"
            self.conn.execute(
                "INSERT INTO editable_slot_owners(host_id,workspace,slot,principal,claimed) "
                "VALUES(?,?,?,?,?)", (host_id, workspace, slot, principal, time.time()))
            self._audit("editable_slot_bound", {"host": host_id, "workspace": workspace,
                                                "slot": slot, "principal": principal})
            return principal, "bound"

    def editable_slot_owner(self, host_id: str, workspace: str,
                            slot: str) -> str | None:
        with self.lock:
            row = self.conn.execute(
                "SELECT principal FROM editable_slot_owners "
                "WHERE host_id=? AND workspace=? AND slot=?",
                (host_id, workspace, slot)).fetchone()
            return str(row["principal"]) if row else None


    def request_privilege(self, principal: str, host_id: str, mode: Mode,
                          *, lifetime: int, reason: str)->str:
        if not principal or not host_id or not isinstance(mode,Mode):
            raise ValueError("Invalid privilege request")
        if not 1<=lifetime<=86400 or not isinstance(reason,str) or len(reason)>400:
            raise ValueError("Invalid duration or reason")
        identifier=secrets.token_hex(16)
        now=time.time()
        with self.lock, self.conn:
            self.conn.execute(
                "INSERT INTO approvals(id,principal,host_id,mode,reason,lifetime,created,expires) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (identifier,principal,host_id,mode.value,reason,lifetime,now,now+900),
            )
            self._audit("privilege_requested",{"id":identifier,"principal":principal,
                         "host":host_id,"mode":mode.value,"lifetime":lifetime})
        return identifier

    def privilege_status(self, identifier: str, principal: str) -> dict[str, Any] | None:
        """Return only the caller's request and the integrity-checked grant state."""
        with self.lock:
            row=self.conn.execute(
                "SELECT * FROM approvals WHERE id=? AND principal=?",
                (identifier,principal),
            ).fetchone()
            if row is None:
                return None
            now=time.time()
            state=row["status"]
            grant_expires=None
            if state=="pending":
                state="pending_owner_approval" if row["expires"]>now else "expired"
            elif state=="approved":
                grant=self.conn.execute(
                    "SELECT * FROM grants WHERE id=? AND principal=? AND host_id=?",
                    (row["grant_id"],principal,row["host_id"]),
                ).fetchone()
                if grant is None:
                    raise PermissionError("Grant integrity check failed")
                expected=self._grant_proof(
                    grant["id"],grant["principal"],grant["host_id"],grant["mode"],
                    grant["issued_by"],grant["created"],grant["expires"],grant["revoked"])
                if not hmac.compare_digest(expected,grant["proof"]):
                    raise PermissionError("Grant integrity check failed")
                grant_expires=grant["expires"]
                if grant["revoked"] is not None:
                    state="revoked"
                elif grant_expires<=now:
                    state="expired"
            return {"request_id":row["id"],"host_id":row["host_id"],
                    "mode":row["mode"],"state":state,
                    "requested_lifetime_seconds":row["lifetime"],
                    "request_expires_at":row["expires"],
                    "grant_expires_at":grant_expires}

    def pending_privileges(self)->list[dict[str,Any]]:
        with self.lock:
            return [dict(r) for r in self.conn.execute(
                "SELECT id,principal,host_id,mode,reason,lifetime,created,expires "
                "FROM approvals WHERE status='pending' AND expires>? "
                "ORDER BY created ASC LIMIT 100",(time.time(),))]

    def decide_privilege(self, identifier: str, *, owner: str,
                         approve: bool)->str | None:
        if not owner:
            raise PermissionError("Verified owner identity required")
        with self.lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                row=self.conn.execute(
                    "SELECT * FROM approvals WHERE id=?",(identifier,)
                ).fetchone()
                if row is None or row["status"]!="pending" or row["expires"]<=time.time():
                    raise ValueError("Request not pending or expired")
                created=time.time()
                grant_id=secrets.token_hex(16) if approve else None
                if approve:
                    proof=self._grant_proof(
                        grant_id,row["principal"],row["host_id"],row["mode"],
                        owner,created,created+row["lifetime"])
                    self.conn.execute(
                        "INSERT INTO grants VALUES(?,?,?,?,?,?,?,NULL,?)",
                        (grant_id,row["principal"],row["host_id"],row["mode"],
                         owner,created,created+row["lifetime"],proof),
                    )
                self.conn.execute(
                    "UPDATE approvals SET status=?,decided_by=?,decided=?,grant_id=? WHERE id=?",
                    ("approved" if approve else "denied",owner,created,grant_id,identifier),
                )
                self._audit("privilege_decision",{"id":identifier,"owner":owner,
                            "approved":approve,"grant_id":grant_id})
                self.conn.commit()
                return grant_id
            except BaseException:
                self.conn.rollback()
                raise

    def mark_interrupted(self) -> None:
        # Never report stale running jobs as success or retry them implicitly.
        with self.lock, self.conn:
            rows = self.conn.execute(
                "SELECT id FROM jobs WHERE state IN ('queued','running')"
            ).fetchall()
            for row in rows:
                self.conn.execute(
                    "UPDATE jobs SET state='unknown', reason='gateway_restarted',finished=? WHERE id=?",
                    (time.time(),row["id"]),
                )
                self._audit("job_interrupted", {"id":row["id"]})
