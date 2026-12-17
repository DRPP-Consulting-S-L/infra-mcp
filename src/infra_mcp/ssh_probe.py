"""Compatibility wrapper around the unified structured SSH dispatcher."""
import json
from dataclasses import dataclass

from .hosts import Host
from .transport import SSHTransport


@dataclass(frozen=True, slots=True)
class ProbeResult:
    host_id: str
    reachable: bool
    hostname: str | None
    reason: str
    exit_code: int | None

    def as_dict(self) -> dict:
        return {"host_id": self.host_id,"reachable": self.reachable,"hostname": self.hostname,
                "reason": self.reason,"exit_code": self.exit_code}


async def probe_host(host: Host, timeout: float=8.0) -> ProbeResult:
    if not 0 < timeout <= 30:
        raise ValueError("Timeout must be between 0 and 30 seconds")
    try:
        receipt=await SSHTransport(timeout=timeout).run_operation(host,"probe_host",{})
    except OSError:
        return ProbeResult(host.id,False,None,"ssh_not_available",None)
    if receipt.timeout:
        return ProbeResult(host.id,False,None,"timeout",None)
    if receipt.returncode!=0:
        return ProbeResult(host.id,False,None,receipt.stderr or "ssh_failed",receipt.returncode)
    try:
        value=json.loads(receipt.stdout)
        name=value.get("hostname") if isinstance(value,dict) else None
    except (ValueError,TypeError):
        name=None
    if not isinstance(name,str) or not name or len(name)>127 or any(ord(c)<32 for c in name):
        return ProbeResult(host.id,False,None,"invalid_response",receipt.returncode)
    return ProbeResult(host.id,True,name,"ok",receipt.returncode)
