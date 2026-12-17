"""Versioned JSON SSH transport for forced-command Windows/Linux dispatchers."""
from __future__ import annotations

import asyncio
import base64
import json
import re
import secrets
from dataclasses import dataclass
from pathlib import Path

from .hosts import Host

MAX_OUTPUT = 256 * 1024
MAX_REQUEST = 64 * 1024


@dataclass(frozen=True, slots=True)
class Receipt:
    returncode: int | None
    stdout: str
    stderr: str
    truncated: bool
    timeout: bool


async def _consume(reader: asyncio.StreamReader, budget: int) -> tuple[bytes, bool]:
    captured=bytearray()
    truncated=False
    while True:
        chunk=await reader.read(4096)
        if not chunk:
            break
        available=max(0,budget-len(captured))
        captured.extend(chunk[:available])
        if len(chunk)>available:
            truncated=True
    return bytes(captured),truncated


class SSHTransport:
    """SSH session with strict host keys and no caller-controlled remote command."""
    def __init__(self, timeout: float=90.0, max_output: int=MAX_OUTPUT,
                 ssh_config_file: str | Path | None=None):
        if not 0 < timeout <= 3600 or not 0 < max_output <= MAX_OUTPUT:
            raise ValueError("Invalid SSH operation limits")
        self.timeout=timeout
        self.max_output=max_output
        self.ssh_config_file=None
        if ssh_config_file is not None:
            path=Path(ssh_config_file).expanduser()
            if path.is_symlink() or not path.is_file():
                raise ValueError("Owner SSH config must be a regular existing file")
            self.ssh_config_file=str(path.resolve(strict=True))

    def argv(self, host: Host, *, identity: str | None=None) -> list[str]:
        """No remote command is sent; target sshd must force the JSON dispatcher."""
        args=["ssh","-T"]
        if self.ssh_config_file:
            args += ["-F",self.ssh_config_file]
        args += ["-o","BatchMode=yes","-o","StrictHostKeyChecking=yes",
                 "-o","NumberOfPasswordPrompts=0","-o","ConnectionAttempts=1",
                 "-o","ConnectTimeout=10","-o","ClearAllForwardings=yes",
                 "-o","ForwardAgent=no","-o","PermitLocalCommand=no",
                 "-p",str(host.ssh_port)]
        user=identity or host.ssh_user
        if not user or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}",user):
            raise ValueError("A valid owner-configured SSH identity is required")
        args += ["-l",user]
        return args+["--",host.ssh_host]

    async def run_operation(self, host: Host, operation: str, arguments: dict,
                            *, identity: str | None=None) -> Receipt:
        if not isinstance(operation,str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}",operation):
            raise ValueError("Invalid remote operation")
        if type(arguments) is not dict:
            raise ValueError("Operation arguments must be an object")
        request_id=secrets.token_hex(16)
        payload=json.dumps({"version":1,"request_id":request_id,"operation":operation,
                            "arguments":arguments},separators=(",",":"),ensure_ascii=True).encode("utf-8")
        if len(payload)>MAX_REQUEST:
            raise ValueError("Remote operation request exceeds 64 KiB")
        process=await asyncio.create_subprocess_exec(
            *self.argv(host,identity=identity),stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)

        async def send() -> None:
            process.stdin.write(payload)
            await process.stdin.drain()
            process.stdin.close()
            await process.stdin.wait_closed()

        read_out=asyncio.create_task(_consume(process.stdout,self.max_output))
        read_err=asyncio.create_task(_consume(process.stderr,self.max_output))
        send_task=asyncio.create_task(send())
        try:
            out,err,rc,_=await asyncio.wait_for(
                asyncio.gather(read_out,read_err,process.wait(),send_task),timeout=self.timeout)
        except (TimeoutError,asyncio.CancelledError) as exc:
            if process.returncode is None:
                process.kill()
            await process.wait()
            for task in (read_out,read_err,send_task):
                if not task.done():
                    task.cancel()
            await asyncio.gather(read_out,read_err,send_task,return_exceptions=True)
            if isinstance(exc,asyncio.CancelledError):
                raise
            return Receipt(None,"","",False,True)
        if out[1]:
            return Receipt(2,"","response_too_large",True,False)
        try:
            response=json.loads(out[0].decode("utf-8"))
        except (UnicodeDecodeError,json.JSONDecodeError):
            if rc != 0:
                # SSH diagnostics can include private paths; never relay them to MCP.
                return Receipt(rc,"","ssh_failed",out[1] or err[1],False)
            return Receipt(2,"","invalid_dispatcher_response",False,False)
        if (type(response) is not dict or response.get("version")!=1
                or response.get("request_id")!=request_id or type(response.get("ok")) is not bool):
            return Receipt(2,"","invalid_dispatcher_response",False,False)
        if not response["ok"]:
            error=response.get("error")
            if not isinstance(error,str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}",error):
                error="remote_operation_failed"
            return Receipt(2,"",error,False,False)
        if rc != 0:
            return Receipt(rc,"","dispatcher_exit_mismatch",False,False)
        result=response.get("result")
        text=result if isinstance(result,str) else json.dumps(result,separators=(",",":"),ensure_ascii=True)
        return Receipt(0,text,"",False,False)


def decode_file_result(receipt: Receipt) -> bytes:
    if receipt.timeout or receipt.returncode != 0 or receipt.truncated:
        raise OSError("Remote file read failed")
    try:
        return base64.b64decode(receipt.stdout.strip(),validate=True)
    except ValueError as error:
        raise OSError("Invalid remote file response") from error
