"""OAuth 2.1 resource-server token verification via HTTPS RFC7662 introspection.

An external authorization server issues tokens. Infra MCP does not invent a
login or trust arbitrary client-supplied identity or reverse-proxy headers.
"""
from __future__ import annotations

import asyncio
import base64
import json
from urllib.parse import urlencode, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from mcp.server.auth.provider import AccessToken, TokenVerifier


class _RejectIntrospectionRedirect(HTTPRedirectHandler):
    """Never forward confidential OAuth client credentials on an HTTP redirect."""

    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


class IntrospectionVerifier(TokenVerifier):
    def __init__(self, *, endpoint: str, client_id: str, client_secret: str,
                 issuer: str, resource: str, required_scope: str = "infra:mcp"):
        if urlparse(endpoint).scheme != "https" or not urlparse(endpoint).hostname:
            raise ValueError("Token introspection requires an HTTPS URL")
        if not client_id or not client_secret or not issuer.startswith("https://"):
            raise ValueError("OAuth introspection credentials and issuer required")
        if not resource.startswith("https://"):
            raise ValueError("Public MCP resource must be HTTPS")
        self.endpoint=endpoint
        self.client_id=client_id
        self.client_secret=client_secret
        self.issuer=issuer.rstrip("/")
        self.resource=resource.rstrip("/")
        self.scope=required_scope

    def _introspect(self,token: str)->dict | None:
        if len(token)<8 or len(token)>8192:
            return None
        basic=base64.b64encode(
            (self.client_id+":"+self.client_secret).encode("utf-8")).decode("ascii")
        request=Request(
            self.endpoint,
            data=urlencode({"token":token,"token_type_hint":"access_token"}).encode(),
            headers={"Authorization":"Basic "+basic,
                     "Content-Type":"application/x-www-form-urlencoded",
                     "Accept":"application/json",
                     "User-Agent":"InfraMCP/0.9 (OAuth resource server)"},
            method="POST",
        )
        try:
            with build_opener(_RejectIntrospectionRedirect()).open(request,timeout=5) as result:
                if result.status!=200:
                    return None
                raw=result.read(16385)
        except (OSError,ValueError,TimeoutError):
            return None
        if len(raw)>16384:
            return None
        try:
            parsed=json.loads(raw)
        except (ValueError,UnicodeDecodeError):
            return None
        return parsed if isinstance(parsed,dict) else None

    async def verify_token(self,token: str)->AccessToken | None:
        raw=await asyncio.to_thread(self._introspect,token)
        if not raw or raw.get("active") is not True:
            return None
        sub=raw.get("sub")
        client=raw.get("client_id")
        issuer=raw.get("iss")
        aud=raw.get("aud")
        scopes=raw.get("scope","")
        exp=raw.get("exp")
        if not isinstance(sub,str) or not sub or not isinstance(client,str) or not client:
            return None
        if issuer is not None and (
            not isinstance(issuer,str) or issuer.rstrip("/")!=self.issuer
        ):
            return None
        audiences=[aud] if isinstance(aud,str) else aud if isinstance(aud,list) else []
        if self.resource not in audiences:
            return None
        if not isinstance(scopes,str) or self.scope not in scopes.split():
            return None
        if type(exp) is not int or exp<=int(__import__("time").time()):
            return None
        return AccessToken(token=token,client_id=client,subject=sub,
                           scopes=scopes.split(),expires_at=exp,
                           resource=self.resource)
