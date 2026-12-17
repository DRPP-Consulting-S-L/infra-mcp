"""Independent owner approval portal with external OIDC login.

Local-loopback HTTP only, published through a separately authenticated HTTPS
reverse proxy/tunnel. No GitHub Issues and no privilege auto-approvals.
"""
from __future__ import annotations

from html import escape
import os
import secrets
import time
from urllib.parse import parse_qs, urlparse

from authlib.integrations.starlette_client import OAuth
from starlette.applications import Starlette
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from starlette.routing import Route

from .store import StateStore


def create_owner_app(*, store: StateStore, oidc_issuer: str,
                     client_id: str, client_secret: str, base_url: str,
                     owner_subject: str, cookie_secret: str) -> Starlette:
    base=base_url.rstrip("/")
    parsed=urlparse(base)
    if parsed.scheme!="https" or not parsed.hostname or parsed.path not in ("","/"):
        raise ValueError("Owner portal requires a separate HTTPS origin")
    if not oidc_issuer.startswith("https://") or not owner_subject:
        raise ValueError("Owner OIDC issuer and verified subject required")
    if not client_id or not client_secret or len(cookie_secret)<48:
        raise ValueError("OIDC credentials and 48-character random cookie secret required")
    oauth=OAuth()
    oauth.register(
        name="owner_oidc",
        client_id=client_id,client_secret=client_secret,
        server_metadata_url=oidc_issuer.rstrip("/")+"/.well-known/openid-configuration",
        # Authorization depends only on the verified subject. Requiring the
        # optional profile scope prevents login with minimal OIDC providers.
        client_kwargs={"scope":"openid","code_challenge_method":"S256"},
    )

    def authenticated(request)->bool:
        session=request.session
        sub=session.get("subject")
        expiry=session.get("expiry",0)
        return isinstance(sub,str) and secrets.compare_digest(sub,owner_subject) and (
            isinstance(expiry,(float,int)) and time.time()<expiry)

    async def root(request):
        if not authenticated(request):
            return RedirectResponse("/login",status_code=303)
        return RedirectResponse("/requests",status_code=303)

    async def login(request):
        return await oauth.owner_oidc.authorize_redirect(request,base+"/callback")

    async def callback(request):
        # Authlib verifies state/nonce and OIDC ID-token signature against JWKS.
        token=await oauth.owner_oidc.authorize_access_token(request)
        claims=token.get("userinfo")
        sub=claims.get("sub") if isinstance(claims,dict) else None
        request.session.clear()  # do not persist access/refresh tokens in signed cookie
        if not isinstance(sub,str) or not secrets.compare_digest(sub,owner_subject):
            return PlainTextResponse("Owner identity denied",status_code=403)
        request.session["subject"]=sub
        request.session["expiry"]=int(time.time())+600
        request.session["csrf"]=secrets.token_urlsafe(32)
        return RedirectResponse("/requests",status_code=303)

    async def pending(request):
        if not authenticated(request):
            return RedirectResponse("/login",status_code=303)
        rows=store.pending_privileges()
        grants=store.active_grants()
        csrf=escape(request.session["csrf"],quote=True)
        html=["<!doctype html><html><head><meta charset='utf-8'>",
              "<meta name='viewport' content='width=device-width, initial-scale=1'>",
              "<title>Infra MCP Owner</title></head><body>",
              "<h1>Infra MCP — Owner approval</h1>",
              "<p>Only explicitly approved grants affect execution.</p>",
              "<h2>Pending requests</h2>"]
        if not rows:
            html.append("<p>No pending requests.</p>")
        for row in rows:
            rid=escape(row["id"],quote=True)
            html.append("<section><p><strong>"+escape(row["principal"])+
                "</strong> requests <strong>"+escape(row["mode"])+
                "</strong> for "+escape(row["host_id"])+".</p>"+
                "<p>Reason: "+escape(row["reason"])+
                "; duration: "+str(row["lifetime"])+" seconds.</p>")
            for decision in ("approve","deny"):
                html.append("<form action='/decision' method='post'>"+
                    "<input type='hidden' name='csrf' value='"+csrf+"'>"+
                    "<input type='hidden' name='request_id' value='"+rid+"'>"+
                    "<input type='hidden' name='decision' value='"+decision+"'>"+
                    "<button type='submit'>"+decision+"</button></form>")
            html.append("</section>")
        html.append("<h2>Active grants</h2>")
        for row in grants:
            html.append("<section>"+escape(row["principal"])+
                " — "+escape(row["host_id"])+
                " — "+escape(row["mode"])+
                " (until "+str(int(row["expires"]))+")"+
                "<form action='/revoke' method='post'>"+
                "<input type='hidden' name='csrf' value='"+csrf+"'>"+
                "<input type='hidden' name='grant_id' value='"+
                escape(row["id"],quote=True)+"'>"+
                "<button type='submit'>Revoke</button></form></section>")
        html.append("</body></html>")
        result=HTMLResponse("".join(html),headers={
            "Cache-Control":"no-store",
            "Content-Security-Policy":"default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
            "X-Content-Type-Options":"nosniff",
        })
        return result

    async def _fields(request)->dict:
        if request.headers.get("origin")!=base:
            raise PermissionError("Origin mismatch")
        if int(request.headers.get("content-length","0"))>4096:
            raise ValueError("Request too large")
        raw=await request.body()
        if len(raw)>4096:
            raise ValueError("Request too large")
        form=parse_qs(raw.decode("utf-8"),keep_blank_values=True,strict_parsing=True)
        if any(len(v)!=1 for v in form.values()):
            raise ValueError("Duplicate form field")
        return {key:items[0] for key,items in form.items()}

    async def _decision(request,action: str):
        if not authenticated(request):
            return PlainTextResponse("Not authenticated",status_code=403)
        try:
            form=await _fields(request)
        except (ValueError,UnicodeDecodeError,PermissionError):
            return PlainTextResponse("Invalid form",status_code=400)
        csrf=form.get("csrf","")
        expected=request.session.get("csrf","")
        if not csrf or not expected or not secrets.compare_digest(csrf,expected):
            return PlainTextResponse("CSRF denied",status_code=403)
        request.session["csrf"]=secrets.token_urlsafe(32)
        try:
            if action=="decide":
                if form.get("decision") not in {"approve","deny"}:
                    raise ValueError("Invalid decision")
                store.decide_privilege(form["request_id"],owner=owner_subject,
                                       approve=form["decision"]=="approve")
            elif action=="revoke":
                store.revoke_grant(form["grant_id"],actor=owner_subject)
            else:
                raise ValueError("Unknown owner action")
        except (ValueError,KeyError):
            return PlainTextResponse("Request expired or invalid",status_code=400)
        return RedirectResponse("/requests",status_code=303)

    async def decide(request):
        return await _decision(request,"decide")

    async def revoke(request):
        return await _decision(request,"revoke")

    app=Starlette(routes=[
        Route("/",root,methods=["GET"]),
        Route("/login",login,methods=["GET"]),
        Route("/callback",callback,methods=["GET"]),
        Route("/requests",pending,methods=["GET"]),
        Route("/decision",decide,methods=["POST"]),
        Route("/revoke",revoke,methods=["POST"]),
    ])
    app.add_middleware(
        SessionMiddleware,secret_key=cookie_secret,session_cookie="infra_mcp_owner",
        same_site="lax",https_only=True,max_age=900,
    )
    app.add_middleware(TrustedHostMiddleware,allowed_hosts=[parsed.hostname])
    return app
