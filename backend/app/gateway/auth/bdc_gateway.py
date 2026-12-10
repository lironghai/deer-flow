"""Exchange a trusted BDC gateway assertion for a DeerFlow browser session."""

from __future__ import annotations

import argparse
import asyncio
import base64
import hmac
import logging
import os
import re
from collections.abc import Awaitable, Callable
from time import time
from uuid import UUID

from email_validator import EmailNotValidError, validate_email
from fastapi import APIRouter, FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.middleware.base import BaseHTTPMiddleware

from app.gateway.auth import create_access_token
from app.gateway.auth.models import User
from app.gateway.auth.oidc import OIDCIdentity
from app.gateway.auth.user_provisioning import get_or_provision_oidc_user
from app.gateway.auth_disabled import is_auth_disabled
from app.gateway.deps import get_local_provider
from app.gateway.request_path import get_request_route_path
from app.gateway.routers.auth import _set_csrf_cookie, _set_session_cookie
from deerflow.config.auth_config import OIDCProviderConfig
from deerflow.persistence.user.model import UserRow

logger = logging.getLogger(__name__)

PROVIDER_ID = "bdc-gateway"
LOGIN_PATH = "/api/v1/auth/callback/bdc-gateway/login"
_SIGNATURE_CONTEXT = ("DEERFLOW-BDC-HMAC-SHA256-V1", "deerflow")
_USER_ID = re.compile(r"[1-9][0-9]{0,18}")
_MAX_USER_ID = (1 << 63) - 1
router = APIRouter()


def register_bdc_gateway_auth(app: FastAPI) -> None:
    """Mount the BDC callback on the host Gateway."""
    app.include_router(router)


def _valid_bdc_id(value: str) -> bool:
    return _USER_ID.fullmatch(value) is not None and int(value) <= _MAX_USER_ID


def _invalid_signature() -> HTTPException:
    return HTTPException(401, "Invalid BDC gateway assertion")


def _single_header(request: Request, key: str, pattern: str) -> str:
    values = request.headers.getlist(key)
    if len(values) != 1 or not re.fullmatch(pattern, values[0]):
        raise _invalid_signature()
    return values[0]


def _identity(user_id: str, email: str) -> OIDCIdentity:
    if not _valid_bdc_id(user_id):
        raise _invalid_signature()
    try:
        email = validate_email(email, check_deliverability=False, allow_smtputf8=False).normalized
    except EmailNotValidError:
        raise _invalid_signature() from None
    return OIDCIdentity(provider=PROVIDER_ID, subject=user_id, email=email, email_verified=True, name=None, claims={})


def _request_target(request: Request) -> str:
    raw_path = request.scope.get("raw_path")
    query = request.scope["query_string"]
    if not raw_path or not raw_path.startswith(b"/"):
        raise _invalid_signature()
    target = raw_path + (b"?" + query if query else b"")
    if re.fullmatch(rb"[!-~]+", target) is None:
        raise _invalid_signature()
    return target.decode("ascii")


def _verify_assertion(request: Request, key_id: str, secret: bytes, user_id: str, email: str) -> str:
    _single_header(request, "X-Proxy-Signature-Version", "1")
    asserted_key = _single_header(request, "X-Proxy-Key-Id", r"[A-Za-z0-9_.-]{1,64}")
    timestamp = _single_header(request, "X-Proxy-Timestamp", r"[1-9][0-9]{0,11}")
    nonce = _single_header(request, "X-Proxy-Nonce", r"[0-9a-f]{32}")
    signature = _single_header(request, "X-Proxy-Signature", r"[0-9a-f]{64}")
    if asserted_key != key_id or abs(int(time()) - int(timestamp)) > 60:
        raise _invalid_signature()
    message = "\n".join((*_SIGNATURE_CONTEXT, key_id, timestamp, nonce, request.method, _request_target(request), user_id, email)).encode("ascii")
    if not hmac.compare_digest(hmac.digest(secret, message, "sha256").hex(), signature):
        raise _invalid_signature()
    return nonce


async def _claim_nonce(redis_url: str, key_id: str, nonce: str) -> bool:
    from redis.asyncio import Redis
    from redis.exceptions import RedisError

    try:
        async with Redis.from_url(redis_url, socket_connect_timeout=2, socket_timeout=2) as client:
            return bool(await client.set(f"deerflow:bdc:login:nonce:{key_id}:{nonce}", "1", ex=180, nx=True))
    except RedisError as exc:
        raise OSError(type(exc).__name__) from None


async def _resolve_bdc_user(identity: OIDCIdentity) -> User:
    account_policy = OIDCProviderConfig(
        display_name="BDC",
        issuer="",
        client_id="",
        auto_create_users=os.getenv("DEER_FLOW_BDC_GATEWAY_AUTO_CREATE") == "1",
    )
    result = await get_or_provision_oidc_user(PROVIDER_ID, account_policy, identity, get_local_provider())
    return result["user"]


async def _resolve_signed_user(request: Request, configured_secret: str, user_id: str, email: str) -> User:
    key_id = os.getenv("DEER_FLOW_BDC_GATEWAY_KEY_ID", "")
    redis_url = os.getenv("DEER_FLOW_BDC_GATEWAY_REDIS_URL", "")
    try:
        secret = base64.b64decode(configured_secret, validate=True)
    except ValueError:
        raise HTTPException(503, "BDC gateway login is not configured") from None
    if len(secret) != 32 or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", key_id) or not redis_url.startswith(("redis://", "rediss://")):
        raise HTTPException(503, "BDC gateway login is not configured")

    nonce = _verify_assertion(request, key_id, secret, user_id, email)
    identity = _identity(user_id, email)
    try:
        claimed = await _claim_nonce(redis_url, key_id, nonce)
    except (ImportError, OSError, ValueError) as exc:
        logger.warning("BDC gateway nonce store unavailable (%s)", type(exc).__name__)
        raise HTTPException(503, "BDC gateway login is temporarily unavailable") from None
    if not claimed:
        raise _invalid_signature()
    return await _resolve_bdc_user(identity)


def _identity_headers(request: Request) -> tuple[str, str]:
    return (
        _single_header(request, "X-User-Id", _USER_ID.pattern),
        _single_header(request, "X-User-Email", r"[!-~]{3,254}"),
    )


def _require_active_user(user: User) -> None:
    if user.disabled or user.needs_setup:
        raise HTTPException(403, "Complete DeerFlow account setup before using BDC login")


class BdcGatewayAuthMiddleware(BaseHTTPMiddleware):
    """Authenticate BDC gateway API traffic before the browser CSRF gate."""

    async def dispatch(self, request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        path = get_request_route_path(request).rstrip("/")
        eligible = path == "/api/v1/auth/me" or (path.startswith("/api/") and not path.startswith(("/api/v1/auth/", "/api/webhooks/")))
        secret = os.getenv("DEER_FLOW_BDC_GATEWAY_HMAC_SECRET", "")
        has_identity_headers = "X-User-Id" in request.headers and "X-User-Email" in request.headers
        has_signature_header = "X-Proxy-Signature" in request.headers
        gateway_request = has_identity_headers or (bool(secret.strip()) and has_signature_header)
        if not eligible or request.method == "OPTIONS" or not gateway_request or os.getenv("DEER_FLOW_BDC_GATEWAY_AUTH_ENABLED") != "1" or is_auth_disabled():
            return await call_next(request)

        try:
            user_id, email = _identity_headers(request)
            identity = _identity(user_id, email)
            if secret.strip():
                user = await _resolve_signed_user(request, secret, user_id, email)
            else:
                user = await _resolve_bdc_user(identity)
            _require_active_user(user)
        except HTTPException as exc:
            return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})

        request.state.bdc_gateway_user = user
        return await call_next(request)


@router.get(LOGIN_PATH, include_in_schema=False)
async def bdc_gateway_login(request: Request) -> RedirectResponse:
    if os.getenv("DEER_FLOW_BDC_GATEWAY_AUTH_ENABLED") != "1" or is_auth_disabled():
        raise HTTPException(404, "BDC gateway login is disabled")

    if request.scope.get("raw_path") != LOGIN_PATH.encode("ascii") or request.scope["query_string"]:
        raise _invalid_signature()
    user_id, email = _identity_headers(request)
    secret = os.getenv("DEER_FLOW_BDC_GATEWAY_HMAC_SECRET", "")
    if secret.strip():
        user = await _resolve_signed_user(request, secret, user_id, email)
    else:
        user = await _resolve_bdc_user(_identity(user_id, email))
    _require_active_user(user)

    response = RedirectResponse("/workspace", status_code=302, headers={"Cache-Control": "no-store"})
    token = create_access_token(str(user.id), token_version=user.token_version)
    _set_session_cookie(response, token, request, remember_me=False)
    _set_csrf_cookie(response, request)
    return response


async def bind_bdc_account(session_factory: async_sessionmaker[AsyncSession], user_id: UUID, bdc_id: str) -> None:
    """Bind an operator-verified BDC ID to one existing DeerFlow account."""
    if not _valid_bdc_id(bdc_id):
        raise ValueError("Invalid BDC ID")
    try:
        async with session_factory.begin() as session:
            stmt = update(UserRow).where(UserRow.id == str(user_id), UserRow.oauth_provider.is_(None), UserRow.oauth_id.is_(None)).values(oauth_provider=PROVIDER_ID, oauth_id=bdc_id).returning(UserRow.id)
            if await session.scalar(stmt) is not None:
                return
            identity = (await session.execute(select(UserRow.oauth_provider, UserRow.oauth_id).where(UserRow.id == str(user_id)))).one_or_none()
            if identity is None:
                raise ValueError("DeerFlow account does not exist")
            if tuple(identity) != (PROVIDER_ID, bdc_id):
                raise ValueError("DeerFlow account already has another external identity")
    except IntegrityError:
        raise ValueError("BDC ID is already bound to another account") from None


async def _run_bind(user_id: UUID, bdc_id: str) -> None:
    from deerflow.config import get_app_config
    from deerflow.persistence.engine import close_engine, get_session_factory, init_engine_from_config

    await init_engine_from_config(get_app_config().database)
    try:
        session_factory = get_session_factory()
        if session_factory is None:
            raise ValueError("DeerFlow database is not available")
        await bind_bdc_account(session_factory, user_id, bdc_id)
    finally:
        await close_engine()


def main() -> None:
    parser = argparse.ArgumentParser(description="Bind an operator-verified BDC ID to an existing DeerFlow account")
    parser.add_argument("--user-id", required=True, type=UUID, help="Existing DeerFlow user UUID")
    parser.add_argument("--bdc-id", required=True, help="Verified BDC user ID")
    args = parser.parse_args()
    try:
        asyncio.run(_run_bind(args.user_id, args.bdc_id))
    except ValueError as exc:
        parser.exit(1, f"{exc}\n")
    print("BDC account binding saved.")


if __name__ == "__main__":
    main()
