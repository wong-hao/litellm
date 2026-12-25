"""
CAS 3.0 SSO for the LiteLLM proxy admin UI.

The proxy sends the browser to the CAS server's ``/login`` page with the
proxy's callback URL as the ``service``, and validates the returned ticket
against ``/p3/serviceValidate``. The ``service`` is byte-identical between the
login redirect and the ticket validation request. A successful validation maps
the principal and attributes to a ``CustomOpenID`` for the shared post-login
path, with the department attribute becoming a team when grouping is enabled.
"""

import os
from collections.abc import Awaitable, Callable, Mapping, Sequence
from typing import Final, TypeAlias
from urllib.parse import urlencode, urlparse

from fastapi import HTTPException, Request, status
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, ConfigDict, JsonValue, TypeAdapter, ValidationError
from starlette.datastructures import Headers
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from litellm._logging import verbose_proxy_logger
from litellm.llms.custom_httpx.http_handler import get_async_httpx_client
from litellm.proxy.management_endpoints.types import CustomOpenID
from litellm.proxy.utils import get_custom_url
from litellm.types.llms.custom_http import httpxSpecialProvider

CAS_LOGIN_ROUTE: Final = "sso/cas/login"
CAS_CALLBACK_ROUTE: Final = "sso/cas/callback"

_CAS_VALIDATE_TIMEOUT_SECONDS: Final = 10.0
_CAS_MAX_RESPONSE_BYTES: Final = 1 << 20
_CAS_NAME_ATTRIBUTE_CANDIDATES: Final = ("name", "nick", "cn", "displayName")
_CAS_EMAIL_ATTRIBUTE_CANDIDATES: Final = ("email", "mail")
_CAS_DEFAULT_GROUP_ATTRIBUTE: Final = "deptName"
_CAS_DEFAULT_GROUP_ID_ATTRIBUTE: Final = "deptCode"
_CAS_TEAM_ID_PREFIX: Final = "team-"
_CAS_GROUP_DISABLED_VALUES: Final = ("false", "0", "no", "off")

CASValidationFetcher: TypeAlias = Callable[[str], Awaitable[tuple[int, bytes]]]


class _CASAuthenticationFailure(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")

    code: str | None = None
    description: str | None = None


class _CASAuthenticationSuccess(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")

    user: str | None = None
    attributes: dict[str, JsonValue] | None = None


class _CASServiceResponse(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")

    authenticationSuccess: _CASAuthenticationSuccess | None = None
    authenticationFailure: _CASAuthenticationFailure | None = None


class _CASValidationResponse(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")

    serviceResponse: _CASServiceResponse | None = None


_CAS_VALIDATION_RESPONSE: Final = TypeAdapter(_CASValidationResponse)
_SCOPE_STRING: Final = TypeAdapter(str)


def _env(name: str) -> str | None:
    return os.getenv(name, None)


def _cas_server_url() -> str:
    value: Final = (_env("CAS_SERVER_URL") or "").strip().rstrip("/")
    parsed: Final = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return ""
    return value


def _cas_service_url(request: Request) -> str:
    override: Final = (_env("CAS_SERVICE_URL") or "").strip()
    if override:
        parsed: Final = urlparse(override)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return ""
        return override
    return get_custom_url(request_base_url=str(request.base_url), route=CAS_CALLBACK_ROUTE)


def _cas_login_url(request: Request) -> str | None:
    server: Final = _cas_server_url()
    service: Final = _cas_service_url(request)
    if not server or not service:
        return None
    values: Final = urlencode({"service": service})
    return f"{server}/login?{values}"


def _configured_attribute_keys(env_name: str, candidates: Sequence[str]) -> tuple[str, ...]:
    configured: Final = (_env(env_name) or "").strip()
    if configured:
        return tuple(dict.fromkeys((configured, *candidates)))
    return tuple(dict.fromkeys(candidates))


def _group_enabled() -> bool:
    value: Final = (_env("CAS_GROUP_ENABLED") or "").strip().lower()
    return value not in _CAS_GROUP_DISABLED_VALUES


def _group_attribute_name() -> str:
    configured: Final = (_env("CAS_GROUP_ATTRIBUTE") or "").strip()
    return configured or _CAS_DEFAULT_GROUP_ATTRIBUTE


def _group_id_attribute_name() -> str:
    configured: Final = (_env("CAS_GROUP_ID_ATTRIBUTE") or "").strip()
    return configured or _CAS_DEFAULT_GROUP_ID_ATTRIBUTE


def _team_id_for_department(department: str, department_code: str) -> str:
    return f"{_CAS_TEAM_ID_PREFIX}{department_code or department}"


def _attribute_text(attributes: Mapping[str, JsonValue], key: str) -> str:
    value: Final = attributes.get(key)
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, list):
        for item in value:
            if isinstance(item, str) and item.strip():
                return item.strip()
    return ""


def _first_attribute_text(attributes: Mapping[str, JsonValue], keys: Sequence[str]) -> str:
    return next((text for key in keys if (text := _attribute_text(attributes, key))), "")


async def _fetch_cas_validation(url: str) -> tuple[int, bytes]:
    client: Final = get_async_httpx_client(llm_provider=httpxSpecialProvider.SSO_HANDLER)
    try:
        response: Final = await client.get(
            url,
            headers={"Accept": "application/json"},
            timeout=_CAS_VALIDATE_TIMEOUT_SECONDS,
        )
    except Exception as e:
        verbose_proxy_logger.error("CAS ticket validation request failed: %s", e)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="CAS ticket validation request failed.",
        ) from e
    return response.status_code, response.content


def _parse_validation_response(body: bytes) -> CustomOpenID:
    if len(body) > _CAS_MAX_RESPONSE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="CAS ticket validation response is too large.",
        )
    try:
        response: Final = _CAS_VALIDATION_RESPONSE.validate_json(body)
    except ValidationError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="CAS ticket validation returned invalid JSON.",
        ) from None
    service_response: Final = response.serviceResponse
    if service_response is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="CAS ticket validation returned invalid JSON.",
        )
    failure: Final = service_response.authenticationFailure
    if failure is not None:
        verbose_proxy_logger.error("CAS ticket validation rejected the ticket: code=%s", failure.code)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="CAS ticket validation failed.",
        )
    success: Final = service_response.authenticationSuccess
    if success is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="CAS ticket validation failed.",
        )
    principal: Final = (success.user or "").strip()
    if not principal:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="CAS assertion did not contain a usable subject.",
        )
    attributes: Final[Mapping[str, JsonValue]] = success.attributes or {}
    email_keys: Final = _configured_attribute_keys("CAS_EMAIL_ATTRIBUTE", _CAS_EMAIL_ATTRIBUTE_CANDIDATES)
    name_keys: Final = _configured_attribute_keys("CAS_NAME_ATTRIBUTE", _CAS_NAME_ATTRIBUTE_CANDIDATES)
    email: Final = _first_attribute_text(attributes, email_keys) or None
    display_name: Final = _first_attribute_text(attributes, name_keys) or principal
    group_enabled: Final = _group_enabled()
    group_attribute: Final = _group_attribute_name()
    group_id_attribute: Final = _group_id_attribute_name()
    department: Final = _attribute_text(attributes, group_attribute) if group_enabled else ""
    if group_enabled and not department:
        verbose_proxy_logger.warning(
            "CAS login: department attribute %s was not present in the CAS attributes", group_attribute
        )
    department_code: Final = _attribute_text(attributes, group_id_attribute) if department else ""
    if department and not department_code:
        verbose_proxy_logger.warning(
            "CAS login: department id attribute %s was not present; deriving the team id from the department name",
            group_id_attribute,
        )
    team_id: Final = _team_id_for_department(department, department_code) if department else ""
    try:
        return CustomOpenID(
            id=principal,
            email=email,
            first_name=None,
            last_name=None,
            display_name=display_name,
            picture=None,
            provider="cas",
            team_ids=[team_id] if team_id else [],
            team_id_to_upsert=team_id or None,
            team_id_to_upsert_alias=department or None,
        )
    except ValidationError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"CAS assertion contained an invalid subject or email: {e}",
        ) from e


def _is_browser_not_found_candidate(scope: Scope) -> bool:
    if scope["type"] != "http" or scope.get("method") not in ("GET", "HEAD"):
        return False
    if not CASAuthHandler.is_cas_configured():
        return False
    accept: Final = Headers(scope=scope).get("accept", "").lower()
    return "text/html" in accept


class CASNotFoundRedirectMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if not _is_browser_not_found_candidate(scope):
            await self.app(scope, receive, send)
            return
        root_path: Final = _SCOPE_STRING.validate_python(scope.get("root_path", ""))
        redirecting = False

        async def send_wrapper(message: Message) -> None:
            nonlocal redirecting
            if message["type"] == "http.response.start" and message["status"] == 404:
                redirecting = True
                response: Final = RedirectResponse(url=f"{root_path}/sso/key/generate", status_code=303)
                await response(scope, receive, send)
                return
            if not redirecting:
                await send(message)

        await self.app(scope, receive, send_wrapper)


class CASAuthHandler:
    @staticmethod
    def is_cas_configured() -> bool:
        return bool(_cas_server_url())

    @staticmethod
    def build_logout_url(request: Request) -> str | None:
        server: Final = _cas_server_url()
        service: Final = _cas_service_url(request)
        if not server or not service:
            return None
        values: Final = urlencode({"service": service})
        return f"{server}/logout?{values}"

    @staticmethod
    def build_login_redirect(request: Request) -> RedirectResponse:
        login_url: Final = _cas_login_url(request)
        if login_url is None:
            raise HTTPException(
                status_code=status.HTTP_501_NOT_IMPLEMENTED,
                detail="CAS SSO is not configured. Set CAS_SERVER_URL.",
            )
        return RedirectResponse(url=login_url, status_code=303)

    @staticmethod
    async def handle_callback(
        request: Request,
        ticket: str,
        *,
        fetch: CASValidationFetcher = _fetch_cas_validation,
    ) -> CustomOpenID:
        cleaned_ticket: Final = ticket.strip()
        if not cleaned_ticket:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="CAS callback is missing the service ticket.",
            )
        server: Final = _cas_server_url()
        service: Final = _cas_service_url(request)
        if not server or not service:
            raise HTTPException(
                status_code=status.HTTP_501_NOT_IMPLEMENTED,
                detail="CAS SSO is not configured. Set CAS_SERVER_URL.",
            )
        query: Final = urlencode({"ticket": cleaned_ticket, "service": service, "format": "JSON"})
        validate_url: Final = f"{server}/p3/serviceValidate?{query}"
        status_code, body = await fetch(validate_url)
        if status_code != 200:
            verbose_proxy_logger.error("CAS ticket validation failed: status=%s", status_code)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="CAS ticket validation failed.",
            )
        return _parse_validation_response(body)
