"""Behavior tests for CAS 3.0 SSO on the admin UI."""

import json
from types import SimpleNamespace
from typing import Final, cast
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi import HTTPException, Request
from fastapi.responses import PlainTextResponse, RedirectResponse
from starlette.types import Message, Receive, Scope, Send

from litellm.proxy.management_endpoints.sso.cas_sso import CASAuthHandler, CASNotFoundRedirectMiddleware

CAS_HOST: Final = "https://cas.example.edu.cn/cas"
PROXY_ORIGIN: Final = "https://proxy.example.com"
CALLBACK_SERVICE: Final = f"{PROXY_ORIGIN}/sso/cas/callback"


class _FakeValidation:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self.body = body
        self.urls: tuple[str, ...] = ()

    async def __call__(self, url: str) -> tuple[int, bytes]:
        self.urls = (*self.urls, url)
        return self.status, self.body


def _request(path: str = "/sso/key/generate") -> Request:
    return Request(
        {
            "type": "http",
            "scheme": "https",
            "server": ("proxy.example.com", 443),
            "path": path,
            "query_string": b"",
            "headers": [],
        }
    )


def _validation(status: int, payload: object) -> _FakeValidation:
    return _FakeValidation(status, json.dumps(payload).encode())


def _success_payload(user: object, attributes: object) -> dict[str, object]:
    return {"serviceResponse": {"authenticationSuccess": {"user": user, "attributes": attributes}}}


@pytest.fixture(autouse=True)
def _clean_cas_env(monkeypatch: pytest.MonkeyPatch) -> None:  # pyright: ignore[reportUnusedFunction]  # pytest discovers fixtures dynamically
    for name in (
        "CAS_SERVER_URL",
        "CAS_SERVICE_URL",
        "CAS_NAME_ATTRIBUTE",
        "CAS_EMAIL_ATTRIBUTE",
        "CAS_GROUP_ENABLED",
        "CAS_GROUP_ATTRIBUTE",
        "CAS_GROUP_ID_ATTRIBUTE",
        "PROXY_BASE_URL",
        "MICROSOFT_CLIENT_ID",
        "GOOGLE_CLIENT_ID",
        "GENERIC_CLIENT_ID",
        "DISABLE_ADMIN_UI",
    ):
        monkeypatch.delenv(name, raising=False)


def test_logout_uses_the_registered_login_service(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAS_SERVER_URL", CAS_HOST)
    logout: Final = CASAuthHandler.build_logout_url(_request())
    assert logout is not None
    parsed: Final = urlparse(logout)
    assert f"{parsed.scheme}://{parsed.netloc}{parsed.path}" == f"{CAS_HOST}/logout"
    assert parse_qs(parsed.query)["service"] == [CALLBACK_SERVICE]


def test_logout_uses_the_fixed_service_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAS_SERVER_URL", CAS_HOST)
    monkeypatch.setenv("CAS_SERVICE_URL", f"{PROXY_ORIGIN}/fixed/cas")
    logout: Final = CASAuthHandler.build_logout_url(_request())
    assert logout is not None
    assert parse_qs(urlparse(logout).query)["service"] == [f"{PROXY_ORIGIN}/fixed/cas"]


async def test_cas_callback_without_ticket_redirects_to_sign_in(monkeypatch: pytest.MonkeyPatch) -> None:
    from litellm.proxy import proxy_server
    from litellm.proxy.management_endpoints.ui_sso import cas_callback

    monkeypatch.setenv("CAS_SERVER_URL", CAS_HOST)
    monkeypatch.setattr(proxy_server, "prisma_client", SimpleNamespace())
    monkeypatch.setattr(proxy_server, "master_key", "sk-test-master")
    monkeypatch.setattr(proxy_server, "general_settings", {})

    response: Final = await cas_callback(_request("/sso/cas/callback"), ticket=None)
    assert isinstance(response, RedirectResponse)
    assert response.status_code == 303
    assert response.headers["location"] == f"{PROXY_ORIGIN}/sso/key/generate"


def test_unconfigured_server_disables_cas_login() -> None:
    assert CASAuthHandler.is_cas_configured() is False
    with pytest.raises(HTTPException) as exc:
        CASAuthHandler.build_login_redirect(_request())
    assert exc.value.status_code == 501


def test_non_http_server_url_is_treated_as_unconfigured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAS_SERVER_URL", "ftp://cas.example.edu.cn/cas")
    assert CASAuthHandler.is_cas_configured() is False


def test_login_redirect_sends_browser_to_cas_login_with_callback_service(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAS_SERVER_URL", f"{CAS_HOST}/")
    response: Final = CASAuthHandler.build_login_redirect(_request())
    assert response.status_code == 303
    assert (
        response.headers["location"]
        == f"{CAS_HOST}/login?service=https%3A%2F%2Fproxy.example.com%2Fsso%2Fcas%2Fcallback"
    )


async def test_ticket_validation_reuses_the_service_from_the_login_redirect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CAS_SERVER_URL", CAS_HOST)
    login: Final = CASAuthHandler.build_login_redirect(_request())
    service: Final = parse_qs(urlparse(login.headers["location"]).query)["service"][0]
    fetch: Final = _validation(200, _success_payload("20250001", {}))
    await CASAuthHandler.handle_callback(_request("/sso/cas/callback"), "ST-1", fetch=fetch)
    validated: Final = urlparse(fetch.urls[0])
    assert f"{validated.scheme}://{validated.netloc}{validated.path}" == f"{CAS_HOST}/p3/serviceValidate"
    assert parse_qs(validated.query) == {"ticket": ["ST-1"], "service": [service], "format": ["JSON"]}


async def test_fixed_service_override_is_used_for_login_and_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAS_SERVER_URL", CAS_HOST)
    monkeypatch.setenv("CAS_SERVICE_URL", f"{PROXY_ORIGIN}/fixed/cas")
    login: Final = CASAuthHandler.build_login_redirect(_request())
    assert parse_qs(urlparse(login.headers["location"]).query)["service"] == [f"{PROXY_ORIGIN}/fixed/cas"]
    fetch: Final = _validation(200, _success_payload("20250001", {}))
    await CASAuthHandler.handle_callback(_request("/sso/cas/callback"), "ST-1", fetch=fetch)
    assert parse_qs(urlparse(fetch.urls[0]).query)["service"] == [f"{PROXY_ORIGIN}/fixed/cas"]


async def test_success_maps_principal_and_attributes_with_department_as_team(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CAS_SERVER_URL", CAS_HOST)
    fetch: Final = _validation(
        200,
        _success_payload(
            "20250001",
            {"name": "张三", "email": ["zhangsan@example.edu.cn"], "deptName": "示例学院", "deptCode": "12700"},
        ),
    )
    user: Final = await CASAuthHandler.handle_callback(_request("/sso/cas/callback"), "ST-1", fetch=fetch)
    assert user.id == "20250001"
    assert user.display_name == "张三"
    assert user.email == "zhangsan@example.edu.cn"
    assert user.provider == "cas"
    assert user.team_ids == ["team-12700"]
    assert user.team_id_to_upsert == "team-12700"
    assert user.team_id_to_upsert_alias == "示例学院"


async def test_team_id_follows_the_department_code_across_renames(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CAS_SERVER_URL", CAS_HOST)
    old_name: Final = await CASAuthHandler.handle_callback(
        _request("/sso/cas/callback"),
        "ST-1",
        fetch=_validation(200, _success_payload("20250001", {"deptName": "旧名称", "deptCode": "12700"})),
    )
    new_name: Final = await CASAuthHandler.handle_callback(
        _request("/sso/cas/callback"),
        "ST-2",
        fetch=_validation(200, _success_payload("20250001", {"deptName": "新名称", "deptCode": "12700"})),
    )
    assert old_name.team_id_to_upsert == new_name.team_id_to_upsert == "team-12700"
    assert (old_name.team_id_to_upsert_alias, new_name.team_id_to_upsert_alias) == ("旧名称", "新名称")


async def test_configured_department_id_attribute_takes_precedence(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAS_SERVER_URL", CAS_HOST)
    monkeypatch.setenv("CAS_GROUP_ID_ATTRIBUTE", "organizationCode")
    fetch: Final = _validation(
        200,
        _success_payload("20250001", {"deptName": "信息中心", "deptCode": "wrong", "organizationCode": "42"}),
    )
    user: Final = await CASAuthHandler.handle_callback(_request("/sso/cas/callback"), "ST-1", fetch=fetch)
    assert user.team_id_to_upsert == "team-42"
    assert user.team_id_to_upsert_alias == "信息中心"


async def test_missing_department_id_falls_back_to_the_department_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CAS_SERVER_URL", CAS_HOST)
    fetch: Final = _validation(200, _success_payload("20250001", {"deptName": "示例学院"}))
    user: Final = await CASAuthHandler.handle_callback(_request("/sso/cas/callback"), "ST-1", fetch=fetch)
    assert user.team_ids == ["team-示例学院"]
    assert user.team_id_to_upsert == "team-示例学院"
    assert user.team_id_to_upsert_alias == "示例学院"


async def test_configured_attribute_names_take_precedence(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAS_SERVER_URL", CAS_HOST)
    monkeypatch.setenv("CAS_NAME_ATTRIBUTE", "displayName")
    monkeypatch.setenv("CAS_EMAIL_ATTRIBUTE", "mail")
    fetch: Final = _validation(
        200,
        _success_payload(
            "20250001",
            {
                "name": "wrong",
                "email": "wrong@example.edu.cn",
                "displayName": "Right Name",
                "mail": "right@example.edu.cn",
            },
        ),
    )
    user: Final = await CASAuthHandler.handle_callback(_request("/sso/cas/callback"), "ST-1", fetch=fetch)
    assert user.display_name == "Right Name"
    assert user.email == "right@example.edu.cn"


async def test_group_disabled_leaves_the_user_without_a_team(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAS_SERVER_URL", CAS_HOST)
    monkeypatch.setenv("CAS_GROUP_ENABLED", "false")
    fetch: Final = _validation(200, _success_payload("20250001", {"deptName": "示例学院"}))
    user: Final = await CASAuthHandler.handle_callback(_request("/sso/cas/callback"), "ST-1", fetch=fetch)
    assert user.team_ids == []
    assert user.team_id_to_upsert is None
    assert user.team_id_to_upsert_alias is None


async def test_configured_department_attribute_becomes_the_team(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAS_SERVER_URL", CAS_HOST)
    monkeypatch.setenv("CAS_GROUP_ATTRIBUTE", "department")
    fetch: Final = _validation(200, _success_payload("20250001", {"deptName": "wrong", "department": "信息中心"}))
    user: Final = await CASAuthHandler.handle_callback(_request("/sso/cas/callback"), "ST-1", fetch=fetch)
    assert user.team_ids == ["team-信息中心"]
    assert user.team_id_to_upsert == "team-信息中心"
    assert user.team_id_to_upsert_alias == "信息中心"


async def test_missing_department_attribute_leaves_the_user_without_a_team(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CAS_SERVER_URL", CAS_HOST)
    fetch: Final = _validation(200, _success_payload("20250001", {"name": "张三"}))
    user: Final = await CASAuthHandler.handle_callback(_request("/sso/cas/callback"), "ST-1", fetch=fetch)
    assert user.team_ids == []
    assert user.team_id_to_upsert is None


async def test_authentication_failure_response_rejects_the_login(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAS_SERVER_URL", CAS_HOST)
    fetch: Final = _validation(
        200,
        {
            "serviceResponse": {
                "authenticationFailure": {"code": "INVALID_TICKET", "description": "ticket ST-1 not recognized"}
            }
        },
    )
    with pytest.raises(HTTPException) as exc:
        await CASAuthHandler.handle_callback(_request("/sso/cas/callback"), "ST-1", fetch=fetch)
    assert exc.value.status_code == 401
    assert "ST-1" not in str(exc.value.detail)


async def test_missing_principal_rejects_the_login(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAS_SERVER_URL", CAS_HOST)
    fetch: Final = _validation(200, _success_payload("  ", {"email": "alice@example.edu.cn"}))
    with pytest.raises(HTTPException) as exc:
        await CASAuthHandler.handle_callback(_request("/sso/cas/callback"), "ST-1", fetch=fetch)
    assert exc.value.status_code == 401


async def test_validation_error_status_rejects_the_login(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAS_SERVER_URL", CAS_HOST)
    fetch: Final = _validation(500, _success_payload("20250001", {}))
    with pytest.raises(HTTPException) as exc:
        await CASAuthHandler.handle_callback(_request("/sso/cas/callback"), "ST-1", fetch=fetch)
    assert exc.value.status_code == 401


async def test_non_json_validation_body_rejects_the_login(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAS_SERVER_URL", CAS_HOST)
    fetch: Final = _FakeValidation(200, b"<cas:serviceResponse/>")
    with pytest.raises(HTTPException) as exc:
        await CASAuthHandler.handle_callback(_request("/sso/cas/callback"), "ST-1", fetch=fetch)
    assert exc.value.status_code == 401


async def test_oversized_validation_body_rejects_the_login(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAS_SERVER_URL", CAS_HOST)
    fetch: Final = _FakeValidation(200, b" " * ((1 << 20) + 1))
    with pytest.raises(HTTPException) as exc:
        await CASAuthHandler.handle_callback(_request("/sso/cas/callback"), "ST-1", fetch=fetch)
    assert exc.value.status_code == 401


async def test_ui_sign_in_redirects_to_cas_when_it_is_the_configured_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from litellm.proxy import proxy_server
    from litellm.proxy.management_endpoints.ui_sso import google_login

    monkeypatch.setenv("CAS_SERVER_URL", CAS_HOST)
    monkeypatch.setattr(proxy_server, "cli_sso_session_cache", None)
    monkeypatch.setattr(proxy_server, "saml_sso_cache", None)
    monkeypatch.setattr(proxy_server, "prisma_client", SimpleNamespace())
    monkeypatch.setattr(proxy_server, "master_key", "sk-test-master")
    monkeypatch.setattr(proxy_server, "general_settings", {})
    monkeypatch.setattr(proxy_server, "user_custom_ui_sso_sign_in_handler", None)

    response: Final = await google_login(_request(), return_to="/ui/usage")
    assert isinstance(response, RedirectResponse)
    location: Final = urlparse(response.headers["location"])
    assert f"{location.scheme}://{location.netloc}{location.path}" == f"{CAS_HOST}/login"
    assert parse_qs(location.query)["service"] == [CALLBACK_SERVICE]


class _MessageRecorder:
    def __init__(self) -> None:
        self.events: tuple[Message, ...] = ()

    async def recording(self, message: Message) -> None:
        self.events = (*self.events, message)


async def _not_found_app(scope: Scope, receive: Receive, send: Send) -> None:
    await PlainTextResponse("Not Found", status_code=404)(scope, receive, send)


async def _ok_app(scope: Scope, receive: Receive, send: Send) -> None:
    await PlainTextResponse("ok", status_code=200)(scope, receive, send)


def _browser_scope(path: str, accept: str = "text/html") -> Scope:
    return {
        "type": "http",
        "method": "GET",
        "path": path,
        "query_string": b"",
        "headers": [(b"accept", accept.encode())],
        "scheme": "https",
        "server": ("aigateway.cdut.edu.cn", 443),
        "root_path": "",
        "asgi": {"version": "3.0"},
    }


async def _empty_receive() -> Message:
    return {"type": "http.request", "body": b"", "more_body": False}


async def test_unknown_browser_path_redirects_to_cas_generate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CAS_SERVER_URL", CAS_HOST)
    events: Final = _MessageRecorder()
    await CASNotFoundRedirectMiddleware(_not_found_app)(
        _browser_scope("/typo", accept="text/html"), _empty_receive, events.recording
    )
    start: Final = next(r for r in events.events if r["type"] == "http.response.start")
    assert start["status"] == 303
    headers: Final = dict(cast(list[tuple[bytes, bytes]], start["headers"]))
    assert headers[b"location"] == b"/sso/key/generate"


async def test_api_client_path_only_404_is_not_redirected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CAS_SERVER_URL", CAS_HOST)
    events: Final = _MessageRecorder()
    await CASNotFoundRedirectMiddleware(_not_found_app)(
        _browser_scope("/typo", accept="application/json"), _empty_receive, events.recording
    )
    start: Final = next(r for r in events.events if r["type"] == "http.response.start")
    assert start["status"] == 404


async def test_unconfigured_cas_keeps_the_404(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CAS_SERVER_URL", raising=False)
    events: Final = _MessageRecorder()
    await CASNotFoundRedirectMiddleware(_not_found_app)(_browser_scope("/typo"), _empty_receive, events.recording)
    start: Final = next(r for r in events.events if r["type"] == "http.response.start")
    assert start["status"] == 404


async def test_known_browser_path_is_not_redirected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAS_SERVER_URL", CAS_HOST)
    events: Final = _MessageRecorder()
    await CASNotFoundRedirectMiddleware(_ok_app)(_browser_scope("/ui/login"), _empty_receive, events.recording)
    start: Final = next(r for r in events.events if r["type"] == "http.response.start")
    assert start["status"] == 200
