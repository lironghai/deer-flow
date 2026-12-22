"""Authorization and per-user state regression tests for the skills router."""

from __future__ import annotations

import json
from types import SimpleNamespace
from uuid import uuid4

from _router_auth_helpers import make_authed_test_app
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.gateway.auth.models import User
from app.gateway.auth_disabled import AUTH_SOURCE_SESSION
from app.gateway.deps import get_config
from app.gateway.routers import skills as skills_router
from deerflow.config.authorization_config import AuthorizationConfig
from deerflow.config.paths import Paths
from deerflow.runtime.user_context import bind_authenticated_user
from deerflow.skills.storage import get_or_new_user_skill_storage


def _make_user(system_role: str) -> User:
    return User(email=f"{system_role}-test@example.com", password_hash="x", system_role=system_role, id=uuid4())


def _make_app(*, system_role: str, user: User | None = None) -> FastAPI:
    config = SimpleNamespace(
        skills=SimpleNamespace(get_skills_path=lambda: "/tmp/skills", container_path="/mnt/skills", use="deerflow.skills.storage.local_skill_storage:LocalSkillStorage"),
        skill_evolution=SimpleNamespace(enabled=True, moderation_model_name=None),
        authorization=AuthorizationConfig(enabled=False),
    )
    app = make_authed_test_app(user_factory=lambda: user or _make_user(system_role), bind_current_user=user is not None)
    if user is not None:

        @app.middleware("http")
        async def bind_verified_user(request, call_next):
            request.state.auth_source = AUTH_SOURCE_SESSION
            with bind_authenticated_user(str(user.id)):
                return await call_next(request)

    app.state.config = config
    app.dependency_overrides[get_config] = lambda: config
    app.include_router(skills_router.router)
    return app


# Skill management requests that must reject an unverified caller. The
# general toggle also rejects authenticated members for non-owned skills.
_GUARDED_ENDPOINTS = [
    ("post", "/api/skills/install", {"thread_id": "t1", "path": "mnt/user-data/outputs/x.skill"}),
    ("post", "/api/skills/reload", None),
    ("get", "/api/skills/custom/demo", None),
    ("put", "/api/skills/custom/demo", {"content": "---\nname: demo\ndescription: hijacked\n---\n"}),
    ("delete", "/api/skills/custom/demo", None),
    ("get", "/api/skills/custom/demo/history", None),
    ("post", "/api/skills/custom/demo/rollback", {"history_index": -1}),
    ("put", "/api/skills/demo", {"enabled": False}),
]


def test_non_admin_without_verified_owner_context_cannot_manage_skills():
    """A normal (non-admin) authenticated user must get 403, never 200/500.

    403 proves the admin guard fired before any business logic ran. If the
    guard were missing the request would instead reach the handler and return
    200 or a 4xx/5xx from the storage layer.
    """
    app = _make_app(system_role="user")
    with TestClient(app) as client:
        for method, path, body in _GUARDED_ENDPOINTS:
            resp = getattr(client, method)(path, json=body) if body is not None else getattr(client, method)(path)
            assert resp.status_code == 403, f"{method.upper()} {path} expected 403 for non-admin, got {resp.status_code}"


def test_non_admin_upload_is_rejected_before_multipart_parsing(monkeypatch):
    parse_called = False

    async def _unexpected_parse(request):
        nonlocal parse_called
        parse_called = True
        raise AssertionError("multipart parsing ran before the admin guard")

    monkeypatch.setattr(skills_router, "_parse_skill_archive_form", _unexpected_parse)
    app = _make_app(system_role="user")

    with TestClient(app) as client:
        response = client.post(
            "/api/skills/install/upload",
            files={"archive": ("demo.skill", b"archive bytes", "application/octet-stream")},
        )

    assert response.status_code == 403
    assert parse_called is False


def test_basic_skill_listing_stays_open_to_normal_users(monkeypatch):
    """The basic list/detail endpoints expose only name/description and are
    needed by the normal-user UI, so they must NOT be admin-gated.

    Under per-user skill isolation, ``list_custom_skills`` (GET /api/skills/custom)
    is also open to normal users — they see only their own custom skills.
    """

    def _load_skills(*, enabled_only: bool):
        from pathlib import Path

        from deerflow.skills.types import Skill

        return [
            Skill(
                name="demo",
                description="d",
                license="MIT",
                skill_dir=Path("/tmp/demo"),
                skill_file=Path("/tmp/demo/SKILL.md"),
                relative_path=Path("demo"),
                category="public",
                enabled=True,
            )
        ]

    app = _make_app(system_role="user")
    # list_skills reads config.authorization.fail_closed even when
    # authorization is disabled (mirroring list_models); give the fake the
    # real disabled shape so the open-to-normal-users path stays exercised.
    app.dependency_overrides[get_config] = lambda: SimpleNamespace(authorization=AuthorizationConfig(enabled=False))
    monkeypatch.setattr(skills_router, "_get_user_skill_storage", lambda cfg: SimpleNamespace(load_skills=_load_skills))
    with TestClient(app) as client:
        assert client.get("/api/skills").status_code == 200
        assert client.get("/api/skills/custom").status_code == 200
        assert client.get("/api/skills/demo").status_code == 200


def test_member_can_toggle_only_own_visible_custom_skills(monkeypatch, tmp_path):
    owner, other = _make_user("user"), _make_user("user")
    owner_app = _make_app(system_role="user", user=owner)
    other_app = _make_app(system_role="user", user=other)
    paths = Paths(base_dir=tmp_path / "home")
    shared_root = tmp_path / "shared"
    config_file = tmp_path / "extensions_config.json"
    config_file.write_text('{"skills": {}}', encoding="utf-8")
    monkeypatch.setattr("deerflow.config.paths.get_paths", lambda: paths)
    monkeypatch.setattr(skills_router.ExtensionsConfig, "resolve_config_path", staticmethod(lambda _config_path=None: config_file))
    for app in (owner_app, other_app):
        app.state.config.skills.get_skills_path = lambda: shared_root

    owner_storage, other_storage = (get_or_new_user_skill_storage(str(user.id), app_config=app.state.config) for user, app in ((owner, owner_app), (other, other_app)))

    def add_skill(root, name):
        path = root / name / "SKILL.md"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"---\nname: {name}\ndescription: Test skill\n---\n", encoding="utf-8", newline="\n")

    add_skill(owner_storage.get_user_custom_root(), "personal")
    add_skill(owner_storage.get_user_custom_root(), "hidden")
    add_skill(other_storage.get_user_custom_root(), "personal")
    add_skill(other_storage.get_user_custom_root(), "other-only")
    add_skill(shared_root / "public", "shared")
    add_skill(paths.integration_skills_dir(), "integration")

    class SkillPolicy:
        def filter_resources(self, principal, resource, names):
            return [name for name in names if name != "hidden"]

    monkeypatch.setattr(skills_router, "resolve_skill_authorization", lambda *_args, **_kwargs: (SkillPolicy(), object()))
    refreshed, published = [], []

    async def refresh(user_id):
        refreshed.append(user_id)

    async def publish(user_id):
        published.append(user_id)

    monkeypatch.setattr(skills_router, "refresh_user_skills_system_prompt_cache_async", refresh)
    monkeypatch.setattr(skills_router, "_publish_skills_cache_reset", publish)

    with TestClient(owner_app) as client:
        for name in ("shared", "integration", "other-only", "hidden", "missing"):
            assert client.put(f"/api/skills/{name}", json={"enabled": False}).status_code == 403

        for enabled in (False, True):
            response = client.put("/api/skills/personal", json={"enabled": enabled})
            assert response.status_code == 200, response.text
            assert response.json()["enabled"] is enabled
            assert owner_storage.get_skill_enabled_state("personal") is enabled
            with TestClient(other_app) as other_client:
                assert other_client.get("/api/skills/personal").json()["enabled"] is True

    assert refreshed == published == [str(owner.id), str(owner.id)]
    assert json.loads(config_file.read_text(encoding="utf-8")) == {"skills": {}}


def test_enable_toggle_allowed_for_admin(monkeypatch, tmp_path):
    """`PUT /api/skills/{name}` writes the shared extensions_config.json, so it
    is admin-only. This confirms the guard does not block a legitimate admin.
    """
    from pathlib import Path

    from deerflow.skills.types import Skill

    config_path = tmp_path / "extensions_config.json"
    config_path.write_text(
        json.dumps(
            {
                "mcpServers": {},
                "skills": {},
                "middlewares": ["pkg:Middleware"],
                "mcpInterceptors": ["pkg.interceptor:build"],
            }
        ),
        encoding="utf-8",
    )

    def _load_skills(*, enabled_only: bool):
        return [
            Skill(
                name="demo",
                description="d",
                license="MIT",
                skill_dir=Path("/tmp/demo"),
                skill_file=Path("/tmp/demo/SKILL.md"),
                relative_path=Path("demo"),
                category="public",
                enabled=True,
            )
        ]

    app = _make_app(system_role="admin")
    # Not a real LocalSkillStorage instance, so _write_extensions_skill_state's
    # projection-mutation branch is skipped (nullcontext) and it reads the
    # config_path fresh via ExtensionsConfig.from_file.
    monkeypatch.setattr(skills_router, "_get_user_skill_storage", lambda cfg: SimpleNamespace(load_skills=_load_skills))
    monkeypatch.setattr(skills_router, "reload_extensions_config", lambda: None)
    monkeypatch.setattr(skills_router.ExtensionsConfig, "resolve_config_path", staticmethod(lambda _config_path=None: config_path))

    async def _refresh(_user_id: str):
        return None

    monkeypatch.setattr(skills_router, "refresh_user_skills_system_prompt_cache_async", _refresh)
    with TestClient(app) as client:
        resp = client.put("/api/skills/demo", json={"enabled": False})
        assert resp.status_code == 200, f"admin toggle should succeed, got {resp.status_code}"
    written = json.loads(config_path.read_text(encoding="utf-8"))
    assert written["middlewares"] == ["pkg:Middleware"]
    assert written["mcpInterceptors"] == ["pkg.interceptor:build"]
