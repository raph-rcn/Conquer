"""Canonical, secret-free form recipe contract for lease RPC discovery."""

from __future__ import annotations

from dataclasses import asdict, fields
from urllib.parse import urlsplit

from .auth_discovery import AuthPlan
from .contracts import EngagementPolicy, MissionTicket
from .form_login import FormLoginRecipe
from .html_discovery import _read_ticket
from .policy import PolicyEnforcer, canonical_origin
from .storage import StoredTicket


class IsolatedFormContractError(ValueError):
    pass


_RECIPE_FIELDS = frozenset(item.name for item in fields(FormLoginRecipe))


def form_recipe_record(recipe: FormLoginRecipe) -> dict[str, str | None]:
    if type(recipe) is not FormLoginRecipe:
        raise IsolatedFormContractError("an explicit form recipe is required")
    return asdict(recipe)


def form_recipe_from_record(raw: object) -> FormLoginRecipe:
    if not isinstance(raw, dict) or set(raw) != _RECIPE_FIELDS:
        raise IsolatedFormContractError("form recipe fields are not canonical")
    try:
        recipe = FormLoginRecipe(**raw)
    except (TypeError, ValueError) as exc:
        raise IsolatedFormContractError("form recipe values are invalid") from exc
    if asdict(recipe) != raw:
        raise IsolatedFormContractError("form recipe values changed during reconstruction")
    return recipe


def require_form_discovery_mission(
    policy: EngagementPolicy, stored: StoredTicket, *,
    login_url: str, identity_url: str, tenant: str, password: str,
    recipe: FormLoginRecipe,
) -> AuthPlan:
    """Bind only exact form preflight/login/identity/read routes to this lease."""

    mission: MissionTicket = stored.mission
    if (not isinstance(tenant, str) or not tenant
            or not isinstance(password, str) or not password
            or type(recipe) is not FormLoginRecipe
            or stored.max_attempts != 1 or stored.replay_safe
            or mission.persistent_action
            or mission.permitted_tools != ("proxied_http",)
            or mission.permitted_actions != ("authenticate", "read")
            or mission.persona not in policy.allowed_personas):
        raise IsolatedFormContractError("form discovery ticket or identity contract differs")
    urls = (login_url, identity_url, *((recipe.preflight_url,) if recipe.preflight_url else ()))
    if any(
        not isinstance(url, str) or not urlsplit(url).path.startswith("/")
        or urlsplit(url).query or urlsplit(url).fragment
        or urlsplit(url).username is not None or urlsplit(url).password is not None
        or canonical_origin(url) != canonical_origin(mission.target_url)
        for url in urls
    ):
        raise IsolatedFormContractError("form routes are not exact same-origin paths")
    plan = AuthPlan(
        login_url=login_url, identity_url=identity_url,
        tenant_by_persona={mission.persona: tenant},
        password_for_persona=lambda persona: password if persona == mission.persona else "",
        mode="cookie_form", form_recipe=recipe,
    )
    routes = [("POST", login_url), ("GET", identity_url)]
    if recipe.preflight_url:
        routes.insert(0, ("GET", recipe.preflight_url))
    seed = mission.target_url == identity_url
    if not seed:
        routes.append(("GET", mission.target_url))
    expected_budget = (3 if recipe.preflight_url else 2) if seed else (8 if recipe.preflight_url else 6)
    if (mission.request_allowlist != tuple(routes)
            or mission.request_budget != expected_budget):
        raise IsolatedFormContractError("form recipe differs from canonical ticket routes or budget")
    enforcer = PolicyEnforcer(policy)
    enforcer.check_ticket(mission)
    for method, url in routes:
        enforcer.check_request(
            mission, url, method, "authenticate" if method == "POST" else "read",
        )
    return plan


def require_form_html_mission(
    policy: EngagementPolicy, stored: StoredTicket, *,
    login_url: str, identity_url: str, tenant: str, password: str,
    recipe: FormLoginRecipe,
) -> AuthPlan:
    """Rebuild an exact read-only form capture under a non-replayable lease.

    This checks the worker's route and request budget. The controller must also
    rederive a non-seed route from its accepted source artifact before granting
    context; the worker never treats a proposed HTML/JS route as observed.
    """

    mission = stored.mission
    if (not isinstance(tenant, str) or not tenant
            or not isinstance(password, str) or not password
            or type(recipe) is not FormLoginRecipe
            or stored.max_attempts != 1 or stored.replay_safe
            or mission.persistent_action
            or mission.permitted_tools != ("proxied_http",)
            or mission.permitted_actions != ("authenticate", "read")
            or mission.persona not in policy.allowed_personas):
        raise IsolatedFormContractError("form HTML ticket or identity contract differs")
    urls = (login_url, identity_url, mission.target_url,
            *((recipe.preflight_url,) if recipe.preflight_url else ()))
    if any(
        not isinstance(url, str) or not urlsplit(url).path.startswith("/")
        or urlsplit(url).query or urlsplit(url).fragment
        or urlsplit(url).username is not None or urlsplit(url).password is not None
        or canonical_origin(url) != canonical_origin(mission.target_url)
        for url in urls
    ) or mission.target_url in {login_url, identity_url, recipe.preflight_url}:
        raise IsolatedFormContractError("form HTML routes are not exact same-origin paths")
    if len(mission.prerequisites) > 1:
        raise IsolatedFormContractError("form HTML capture has multiple source tickets")
    plan = AuthPlan(
        login_url=login_url, identity_url=identity_url,
        tenant_by_persona={mission.persona: tenant},
        password_for_persona=lambda persona: password if persona == mission.persona else "",
        mode="cookie_form", form_recipe=recipe,
    )
    expected = _read_ticket(
        policy, plan, mission.persona, mission.target_url, mission.ticket_id,
        mission.prerequisites, mission.hypothesis,
    )
    if expected != stored:
        raise IsolatedFormContractError("form HTML ticket routes or budget differ")
    return plan
