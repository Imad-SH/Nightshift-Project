"""Roles: only Administrator (soc_admin) opens the administrative functions; SOC Manager, Developer and
the L1-L3 analysts have the analyst functions. An administrator cannot remove their own Administrator role."""
import asyncio

import pytest
from fastapi import HTTPException

from app.api.endpoints import admin
from app.core.security import is_admin, require_role


def _user(*roles, sub="u-1"):
    return {"sub": sub, "preferred_username": "someone", "realm_access": {"roles": ["default-roles-nightshift", *roles]}}


def _allowed(required, user) -> bool:
    try:
        require_role(required)(user)
        return True
    except HTTPException as e:
        assert e.status_code == 403
        return False


@pytest.mark.parametrize("roles, admin_access", [
    (["soc_admin"], True),
    (["SOC Manager", "soc_admin"], True),    # the admin account today: the name-only role grants nothing
    (["admin"], True),
    (["soc_manager"], False),                # SOC Manager: analyst functions only
    (["soc_developer"], False),
    (["soc_analyst_l3"], False),
    (["soc_analyst"], False),
    (["SOC Manager"], False),                # a name-only role never granted anything
])
def test_only_administrators_reach_admin_functions(roles, admin_access):
    user = _user(*roles)
    assert is_admin(user["realm_access"]["roles"]) is admin_access
    assert _allowed("soc_admin", user) is admin_access
    # Any other role: administrators, or those who have it
    assert _allowed("soc_manager", user) is (admin_access or "soc_manager" in roles)


def test_the_new_roles_map_to_their_keycloak_roles():
    assert admin.ROLE_BY_LABEL["Administrator"] == "soc_admin"
    assert admin.ROLE_BY_LABEL["SOC Manager"] == "soc_manager"
    assert admin.ROLE_BY_LABEL["Developer"] == "soc_developer"
    assert admin.ROLE_BY_LABEL["L1 SOC Analyst"] == "soc_analyst"
    # A role change removes every other Nightshift role, the name-only ones included
    for role in ("soc_admin", "soc_manager", "soc_developer", "SOC Manager", "L1 SOC Analyst"):
        assert role in admin.SOC_ROLES


def test_user_audit_is_for_administrators_only():
    # It used to require soc_manager, which a SOC Manager now has without being an administrator
    import inspect
    source = inspect.getsource(admin.get_user_audit)
    assert 'require_role("soc_admin")' in source


def test_an_administrator_cannot_remove_their_own_administrator_role(monkeypatch):
    calls = []

    class FakeKeycloak:
        async def get_user(self, user_id): calls.append("get_user"); return {"attributes": {}}
        async def update_user(self, **kwargs): calls.append("update_user")
        async def ensure_role_exists(self, role): calls.append(("ensure", role))
        async def get_user_roles(self, user_id): return ["soc_admin"]
        async def remove_realm_role(self, user_id, role): calls.append(("remove", role))
        async def assign_realm_role(self, user_id, role): calls.append(("assign", role))

    monkeypatch.setattr(admin, "keycloak_service", FakeKeycloak())
    me = _user("soc_admin", sub="me")
    body = admin.UserUpdate(name="Imad C", email="imad@example.com", role="SOC Manager", status="ACTIVE")
    with pytest.raises(HTTPException) as refused:
        asyncio.run(admin.edit_user("me", body, me))
    assert refused.value.status_code == 400 and calls == []

    # Keeping Administrator on yourself is fine; another administrator can change it
    asyncio.run(admin.edit_user("me", admin.UserUpdate(name="Imad C", email="imad@example.com", role="Administrator", status="ACTIVE"), me))
    asyncio.run(admin.edit_user("other", body, me))
    assert ("remove", "soc_admin") in calls and ("assign", "soc_manager") in calls
