"""Public acceptance tests for Vault database credential leases."""

from __future__ import annotations

import pytest

from vaultdb import (
    STAGES,
    compile_role,
    create_lease,
    lookup_lease,
    profile,
    renew_lease,
    revoke_lease,
    run_lifecycle,
    sweep_expired,
)

EMPTY = {"next": 1, "leases": {}}
LEASE = "database/creds/app/000001"


def role(**over):
    raw = {
        "name": "app",
        "db_name": "reports",
        "creation_statements": ["CREATE USER {{name}} IDENTIFIED BY '{{password}}';"],
        "default_ttl": 300,
        "max_ttl": 3600,
        "username_template": "v_{{role}}_{{seq}}",
    }
    raw.update(over)
    return {"role": raw}


def created(**over):
    return create_lease(compile_role(role(**over)), EMPTY, 100)


def test_role_budgets_and_statement_shape():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["max_active"] == 4 and front["max_ttl"] == 86400
    parsed = compile_role(role())
    assert parsed["state"] == "parsed" and parsed["stages"] == ["parse"]

    with pytest.raises(ValueError):
        compile_role(role(max_ttl=86401))
    with pytest.raises(ValueError):
        compile_role(role(default_ttl=500, max_ttl=60))
    with pytest.raises(ValueError):
        compile_role(role(creation_statements=[]))
    with pytest.raises(ValueError):
        compile_role(role(creation_statements=["CREATE USER {{name}};"]))
    with pytest.raises(ValueError):
        compile_role(role(creation_statements=["CREATE USER {{password}};"]))
    with pytest.raises(ValueError):
        compile_role(role(creation_statements=["CREATE USER {{name}} {{password}} {{extra}};"]))
    with pytest.raises(ValueError):
        compile_role(role(username_template="v_{{role}}"))
    with pytest.raises(ValueError):
        compile_role(role(name="App"))
    with pytest.raises(ValueError):
        compile_role(role(creation_statements=["x {{name}} {{password}}"] * 5))


def test_issue_returns_consistent_credentials_and_store():
    out = created()
    lease = out["lease"]
    assert out["state"] == "issued" and out["stages"] == ["parse", "provision", "issue"]
    assert lease["id"] == LEASE and lease["ttl"] == 300
    assert lease["expire_at"] == 400 and lease["max_expire_at"] == 3700
    assert lease["username"] == "v_app_000001" and len(lease["password"]) == 20
    assert out["store"]["next"] == 2 and EMPTY == {"next": 1, "leases": {}}

    store = out["store"]
    for _ in range(3):
        store = create_lease(compile_role(role()), store, 100)["store"]
    assert len(store["leases"]) == 4
    with pytest.raises(ValueError):
        create_lease(compile_role(role()), store, 100)


def test_lookup_boundaries_and_renewal_ceiling():
    store = created()["store"]
    assert lookup_lease(store, LEASE, 399)["state"] == "active"
    assert lookup_lease(store, LEASE, 399)["ttl"] == 1
    assert lookup_lease(store, LEASE, 400)["state"] == "expired"
    assert store["leases"][LEASE]["state"] == "active"

    extended = renew_lease(store, LEASE, 399, 100)
    assert extended["lease"]["expire_at"] == 499 and extended["lease"]["ttl"] == 100
    assert extended["lease"]["renewals"] == 1
    again = renew_lease(extended["store"], LEASE, 399, 100)
    assert again["lease"] == extended["lease"] and again["store"] == extended["store"]

    with pytest.raises(ValueError):
        renew_lease(store, LEASE, 400, 100)
    with pytest.raises(ValueError):
        renew_lease(store, LEASE, 200, 0)

    capped = renew_lease(store, LEASE, 350, 86400)
    assert capped["lease"]["expire_at"] == 3700 and capped["lease"]["ttl"] == 3350
    with pytest.raises(ValueError):
        renew_lease(capped["store"], LEASE, 3700, 10)


def test_revocation_is_terminal_and_sweep_is_ordered():
    store = created()["store"]
    gone = revoke_lease(store, LEASE, 200)
    assert gone["state"] == "revoked" and gone["lease"]["ttl"] == 0
    assert lookup_lease(gone["store"], LEASE, 210)["state"] == "revoked"
    with pytest.raises(ValueError):
        renew_lease(gone["store"], LEASE, 220, 10)
    twice = revoke_lease(gone["store"], LEASE, 230)
    assert twice["state"] == "already_revoked" and twice["store"] == gone["store"]

    second = create_lease(compile_role(role()), store, 200)["store"]
    swept = sweep_expired(second, 400)
    assert swept["swept"] == [LEASE] and swept["store"]["leases"][LEASE]["state"] == "expired"
    assert swept["store"]["leases"]["database/creds/app/000002"]["state"] == "active"
    undated = revoke_lease(swept["store"], "database/creds/app/000002", 300)["store"]
    assert sweep_expired(undated, 500)["swept"] == []


def test_lifecycle_order_and_rollback():
    steps = [
        {"op": "create", "now": 100},
        {"op": "renew", "lease": LEASE, "now": 200, "increment": 100},
        {"op": "revoke", "lease": LEASE, "now": 250},
    ]
    out = run_lifecycle(role(), steps)
    assert out["state"] == "completed" and out["stage"] == "revoke" and out["stages"] == list(STAGES)
    assert [item["op"] for item in out["log"]] == ["create", "renew", "revoke"]
    assert out["store"]["leases"][LEASE]["state"] == "revoked"
    assert run_lifecycle(role(), steps) == out

    closed = run_lifecycle(role(), steps + [{"op": "lookup", "lease": LEASE, "now": 260}])
    assert closed["state"] == "rejected" and closed["stage"] == "revoke"
    assert closed["store"] == EMPTY
    assert run_lifecycle(role(), [{"op": "bogus", "now": 1}])["stages"] == ["parse"]
    assert run_lifecycle(role(), [{"op": "renew", "lease": LEASE, "now": 2, "increment": 5}])["stage"] == "renew"