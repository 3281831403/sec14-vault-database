"""Vault database secrets: role validation, lease issue, renewal and revocation."""

from __future__ import annotations

import copy
import hashlib

ERROR = "invalid database role"
STAGES = ("parse", "provision", "issue", "renew", "revoke")
OPS = ("create", "renew", "revoke", "lookup", "sweep")
MAX_ACTIVE = 4
MAX_STATEMENTS = 4
MAX_STEPS = 8
MAX_TTL = 86400
MAX_INCREMENT = 86400


def _fail():
    raise ValueError(ERROR)


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii() or not 1 <= len(value) <= limit:
        _fail()
    return value


def _name(value, limit=63):
    text = _text(value, limit)
    allowed = "abcdefghijklmnopqrstuvwxyz0123456789"
    if text[0] not in allowed or text[-1] not in allowed:
        _fail()
    if any(char not in allowed + "-" for char in text):
        _fail()
    return text


def _mapping(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        _fail()
    return value


def _template(value, role_name):
    text = _text(value, 64)
    if text.count("{{role}}") != 1 or text.count("{{seq}}") != 1:
        _fail()
    for char in text:
        if char not in "abcdefghijklmnopqrstuvwxyz0123456789_{}":
            _fail()
    leftover = text.replace("{{role}}", "").replace("{{seq}}", "")
    if "{{" in leftover or "}}" in leftover:
        _fail()
    sample = text.replace("{{role}}", role_name).replace("{{seq}}", "999999")
    if not 8 <= len(sample) <= 32:
        _fail()
    if any(char not in "abcdefghijklmnopqrstuvwxyz0123456789_" for char in sample):
        _fail()
    return text


def _statements(raw):
    out = []
    for item in _items(raw, 1, MAX_STATEMENTS):
        text = _text(item, 256)
        if "{{name}}" not in text or "{{password}}" not in text:
            _fail()
        leftover = text.replace("{{name}}", "").replace("{{password}}", "")
        if "{{" in leftover or "}}" in leftover:
            _fail()
        out.append(text)
    return out


def _role(raw):
    _mapping(raw, ("name", "db_name", "creation_statements", "default_ttl", "max_ttl", "username_template"))
    name = _name(raw["name"])
    db_name = _name(raw["db_name"])
    default_ttl = _int(raw["default_ttl"], 1, 3600)
    max_ttl = _int(raw["max_ttl"], 60, MAX_TTL)
    if default_ttl > max_ttl:
        _fail()
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "name": name,
        "db_name": db_name,
        "statements": _statements(raw["creation_statements"]),
        "default_ttl": default_ttl,
        "max_ttl": max_ttl,
        "username_template": _template(raw["username_template"], name),
    }


def profile():
    """Report lease vocabulary and budgets."""
    return {
        "stages": list(STAGES),
        "ops": list(OPS),
        "max_active": MAX_ACTIVE,
        "max_ttl": MAX_TTL,
        "max_increment": MAX_INCREMENT,
        "states": ["active", "expired", "revoked"],
    }


def compile_role(document):
    """Validate one database role document."""
    if not isinstance(document, dict) or set(document) != {"role"}:
        _fail()
    return _role(document["role"])


def _store(store):
    if not isinstance(store, dict) or set(store) != {"next", "leases"}:
        _fail()
    if not isinstance(store["next"], int) or isinstance(store["next"], bool) or not 1 <= store["next"] <= 999999:
        _fail()
    if not isinstance(store["leases"], dict):
        _fail()
    return store


def _active_count(store, role, now):
    return sum(
        1
        for lease in store["leases"].values()
        if lease["role"] == role and lease["state"] == "active" and now < lease["expire_at"]
    )


def _username(role, seq):
    name = role["username_template"].replace("{{role}}", role["name"]).replace("{{seq}}", f"{seq:06d}")
    if not 8 <= len(name) <= 32:
        _fail()
    if any(char not in "abcdefghijklmnopqrstuvwxyz0123456789_" for char in name):
        _fail()
    return name


def _password(role, seq):
    return hashlib.sha256(f"{role['db_name']}:{role['name']}:{seq}".encode("ascii")).hexdigest()[:20]


def create_lease(role, store, now):
    """Issue one credential lease and return a new store."""
    if role.get("state") != "parsed":
        return role
    _store(store)
    if not isinstance(now, int) or isinstance(now, bool) or now < 0:
        _fail()
    if _active_count(store, role["name"], now) >= MAX_ACTIVE:
        _fail()
    seq = store["next"]
    if seq > 999999:
        _fail()
    lease = {
        "id": f"database/creds/{role['name']}/{seq:06d}",
        "role": role["name"],
        "db_name": role["db_name"],
        "username": _username(role, seq),
        "password": _password(role, seq),
        "issued_at": now,
        "expire_at": now + role["default_ttl"],
        "max_expire_at": now + role["max_ttl"],
        "ttl": role["default_ttl"],
        "renewals": 0,
        "renewed_at": -1,
        "renew_increment": 0,
        "state": "active",
    }
    new_store = {"next": seq + 1, "leases": copy.deepcopy(store["leases"])}
    new_store["leases"][lease["id"]] = lease
    return {"state": "issued", "stage": "issue", "stages": list(STAGES[:3]), "lease": copy.deepcopy(lease), "store": new_store}


def _find(store, lease_id):
    _store(store)
    if not isinstance(lease_id, str) or lease_id not in store["leases"]:
        _fail()
    return store["leases"][lease_id]


def lookup_lease(store, lease_id, now):
    """Read one lease and derive its effective state at a timestamp."""
    lease = _find(store, lease_id)
    if not isinstance(now, int) or isinstance(now, bool) or now < 0:
        _fail()
    result = copy.deepcopy(lease)
    if result["state"] != "revoked" and now >= result["expire_at"]:
        result["state"] = "expired"
    return {
        "state": result["state"],
        "ttl": max(0, result["expire_at"] - now) if result["state"] == "active" else 0,
        "lease": result,
        "store": store,
        "stages": list(STAGES[:3]),
    }


def renew_lease(store, lease_id, now, increment):
    """Extend one active lease without passing its maximum lifetime."""
    lease = _find(store, lease_id)
    _int(now, 0, 10 ** 9)
    _int(increment, 1, MAX_INCREMENT)
    if lease["state"] != "active":
        _fail()
    if now >= lease["expire_at"] or now >= lease["max_expire_at"]:
        _fail()
    if not lease["issued_at"] <= now:
        _fail()
    if lease["renewed_at"] == now and lease["renew_increment"] == increment:
        return {
            "state": "renewed",
            "stage": "renew",
            "stages": list(STAGES[:4]),
            "lease": copy.deepcopy(lease),
            "store": store,
        }
    expire = min(now + increment, lease["max_expire_at"])
    new_store = {"next": store["next"], "leases": copy.deepcopy(store["leases"])}
    target = new_store["leases"][lease_id]
    target["renewals"] = lease["renewals"] + 1
    target["expire_at"] = expire
    target["ttl"] = expire - now
    target["renewed_at"] = now
    target["renew_increment"] = increment
    return {"state": "renewed", "stage": "renew", "stages": list(STAGES[:4]), "lease": copy.deepcopy(target), "store": new_store}


def revoke_lease(store, lease_id, now):
    """Revoke one lease; repeated revocation is idempotent."""
    lease = _find(store, lease_id)
    _int(now, 0, 10 ** 9)
    if lease["state"] == "revoked":
        return {
            "state": "already_revoked",
            "stage": "revoke",
            "stages": list(STAGES),
            "lease": copy.deepcopy(lease),
            "store": store,
        }
    new_store = {"next": store["next"], "leases": copy.deepcopy(store["leases"])}
    target = new_store["leases"][lease_id]
    target["state"] = "revoked"
    target["revoked_at"] = now
    target["ttl"] = 0
    return {"state": "revoked", "stage": "revoke", "stages": list(STAGES), "lease": copy.deepcopy(target), "store": new_store}


def sweep_expired(store, now):
    """Mark every active lease past its expiry as expired."""
    _store(store)
    _int(now, 0, 10 ** 9)
    new_store = {"next": store["next"], "leases": copy.deepcopy(store["leases"])}
    swept = []
    for lease_id in sorted(new_store["leases"]):
        lease = new_store["leases"][lease_id]
        if lease["state"] == "active" and now >= lease["expire_at"]:
            lease["state"] = "expired"
            swept.append(lease_id)
    return {"state": "swept", "swept": swept, "store": new_store, "stages": list(STAGES[:3])}


def _rejected(stage, reason, store):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "reason": reason,
        "log": [],
        "store": copy.deepcopy(store),
    }


def run_lifecycle(document, steps):
    """Drive create, renew and revoke steps in order with rollback."""
    try:
        role = compile_role(document)
    except ValueError:
        return _rejected("parse", "malformed_role", {"next": 1, "leases": {}})
    initial = {"next": 1, "leases": {}}
    store = copy.deepcopy(initial)
    log = []
    reached = 1
    revoked = False
    if not isinstance(steps, list) or not 1 <= len(steps) <= MAX_STEPS:
        return _rejected("parse", "malformed_step", initial)
    for step in steps:
        if not isinstance(step, dict) or step.get("op") not in OPS:
            return _rejected("parse", "malformed_step", initial)
        op = step["op"]
        stage = {"create": "issue", "renew": "renew", "revoke": "revoke"}.get(op, STAGES[reached])
        if revoked:
            return _rejected("revoke", "lease_closed", initial)
        try:
            if op == "create":
                result = create_lease(role, store, step.get("now"))
                reached = max(reached, 2)
            elif op == "renew":
                result = renew_lease(store, step.get("lease"), step.get("now"), step.get("increment"))
                reached = max(reached, 3)
            elif op == "revoke":
                result = revoke_lease(store, step.get("lease"), step.get("now"))
                reached = 4
                if result["state"] == "revoked":
                    revoked = True
            elif op == "lookup":
                result = lookup_lease(store, step.get("lease"), step.get("now"))
            else:
                result = sweep_expired(store, step.get("now"))
        except (ValueError, TypeError):
            return _rejected(stage, "invalid_step", initial)
        store = result["store"]
        log.append({"op": op, "stage": result.get("stage", STAGES[reached]), "state": result["state"]})
    return {
        "state": "completed",
        "stage": STAGES[reached],
        "stages": list(STAGES[: reached + 1]),
        "log": log,
        "store": store,
    }