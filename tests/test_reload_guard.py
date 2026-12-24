"""Host-runnable tests for reload_guard (no Home Assistant needed).

Run: python3 tests/test_reload_guard.py

Covers the 2026-12-24 reload-storm regression: persisting a rotated
SmartRent refresh token must NOT be treated as a reload-worthy change,
while real configuration edits must.
"""

import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PKG = os.path.join(HERE, os.pardir, "custom_components", "smartrent")


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


rg = _load("reload_guard", os.path.join(PKG, "reload_guard.py"))
const = _load("sr_const", os.path.join(PKG, "const.py"))

BASE_DATA = {
    const.CONF_USERNAME: "someone@example.com",
    const.CONF_PASSWORD: "hunter2",
    const.CONF_TOKEN: "123456",
    const.CONF_REFRESH_TOKEN: "refresh-AAA",
    const.CONF_REFRESH_SAVED_AT: 1766563200,
}


def check(label, cond):
    print(("PASS" if cond else "FAIL"), label)
    if not cond:
        sys.exit(1)


# Token keys in reload_guard must match the integration's own constants.
check(
    "TOKEN_ONLY_KEYS matches const.py",
    rg.TOKEN_ONLY_KEYS
    == frozenset({const.CONF_REFRESH_TOKEN, const.CONF_REFRESH_SAVED_AT}),
)

snap = rg.reload_state(BASE_DATA, {})

# Storm regression: token rotation (new token AND new saved_at) is ignored.
rotated = dict(BASE_DATA)
rotated[const.CONF_REFRESH_TOKEN] = "refresh-BBB"
rotated[const.CONF_REFRESH_SAVED_AT] = 1766563260
check("token rotation does not reload", not rg.should_reload(snap, rotated, {}))

# Dropping a dead refresh token (totp.4 recovery path) is also token-only.
dropped = dict(BASE_DATA)
del dropped[const.CONF_REFRESH_TOKEN]
del dropped[const.CONF_REFRESH_SAVED_AT]
check("dropped token does not reload", not rg.should_reload(snap, dropped, {}))

# No change at all.
check("identical data does not reload", not rg.should_reload(snap, BASE_DATA, {}))

# Real config changes must reload.
pw = dict(BASE_DATA)
pw[const.CONF_PASSWORD] = "new-hunter2"
check("password change reloads", rg.should_reload(snap, pw, {}))

user = dict(BASE_DATA)
user[const.CONF_USERNAME] = "other@example.com"
check("username change reloads", rg.should_reload(snap, user, {}))

check(
    "options change reloads",
    rg.should_reload(snap, BASE_DATA, {const.CONF_TOTP_SECRET: "JBSWY3DPEHPK3PXP"}),
)

# A brand-new key is treated as config change (fail-open, never strands user).
extra = dict(BASE_DATA)
extra["future_setting"] = True
check("unknown new key reloads", rg.should_reload(snap, extra, {}))

# Token keys appearing for the first time (fresh install persistence) — no reload.
fresh = dict(BASE_DATA)
del fresh[const.CONF_REFRESH_TOKEN]
del fresh[const.CONF_REFRESH_SAVED_AT]
snap_fresh = rg.reload_state(fresh, {})
check("first token persist does not reload", not rg.should_reload(snap_fresh, BASE_DATA, {}))

print("ALL CHECKS PASSED")
