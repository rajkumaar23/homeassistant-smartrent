"""Pure (HA-import-free) guard for SmartRent config-entry reload decisions.

Why this exists (incident 2026-12-24): the fork persists rotated SmartRent
refresh tokens back into the config entry data
(``hass.config_entries.async_update_entry``). Those writes fire HA's entry
update listener; upstream's listener reloads the entry unconditionally, so
every login rotated the token, which triggered the next reload, which logged
in again — a self-sustaining storm (~6,078 setup attempts in 20 minutes) that
walked straight into SmartRent/Cloudflare's HTTP 429 rate limiter and left
the lock entities ``unavailable``.

Only *configuration* changes (credentials, TOTP secret, options) justify a
reload. Token-persistence writes must be recognised and ignored, which is
what ``should_reload`` decides. Kept free of Home Assistant imports so it is
unit-testable on any machine (see ``tests/test_reload_guard.py``).
"""

TOKEN_ONLY_KEYS = frozenset(
    {"sr_refresh_token", "sr_refresh_saved_at"}
)


def reload_state(entry_data, entry_options):
    """Hashable snapshot of the parts of the entry that require a reload."""
    return (
        tuple(
            sorted(
                (str(k), str(v))
                for k, v in (entry_data or {}).items()
                if k not in TOKEN_ONLY_KEYS
            )
        ),
        tuple(sorted((str(k), str(v)) for k, v in (entry_options or {}).items())),
    )


def should_reload(last_state, entry_data, entry_options):
    """True when the entry changed in a way that legitimately needs a reload.

    ``last_state`` is the snapshot from ``reload_state`` taken at the previous
    setup. Token rotation writes leave it untouched -> False.
    """
    return reload_state(entry_data, entry_options) != last_state
