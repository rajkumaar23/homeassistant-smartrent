"""
Custom integration to integrate SmartRent with Home Assistant.

Fork of https://github.com/ZacheryThomas/homeassistant-smartrent adding
unattended re-authentication (see auth.py and README): live TOTP codes from
the stored 2FA enrollment secret + refresh-token persistence across restarts.
"""
import asyncio
import logging
import pathlib
import time

from aiohttp.client_exceptions import (
    ClientConnectorError,
    ContentTypeError,
    ServerTimeoutError,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed, ConfigEntryNotReady
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from smartrent.api import API
from smartrent.utils import InvalidAuthError

from .auth import async_login_persistent
from .reload_guard import reload_state
from .const import (
    CONF_PASSWORD,
    CONF_REFRESH_SAVED_AT,
    CONF_REFRESH_TOKEN,
    CONF_TOTP_SECRET,
    CONF_TOKEN,
    CONF_USERNAME,
    DOMAIN,
    PLATFORMS,
    REFRESH_TOKEN_MAX_AGE_DAYS,
    STARTUP_MESSAGE,
    TOTP_SECRET_FILE,
)

_LOGGER: logging.Logger = logging.getLogger(__package__)


def _read_secret_file(path):
    """Blocking read — always invoked via hass.async_add_executor_job."""
    try:
        return pathlib.Path(path).read_text(encoding="utf-8")
    except FileNotFoundError:
        return ""
    except OSError:
        _LOGGER.warning("Could not read %s", path)
        return ""


async def _resolve_totp_secret(hass: HomeAssistant, entry: ConfigEntry):
    """Locate the base32 TOTP secret: options, then entry data, then file.

    The file fallback (<config dir>/smartrent-totp.txt, first non-comment
    line) exists so the secret can be seeded onto the PVC without touching
    the UI or the config entry storage.
    """
    secret = entry.options.get(CONF_TOTP_SECRET) or entry.data.get(
        CONF_TOTP_SECRET
    )
    secret = str(secret).strip() if secret and str(secret).strip() else None
    if secret is None:
        raw = await hass.async_add_executor_job(
            _read_secret_file, hass.config.path(TOTP_SECRET_FILE)
        )
        for line in raw.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                secret = line
                break
    if secret and secret.isdigit() and len(secret) == 6:
        # Common foot-gun: a one-time 6-digit code pasted instead of the
        # base32 enrollment key. It can never survive a restart.
        _LOGGER.error(
            "The configured SmartRent TOTP value looks like a one-time "
            "6-digit code, not the base32 enrollment key; unattended "
            "re-login will not work. Check the value in integration "
            "options or %s.",
            TOTP_SECRET_FILE,
        )
    return secret


def _usable_saved_refresh_token(entry: ConfigEntry):
    """Return the persisted refresh token if it is recent enough to try."""
    token = entry.data.get(CONF_REFRESH_TOKEN)
    saved_at = entry.data.get(CONF_REFRESH_SAVED_AT)
    if not token or not isinstance(saved_at, (int, float)):
        return None
    age_days = (time.time() - saved_at) / 86400
    if age_days > REFRESH_TOKEN_MAX_AGE_DAYS:
        _LOGGER.info(
            "Saved SmartRent refresh token is %.0f days old; using password "
            "login instead",
            age_days,
        )
        return None
    return token


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry):
    """Set up this integration using UI."""
    if hass.data.get(DOMAIN) is None:
        hass.data.setdefault(DOMAIN, {})
        _LOGGER.info(STARTUP_MESSAGE)

    # Snapshot of configuration that justifies a reload (see reload_guard).
    # Seeded BEFORE login so the token-persistence writes done during login
    # are recognised as token-only by async_reload_entry.
    reload_states = hass.data[DOMAIN].setdefault("_reload_states", {})
    reload_states[entry.entry_id] = reload_state(entry.data, entry.options)

    username = entry.data.get(CONF_USERNAME)
    password = entry.data.get(CONF_PASSWORD)
    tfa_token = entry.data.get(CONF_TOKEN)
    totp_secret = await _resolve_totp_secret(hass, entry)
    initial_refresh_token = _usable_saved_refresh_token(entry)

    async def _persist_tokens(access_token, refresh_token, exp_time):
        """Persist the refresh token so the next boot skips password login.

        Called on the event loop from TotpClient after successful token
        fetches; only writes storage when the value actually changed.
        """
        data = dict(entry.data)
        if (
            data.get(CONF_REFRESH_TOKEN) == refresh_token
            and data.get(CONF_REFRESH_SAVED_AT)
        ):
            return
        data[CONF_REFRESH_TOKEN] = refresh_token
        data[CONF_REFRESH_SAVED_AT] = int(time.time())
        hass.config_entries.async_update_entry(entry, data=data)

    session = async_get_clientsession(hass)
    login_kwargs = {
        "totp_secret": totp_secret,
        "tfa_token": tfa_token,
        "initial_refresh_token": initial_refresh_token,
        "on_tokens": _persist_tokens,
    }
    try:
        api = await async_login_persistent(username, password, session, **login_kwargs)
    except InvalidAuthError as exception:
        raise ConfigEntryAuthFailed("Credentials expired!") from exception
    except (
        ClientConnectorError,
        ServerTimeoutError,
        asyncio.TimeoutError,
    ) as exception:
        # Transport-level failure or SmartRent/Cloudflare outage: keep the
        # entry in a retryable state instead of a hard setup error.
        raise ConfigEntryNotReady from exception
    except ContentTypeError as exception:
        # SmartRent/Cloudflare HTML error page instead of JSON (503 outage
        # page or — seen 2026-12-24 — HTTP 429 rate limiting). Retryable;
        # say so loudly for 429 so the backoff is visible in the log.
        if getattr(exception, "status", None) == 429:
            _LOGGER.warning(
                "SmartRent API rate limited (HTTP 429); Home Assistant will "
                "retry with backoff. Repeated 429s usually mean several "
                "clients (Home Assistant, Homebridge, puck-key) are logging "
                "into the same SmartRent account in a tight loop."
            )
        raise ConfigEntryNotReady from exception
    except EOFError as exception:
        raise ConfigEntryAuthFailed("TFA not supplied. Please Reauth!") from exception

    hass.data[DOMAIN][entry.entry_id] = api

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)

    # Exactly one update listener per entry lifetime: async_on_unload removes
    # it whenever HA unloads the entry (native reloads included), so the
    # next setup adds a fresh one and duplicates can never accumulate.
    unsub = entry.add_update_listener(async_reload_entry)
    entry.async_on_unload(unsub)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Handle removal of an entry."""
    unloaded = all(
        await asyncio.gather(
            *[
                hass.config_entries.async_forward_entry_unload(entry, platform)
                for platform in PLATFORMS
            ]
        )
    )
    api: API = hass.data[DOMAIN].get(entry.entry_id)
    if api is not None:
        for device in api.get_device_list():
            device.stop_updater()

    if unloaded:
        hass.data[DOMAIN].pop(entry.entry_id, None)
        hass.data[DOMAIN].get("_reload_states", {}).pop(entry.entry_id, None)

    return unloaded


async def async_reload_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Reload the config entry when its *configuration* actually changed.

    Deliberately ignores token-persistence writes. Persisting the rotated
    SmartRent refresh token fires this listener; reloading on it runs a new
    login, which rotates the token again, which fires the listener again —
    a self-sustaining storm (seen 2026-12-24: ~6,000 setups in 20 minutes)
    that hit SmartRent's HTTP 429 rate limiter and left every SmartRent
    entity unavailable. Real config changes (credentials, TOTP secret,
    options) still go through HA's native reload, which owns the
    unload/setup state machine instead of us calling it by hand.
    """
    reload_states = hass.data[DOMAIN].setdefault("_reload_states", {})
    state = reload_state(entry.data, entry.options)
    if reload_states.get(entry.entry_id) == state:
        return  # token persistence write (or a no-op update): not a reload
    reload_states[entry.entry_id] = state
    await hass.config_entries.async_schedule_reload(entry.entry_id)
