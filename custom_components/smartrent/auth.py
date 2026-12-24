"""Persistent-auth helpers for SmartRent (fork addition).

Problem upstream (smartrent-py 0.5.2 + homeassistant-smartrent v0.5.5):
the 2FA code is frozen into the config entry at setup time. SmartRent's
``/api/v2/sessions`` endpoint challenges every email+password login for this
account type with ``tfa_api_token``, and the stored (expired) code is
rejected with ``{"code": "invalid", "description": "Invalid code"}`` ->
``ConfigEntryAuthFailed`` -> HA demands a manual re-auth on *every restart*.
If no token is stored at all, smartrent-py falls back to a blocking
``input()`` prompt, which would deadlock the HA event loop.

This module fixes both without forking smartrent-py itself:

* :class:`TotpClient` mints a fresh TOTP code from a stored base32 secret on
  *every* token exchange (same approach as the puck-key ESP32 firmware), so
  logins never need a human-supplied code.
* It never falls through to ``input()``: with neither secret nor code it
  returns a dummy code so the login fails cleanly into HA's reauth flow.
* It takes an ``on_tokens`` callback so the integration can persist the
  refresh token to the config entry; on the next boot the client is
  bootstrapped with that refresh token and the password login (and its TOTP
  challenge) is skipped entirely.

Validated against smartrent-py==0.5.2 only (pinned in manifest.json); the
constructor logs a warning if a different version is ever installed.
"""

import logging
from importlib.metadata import PackageNotFoundError, version as pkg_version
from typing import Awaitable, Callable, List, Optional

import pyotp
from smartrent.api import API
from smartrent.utils import Client

_LOGGER = logging.getLogger(__name__)

PINNED_SMARTRENT_PY = "0.5.2"

# Returned when neither a TOTP secret nor a manual 2FA code is available.
# The tfa POST then fails as "invalid code" -> InvalidAuthError ->
# ConfigEntryAuthFailed -> HA shows the reauth form. Deliberately NOT
# upstream's input(), which blocks HA's event loop forever.
_NO_TOKEN = "000000"


def _resolve_installed_version() -> str:
    try:
        return pkg_version("smartrent-py")
    except PackageNotFoundError:  # pragma: no cover
        return "unknown"


# Resolved at MODULE IMPORT time: HA imports custom integrations in the
# ImportExecutor, so the dist-info reads stay off the event loop. Doing this
# inside Client.__init__ tripped HA's loop detector (2026-12-23).
_INSTALLED_SMARTRENT_PY = _resolve_installed_version()

OnTokens = Callable[[Optional[str], str, Optional[int]], Awaitable[None]]


class TotpClient(Client):
    """smartrent-py Client with live TOTP codes + optional token persistence.

    ``totp_secret`` base32 secret from the SmartRent 2FA enrollment (the
        same key an authenticator app got). When set, a fresh 6-digit code is
        generated at every 2FA exchange.
    ``tfa_token`` legacy manual code (config entry ``token`` field); used
        only when no ``totp_secret`` is configured.
    ``initial_refresh_token`` persisted refresh token from a previous run;
        when set, the first API call refreshes via POST /api/v2/tokens and
        the email/password + TOTP dance is skipped.
    ``on_tokens`` async callback ``(access, refresh, exp)`` invoked after
        every successful token fetch so the caller can persist them.
    """

    def __init__(
        self,
        email: str,
        password: str,
        aiohttp_session=None,
        *,
        totp_secret: Optional[str] = None,
        tfa_token: Optional[str] = None,
        initial_refresh_token: Optional[str] = None,
        on_tokens: Optional[OnTokens] = None,
    ):
        # Must exist before super().__init__ assigns self._tfa_token.
        self._sr_totp_secret = (totp_secret or "").strip() or None
        self._sr_on_tokens = on_tokens
        super().__init__(email, password, aiohttp_session, tfa_token)
        if initial_refresh_token:
            # Access token intentionally stays None: the library refreshes
            # via the refresh endpoint on the first API call.
            self._refresh_token = initial_refresh_token

        if _INSTALLED_SMARTRENT_PY != PINNED_SMARTRENT_PY:
            _LOGGER.warning(
                "smartrent-py %s in use, but this integration is validated "
                "against %s only — private-attribute hooks may drift",
                _INSTALLED_SMARTRENT_PY,
                PINNED_SMARTRENT_PY,
            )

    # ``Client.__init__`` sets ``self._tfa_token`` as a plain attribute.
    # Shadow it with a property so every read (i.e. every tfa exchange)
    # mints a *fresh* code instead of reusing a stale snapshot.
    @property
    def _tfa_token(self) -> Optional[str]:  # noqa: F811
        if self._sr_totp_secret:
            return pyotp.TOTP(self._sr_totp_secret).now()
        static = self.__dict__.get("_sr_tfa_token_static")
        if static:
            return static
        _LOGGER.error(
            "SmartRent 2FA is required but no TOTP secret is configured; "
            "login will fail into the reauth flow instead of prompting "
            "stdin. Configure the authenticator key (base32 secret) in the "
            "integration options."
        )
        return _NO_TOKEN

    @_tfa_token.setter
    def _tfa_token(self, value):  # noqa: F811
        self.__dict__["_sr_tfa_token_static"] = value

    async def _async_refresh_token(self) -> None:
        try:
            await super()._async_refresh_token()
        except KeyError as err:
            # smartrent-py 0.5.2 gap (utils.py): when a *saved* refresh
            # token is rejected with "unauthorized", the email fallback it
            # runs internally does NOT process the tfa_api_token challenge
            # (only the no-refresh-token branch does), so the challenge
            # response — which has neither "errors" nor "access_token" —
            # dies on response["access_token"]. Drop the dead refresh token
            # and redo the refresh: the library then takes the branch that
            # asks _tfa_token (our live pyotp property) and login succeeds.
            key = str(err.args[0]) if err.args else ""
            if key not in ("access_token", "refresh_token", "expires"):
                raise
            _LOGGER.warning(
                "Saved SmartRent refresh token was rejected and upstream's "
                "email fallback cannot answer the 2FA challenge on that "
                "path; dropping the refresh token and re-running the email "
                "login with a live TOTP code."
            )
            self._refresh_token = None
            self._token = None
            self._token_exp_time = None
            await super()._async_refresh_token()
        # Reached only on success (super raises InvalidAuthError otherwise).
        if self._sr_on_tokens and self._refresh_token:
            try:
                await self._sr_on_tokens(
                    self._token, self._refresh_token, self._token_exp_time
                )
            except Exception:  # noqa: BLE001 - persistence must never break auth
                _LOGGER.exception("Failed to persist SmartRent tokens")


async def async_login_persistent(
    email: str,
    password: str,
    aiohttp_session=None,
    *,
    totp_secret: Optional[str] = None,
    tfa_token: Optional[str] = None,
    initial_refresh_token: Optional[str] = None,
    on_tokens: Optional[OnTokens] = None,
) -> API:
    """Drop-in replacement for ``smartrent.async_login`` with persistence.

    Mirrors upstream ``async_login``: builds the API object and prepopulates
    devices — but with :class:`TotpClient` in control of authentication.
    """
    api = API(email, password, aiohttp_session)
    # Replace the base Client built by API.__init__ (unused until the first
    # fetch) with our TOTP/persistence-capable one.
    client_kwargs = {
        "totp_secret": totp_secret,
        "tfa_token": tfa_token,
        "initial_refresh_token": initial_refresh_token,
        "on_tokens": on_tokens,
    }
    api.client = TotpClient(email, password, aiohttp_session, **client_kwargs)
    await api.async_fetch_devices()
    return api
