# SmartRent Home Assistant Component

[![GitHub Release][releases-shield]][releases]
[![HACS Shield][hacs-shield]](https://github.com/hacs/integration)
[![GitHub][license-shield]](LICENSE.txt)
[![Code style: black][black-shield]](https://github.com/psf/black)
[![Downloads][downloads-shield]][releases]

> [!WARNING]
> I moved out of my apartment and don't have a way to access SmartRent anymore. I will add bug fix PRs as ppl contribute them

This is a basic Homeassistant component to support SmartRent Locks, Thermostats, Leak Sensors, Motion Sensors, and Light Switches. This component uses the `smartrent-py` library that can be found [here](https://github.com/ZacheryThomas/smartrent-py)!

Feel free to ⭐️ this repo to get notified about the latest features!

![example screenshot](dashboard_screenshot.png)

## Installation

You can either install this integration as an HACS custom component or install it mannually
### Installing with HACS
* Go to the `HACS` tab and select `Integrations`
* Click on `Explore & Download Repositories`
* Search for `SmartRent` and then download the repo by clicking `Download this repository with HACS`
* *You will then have to restart your Home Assistant instance*
* After that, you can add the Integration as usual by going to `Configuraton > Devices & Services > Add Integration`


### Installing manually

#### Moving custom component to right directory
```
# How your HA config directory should look

config
└── ...
└── configuration.yaml
└── secrets.yaml
└── custom_components
    └── smartrent
        └── climate.py
        └── lock.py
        └── manifest.json
        └── ...
```

You have to move all content in the `custom_components/smartrent` directory to the same location in Home Assistant. If a `custom_components` directory does not already exist in your Home Assistant instance, you will have to make one. You can learn more [here](https://developers.home-assistant.io/docs/creating_integration_file_structure#where-home-assistant-looks-for-integrations).

After all of those are in place, you can restart your Home Assistant instance and the component should load.

#### Start the integration
You should be able to now load the integration. This can be done by going to `Configuraton > Devices & Services > Add Integration`

You should be able to search for SmartRent and then enter your email and password in the popup.

[license-shield]: https://img.shields.io/github/license/zacherythomas/homeassistant-smartrent.svg?style=for-the-badge
[hacs-shield]: https://img.shields.io/badge/HACS-Default-orange.svg?style=for-the-badge
[black-shield]: https://img.shields.io/badge/code%20style-black-000000.svg?style=for-the-badge

[releases-shield]: https://img.shields.io/github/release/zacherythomas/homeassistant-smartrent.svg?style=for-the-badge
[releases]: https://github.com/zacherythomas/homeassistant-smartrent/releases
[commits-shield]: https://img.shields.io/github/commit-activity/y/zacherythomas/homeassistant-smartrent.svg?style=for-the-badge
[commits]: https://github.com/zacherythomas/homeassistant-smartrent/commits/master
[downloads-shield]: https://img.shields.io/github/downloads/zacherythomas/homeassistant-smartrent/total?color=green&style=for-the-badge

## Fork changes (rajkumaar23) — persistent 2FA auth

Upstream v0.5.5 cannot survive a Home Assistant restart on accounts with 2FA
enabled: the setup flow freezes the 2FA code entered during (re)auth into the
config entry, and SmartRent's `/api/v2/sessions` endpoint challenges every
password login with a fresh TOTP requirement. On each restart HA logs
`Invalid code` → `ConfigEntryAuthFailed` and the entry needs a **manual
re-authentication with a live 6-digit code**. If no code is stored at all,
`smartrent-py` falls back to a blocking `input()` prompt — inside HA's event
loop.

This fork keeps the same `custom_components/smartrent` layout but changes the
auth path (`auth.py`, `__init__.py`, `config_flow.py`):

1. **Live TOTP codes.** Configure the base32 key from your SmartRent 2FA
   enrollment once (integration **Configure** options dialog, the optional
   field on the setup/reauth forms, or `smartrent-totp.txt` in the HA config
   directory — first non-comment line). `TotpClient` mints a fresh
   `pyotp` code at *every* 2FA exchange, so re-logins never need a human.
   A pasted 6-digit code instead of the base32 key is detected and logged.
2. **Refresh-token persistence.** After each successful token fetch, the
   `smartrent-py` refresh token (plus timestamp) is persisted to the config
   entry (`sr_refresh_token`/`sr_refresh_saved_at`). On the next boot HA
   authenticates via `POST /api/v2/tokens` and skips the password login
   entirely; tokens older than 6 days (or a rejected token) fall back
   automatically to the unattended password+TOTP login.
3. **No `input()` deadlock.** With neither a secret nor a code configured the
   client returns a dummy code so auth fails cleanly into HA's reauth flow.
4. **Reauth keeps fork state.** The reauth step now *merges* submitted data
   into the existing entry instead of replacing it, so persisted tokens and
   the enrollment key survive manual re-auths.

Validated against `smartrent-py==0.5.2` (pinned); other versions log a
warning because `TotpClient` relies on the library's attribute layout.

### v0.5.5-totp.5 — no reload storm on token persistence

Upstream registers an update listener that reloads the entry on **any**
config-entry change and calls unload+setup by hand. That is incompatible
with this fork's refresh-token persistence: every login rotated the token,
which fired the listener, which triggered the next login — a self-sustaining
storm (seen 2026-12-24: ~6,000 setup attempts in 20 minutes) that hit
SmartRent/Cloudflare's HTTP 429 rate limiter and left every SmartRent entity
`unavailable`. The listener is now registered once per entry lifetime,
ignores token-only data writes (`reload_guard.py`, unit-tested in
`tests/test_reload_guard.py`), and routes real configuration changes through
HA's native `async_schedule_reload()` instead of re-entering setup directly.
HTTP 429 during login now logs an explicit warning naming the multi-client
rate-limit cause.
