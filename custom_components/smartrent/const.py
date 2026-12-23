DOMAIN = "smartrent"
PROPER_NAME = "SmartRent"
CONFIGURATION_URL = "https://control.smartrent.com/login"

CONF_PASSWORD = "password"
CONF_USERNAME = "username"
CONF_TOKEN = "token"
# --- Fork additions: persistent 2FA auth -------------------------------------
# Base32 TOTP secret from the SmartRent 2FA enrollment (the key scanned into
# an authenticator app). Stored on the config entry (data/options) or in the
# fallback file below.
CONF_TOTP_SECRET = "totp_secret"
# Persisted smartrent-py refresh token + timestamp, so a HA restart can
# re-authenticate via POST /api/v2/tokens without a password login.
CONF_REFRESH_TOKEN = "sr_refresh_token"
CONF_REFRESH_SAVED_AT = "sr_refresh_saved_at"
# Fallback location for the TOTP secret when it must not live in the config
# entry: first non-comment line of <HA config dir>/smartrent-totp.txt.
TOTP_SECRET_FILE = "smartrent-totp.txt"
# Older persisted refresh tokens than this are not trusted at boot; go
# straight to the (still unattended) password+TOTP login.
REFRESH_TOKEN_MAX_AGE_DAYS = 6
# ----------------------------------------------------------------------------

PLATFORMS = ["binary_sensor", "climate", "light", "lock", "sensor", "switch"]
STARTUP_MESSAGE = f"Starting setup for {DOMAIN}"
