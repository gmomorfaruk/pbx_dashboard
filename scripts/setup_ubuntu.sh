#!/usr/bin/env bash
set -Eeuo pipefail

fail() {
  printf 'PBIX Ubuntu setup failed: %s\n' "$*" >&2
  exit 1
}

if (( EUID != 0 )); then
  fail "run this script as root"
fi

RELOAD_DONGLE=0
ENABLE_CONFIG_WRITES=0
for option in "$@"; do
  case "$option" in
    --reload-chan-dongle) RELOAD_DONGLE=1 ;;
    --enable-config-writes) ENABLE_CONFIG_WRITES=1 ;;
    *) fail "unknown option: $option" ;;
  esac
done

APP_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
[[ "$APP_DIR" == "/opt/pbix-server" ]] || fail "install or clone the checkout at /opt/pbix-server before running setup"
[[ -f "$APP_DIR/backend/requirements.txt" && -f "$APP_DIR/frontend/package-lock.json" ]] || fail "repository files are incomplete"

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y asterisk acl curl git nodejs npm openssl python3 python3-pip python3-venv

id asterisk >/dev/null 2>&1 || fail "the Asterisk service account was not created by package installation"
getent group asterisk >/dev/null || fail "the Asterisk group is missing"
ASTERISK_DIR="${ASTERISK_CONFIG_DIR:-/etc/asterisk}"
[[ "$ASTERISK_DIR" == "/etc/asterisk" ]] || fail "custom Asterisk config paths require a matching systemd unit; setup currently supports /etc/asterisk"
for base in pjsip.conf extensions.conf; do
  [[ -f "$ASTERISK_DIR/$base" ]] || fail "required Asterisk config is missing: $ASTERISK_DIR/$base"
done

python3 --version
node --version
npm --version
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else "Python 3.10 or later is required")'
node -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 18 ? 0 : 1)' \
  || fail "Node.js 18 or later is required; install a supported release and rerun setup"
python3 -m venv "$APP_DIR/.venv"
"$APP_DIR/.venv/bin/python" -m pip install --disable-pip-version-check -r "$APP_DIR/backend/requirements.txt"
npm --prefix "$APP_DIR/frontend" ci
npm --prefix "$APP_DIR/frontend" run build

install -d -o asterisk -g asterisk -m 0750 /var/lib/pbix-dashboard
install -d -o asterisk -g asterisk -m 0750 /var/backups/asterisk-dashboard
install -d -o asterisk -g asterisk -m 0750 /var/spool/asterisk/monitor
install -d -o asterisk -g asterisk -m 0750 /var/log/asterisk/cdr-csv
install -d -o root -g asterisk -m 0750 /usr/local/lib/pbix-dashboard
install -o root -g asterisk -m 0750 "$APP_DIR/scripts/incoming_sms_agi.py" /usr/local/lib/pbix-dashboard/incoming_sms_agi.py
install -o root -g asterisk -m 0750 "$APP_DIR/scripts/incoming_ussd_agi.py" /usr/local/lib/pbix-dashboard/incoming_ussd_agi.py

ENV_FILE=/etc/pbix-dashboard.env
if [[ ! -e "$ENV_FILE" ]]; then
  install -o root -g asterisk -m 0640 "$APP_DIR/.env.example" "$ENV_FILE"
fi
PBIX_ENV_FILE="$ENV_FILE" PBIX_TEMPLATE="$APP_DIR/.env.example" "$APP_DIR/.venv/bin/python" - <<'PY'
import os
import grp
import re
import secrets
import tempfile
from pathlib import Path

from cryptography.fernet import Fernet

path = Path(os.environ["PBIX_ENV_FILE"])
template = Path(os.environ["PBIX_TEMPLATE"])
values: dict[str, str] = {}
for line in template.read_text(encoding="utf-8").splitlines():
    key, separator, value = line.partition("=")
    if separator:
        values[key] = value
lines = path.read_text(encoding="utf-8").splitlines()
existing = {}
for line in lines:
    key, separator, value = line.partition("=")
    if separator and key:
        existing[key] = value
for key, value in values.items():
    existing.setdefault(key, value)

generated_credentials = False
if not existing.get("PBIX_ADMIN_USERNAME"):
    existing["PBIX_ADMIN_USERNAME"] = os.environ.get("PBIX_ADMIN_USERNAME") or f"pbix-{secrets.token_hex(4)}"
    generated_credentials = True
if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,128}", existing["PBIX_ADMIN_USERNAME"]):
    raise SystemExit("PBIX_ADMIN_USERNAME must use letters, digits, dot, underscore, @, or hyphen")
if not existing.get("PBIX_ADMIN_PASSWORD") or existing["PBIX_ADMIN_PASSWORD"].startswith("replace-"):
    existing["PBIX_ADMIN_PASSWORD"] = secrets.token_urlsafe(24)
    generated_credentials = True
if not existing.get("PBIX_SESSION_SECRET") or existing["PBIX_SESSION_SECRET"].startswith("replace-"):
    existing["PBIX_SESSION_SECRET"] = secrets.token_hex(32)
if not existing.get("PBIX_SECRET_KEY"):
    existing["PBIX_SECRET_KEY"] = Fernet.generate_key().decode()
if not existing.get("PBIX_HOOK_TOKEN"):
    existing["PBIX_HOOK_TOKEN"] = secrets.token_hex(32)
if existing.get("AMI_USERNAME", "").startswith("replace-"):
    existing["AMI_USERNAME"] = ""
if existing.get("AMI_PASSWORD", "").startswith("replace-"):
    existing["AMI_PASSWORD"] = ""
existing.update({
    "PBIX_DB_PATH": "/var/lib/pbix-dashboard/pbix_dashboard.db"
    if existing.get("PBIX_DB_PATH") in {"", "./data/pbix_dashboard.db"}
    else existing["PBIX_DB_PATH"],
    "PBIX_PJSIP_CUSTOM_PATH": existing.get("PBIX_PJSIP_CUSTOM_PATH") or "/etc/asterisk/pjsip_users_custom.conf",
    "PBIX_RECORDINGS_DIR": existing.get("PBIX_RECORDINGS_DIR") or "/var/spool/asterisk/monitor",
    "ASTERISK_CONFIG_DIR": existing.get("ASTERISK_CONFIG_DIR") or "/etc/asterisk",
    "ASTERISK_BACKUP_DIR": existing.get("ASTERISK_BACKUP_DIR") or "/var/backups/asterisk-dashboard",
    "PBIX_DEMO_MODE": existing.get("PBIX_DEMO_MODE") or "0",
    "PBIX_CDR_CSV_TIMEZONE": "utc",
})
output = []
written = set()
for line in lines:
    key, separator, _ = line.partition("=")
    if separator and key in existing:
        output.append(f"{key}={existing[key]}")
        written.add(key)
    else:
        output.append(line)
output.extend(f"{key}={value}" for key, value in existing.items() if key not in written)
fd, temporary_name = tempfile.mkstemp(prefix=".pbix-dashboard.env.", dir=path.parent)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as file:
        file.write("\n".join(output) + "\n")
        file.flush()
        os.fsync(file.fileno())
    os.chmod(temporary_name, 0o640)
    os.chown(temporary_name, 0, grp.getgrnam("asterisk").gr_gid)
    os.replace(temporary_name, path)
finally:
    if os.path.exists(temporary_name):
        os.unlink(temporary_name)
if generated_credentials:
    print(f"Generated initial PBIX administrator username: {existing['PBIX_ADMIN_USERNAME']}")
    print(f"Generated initial PBIX administrator password (save it now): {existing['PBIX_ADMIN_PASSWORD']}")
PY
chown root:asterisk "$ENV_FILE"
chmod 0640 "$ENV_FILE"
python3 - "$ENV_FILE" <<'PY'
import sys
from pathlib import Path

values = {}
for line in Path(sys.argv[1]).read_text(encoding="utf-8").splitlines():
    key, separator, value = line.partition("=")
    if separator:
        values[key] = value
expected = {
    "ASTERISK_CONFIG_DIR": "/etc/asterisk",
    "ASTERISK_BACKUP_DIR": "/var/backups/asterisk-dashboard",
    "PBIX_DB_PATH": "/var/lib/pbix-dashboard/pbix_dashboard.db",
    "PBIX_RECORDINGS_DIR": "/var/spool/asterisk/monitor",
}
invalid = [key for key, value in expected.items() if values.get(key) != value]
if invalid:
    print(f"Custom service paths require a matching systemd unit update: {', '.join(invalid)}", file=sys.stderr)
    raise SystemExit(1)
PY

ASTERISK_CONFIG_DIR="$ASTERISK_DIR" ASTERISK_SERVICE_USER=asterisk ASTERISK_GROUP=asterisk \
  "$APP_DIR/scripts/init_includes.sh"
"$APP_DIR/.venv/bin/python" "$APP_DIR/scripts/configure_chan_dongle.py" "$ASTERISK_DIR/dongle.conf"
"$APP_DIR/.venv/bin/python" "$APP_DIR/scripts/configure_cdr_csv.py" "$ASTERISK_DIR/cdr.conf"

if (( ENABLE_CONFIG_WRITES )); then
  setfacl -m u:asterisk:rwx "$ASTERISK_DIR"
  setfacl -m u:asterisk:rwx /var/backups/asterisk-dashboard
  echo "Granted the Asterisk service account directory-write access for opt-in PBX config changes."
else
  echo "Config write ACLs were not changed. SIP create/edit/delete stays disabled until reviewed permissions are granted."
fi

install -m 0644 "$APP_DIR/scripts/pbix-dashboard.service" /etc/systemd/system/pbix-dashboard.service
systemctl daemon-reload
systemctl enable --now pbix-dashboard.service
systemctl --no-pager --full status pbix-dashboard.service
curl --fail --silent --show-error http://127.0.0.1:8000/api/health
printf '\n'

if command -v asterisk >/dev/null 2>&1 && systemctl is-active --quiet asterisk; then
  asterisk -rx "dialplan reload"
  asterisk -rx "dialplan show pbix-incoming"
  module_status="$(asterisk -rx 'module show like cdr_csv.so')"
  if ! grep -qi 'cdr_csv.so' <<<"$module_status"; then
    asterisk -rx 'module load cdr_csv.so'
  fi
  asterisk -rx "cdr reload"
  asterisk -rx "cdr show status"
  if (( RELOAD_DONGLE )); then
    asterisk -rx "dongle reload now"
  else
    echo "chan_dongle was not reloaded. Review the dongle.conf changes and apply them in a maintenance window."
  fi
fi

echo "PBIX setup complete. Keep live actions, SMS sending, endpoint creation, config writes, and reload disabled until reviewed."
echo "If AMI credentials are unset, configure the restricted account in /etc/pbix-dashboard.env and restart pbix-dashboard.service."
