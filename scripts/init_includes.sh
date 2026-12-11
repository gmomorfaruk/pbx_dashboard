#!/usr/bin/env bash
set -euo pipefail

ASTERISK_DIR="${ASTERISK_CONFIG_DIR:-/etc/asterisk}"
BACKUP_DIR="${ASTERISK_BACKUP_DIR:-/var/backups/asterisk-dashboard}"
ASTERISK_SERVICE_USER="${ASTERISK_SERVICE_USER:-asterisk}"
ASTERISK_GROUP="${ASTERISK_GROUP:-asterisk}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run this initializer as root." >&2
  exit 1
fi

for base in pjsip.conf extensions.conf; do
  if [[ ! -f "${ASTERISK_DIR}/${base}" ]]; then
    echo "Required file is missing: ${ASTERISK_DIR}/${base}; no files changed." >&2
    exit 1
  fi
  if [[ -L "${ASTERISK_DIR}/${base}" ]]; then
    echo "Refusing to edit symlinked Asterisk config: ${ASTERISK_DIR}/${base}" >&2
    exit 1
  fi
done

if ! id "${ASTERISK_SERVICE_USER}" >/dev/null 2>&1 || ! getent group "${ASTERISK_GROUP}" >/dev/null; then
  echo "Asterisk service user/group not found: ${ASTERISK_SERVICE_USER}:${ASTERISK_GROUP}" >&2
  exit 1
fi
install -d -o "${ASTERISK_SERVICE_USER}" -g "${ASTERISK_GROUP}" -m 0750 "${BACKUP_DIR}"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"

ensure_include() {
  local base="$1" managed="$2" directive="#include \"${managed}\""
  local target="${ASTERISK_DIR}/${base}"
  if grep -Fqx "${directive}" "${target}"; then
    echo "Already included: ${managed}"
    return
  fi
  cp -p "${target}" "${BACKUP_DIR}/${base}.${stamp}.bak"
  chown "${ASTERISK_SERVICE_USER}:${ASTERISK_GROUP}" "${BACKUP_DIR}/${base}.${stamp}.bak"
  chmod 0600 "${BACKUP_DIR}/${base}.${stamp}.bak"
  local tmp
  tmp="$(mktemp "${ASTERISK_DIR}/.${base}.XXXXXX")"
  cp -p "${target}" "${tmp}"
  printf '\n%s\n' "${directive}" >>"${tmp}"
  mv -f "${tmp}" "${target}"
  echo "Added ${managed}; backup: ${BACKUP_DIR}/${base}.${stamp}.bak"
}

ensure_managed_file() {
  local name="$1"
  local target="${ASTERISK_DIR}/${name}"
  if [[ -e "${target}" ]]; then
    if [[ -L "${target}" || ! -f "${target}" ]]; then
      echo "Refusing to use a non-regular managed file: ${target}" >&2
      exit 1
    fi
    chown "${ASTERISK_SERVICE_USER}:${ASTERISK_GROUP}" "${target}"
    chmod 0640 "${target}"
    return
  fi
  : >"${BACKUP_DIR}/${name}.${stamp}.bak"
  chown "${ASTERISK_SERVICE_USER}:${ASTERISK_GROUP}" "${BACKUP_DIR}/${name}.${stamp}.bak"
  chmod 0600 "${BACKUP_DIR}/${name}.${stamp}.bak"
  local tmp
  tmp="$(mktemp "${ASTERISK_DIR}/.${name}.XXXXXX")"
  if [[ "${name}" == "extensions_custom.conf" ]]; then
    cat >"${tmp}" <<'EOF'
; Managed by PBIX Server. Do not edit the existing base configuration here.
[pbix-from-gsm]
exten => s,1,NoOp(PBIX inbound GSM route)
 same => n,MixMonitor(/var/spool/asterisk/monitor/${UNIQUEID}.wav)
 same => n,Hangup()

[pbix-sms-hook]
exten => sms,1,NoOp(Forward inbound dongle SMS to PBIX API)
 same => n,Set(AGIENV(SMS_BASE64)=${SMS_BASE64})
 same => n,AGI(/usr/local/lib/pbix-dashboard/incoming_sms_agi.py)
 same => n,Hangup()

[pbix-ussd-hook]
exten => ussd,1,NoOp(Forward incoming dongle USSD response to PBIX API)
 same => n,Set(AGIENV(USSD_BASE64)=${USSD_BASE64})
 same => n,Set(AGIENV(USSD_TYPE)=${USSD_TYPE})
 same => n,Set(AGIENV(DONGLENAME)=${DONGLENAME})
 same => n,AGI(/usr/local/lib/pbix-dashboard/incoming_ussd_agi.py)
 same => n,Hangup()

[pbix-incoming]
include => pbix-from-gsm
include => pbix-sms-hook
include => pbix-ussd-hook
EOF
  else
    printf '; Managed by PBIX Server. Do not edit the existing base configuration here.\n' >"${tmp}"
  fi
  chown "${ASTERISK_SERVICE_USER}:${ASTERISK_GROUP}" "${tmp}"
  chmod 0640 "${tmp}"
  mv -f "${tmp}" "${target}"
  echo "Created ${target}; recorded an empty pre-change snapshot."
}

ensure_managed_file pjsip_transport_custom.conf
ensure_managed_file pjsip_users_custom.conf
ensure_managed_file extensions_custom.conf
ensure_include pjsip.conf pjsip_transport_custom.conf
ensure_include pjsip.conf pjsip_users_custom.conf
ensure_include extensions.conf extensions_custom.conf

echo "Includes are initialized. No base contexts, SIP users, or dongle settings were edited."
