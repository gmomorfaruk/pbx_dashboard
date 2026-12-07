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
    return
  fi
  : >"${BACKUP_DIR}/${name}.${stamp}.bak"
  chown "${ASTERISK_SERVICE_USER}:${ASTERISK_GROUP}" "${BACKUP_DIR}/${name}.${stamp}.bak"
  chmod 0600 "${BACKUP_DIR}/${name}.${stamp}.bak"
  local tmp
  tmp="$(mktemp "${ASTERISK_DIR}/.${name}.XXXXXX")"
  printf '; Managed by PBIX Server. Do not edit the existing base configuration here.\n' >"${tmp}"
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
