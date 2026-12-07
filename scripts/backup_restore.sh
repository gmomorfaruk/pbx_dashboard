#!/usr/bin/env bash
set -euo pipefail

ASTERISK_DIR="${ASTERISK_CONFIG_DIR:-/etc/asterisk}"
BACKUP_DIR="${ASTERISK_BACKUP_DIR:-/var/backups/asterisk-dashboard}"
ASTERISK_SERVICE_USER="${ASTERISK_SERVICE_USER:-asterisk}"
ASTERISK_GROUP="${ASTERISK_GROUP:-asterisk}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run this helper as root." >&2
  exit 1
fi
install -d -o "${ASTERISK_SERVICE_USER}" -g "${ASTERISK_GROUP}" -m 0750 "${BACKUP_DIR}"

case "${1:-}" in
  list)
    find "${BACKUP_DIR}" -maxdepth 1 -type f -name '*.bak' -printf '%f\n' | sort -r
    ;;
  backup)
    stamp="$(date -u +%Y%m%dT%H%M%SZ)"
    for name in pjsip.conf extensions.conf dnsmgr.conf pjsip_transport_custom.conf pjsip_users_custom.conf extensions_custom.conf; do
      if [[ -f "${ASTERISK_DIR}/${name}" ]]; then
        cp -p "${ASTERISK_DIR}/${name}" "${BACKUP_DIR}/${name}.${stamp}.bak"
        chown "${ASTERISK_SERVICE_USER}:${ASTERISK_GROUP}" "${BACKUP_DIR}/${name}.${stamp}.bak"
        chmod 0600 "${BACKUP_DIR}/${name}.${stamp}.bak"
      fi
    done
    echo "Snapshot saved under ${BACKUP_DIR}"
    ;;
  restore)
    name="${2:-}"
    case "${name}" in
      pjsip.conf.*.bak|extensions.conf.*.bak|dnsmgr.conf.*.bak|pjsip_transport_custom.conf.*.bak|pjsip_users_custom.conf.*.bak|extensions_custom.conf.*.bak) ;;
      *)
        echo "Provide a backup filename for a supported Asterisk config file." >&2
        exit 2
        ;;
    esac
    if [[ "${name}" == */* || ! -f "${BACKUP_DIR}/${name}" || -L "${BACKUP_DIR}/${name}" ]]; then
      echo "Backup not found or invalid: ${name}" >&2
      exit 1
    fi
    case "${name}" in
      pjsip.conf.*) target="pjsip.conf" ;;
      extensions.conf.*) target="extensions.conf" ;;
      dnsmgr.conf.*) target="dnsmgr.conf" ;;
      pjsip_transport_custom.conf.*) target="pjsip_transport_custom.conf" ;;
      pjsip_users_custom.conf.*) target="pjsip_users_custom.conf" ;;
      extensions_custom.conf.*) target="extensions_custom.conf" ;;
    esac
    tmp="$(mktemp "${ASTERISK_DIR}/.${target}.XXXXXX")"
    cp -p "${BACKUP_DIR}/${name}" "${tmp}"
    mv -f "${tmp}" "${ASTERISK_DIR}/${target}"
    echo "Restored ${target}. Reload it through the PBIX dashboard/AMI after reviewing the change."
    ;;
  *)
    echo "Usage: $0 {list|backup|restore BACKUP_FILENAME}" >&2
    exit 2
    ;;
esac
