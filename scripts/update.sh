#!/usr/bin/env bash
set -Eeuo pipefail

fail() {
  printf 'PBIX update failed: %s\n' "$*" >&2
  exit 1
}

if (( EUID != 0 )); then
  fail "run this script from an authorized root shell; it updates the systemd service"
fi

APP_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
FRONTEND_DIR="$APP_DIR/frontend"
DIST_DIR="$FRONTEND_DIR/dist"
PYTHON="$APP_DIR/.venv/bin/python"
HEALTH_URL="${PBIX_UPDATE_HEALTH_URL:-http://127.0.0.1:8000/api/health}"
BUILD_DIR=""
BACKUP_DIR=""

cleanup() {
  if [[ -n "$BUILD_DIR" && -d "$BUILD_DIR" ]]; then
    rm -rf -- "$BUILD_DIR" || printf 'Could not remove temporary build directory: %s\n' "$BUILD_DIR" >&2
  fi
  if [[ -n "$BACKUP_DIR" && -d "$BACKUP_DIR" && ! -e "$DIST_DIR" ]]; then
    mv -- "$BACKUP_DIR" "$DIST_DIR" || printf 'Could not restore the previous frontend build from: %s\n' "$BACKUP_DIR" >&2
  fi
}
trap cleanup EXIT

for command_name in git npm systemctl mktemp mv; do
  command -v "$command_name" >/dev/null 2>&1 || fail "required command not found: $command_name"
done

[[ -x "$PYTHON" ]] || fail "virtualenv Python not found at $PYTHON"
[[ -f "$FRONTEND_DIR/package-lock.json" ]] || fail "frontend package-lock.json is missing"

SERVICE="${PBIX_SERVICE_NAME:-}"
if [[ -z "$SERVICE" ]]; then
  for candidate in pbix-server.service pbix-dashboard.service; do
    if systemctl cat "$candidate" >/dev/null 2>&1; then
      [[ -z "$SERVICE" ]] || fail "multiple PBIX services found; set PBIX_SERVICE_NAME explicitly"
      SERVICE="$candidate"
    fi
  done
fi
[[ -n "$SERVICE" ]] || fail "PBIX systemd service not found; set PBIX_SERVICE_NAME"
systemctl cat "$SERVICE" >/dev/null 2>&1 || fail "systemd service not found: $SERVICE"

SERVICE_DIR="$(systemctl show --property=WorkingDirectory --value "$SERVICE")"
[[ -n "$SERVICE_DIR" && -d "$SERVICE_DIR" ]] || fail "service has no usable WorkingDirectory: $SERVICE"
SERVICE_DIR="$(cd -- "$SERVICE_DIR" && pwd -P)"
[[ "$SERVICE_DIR" == "$APP_DIR" ]] || fail "service WorkingDirectory ($SERVICE_DIR) does not match this checkout ($APP_DIR)"

git_cmd() {
  git -c "safe.directory=$APP_DIR" -C "$APP_DIR" "$@"
}

git_cmd rev-parse --is-inside-work-tree >/dev/null 2>&1 || fail "this installation is not a Git checkout; clone the published repository before using the updater"
[[ -z "$(git_cmd status --porcelain)" ]] || fail "Git checkout has local changes; commit or back them up before updating"
git_cmd rev-parse --abbrev-ref --symbolic-full-name '@{upstream}' >/dev/null 2>&1 || fail "current Git branch has no upstream; configure its remote tracking branch first"

printf 'Updating source from the configured Git upstream...\n'
git_cmd pull --ff-only

printf 'Installing backend dependencies...\n'
"$PYTHON" -m pip install --disable-pip-version-check -r "$APP_DIR/backend/requirements.txt"

BUILD_DIR="$(mktemp -d "$FRONTEND_DIR/.dist-build.XXXXXX")"
printf 'Building frontend assets...\n'
npm --prefix "$FRONTEND_DIR" ci
npm --prefix "$FRONTEND_DIR" run build -- --outDir "$BUILD_DIR"
[[ -s "$BUILD_DIR/index.html" ]] || fail "frontend build did not produce index.html"

if [[ -e "$DIST_DIR" ]]; then
  BACKUP_DIR="$FRONTEND_DIR/.dist-backup-$(date +%Y%m%d-%H%M%S)"
  [[ ! -e "$BACKUP_DIR" ]] || fail "frontend backup path already exists: $BACKUP_DIR"
  mv -- "$DIST_DIR" "$BACKUP_DIR"
fi
if ! mv -- "$BUILD_DIR" "$DIST_DIR"; then
  if [[ -n "$BACKUP_DIR" && -d "$BACKUP_DIR" && ! -e "$DIST_DIR" ]]; then
    mv -- "$BACKUP_DIR" "$DIST_DIR" || fail "could not restore the previous frontend build from $BACKUP_DIR"
    BACKUP_DIR=""
  fi
  fail "could not activate the new frontend build"
fi
BUILD_DIR=""

printf 'Restarting %s...\n' "$SERVICE"
systemctl restart "$SERVICE"
if ! systemctl is-active --quiet "$SERVICE"; then
  systemctl --no-pager --full status "$SERVICE" || true
  fail "$SERVICE did not become active; previous frontend build is backed up at ${BACKUP_DIR:-not available}"
fi

healthy=0
for _ in {1..15}; do
  if "$PYTHON" -c 'import sys, urllib.request; response = urllib.request.urlopen(sys.argv[1], timeout=3); response.read(); assert response.status == 200' "$HEALTH_URL" >/dev/null 2>&1; then
    healthy=1
    break
  fi
  sleep 1
done
if (( healthy == 0 )); then
  systemctl --no-pager --full status "$SERVICE" || true
  fail "health check failed at $HEALTH_URL; previous frontend build is backed up at ${BACKUP_DIR:-not available}"
fi

printf 'Update complete. Service %s is active and the health check passed.\n' "$SERVICE"
printf 'Previous frontend build backup: %s\n' "${BACKUP_DIR:-none}"
