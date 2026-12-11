# PBIX Server

PBIX Server is a FastAPI/SQLite and React dashboard for administering an Asterisk 20 PJSIP + `chan_dongle` installation. Demo mode defaults off, the SQLite database starts without sample extensions, and each PBX-changing capability remains disabled until explicitly enabled.

## Project and license status

- Developer: **Md Omor Faruk**.
- This project is licensed under the MIT License; see [LICENSE](./LICENSE).
- See [CONTRIBUTING.md](./CONTRIBUTING.md) for development and contribution expectations and [SECURITY.md](./SECURITY.md) for handling security reports.
- For Ubuntu installation commands, Asterisk/chan_dongle setup, protected environment setup, first-run verification, and staged feature enablement, see the [Installation and First-Run Guide](./IMPLEMENTATION_PLAN.md).
- Automated checks run the backend tests and frontend production build on pushes and pull requests.

## Safety and current limitations

- The dashboard operates against the configured Asterisk AMI, PBX files, and local SQLite database. Read-only status is available when AMI is configured; each operational capability remains separately disabled until its corresponding server-side setting is reviewed and enabled.
- Live integration must be tested against the target installation. Imported endpoints are protected by default and are not used to generate or overwrite endpoint configuration unless explicitly managed.
- The backend writes only dashboard-managed include files and adds includes to `pjsip.conf` / `extensions.conf` after snapshotting the existing files. The root-only Ubuntu initializer merges conservative chan_dongle defaults without replacing device mappings.
- Config writes are disabled unless `PBIX_CONFIG_WRITE_ENABLED=1`; the service runs as the `asterisk` user, not root. `/etc/asterisk` must permit atomic replacement (directory write access), which is a sensitive privilege. Review the tradeoff and apply the narrowest workable ACL/ownership policy before enabling; do not recursively change permissions on the Asterisk configuration tree.
- SIP endpoint creation has its own opt-in `PBIX_ENDPOINT_CREATE_ENABLED=1` switch. It is effective only when the backend runs on the PBX host, can read `pjsip.conf`, and can write the Asterisk config directory; it does not enable network, routing, or backup writes. Imported numeric endpoints are discovered from `PBIX_PJSIP_CUSTOM_PATH` and live AMI output; dashboard-managed endpoints remain in a separate generated include.
- Endpoint configuration changes, group membership and priorities, and inbound routing require `PBIX_CONFIG_WRITE_ENABLED=1`. Group priorities are synchronized to AstDB; applied department routes ring registered members one at a time in strict priority order.
- The authenticated **Reload PBX** control is disabled unless `PBIX_RELOAD_ENABLED=1`. Its only commands are `dialplan reload` and `module reload res_pjsip.so`; it never reloads, resets, or unloads `chan_dongle`.
- Set `PBIX_PUBLIC_IP`, `PBIX_PRIVATE_IP`, `PBIX_VPN_IP`, and comma-separated `PBIX_LOCAL_SUBNETS` in the service environment or configure them in Network settings. Applying static or DDNS settings writes PJSIP transport NAT options and local networks after explicit config-write enablement.
- `scripts/setup_ubuntu.sh` builds and installs the app, creates its private environment/database/recording directories, installs the AGI helpers, initializes safe includes, and applies conservative chan_dongle and CSV CDR defaults. The separate `init_includes.sh` is available for reviewed include-only setup.
- Priority routes compile to the isolated `[pbix-from-gsm]` context and support a separate business-hours/after-hours route. The initialized `[pbix-incoming]` context dispatches voice, SMS, and USSD events to PBIX handlers; review existing per-device `context=` overrides before applying setup.
- Dynamic DNS and transport updates cannot be validated against this machine’s actual transport names or Asterisk configuration until deployed on the target PBX. Do not enable configuration writes until reviewing the generated files and testing a maintenance window.
- The router checklist is informational. Confirm the actual SIP/RTP bind addresses, RTP range, firewall, NAT, and trusted source restrictions for the target installation before opening ports.
- The SIP Users page discovers numeric PJSIP endpoints through read-only AMI commands on load or refresh. Newly discovered endpoints are shown as protected; assigning one to a department updates its dashboard membership and AstDB priority slots but does not rewrite its PJSIP endpoint configuration.
- The SIP Users page creates, updates, and deletes dashboard-managed endpoints. Creating endpoints requires `PBIX_ENDPOINT_CREATE_ENABLED=1`; editing/deleting managed endpoints requires `PBIX_CONFIG_WRITE_ENABLED=1`. Removing an unmanaged imported record removes its dashboard row only; if it has a group assignment, AstDB cleanup also requires config writes.
- The SMS & integrations page can send an individual outbound SMS. Bulk messaging stores campaigns in SQLite and sends recipients sequentially through `dongle0`, with progress, per-recipient failures, and cancellation of recipients that have not started. There is no application-defined recipient or daily cap; SIM, carrier, and network policies may still limit throughput. An interrupted in-flight SMS is marked as delivery-unknown after restart to avoid an automatic duplicate. Voice options remain preview-only. Live SMS requires `PBIX_SMS_SEND_ENABLED=1` plus working AMI and `chan_dongle` access. This SMS-only switch does not enable calls or dongle controls.
- The GSM dongle page includes a SIM dial pad. A call first rings a selected PJSIP extension; after that phone answers, Asterisk dials `Dongle/dongle0/<number>` and bridges the audio. The dashboard browser is not the audio endpoint. Calls require `PBIX_LIVE_ACTIONS_ENABLED=1`, a registered PJSIP phone, working `chan_dongle`, and an AMI account permitted to Originate calls. Confirm outbound routing, destination policy, and call charges on the target PBX before enabling it.
- The SMS inbox stores incoming user messages and carrier/operator alerts, including short and alphanumeric sender IDs. Setup installs the AGI helper and configures the dongle context; verify carrier-specific encoding and formatting on the modem/operator.
- The call-routing builder routes sequentially to a department or an individual SIP extension, with department members ordered by AstDB priority. Applying a route writes the isolated PBIX contexts and recording dialplan; it does not provide an IVR greeting/menu.
- Bulk messaging lets an authenticated admin select SMS targets from conversation numbers and manual phone numbers, and optionally choose SIP extensions or phone numbers for a voice-only preview. SMS delivery requires a separate final confirmation; voice selections are never sent or called. The persistent queue handles large campaigns one recipient at a time and continues after individual failures. Preview mode only validates and summarizes selections without issuing AMI actions.
- Live call status and dongle features require a correctly scoped AMI account. In live mode, CDR browsing imports Asterisk's `cdr_csv` `Master.csv` into the dashboard database. Historical records are imported when the CSV source is first available; enabling CSV logging now cannot recover calls Asterisk did not previously record.

## Local development

1. Copy `.env.example` to `.env`. Set `PBIX_ADMIN_USERNAME`, a unique strong `PBIX_ADMIN_PASSWORD`, and `PBIX_SESSION_SECRET`. Configure AMI credentials for live PBX status and generate a Fernet key with:

   ```sh
   python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'
   ```

2. Install and start the API:

   ```sh
   python -m venv .venv
   . .venv/bin/activate
   pip install -r backend/requirements.txt
   uvicorn pbix_server.main:app --app-dir backend --reload --env-file .env
   ```

3. Start the frontend in another terminal:

   ```sh
   cd frontend
   npm install
   npm run dev
   ```

The frontend dev server proxies `/api` to `http://127.0.0.1:8000`. Configure HTTPS/reverse proxying before exposing the UI beyond localhost. The production systemd unit template is in `scripts/pbix-dashboard.service`; it assumes an installation under `/opt/pbix-server` and runs the API as the `asterisk` user. Review the unit and set narrow file permissions for your PBX rather than running the web API as root.

The backend uses SQLite at `PBIX_DB_PATH`. Vercel can host the built frontend as static assets, but a Vercel-only deployment cannot reach a backend bound to `127.0.0.1` on your PBX. Keep the backend on the PBX or a private reachable host and expose it only through a secured reverse proxy/VPN; do not expose AMI port `5038` publicly.

## Fresh Ubuntu installation on another PBX

For the full first-run guide, see [Installation and First-Run Guide](./IMPLEMENTATION_PLAN.md). The automated setup assumes a fresh Ubuntu PBX host. `chan_dongle` must be installed from a source compatible with the host's exact Asterisk version because Ubuntu's standard Asterisk package does not provide it.

Install a separate PBIX Server service on each PBX; you do not need a new GitHub project or a copy of the first PBX's database/configuration. Each installation has its own environment file, database, and AMI connection.

1. Clone the repository to the path expected by the supplied systemd unit:

   ```sh
   sudo apt update
   sudo apt install -y git
   sudo git clone https://github.com/gmomorfaruk/pbx_dashboard.git /opt/pbix-server
   ```

   The installer installs Asterisk if needed. Install a `chan_dongle` module compatible with that exact Asterisk version, configure the dongle's stable device mappings, then run the idempotent installer:

   ```sh
   sudo /opt/pbix-server/scripts/setup_ubuntu.sh
   ```

   The installer checks the Asterisk configuration files and service account, builds the app, creates private paths, installs SMS/USSD AGI helpers, initializes safe includes, and merges conservative `resetdongle=no`, `smsaspdu=yes`, `disablesms=no`, and CDR CSV settings. It does not reload chan_dongle unless explicitly passed `--reload-chan-dongle`. On Ubuntu releases whose Node.js package is older than 18, install Node.js 18+ from a trusted source before running the installer.

2. The installer writes `/etc/pbix-dashboard.env` with mode `0640`, generates a unique admin username/password and session/encryption/hook secrets when needed, and prints the initial login once. Save it securely. It keeps all feature switches off, sets `PBIX_DEMO_MODE=0`, and places the database outside the Git checkout. Add a restricted AMI user/password to that file and restart the service:

   ```sh
   sudoedit /etc/pbix-dashboard.env
   sudo systemctl restart pbix-dashboard.service
   ```

3. Verify service/API, permissions, CDR backend, dialplan, and dongle status:

   ```sh
   sudo systemctl --no-pager --full status pbix-dashboard.service
   curl --fail http://127.0.0.1:8000/api/health
   sudo -u asterisk test -r /etc/asterisk/pjsip_users_custom.conf
   sudo -u asterisk test -w /var/log/asterisk/cdr-csv
   sudo -u asterisk test -w /var/spool/asterisk/monitor
   sudo asterisk -rx 'dialplan show pbix-incoming'
   sudo asterisk -rx 'cdr show status'
   sudo asterisk -rx 'dongle show devices'
   ```

   The API listens only on localhost. Use an SSH tunnel or HTTPS reverse proxy/VPN; do not expose ports `8000` or `5038` directly to the internet. A dongle config update does not trigger a device reload by default. Review it and apply it in a maintenance window, or explicitly request `--reload-chan-dongle` during setup. To grant the service directory-write access needed for opt-in config writes, rerun setup with `--enable-config-writes`, then separately review and enable the environment flags.

## Updating an Ubuntu PBX installation

For repeatable updates, install the project as a Git checkout on the PBX, configure its upstream branch, and keep the systemd service `WorkingDirectory` set to that checkout's root.

The updater requires `git`, Node.js/npm, the project's `.venv`, and systemd. Review the script and service configuration for your installation before running it from an authorized shell on the PBX:

```sh
cd /path/to/pbix-server
./scripts/update.sh
```

It refuses a dirty or non-Git checkout, fast-forward pulls the configured upstream, installs backend requirements and lockfile-pinned frontend dependencies, builds the frontend into a staging directory, preserves the previous frontend build, restarts the matching `pbix-server.service` or `pbix-dashboard.service`, and checks `/api/health`. If more than one supported service is installed, set `PBIX_SERVICE_NAME` explicitly. Set `PBIX_UPDATE_HEALTH_URL` if the API health endpoint is not at `http://127.0.0.1:8000/api/health`.

The updater does not edit `.env`, database contents, Asterisk files, or live-action flags. Keep the environment-specific settings and secrets outside Git. The included systemd unit is a least-privilege template; the current PBX unit must be reviewed separately, especially if it runs the API as root.

## Tests

Run the backend tests and frontend production build before submitting changes:

```sh
cd backend && python -m pytest
cd ../frontend && npm ci && npm run build
```

## CDR CSV analytics

The Ubuntu installer merges `enable=yes`, `loguniqueid=yes`, and `usegmtime=yes` into `/etc/asterisk/cdr.conf` without replacing unrelated settings and snapshots an existing file first. The standard output is `/var/log/asterisk/cdr-csv/Master.csv`. Verify `cdr_csv.so` is loaded and `cdr show status` lists the CSV backend before relying on analytics.

Set `PBIX_CDR_CSV_PATH` in `/etc/pbix-dashboard.env` if the PBX uses a different log directory. The installer uses UTC timestamps. The PBIX service user must be able to read the CSV. Live CDR endpoints return an explicit service error when the configured file is missing or unreadable, rather than presenting an empty report as if collection were working. Import is incremental and deduplicated across repeated requests and log rotation.

## Deploying includes (opt-in)

Inspect the existing base configuration and AMI setup first. Run `sudo scripts/init_includes.sh` when only include files are needed. The Ubuntu setup script runs the initializer and creates the managed include files with `asterisk:asterisk` ownership and mode `0640`. Atomic replacement requires write access to the config directory. This is not granted by default; `--enable-config-writes` grants an ACL to the `asterisk` user, but environment flags remain off and should only be enabled after review.

`scripts/backup_restore.sh list|backup|restore <filename>` provides root-only filesystem snapshots. Restored files must be reviewed and reloaded through the dashboard/AMI; the helper does not restart Asterisk. The setup script installs SMS and USSD AGI helpers at `/usr/local/lib/pbix-dashboard/`; they read `PBIX_HOOK_TOKEN` from `/etc/pbix-dashboard.env` and post to the local API without invoking a shell or interpolating modem text into a command.

## Using PBIX Server from another project

PBIX Server is an application you run as a separate service, not a Python or npm library to import into your project. Start it using the [local development steps](#local-development) for testing or deploy it on a private host for production. Your application can then call its HTTP API.

To send SMS notifications from your app:

1. Sign in to PBIX Server and open **SMS & integrations**.
2. Generate an API key and copy it immediately; the full key is shown only once. Store it as a secret in your application server, not in browser code or source control. Revoke it from the same page if it is exposed or no longer needed.
3. Send a request to the PBIX Server URL:

```json
{"to":"8801XXXXXXXXX","message":"Your ticket has been updated.","source":"whmcs"}
```

For example, from a backend service:

```sh
curl -X POST "https://pbx.example.com/api/v1/messages/send" \
  -H "Authorization: Bearer ${PBIX_API_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"to":"8801XXXXXXXXX","message":"Your ticket has been updated.","source":"my-app"}'
```

SMS requires `PBIX_SMS_SEND_ENABLED=1` and a correctly configured AMI connection; keep PBIX Server and its API reachable only over a trusted private network or HTTPS. The API returns a successful send only after Asterisk confirms that the message was queued.

The incoming hook is `POST /api/hooks/incoming-sms` and requires `X-Hook-Token`. It accepts `from` plus `sms_base64` (or `SMS_BASE64`) and stores decoded messages. Set `PBIX_OUTBOUND_WEBHOOK_URL` to forward inbound replies. Configure the dialplan-side hook explicitly after reviewing the existing chan_dongle SMS context and `[pbix-sms-hook]`; do not paste untrusted caller/message data into shell commands.
