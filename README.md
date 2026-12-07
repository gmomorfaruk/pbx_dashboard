# PBIX Server

PBIX Server is a FastAPI/SQLite and React dashboard scaffold for administering an Asterisk 20 PJSIP + `chan_dongle` installation. It is intentionally **not connected to or applied to a PBX by default**.

## Project and license status

- Developer: **Md Omor Faruk**.
- This project is licensed under the MIT License; see [LICENSE](./LICENSE).
- See [CONTRIBUTING.md](./CONTRIBUTING.md) for development and contribution expectations and [SECURITY.md](./SECURITY.md) for handling security reports.
- Automated checks run the backend tests and frontend production build on pushes and pull requests.

## Safety and current limitations

- Set `PBIX_DEMO_MODE=1` for the first UI walkthrough. It selects a separate demo SQLite database (`PBIX_DEMO_DB_PATH`), seeds sample extensions, SMS, calls and analytics, and routes PBX controls to explicit simulated responses. It does not connect to AMI, write Asterisk files, send SMS, call configured outbound webhooks, or detect the server's real public IP. Applying network or routing config is rejected even if config writes are enabled.
- The demo database can be deleted independently when you want to reset sample changes. Keep `PBIX_DEMO_MODE=1` enabled until you intentionally move to a separately reviewed live-integration phase.
- Live integration must be tested against the target installation. Imported endpoints are protected by default and are not used to generate or overwrite endpoint configuration unless explicitly managed.
- The backend writes only dashboard-managed include files and adds includes to `pjsip.conf` / `extensions.conf` after snapshotting the existing files. It never writes `dongle.conf`.
- Config writes are disabled unless `PBIX_CONFIG_WRITE_ENABLED=1`; the service runs as the `asterisk` user, not root. `/etc/asterisk` must permit atomic replacement (directory write access), which is a sensitive privilege. Review the tradeoff and apply the narrowest workable ACL/ownership policy before enabling; do not recursively change permissions on the Asterisk configuration tree.
- SIP endpoint creation has its own opt-in `PBIX_ENDPOINT_CREATE_ENABLED=1` switch. It is effective only when the backend runs on the PBX host, can read `pjsip.conf`, and can write the Asterisk config directory; it does not enable network, routing, or backup writes.
- `init_includes.sh` is a separate, opt-in, root-only initializer. It checks both base files exist, snapshots them, creates missing managed files, and adds each include once. It does not migrate or replace existing dialplan rules.
- Priority routes compile to the isolated `[pbix-from-gsm]` context and support a separate business-hours/after-hours route. The app also emits an isolated `[pbix-sms-hook]` AGI context. Link existing `[from-gsm]` rules to these contexts only after inspecting the live dialplan and reviewing the generated contexts; the app deliberately does not override existing GSM routing.
- Dynamic DNS and transport updates cannot be validated against this machine’s actual transport names or Asterisk configuration until deployed on the target PBX. Do not enable configuration writes until reviewing the generated files and testing a maintenance window.
- The router checklist is informational. Confirm the actual SIP/RTP bind addresses, RTP range, firewall, NAT, and trusted source restrictions for the target installation before opening ports.
- In live mode, the SIP Users page discovers numeric PJSIP endpoints through read-only AMI commands on load or refresh. Newly discovered endpoints are shown as protected; assigning one to a department stores only its local dashboard record and does not change Asterisk configuration.
- The SIP Users page can create demo entries, assign SIP users to departments, and delete demo entries. In live mode, new endpoints require `PBIX_ENDPOINT_CREATE_ENABLED=1` plus readable/writable Asterisk config and backup paths; this is separate from the live-actions read-only setting. Removing an unmanaged imported record only removes its local dashboard row; it does not change Asterisk configuration. Editing/deleting managed endpoints requires `PBIX_CONFIG_WRITE_ENABLED=1`. Department membership changes are local-only; applying routing changes still requires the separate config-write safeguard.
- The SMS & integrations page can send an individual outbound SMS. Bulk messaging stores campaigns in SQLite and sends recipients sequentially through `dongle0`, with progress, per-recipient failures, and cancellation of recipients that have not started. There is no application-defined recipient or daily cap; SIM, carrier, and network policies may still limit throughput. An interrupted in-flight SMS is marked as delivery-unknown after restart to avoid an automatic duplicate. Voice options remain preview-only. Live SMS requires `PBIX_SMS_SEND_ENABLED=1` plus working AMI and `chan_dongle` access. This SMS-only switch does not enable calls or dongle controls; in demo mode, sends are simulated and are not delivered.
- The call-routing builder can route sequentially or simultaneously to a department or an individual SIP extension, with department members ordered by priority. The builder writes only the isolated `[pbix-from-gsm]` context when explicitly applied; it does not yet provide an IVR greeting/menu or call-recording configuration.
- Bulk messaging lets an authenticated admin select SMS targets from conversation numbers and manual phone numbers, and optionally choose SIP extensions or phone numbers for a voice-only preview. SMS delivery requires a separate final confirmation; voice selections are never sent or called. The persistent queue handles large campaigns one recipient at a time and continues after individual failures. Preview mode only validates and summarizes selections without issuing AMI actions.
- Live call status and dongle features require a correctly scoped AMI account. In live mode, CDR browsing imports Asterisk's `cdr_csv` `Master.csv` into the dashboard database. Historical records are imported when the CSV source is first available; enabling CSV logging now cannot recover calls Asterisk did not previously record.

## Local development

1. Copy `.env.example` to `.env`. For the offline walkthrough, keep `PBIX_DEMO_MODE=1`; use a strong `PBIX_ADMIN_PASSWORD` and `PBIX_SESSION_SECRET`. AMI settings are not needed in demo mode. Generate a Fernet key with:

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

The backend uses SQLite. Demo-mode edits are stored only in `./data/pbix_dashboard_demo.db` by default, not the normal `PBIX_DB_PATH` database. Vercel can host the built frontend as static assets, but a Vercel-only deployment cannot reach a backend bound to `127.0.0.1` on your PBX. For a live setup, keep the backend on the PBX or a private reachable host and expose it only through a secured reverse proxy/VPN; do not expose AMI port `5038` publicly.

## Updating a Debian PBX installation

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

On the PBX, enable Asterisk's built-in `cdr_csv` backend in `/etc/asterisk/cdr.conf` after reviewing the existing CDR configuration. Keep CDR globally enabled and add or verify a `[csv]` section with `loguniqueid=yes`; `usegmtime=yes` is recommended so the CSV timestamps are UTC. The standard output is `/var/log/asterisk/cdr-csv/Master.csv`. Verify `cdr_csv.so` is loaded and `cdr show status` lists the CSV backend before relying on analytics. Do not overwrite an existing `cdr.conf`; merge the settings with its current contents.

Set `PBIX_CDR_CSV_PATH` in `/etc/pbix-dashboard.env` if the PBX uses a different log directory. If `usegmtime=yes`, set `PBIX_CDR_CSV_TIMEZONE=utc`; otherwise the importer interprets timestamps in the PBX host's local timezone. The PBIX service user must be able to read the CSV. Live CDR endpoints return an explicit service error when the configured file is missing or unreadable, rather than presenting an empty report as if collection were working. Import is incremental and deduplicated across repeated requests and log rotation.

## Deploying includes (opt-in)

Inspect the existing base configuration and AMI setup first. On the PBX, review the script, then run `sudo scripts/init_includes.sh`. Configure AMI and the service environment in `/etc/pbix-dashboard.env`; keep it readable only by root and the service group. Create `/var/lib/pbix-dashboard` and `/var/spool/asterisk/monitor` for the `asterisk` service user. Atomic replacement requires write access to the config directory; this is intentionally not granted by the initializer. Leave `PBIX_CONFIG_WRITE_ENABLED=0` until permissions, generated templates, and target transport are verified.

`scripts/backup_restore.sh list|backup|restore <filename>` provides root-only filesystem snapshots. Restored files must be reviewed and reloaded through the dashboard/AMI; the helper does not restart Asterisk. Install `scripts/incoming_sms_agi.py` at `/usr/local/lib/pbix-dashboard/incoming_sms_agi.py` with execute permission if you choose to link the generated SMS context. The AGI reads `PBIX_HOOK_TOKEN` from `/etc/pbix-dashboard.env` and posts JSON to the local API; it does not invoke a shell or interpolate SMS data into a command.

## API integrations

WHMCS or a website can call `POST /api/v1/messages/send` with a dashboard-created bearer API key:

```json
{"to":"8801XXXXXXXXX","message":"Your ticket has been updated.","source":"whmcs"}
```

The incoming hook is `POST /api/hooks/incoming-sms` and requires `X-Hook-Token`. It accepts `from` plus `sms_base64` (or `SMS_BASE64`) and stores decoded messages. Set `PBIX_OUTBOUND_WEBHOOK_URL` to forward inbound replies. Configure the dialplan-side hook explicitly after reviewing the existing `[from-gsm]` context; do not paste untrusted caller/message data into shell commands.
