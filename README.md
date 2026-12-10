# PBIX Server

PBIX Server is a FastAPI/SQLite and React dashboard for administering an Asterisk 20 PJSIP + `chan_dongle` installation. It is intentionally **not connected to or applied to a PBX by default**.

## Project and license status

- Developer: **Md Omor Faruk**.
- This project is licensed under the MIT License; see [LICENSE](./LICENSE).
- See [CONTRIBUTING.md](./CONTRIBUTING.md) for development and contribution expectations and [SECURITY.md](./SECURITY.md) for handling security reports.
- For copyable Debian installation commands, protected environment setup, first-run verification, and staged feature enablement, see the [Installation and First-Run Guide](./IMPLEMENTATION_PLAN.md).
- Automated checks run the backend tests and frontend production build on pushes and pull requests.

## Safety and current limitations

- The dashboard operates against the configured Asterisk AMI, PBX files, and local SQLite database. Read-only status is available when AMI is configured; each operational capability remains separately disabled until its corresponding server-side setting is reviewed and enabled.
- Live integration must be tested against the target installation. Imported endpoints are protected by default and are not used to generate or overwrite endpoint configuration unless explicitly managed.
- The backend writes only dashboard-managed include files and adds includes to `pjsip.conf` / `extensions.conf` after snapshotting the existing files. It never writes `dongle.conf`.
- Config writes are disabled unless `PBIX_CONFIG_WRITE_ENABLED=1`; the service runs as the `asterisk` user, not root. `/etc/asterisk` must permit atomic replacement (directory write access), which is a sensitive privilege. Review the tradeoff and apply the narrowest workable ACL/ownership policy before enabling; do not recursively change permissions on the Asterisk configuration tree.
- SIP endpoint creation has its own opt-in `PBIX_ENDPOINT_CREATE_ENABLED=1` switch. It is effective only when the backend runs on the PBX host, can read `pjsip.conf`, and can write the Asterisk config directory; it does not enable network, routing, or backup writes. Imported numeric endpoints are discovered from `PBIX_PJSIP_CUSTOM_PATH` and live AMI output; dashboard-managed endpoints remain in a separate generated include.
- Endpoint configuration changes, group membership and priorities, and inbound routing require `PBIX_CONFIG_WRITE_ENABLED=1`. Group priorities are synchronized to AstDB; applied department routes ring registered members one at a time in strict priority order.
- The authenticated **Reload PBX** control is disabled unless `PBIX_RELOAD_ENABLED=1`. Its only commands are `dialplan reload`, `module reload res_pjsip.so`, and `dongle reload now`; it never resets or stops a dongle.
- Set `PBIX_PUBLIC_IP`, `PBIX_PRIVATE_IP`, `PBIX_VPN_IP`, and comma-separated `PBIX_LOCAL_SUBNETS` in the service environment or configure them in Network settings. Applying static or DDNS settings writes PJSIP transport NAT options and local networks after explicit config-write enablement.
- `init_includes.sh` is a separate, opt-in, root-only initializer. It checks both base files exist, snapshots them, creates missing managed files, and adds each include once. It does not migrate or replace existing dialplan rules.
- Priority routes compile to the isolated `[pbix-from-gsm]` context and support a separate business-hours/after-hours route. The app also emits an isolated `[pbix-sms-hook]` AGI context. Link existing `[from-gsm]` rules to these contexts only after inspecting the live dialplan and reviewing the generated contexts; the app deliberately does not override existing GSM routing.
- Dynamic DNS and transport updates cannot be validated against this machine’s actual transport names or Asterisk configuration until deployed on the target PBX. Do not enable configuration writes until reviewing the generated files and testing a maintenance window.
- The router checklist is informational. Confirm the actual SIP/RTP bind addresses, RTP range, firewall, NAT, and trusted source restrictions for the target installation before opening ports.
- The SIP Users page discovers numeric PJSIP endpoints through read-only AMI commands on load or refresh. Newly discovered endpoints are shown as protected; assigning one to a department updates its dashboard membership and AstDB priority slots but does not rewrite its PJSIP endpoint configuration.
- The SIP Users page creates, updates, and deletes dashboard-managed endpoints. Creating endpoints requires `PBIX_ENDPOINT_CREATE_ENABLED=1`; editing/deleting managed endpoints requires `PBIX_CONFIG_WRITE_ENABLED=1`. Removing an unmanaged imported record removes its dashboard row only; if it has a group assignment, AstDB cleanup also requires config writes.
- The SMS & integrations page can send an individual outbound SMS. Bulk messaging stores campaigns in SQLite and sends recipients sequentially through `dongle0`, with progress, per-recipient failures, and cancellation of recipients that have not started. There is no application-defined recipient or daily cap; SIM, carrier, and network policies may still limit throughput. An interrupted in-flight SMS is marked as delivery-unknown after restart to avoid an automatic duplicate. Voice options remain preview-only. Live SMS requires `PBIX_SMS_SEND_ENABLED=1` plus working AMI and `chan_dongle` access. This SMS-only switch does not enable calls or dongle controls.
- The GSM dongle page includes a SIM dial pad. A call first rings a selected PJSIP extension; after that phone answers, Asterisk dials `Dongle/dongle0/<number>` and bridges the audio. The dashboard browser is not the audio endpoint. Calls require `PBIX_LIVE_ACTIONS_ENABLED=1`, a registered PJSIP phone, working `chan_dongle`, and an AMI account permitted to Originate calls. Confirm outbound routing, destination policy, and call charges on the target PBX before enabling it.
- The SMS inbox stores incoming and outgoing message bodies and displays every message in a conversation, with older history loaded in pages. Receiving SIM SMS still requires installing the AGI helper and explicitly linking the reviewed `[pbix-sms-hook]` context to the target chan_dongle SMS path; the dashboard does not modify existing dialplan or `dongle.conf` automatically. Text is preserved as delivered by the modem; carrier-specific encoding and formatting remain dependent on `chan_dongle` and the operator.
- The call-routing builder routes sequentially to a department or an individual SIP extension, with department members ordered by AstDB priority. The builder writes only the isolated `[pbix-from-gsm]` context when explicitly applied; it does not yet provide an IVR greeting/menu or call-recording configuration.
- Bulk messaging lets an authenticated admin select SMS targets from conversation numbers and manual phone numbers, and optionally choose SIP extensions or phone numbers for a voice-only preview. SMS delivery requires a separate final confirmation; voice selections are never sent or called. The persistent queue handles large campaigns one recipient at a time and continues after individual failures. Preview mode only validates and summarizes selections without issuing AMI actions.
- Live call status and dongle features require a correctly scoped AMI account. In live mode, CDR browsing imports Asterisk's `cdr_csv` `Master.csv` into the dashboard database. Historical records are imported when the CSV source is first available; enabling CSV logging now cannot recover calls Asterisk did not previously record.

## Local development

1. Copy `.env.example` to `.env`. Set a unique strong `PBIX_ADMIN_PASSWORD` and `PBIX_SESSION_SECRET`. Configure AMI credentials for live PBX status and generate a Fernet key with:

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

## Fresh Debian installation on another PBX

For the full step-by-step installation and initial setup, use the [Installation and First-Run Guide](./IMPLEMENTATION_PLAN.md). The summary below is retained for quick reference.

Install a separate PBIX Server service on each PBX; you do not need a new GitHub project or a copy of the first PBX's database/configuration. Each installation has its own environment file, database, and AMI connection. The steps below assume Debian, an existing Asterisk installation, and an `asterisk` service user/group.

1. Install Git, Python 3.10+ with venv support, and Node.js 18+ with npm. On Debian, for example:

   ```sh
   sudo apt update
   sudo apt install -y git python3 python3-venv python3-pip nodejs npm
   node --version
   ```

   If the Debian release's Node.js package is older than 18, install a supported version from a trusted source. Clone this repository on the new PBX and install the backend and frontend dependencies:

   ```sh
   sudo git clone https://github.com/gmomorfaruk/pbx_dashboard.git /opt/pbix-server
   cd /opt/pbix-server
   sudo python3 -m venv .venv
   sudo .venv/bin/pip install -r backend/requirements.txt
   sudo npm --prefix frontend ci
   sudo npm --prefix frontend run build
   ```

2. Create persistent data storage and a private service environment file:

   ```sh
   sudo install -d -o asterisk -g asterisk -m 0750 /var/lib/pbix-dashboard
   sudo cp .env.example /etc/pbix-dashboard.env
   sudo chown root:asterisk /etc/pbix-dashboard.env
   sudo chmod 0640 /etc/pbix-dashboard.env
   sudoedit /etc/pbix-dashboard.env
   ```

   Set a unique strong `PBIX_ADMIN_PASSWORD` and `PBIX_SESSION_SECRET` on this PBX; generate a new session secret with `openssl rand -hex 32`. Set `PBIX_DB_PATH=/var/lib/pbix-dashboard/pbix_dashboard.db`. Do not copy secrets or the database from another PBX.

3. Install and start the systemd service:

   ```sh
   sudo install -m 0644 scripts/pbix-dashboard.service /etc/systemd/system/pbix-dashboard.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now pbix-dashboard.service
   curl --fail http://127.0.0.1:8000/api/health
   ```

   The service listens only on localhost. For temporary admin access, use an SSH tunnel from your computer (`ssh -L 8000:127.0.0.1:8000 admin@pbx-host`) and open `http://127.0.0.1:8000`. For regular remote use, put an HTTPS reverse proxy in front of it and restrict access with a firewall/VPN; do not expose port `8000` or AMI port `5038` directly to the internet. Set `PBIX_SESSION_COOKIE_SECURE=1` when users access it over HTTPS.

4. Before connecting to the live PBX, inspect its existing AMI setup and use a restricted AMI account. In `/etc/pbix-dashboard.env`, set `AMI_HOST=127.0.0.1` and the account's credentials. Keep `PBIX_CONFIG_WRITE_ENABLED=0`, `PBIX_ENDPOINT_CREATE_ENABLED=0`, `PBIX_LIVE_ACTIONS_ENABLED=0`, `PBIX_SMS_SEND_ENABLED=0`, and `PBIX_RELOAD_ENABLED=0`. Restart the service and verify status reads only:

   ```sh
   sudo systemctl restart pbix-dashboard.service
   sudo systemctl --no-pager --full status pbix-dashboard.service
   ```

   Do not run `scripts/init_includes.sh` or enable write/action flags as part of a fresh install. Those are separate, opt-in steps requiring review of the target PBX configuration.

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
