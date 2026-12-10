# PBIX Server Installation and First-Run Guide

This guide is written for an administrator installing PBIX Server on an Asterisk PBX. It covers a read-only first start, then explains how to enable individual operations after checking the target system.

PBIX Server connects to the configured Asterisk AMI and local PBX files. Configuration writes, endpoint creation, live device/call actions, outbound SMS, and the reload button are separate server-side options and are off by default. Do not turn them all on as part of the initial installation.

## 1. Before you begin

You need:

- A supported Debian/Linux host with Python 3.10 or later, Node.js 18 or later, and an existing Asterisk installation.
- An `asterisk` service account and group.
- An administrator account for SSH and permission to install packages and systemd services.
- A restricted Asterisk Manager Interface (AMI) account. Keep AMI bound to localhost or a trusted private network; never expose port `5038` to the public internet.
- Grant the backend a dedicated AMI account with the narrowest practical privileges and a unique password. AMI command access is powerful and should not be treated as safe merely because the dashboard reload button is allowlisted.
- A protected way to reach the dashboard. The supplied service listens on localhost; use an SSH tunnel or a properly configured HTTPS reverse proxy/VPN.
- The target PBX's actual Asterisk config directory, PJSIP custom-file path, CDR file path, transport name, and relevant network addresses. Confirm these on the PBX rather than copying another server's values.

The commands below assume installation under `/opt/pbix-server`, Asterisk configuration under `/etc/asterisk`, and the service account/group `asterisk`. Change those paths only if you also update the service unit and environment settings consistently.

## 2. Install the application

Install the system packages and verify the runtime versions:

```sh
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip nodejs npm curl openssl
python3 --version
node --version
npm --version
```

Use Node.js 18 or later. If the distribution package is older, install a supported Node.js release from a trusted source before continuing.

Clone the repository and build the backend environment and frontend:

```sh
sudo git clone https://github.com/gmomorfaruk/pbx_dashboard.git /opt/pbix-server
sudo python3 -m venv /opt/pbix-server/.venv
sudo /opt/pbix-server/.venv/bin/pip install -r /opt/pbix-server/backend/requirements.txt
sudo npm --prefix /opt/pbix-server/frontend ci
sudo npm --prefix /opt/pbix-server/frontend run build
```

For an existing checkout, do not clone over it. Follow the [update instructions](#updating-the-installation).

## 3. Create data storage and the private environment file

The dashboard database, Asterisk backups, and service environment file must not be stored in the Git checkout:

```sh
sudo install -d -o asterisk -g asterisk -m 0750 /var/lib/pbix-dashboard
sudo install -d -o asterisk -g asterisk -m 0750 /var/backups/asterisk-dashboard
sudo cp /opt/pbix-server/.env.example /etc/pbix-dashboard.env
sudo chown root:asterisk /etc/pbix-dashboard.env
sudo chmod 0640 /etc/pbix-dashboard.env
sudoedit /etc/pbix-dashboard.env
```

Set these values in `/etc/pbix-dashboard.env`:

| Setting | Initial value / guidance |
| --- | --- |
| `PBIX_ADMIN_USERNAME` | Change `admin` if desired. |
| `PBIX_ADMIN_PASSWORD` | Replace the placeholder with a unique, strong password. Do not put it in a command, source file, or public issue. |
| `PBIX_SESSION_SECRET` | Generate a fresh value with `openssl rand -hex 32`. |
| `PBIX_SECRET_KEY` | Generate after installing requirements with `/opt/pbix-server/.venv/bin/python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'`. Keep it safe: changing it later can make stored SIP credentials unreadable. |
| `PBIX_DB_PATH` | Use `/var/lib/pbix-dashboard/pbix_dashboard.db`. |
| `AMI_HOST`, `AMI_PORT` | Usually `127.0.0.1` and `5038` when the service runs on the PBX. |
| `AMI_USERNAME`, `AMI_PASSWORD` | Credentials for the restricted AMI account. |
| `ASTERISK_CONFIG_DIR` | The actual Asterisk config directory; defaults to `/etc/asterisk`. |
| `ASTERISK_BACKUP_DIR` | Use `/var/backups/asterisk-dashboard`. |
| `PBIX_PJSIP_CUSTOM_PATH` | Path to the existing custom PJSIP file to discover numeric endpoint definitions; default `/etc/asterisk/pjsip_custom.conf`. |
| `PBIX_CDR_CSV_PATH` | The actual Asterisk CDR CSV file; default `/var/log/asterisk/cdr-csv/Master.csv`. |
| `PBIX_CDR_CSV_TIMEZONE` | Set to `utc` if the Asterisk CSV uses UTC (`usegmtime=yes`); otherwise use `local`. |
| `PBIX_PUBLIC_IP`, `PBIX_PRIVATE_IP`, `PBIX_VPN_IP` | Optional initial public, LAN, and VPN/Tailscale addresses. Leave blank if unknown; these can be configured later in Network settings. |
| `PBIX_LOCAL_SUBNETS` | Optional comma-separated local CIDR networks, for example `10.20.0.0/16,192.168.10.0/24`. Use the real PBX networks. |
| `PBIX_SESSION_COOKIE_SECURE` | Leave `0` for localhost/SSH-tunnel access. Set `1` when HTTPS is correctly terminated by a trusted reverse proxy. |
| `PBIX_HOOK_TOKEN` | Optional. Generate a unique token with `openssl rand -hex 32` only if configuring the inbound SMS hook. |

Keep all operation switches at `0` for the first start:

```dotenv
PBIX_CONFIG_WRITE_ENABLED=0
PBIX_ENDPOINT_CREATE_ENABLED=0
PBIX_LIVE_ACTIONS_ENABLED=0
PBIX_SMS_SEND_ENABLED=0
PBIX_RELOAD_ENABLED=0
```

Use a unique session secret, Fernet key, admin password, and AMI password for each PBX. Never copy a production `.env` or database into the repository. The repository's `.gitignore` excludes environment files other than `.env.example`.

## 4. Check read access and install the service

Before starting, check that the service account can read the Asterisk files it needs. Adjust the commands to match the paths configured above:

```sh
sudo -u asterisk test -r /etc/asterisk/pjsip.conf
# Run this check when the configured custom PJSIP file exists:
sudo -u asterisk test -r /etc/asterisk/pjsip_custom.conf
```

If CDR analytics are configured, also verify that the service account can read the configured CDR CSV. Do not broaden permissions recursively; use the PBX's existing group/ACL policy.

Install and start the supplied systemd unit:

```sh
sudo install -m 0644 /opt/pbix-server/scripts/pbix-dashboard.service /etc/systemd/system/pbix-dashboard.service
sudo systemctl daemon-reload
sudo systemctl enable --now pbix-dashboard.service
sudo systemctl --no-pager --full status pbix-dashboard.service
curl --fail http://127.0.0.1:8000/api/health
```

The health response reports whether each optional capability is enabled. It does not confirm that AMI credentials, CDR permissions, or a target transport are valid.

If startup fails, inspect the service log:

```sh
sudo journalctl -u pbix-dashboard.service -n 50 --no-pager
```

## 5. Connect and perform the read-only first check

From your administrator workstation, open an SSH tunnel (replace the uppercase placeholders):

```sh
ssh -N -L 8000:127.0.0.1:8000 SSH_USER@PBX_HOST
```

While the tunnel is open, browse to `http://127.0.0.1:8000` and sign in with the admin username/password configured in the environment file.

Check the dashboard before enabling changes:

1. **Overview:** confirm that live Asterisk channel and dongle status loads. An AMI error is a configuration/permission problem, not an empty result.
2. **SIP Users:** refresh the list and compare it with the numeric endpoint sections in `PBIX_PJSIP_CUSTOM_PATH` and Asterisk's live PJSIP endpoint output. Imported endpoints are protected until managed.
3. **Calls and CDR:** confirm the CSV path, timezone, and file permissions if call history is required.
4. **Network:** enter/verify public, private, VPN addresses and local subnets. Saving values does not apply Asterisk configuration; applying them requires config writes.
5. **Routing:** save a draft and review its priorities. The dashboard does not automatically connect the generated `[pbix-from-gsm]` context to an existing `[from-gsm]` dialplan.

If AMI status does not load, verify the host/port, credentials, AMI ACL, and required AMI privileges. Do not open AMI to the internet to solve a connectivity problem.

## 6. Optional Asterisk include setup

Do this only after reviewing the target's existing `pjsip.conf` and `extensions.conf`, taking a backup, and choosing a maintenance window. The initializer changes those two base files only by adding include lines; it also creates the dashboard-managed include files. It does not edit existing users, routes, or `dongle.conf`.

From the repository on the PBX:

```sh
cd /opt/pbix-server
sudo ./scripts/backup_restore.sh backup
sudo ./scripts/init_includes.sh
sudo ./scripts/backup_restore.sh list
```

The initializer checks that both base files exist and snapshots them before adding:

- `pjsip_transport_custom.conf`
- `pjsip_users_custom.conf`
- `extensions_custom.conf`

It does not reload Asterisk. Inspect the backups, include lines, and generated files before applying a dashboard change.

### Important file-permission warning

The systemd service runs as `asterisk`, not root. The unit's `ReadWritePaths` setting permits writes through systemd's filesystem sandbox, but does not grant Unix file permissions. Atomic config replacement also needs write access to the Asterisk config directory. That access is powerful because directory write permission can affect multiple files. Do not use `chmod -R`, run the web service as root, or enable config writes until the PBX administrator has selected and reviewed a narrow permission/ACL strategy.

## 7. Enable features individually

Change only the relevant value in `/etc/pbix-dashboard.env`, then restart the dashboard service:

```sh
sudoedit /etc/pbix-dashboard.env
sudo systemctl restart pbix-dashboard.service
sudo systemctl --no-pager --full status pbix-dashboard.service
```

| Setting | Enables | Before enabling |
| --- | --- | --- |
| `PBIX_CONFIG_WRITE_ENABLED=1` | Managed endpoint edits/deletes, group assignment and priority AstDB updates, routing apply, and network/config writes. | Review the generated files, backup policy, existing include structure, AMI permissions, and service filesystem permissions. |
| `PBIX_ENDPOINT_CREATE_ENABLED=1` | Creation of dashboard-managed PJSIP endpoints. | Independently requires readable `pjsip.conf`, writable Asterisk config directory and backup path. It does not enable other config writes. |
| `PBIX_LIVE_ACTIONS_ENABLED=1` | Live call/device operations, including outbound SIM calls from the GSM dongle page. | Confirm AMI Originate privileges, registered PJSIP endpoints, the `chan_dongle` channel, outbound call policy, and potential carrier charges. A call rings the selected PJSIP phone first; answering it connects the call through `dongle0`. The browser does not carry call audio. |
| `PBIX_SMS_SEND_ENABLED=1` | Outbound individual and queued SMS through `chan_dongle`. | Verify the dongle, destination policy, rate/carrier limits, and that test recipients have consented. |
| `PBIX_RELOAD_ENABLED=1` | Authenticated **Reload PBX** button. | A reload may affect active calls or registrations. The endpoint runs only `dialplan reload`, `module reload res_pjsip.so`, and `dongle reload now`; it does not reset or stop a dongle. |

These settings are independent. Enabling one does not enable the others. Keep unused capabilities at `0`.

## 8. Feature-specific setup

### PJSIP users and groups

- Imported endpoint definitions are read from `PBIX_PJSIP_CUSTOM_PATH` and merged with live AMI endpoint/contact status.
- Dashboard-managed endpoint configuration is generated in `pjsip_users_custom.conf`; generated AORs use one contact and replace an existing contact.
- New endpoints require the endpoint-creation switch. Editing/deleting managed endpoints and changing groups requires the config-write switch.
- Group priority changes are written to AstDB. Sequential routes inspect each slot and skip empty, unavailable, or unregistered extensions.

### Inbound call routing

The app generates the isolated `[pbix-from-gsm]` context but does not change the existing `[from-gsm]` route. Before applying, review the target dialplan and explicitly connect the correct inbound path to the generated context, for example with an administrator-reviewed `Goto(pbix-from-gsm,s,1)`. Do not paste this into a live context without checking its current call flow and fallback behavior.

### Network and NAT

Configure addresses and local CIDRs in Network settings or the environment file. Applying writes the PJSIP transport's external media/signaling addresses and `local_net` entries. DDNS mode also configures the DNS manager and uses the hostname for the transport. Verify the actual transport name, bind address, NAT, firewall, SIP port, and RTP range on the target before applying.

### Call history

CDR analytics require Asterisk's CSV CDR backend to be configured and the service account to be able to read the configured file. Check the existing `/etc/asterisk/cdr.conf`; merge settings rather than replacing it. The importer is incremental, but cannot recreate calls that were not recorded by Asterisk.

### Calls and recordings

The call monitor reads live channels from AMI. Hangup and `MixMonitor` actions require `PBIX_LIVE_ACTIONS_ENABLED=1`; use them only after confirming the AMI account's permissions and recording policy. The recordings page reads supported audio files from `/var/spool/asterisk/monitor` by default. Keep that directory access restricted because recordings and caller information are sensitive.

### Inbound SMS hook (optional)

The inbound hook is not installed into an existing dialplan automatically. If you choose to use it, install the AGI helper with:

```sh
sudo install -d -o root -g asterisk -m 0750 /usr/local/lib/pbix-dashboard
sudo install -o root -g asterisk -m 0750 /opt/pbix-server/scripts/incoming_sms_agi.py /usr/local/lib/pbix-dashboard/incoming_sms_agi.py
```

Set a unique `PBIX_HOOK_TOKEN` in `/etc/pbix-dashboard.env`; the helper reads that file by default. The hook URL defaults to the local PBIX API. If it must be changed, configure `PBIX_SMS_HOOK_URL` in the Asterisk/AGI process environment. Then add a reviewed dialplan hook. Do not expose the hook or dashboard publicly without HTTPS and appropriate network controls.

The SMS inbox retains inbound and outbound message text and paginates older conversations. To receive messages from the SIM, install the AGI helper and explicitly connect the reviewed `[pbix-sms-hook]` context to the SMS path used by the target `chan_dongle` configuration. The dashboard does not modify `dongle.conf` or existing dialplan routing automatically. The modem/operator determine which SMS encodings and message metadata are delivered.

## 9. Backups, updates, and troubleshooting

List dashboard-managed Asterisk backups:

```sh
sudo /opt/pbix-server/scripts/backup_restore.sh list
```

Review a backup before restoring it. The helper restores a file but does not reload or restart Asterisk. Follow the helper's usage text for a specific restore.

To update a clean Git installation with a configured upstream:

```sh
cd /opt/pbix-server
sudo ./scripts/update.sh
```

The updater refuses a dirty checkout, fast-forwards the configured upstream, installs pinned frontend dependencies, rebuilds the frontend, restarts the matching PBIX service, and checks `/api/health`. It does not edit the environment file, database, Asterisk configuration, or feature flags. Back up the database and keep a separate copy of the protected environment file as part of the PBX's normal backup policy.

Common diagnostics:

```sh
sudo systemctl --no-pager --full status pbix-dashboard.service
sudo journalctl -u pbix-dashboard.service -n 100 --no-pager
curl --fail http://127.0.0.1:8000/api/health
```

Do not post environment files, AMI credentials, phone numbers, customer messages, recordings, or unredacted PBX configuration in public issues.
