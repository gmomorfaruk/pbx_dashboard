# PBIX Server Implementation Plan

## Safety boundaries

- Treat the existing Asterisk installation as the source of truth. Do not migrate, replace, or rewrite working contexts or endpoints as part of connecting the dashboard.
- Keep configuration writes, endpoint creation, live actions, and outbound messaging disabled during initial integration and verification.
- Begin with observation-only status checks. Do not reset devices, change gains, originate or hang up calls, send messages, edit configuration, or reload Asterisk during that phase.
- Clearly distinguish read-only status, simulated demo actions, and real operational actions.
- Do not change device port mappings or existing dialplan rules without explicit administrator approval and a reviewed migration plan.
- Never copy credentials, customer data, or production configuration into source-controlled files.

## Phase 1 — Safe visual and integration test

1. Provide an explicitly labelled demo/offline mode with sample data. Simulated actions must state that they were simulated and must not imply a live PBX action occurred.
2. Before a live status test, inspect the existing AMI configuration and determine where the dashboard backend runs. Use only an already configured, appropriately restricted AMI account.
3. If the backend runs off-host, use a private VPN or SSH tunnel. Do not expose AMI port `5038` to the public internet.
4. Verify status reads only. Keep live call/device actions and all Asterisk configuration writes disabled.
5. Add conflict protection for dashboard-managed files and report which existing files would be touched before any later write phase.

## Phase 2 — Call history and analytics

### Detailed call history

- Integrate with the CDR backend already used by the PBX after inspecting its configuration; do not assume a new CDR database or change the current backend automatically.
- Record/search inbound and outbound calls, caller number, destination, answered extension, call start/end, ring duration, talk/billable duration, disposition (answered, missed, busy, failed), channel, and Asterisk unique/linked IDs.
- Normalize linked CDR legs so transfers and multi-leg calls are not double-counted. Preserve underlying record identifiers for audit and troubleshooting.
- Include date/time, extension, direction, destination/caller, status, and duration filters; provide pagination and export.
- Keep timestamps in UTC in storage and display them in a configurable PBX/user timezone.

### Analytics dashboard

- Derive caller country classification only from normalized international dialing prefixes. Label it as prefix-based classification, not caller location.
- Provide hourly call-volume charts with separate inbound/outbound and answered/missed series.
- Provide weekday-by-hour activity and daily call-volume/answered-call trends with selectable date ranges.
- Include timezone, incomplete-data, and unknown-country indicators so charts do not imply precision the CDR source does not provide.

### Data protection

- Document CDR data retention and export access before enabling production analytics.
- Protect caller numbers and recordings as sensitive operational data; do not log message contents, passwords, or AMI secrets.
- Keep any recordings viewer read-only and administrator-authenticated. Scan only supported audio files within the configured monitor directory and mark demo metadata as simulated.
- Do not enable call recording by default. Recording requires an explicit policy and user action.

## Phase 3 — Controlled management changes

- Before enabling changes, inspect all existing base and included config files, transport definitions, AMI permissions, and current CDR setup.
- Import existing endpoints and settings before exposing edit/delete controls.
- Restrict the compiler to dashboard-owned files and preserve pre-existing content in custom include files.
- Add file locking or revision checks to prevent concurrent dashboard/SSH writes; retain timestamped backups and provide rollback.
- Preview diffs and validate against the target Asterisk installation before a separately approved apply/reload.
- Keep existing working contexts and device mappings unchanged unless the PBX administrator explicitly approves a migration.
