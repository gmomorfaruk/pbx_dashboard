# Security policy

PBIX Server can access telephony controls, customer messages, and PBX configuration. Treat application logs, recordings, phone numbers, configuration files, and environment files as sensitive.

## Reporting a vulnerability

Do not post credentials, customer data, exploitable details, or unpatched vulnerability reports in a public issue. Use the repository host's private vulnerability-reporting feature if the maintainer has enabled it. If private reporting is unavailable, contact the maintainer privately through a channel listed on the repository profile and share only the minimum details needed to investigate.

Before a public release, the maintainer should enable and verify a private reporting channel. Do not include live PBX credentials or real customer data in bug reports or test fixtures.

## Deployment safeguards

- Keep demo mode enabled until the target PBX integration is explicitly reviewed.
- Keep each live-action and configuration-write flag disabled unless its specific operation has been approved.
- Do not expose AMI port 5038 to the public internet.
- Run the web API with the least privileges practical; avoid running it as root.
