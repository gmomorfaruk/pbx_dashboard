# Contributing

Thank you for helping improve PBIX Server. The project is an Asterisk administration dashboard, so changes must preserve the read-only and demo-mode boundaries unless the maintainer explicitly approves a focused behavior change.

## Development setup

Follow the [local development steps in the README](./README.md#local-development). Keep `PBIX_DEMO_MODE=1` for development unless a task specifically requires integration testing against a separately approved test PBX.

Install the backend development dependencies before running tests:

```sh
python -m pip install -r backend/requirements-dev.txt
```

## Before opening a change

Run the backend tests and production frontend build:

```sh
cd backend && python -m pytest
cd ../frontend && npm ci && npm run build
```

Add focused tests for behavior changes. Do not include generated frontend build output, databases, recordings, PBX configuration, environment files, credentials, phone numbers, or customer data.

Keep these safeguards intact:

- Live SMS, device/call actions, endpoint creation, and Asterisk configuration writes have separate server-side opt-in switches.
- Demo actions must remain simulated and must not reach AMI or external services.
- Never enable live actions by default or weaken backend authorization to make a frontend control appear available.
- Do not change existing Asterisk contexts or dongle mappings as an incidental part of dashboard work.

Describe the user-visible change, safeguards affected, and test results in the pull request. Only submit work you have the right to contribute; contributions are distributed under the project's MIT License.
