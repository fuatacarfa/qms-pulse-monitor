# QMS Pulse

QMS Pulse is a network observability project for QMS Testnet 2.

The project is intended to collect and analyze network measurements over time, including:

- JSON-RPC availability and response latency
- Block production intervals
- Finality-related observations
- Reliability signals and consecutive failures
- Historical measurements and anomaly indicators

## Project status

Development is in progress. The current application is a local FastAPI-based prototype. Deployment architecture and production hardening are planned separately.

## Planned architecture

- FastAPI backend and monitoring worker
- Persistent measurement storage (PostgreSQL planned for hosted deployment)
- Read-only public dashboard
- Restricted administrative controls

## Development

The exact setup instructions will be added alongside the application source and its dependency list.

## Security

Do not commit API keys, credentials, local database files, environment files, personal data, or backup files.
