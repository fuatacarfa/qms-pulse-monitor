# QMS Pulse

QMS Pulse is a network observability project for QMS Testnet 2.

The project is intended to collect and analyze network measurements over time, including:

- JSON-RPC availability and response latency
- Block production intervals
- Finality-related observations
- Reliability signals and consecutive failures
- Historical measurements and anomaly indicators

## Project status

Development is in progress. The current application is a FastAPI-based prototype with SQLite storage. Deployment architecture and production hardening are planned separately.

## Local development

1. Create and activate a Python virtual environment.
2. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

3. Copy `.env.example` to `.env` and set your own admin username and a long, unique password.
4. Export those values into your shell environment before starting the app. The application reads `QMS_ADMIN_USERNAME` and `QMS_ADMIN_PASSWORD` from the process environment; it does not automatically load `.env`.
5. Start the app:

   ```bash
   uvicorn main_v3_5:app --host 127.0.0.1 --port 8000
   ```

The dashboard is available at `http://127.0.0.1:8000`.

## Access control

Dashboard and measurement endpoints are read-only and public by design. The following state-changing endpoints require HTTP Basic Authentication:

- `POST /api/benchmark/start`
- `POST /api/benchmark/stop`
- `POST /api/endpoints`
- `DELETE /api/endpoints/{endpoint_id}`

Set `QMS_ADMIN_USERNAME` and `QMS_ADMIN_PASSWORD` as server environment variables. Do not commit real credentials or a real `.env` file.

HTTP Basic Authentication must only be used over HTTPS when the application is exposed beyond localhost. Before public production deployment, add HTTPS, rate limiting, secure secret management, and a separate persistent database/worker architecture.

## Planned architecture

- FastAPI backend and monitoring worker
- Persistent measurement storage (PostgreSQL planned for hosted deployment)
- Read-only public dashboard
- Restricted administrative controls

## Security

Do not commit API keys, credentials, local database files, environment files, personal data, or backup files.
