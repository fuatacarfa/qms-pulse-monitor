# QMS Pulse

**A live network observability dashboard for QMS Testnet 2.**

QMS Pulse is an independent developer-tooling project that collects, stores, and visualizes network health measurements from the QMS Testnet 2 JSON-RPC endpoint.

- **Live dashboard:** https://qms-pulse-monitor.vercel.app/
- **Source code:** https://github.com/fuatacarfa/qms-pulse-monitor
- **Network:** QMS Testnet 2
- **Primary RPC:** https://rpc.testnet.qms.finance

## What it monitors

QMS Pulse samples the network on a nominal 10-second cadence and tracks:

- **RPC availability and latency:** successful and failed JSON-RPC checks, average, median, and p95 response times.
- **Block production:** observed block heights, consecutive block intervals, and delayed intervals.
- **Finality:** latest and finalized block heights, block lag, and the timestamp gap between the corresponding blocks.
- **Reliability:** persisted checks, consecutive failed monitoring cycles, retry outcomes, and monitoring status.
- **Network health history:** a rolling 24-hour score history with average, low/high range, and historical visualization.
- **Anomaly indicators and data integrity:** transparent rule-based alerts plus read-only consistency checks for stored observations.
- **Network event timeline:** a rolling 24-hour chronology of RPC outages and recoveries, latency threshold crossings, slow block intervals, and finality warnings. Repeated checks within one incident are grouped; events are derived from stored observations, not fabricated.

The public dashboard also exposes CSV measurements and JSON health/integrity reports.

## Network Health Score

The dashboard calculates a composite, 0–100 observability indicator from four dimensions:

| Dimension | Weight |
| --- | ---: |
| RPC availability | 35% |
| RPC latency | 20% |
| Block production | 25% |
| Finality observations | 20% |

Weights are renormalized when a dimension has no samples. This is a **QMS Pulse heuristic**, not an official QMS Network score or a protocol-level diagnosis.

Finality lag is measured as the difference between the latest and finalized block heights. The timestamp gap is derived from the on-chain timestamps of those blocks; it is **not** presented as exact wall-clock finalization duration. Block intervals are calculated from directly consecutive observed block heights.

Event timeline entries are reconstructed from persisted RPC, block interval, and finality observations. RPC failures/recoveries and latency/finality threshold state changes are grouped to avoid showing every polling sample as a separate incident. Slow block intervals are shown as individual observations. The timeline is not an independently persisted incident audit log.

## Current architecture

- **Application and API:** Python 3.12, FastAPI, and Uvicorn, deployed on Railway.
- **Monitoring:** an automatically started in-process monitoring worker in the API service. It records observations continuously while the service is running.
- **Hosted storage:** PostgreSQL, connected through `DATABASE_URL`.
- **Local development storage:** SQLite fallback when `DATABASE_URL` is not set.
- **Public access:** the dashboard is available through the Vercel project domain, with the FastAPI service providing the application and API responses.

The hosted monitoring worker currently runs inside a single API service instance. It is not a separately scaled worker service.

## Public API

The following read endpoints are available through the dashboard domain:

| Endpoint | Description |
| --- | --- |
| `/api/benchmark/status` | Monitoring state |
| `/api/reliability` | Worker status, last check, failures, and stored measurement count |
| `/api/stats` | RPC latency and success statistics |
| `/api/block-times` | Block interval statistics |
| `/api/finality` | Latest/finalized height and finality observations |
| `/api/health-score` | Current composite health score and dimensions |
| `/api/health-score/history` | Persisted score history for the last 24 hours |
| `/api/events` | Derived network event timeline for the last 24 hours; grouped threshold crossings and recoveries |
| `/api/integrity` | Read-only data integrity checks |
| `/api/report` | JSON health report |
| `/api/export` | CSV measurement export |

The dashboard and measurement endpoints are public and read-only. The public endpoint listing deliberately hides upstream RPC URLs because providers sometimes embed API credentials in URL paths or query strings. CSV export is bounded to the most recent 10,000 records per measurement table, and up to 10 active RPC endpoints can be monitored. State-changing administrative endpoints require HTTP Basic Authentication:

- `POST /api/benchmark/start`
- `POST /api/benchmark/stop`
- `POST /api/endpoints`
- `DELETE /api/endpoints/{endpoint_id}`

## Local development

> **Local-only credentials:** The commands in this section configure credentials for an instance running on your own computer. They do not change, reveal, or grant access to the hosted QMS Pulse administrator account. Hosted administrator credentials are configured separately as protected environment variables in Railway and can only be changed by someone with authorized access to the Railway project. Never put hosted credentials in this repository, in `.env`, or in a public issue.

Requirements: Python 3.12 or newer.

1. Clone the repository and enter the project directory.
2. Create and activate a virtual environment.
3. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

4. Set administrator credentials in the process environment. For PowerShell:

   ```powershell
   $env:QMS_ADMIN_USERNAME = "your-admin-username"
   $env:QMS_ADMIN_PASSWORD = "<LOCAL_ONLY_PASSWORD>"
   ```

5. Start the application:

   ```bash
   python -m uvicorn main_v3_5:app --host 127.0.0.1 --port 8000
   ```

6. Open http://127.0.0.1:8000.

Without `DATABASE_URL`, local development uses the `qms_pulse_v3.db` SQLite file. To use PostgreSQL locally, set `DATABASE_URL` to a PostgreSQL connection string before starting the app.

## Reliability and security notes

- Transient RPC failures are retried up to three times with bounded backoff; failed checks are retained as observations.
- Monitoring status and persisted measurements are exposed separately so that process status is not confused with historical availability.
- HTTP Basic Authentication is intended to protect state-changing controls and must only be used over HTTPS outside localhost. Failed logins are temporarily throttled after five consecutive failures, with a five-minute lockout; tracking state is bounded in memory. Outbound RPC requests use HTTPS, enforce a request timeout, and do not follow redirects.
- The API applies baseline browser response headers, including `X-Content-Type-Options`, `X-Frame-Options`, and a restrictive `Referrer-Policy`.
- GitHub Actions runs `pip-audit` on pushes, pull requests, and weekly; Dependabot checks Python packages and GitHub Actions weekly.
- Public error text and CSV exports redact URL- and credential-like values. CSV cells are escaped against spreadsheet-formula injection.
- Never commit real credentials, `.env` files, API keys, local database files, personal data, or backups.

## Project status

QMS Pulse is live on QMS Testnet 2 and actively collecting network observations. Historical score tracking begins from the time the feature is deployed; older scores are not reconstructed. The project is under active development, and its health indicators are intended for transparent monitoring rather than as protocol guarantees.

QMS Pulse is an independent community-built tool and is not an official QMS Network product.
