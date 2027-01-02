# Expedite Gateway — Phase 1 foundation

Branded starter for Expedite International India’s unified application delivery and security management platform.

## What is included

- Responsive React + TypeScript dashboard and application inventory UI.
- Initial Express API with sign-in/session endpoints, role-checked application and policy management, PostgreSQL persistence, and audit entries.
- Application Gateway configuration pages for backend pools, backend settings, health probes, listeners, routing rules, SSL secret references, and WAF policies.
- A separate Load Balancers page for round robin, least connections, and weighted round robin configuration with backend targets entered directly on each load balancer, plus named TCP/UDP frontend-to-backend port rules.
- An in-house API Management workspace for API definitions and operations, HTTP(S) backends, products, subscriber records, and saved rate-limit, IP allowlist, and JWT validation settings.
- Super Administrator-only User Management with per-module access, account deactivation, and temporary-password resets.
- A self-hosted NGINX + ModSecurity/OWASP CRS runtime in Docker Compose, initially protecting the Expedite Gateway UI as a test origin.
- PostgreSQL schema for users, applications, network rules, gateway configuration records, and audit logs.
- Docker Compose deployment for the frontend, API, and database.

The Dashboard presents linked module workspaces and labels runtime, saved-only, and preview-only capabilities; it does not display fabricated traffic, threat, or infrastructure metrics. The application inventory reads saved records from PostgreSQL; application creation and removal require a Super Administrator or Application Administrator and are audit logged. Backend counts and per-application request totals are not currently linked to application records. The Application Gateway Backend Health tab performs real, read-only HTTP, HTTPS, and TCP probes against configured backend pool targets using saved health probe intervals, timeouts, and success/failure thresholds. It shows configured targets only; no example backend status rows are fabricated. The Compose WAF runtime actively filters HTTP traffic to the Expedite Gateway UI using the bundled OWASP CRS rules in prevention mode. WAF policies can save enabled OWASP CRS groups and custom client Remote address allow/block rules using IP/CIDR “Does contain” or “Does not contain” matches; use **Manage rules** to update a saved policy. These saved selections do not reconfigure the active ModSecurity runtime. Saved listener, backend, and WAF policy records do not change request routing or protect additional applications. NSG rules can be created, previewed, audited, enabled/disabled, reordered, and deployed to the Compose WAF gateway for inbound HTTP/HTTPS only; this does not change the host firewall and does not support outbound, UDP, or general network traffic. The in-house API Management workspace stores API definitions, operations, backend URLs, products, subscriptions, and request-policy settings. It is not an API proxy: subscription records do not issue credentials, and policies are not enforced. This is a local service; it does not connect to Azure or configure DNS, host firewalls, BunkerWeb, or HAProxy. Outbound website filtering requires a separate configured proxy or DNS service.

## User accounts and permissions

Only a Super Administrator can add or deactivate accounts, assign permissions, or reset another user's password. Add users individually by email; domain-based self-registration and email verification are not configured. Permissions are enforced by the API for each module: **Read-only** can view, **Operator** can perform supported create/update actions, and **Admin** can also delete. User Management itself is reserved for the Super Administrator. New accounts and admin resets receive a randomly generated temporary password shown once; the user must change it at next sign-in. Passwords do not expire automatically, including the Super Administrator password; login sessions expire after eight hours. Passwords must be at least 14 characters. Docker Compose applies the idempotent user-management database migration before starting the API, including for an existing database volume.

The approved Expedite logo mark is in `frontend/public/Expedite-mark.png` and appears in the header and workspace switcher. The original full company wordmark is also preserved at `frontend/public/Expedite-logo.png`. Both supplied assets are used without modifying the artwork.

## Run the UI locally

Requirements: Node.js 20+ and npm.

```powershell
npm install --prefix frontend
npm run dev
```

Open `http://localhost:5173` for the development preview. This bypasses the WAF. For the integrated Docker deployment, open `http://localhost` or `https://localhost` through the local WAF; the initial self-signed certificate will show a browser warning on HTTPS.

## Run the Phase 1 services with Docker Compose

1. Copy `.env.example` to `.env`.
2. Replace `POSTGRES_PASSWORD` and `JWT_SECRET` with unique random values. Use a hexadecimal value for `POSTGRES_PASSWORD` so it is safe in the internal PostgreSQL connection URL. Do not commit `.env`.
3. Set `APP_ORIGIN` to the browser-facing origin. Keep `COOKIE_SECURE=true` for HTTPS-only sign-in; set it to `false` only if you need authenticated access over plain HTTP too.
4. Start the services:

```powershell
docker compose up --build -d
```

The UI is served through the WAF at `http://localhost` and `https://localhost` by default. HTTP and HTTPS are available independently: HTTP is served without a certificate, while HTTPS uses the OWASP image's generated self-signed test certificate. If port 80 is blocked or unavailable, HTTPS on port 443 still works. The WAF uses a dedicated edge network for published host ports and remains connected to the private network for the NSG enforcer; the frontend, API, and database remain internal to the Compose network.

For public access, set `APP_ORIGIN` to the browser-facing origin and `COOKIE_SECURE=true` for HTTPS sign-in. Ensure the server and cloud firewalls allow inbound TCP port 443; allow port 80 as well if you want HTTP access. To sign in over HTTP, `COOKIE_SECURE` must be `false`, which allows the session cookie to travel without TLS and is not recommended outside local testing. The HTTPS test certificate is self-signed and not trusted by browsers; use a trusted certificate for production. Do not expose port 8080 directly, as that bypasses the WAF.

For an existing `.env`, set `APP_ORIGIN` to the origin you use in the browser, then recreate the services. The old frontend host port is no longer published.

The initial gateway origin is `frontend:8080`, the Expedite Gateway UI. The WAF runtime uses OWASP CRS 4.32 in prevention mode and includes the standard CRS protections for SQLi, XSS, LFI/RFI, RCE, PHP, Node.js, protocol enforcement/attacks, HTTP methods, and session fixation. Its allowed HTTP methods include GET, HEAD, POST, OPTIONS, PUT, and DELETE to support the UI's CRUD requests while keeping CRS method enforcement enabled. `MS-ThreatIntel-WebShells` is Microsoft-specific and is not included in OWASP CRS. Inspect gateway access/WAF events with `docker compose logs -f waf-gateway`.

On a new database volume, Compose initializes the policy tables and gateway configuration table from migrations `002-network-policies.sql` through `013-waf-event-details.sql`. For an existing database, apply any unapplied migrations from `002` through `007`; Compose runs `008-user-management.sql` through `013-waf-event-details.sql` automatically before starting the API.

The policy pages require an administrator account. Create the initial account with the bootstrap instructions below, open the application, select **IP Management**, **Network Policies**, or **Port Management**, then sign in. Security Administrators can write IP and domain rules; Network Administrators can write port policies. Super Administrators can write all three.

For Application Gateway, use this order: create a backend pool and backend setting; optionally add a health probe for the pool; create an SSL setting before an HTTPS listener; create the listener; then create a routing rule referencing the listener, pool, and backend setting. WAF policies are saved separately and are not applied to live traffic. Backend health probes are read-only and do not route traffic. For Load Balancers, enter backend targets directly, then add named TCP/UDP rules when needed; no Application Gateway backend pool is required. Create API Management backends before APIs, APIs before operations and policies, APIs before products, and products before subscriptions; create a Traffic Manager profile before its endpoints; and create an NSG before its IP or URL rules. Edge Delivery routes and domains similarly require their referenced endpoints and origin groups first. WAF policies are in the Application Gateway WAF tab and the WAF Security navigation entry. Security Administrators can manage WAF policies; Network Administrators manage the other gateway configuration types.

PowerShell:

```powershell
Get-Content .\database\migrations\002-network-policies.sql | docker compose exec -T database psql -U gateway -d expedite_gateway
Get-Content .\database\migrations\003-gateway-configs.sql | docker compose exec -T database psql -U gateway -d expedite_gateway
Get-Content .\database\migrations\004-edge-delivery.sql | docker compose exec -T database psql -U gateway -d expedite_gateway
Get-Content .\database\migrations\005-traffic-manager.sql | docker compose exec -T database psql -U gateway -d expedite_gateway
Get-Content .\database\migrations\006-network-security-groups.sql | docker compose exec -T database psql -U gateway -d expedite_gateway
Get-Content .\database\migrations\007-monitoring-events.sql | docker compose exec -T database psql -U gateway -d expedite_gateway
```

Ubuntu:

```bash
docker compose exec -T database psql -U gateway -d expedite_gateway < database/migrations/002-network-policies.sql
docker compose exec -T database psql -U gateway -d expedite_gateway < database/migrations/003-gateway-configs.sql
docker compose exec -T database psql -U gateway -d expedite_gateway < database/migrations/004-edge-delivery.sql
docker compose exec -T database psql -U gateway -d expedite_gateway < database/migrations/005-traffic-manager.sql
docker compose exec -T database psql -U gateway -d expedite_gateway < database/migrations/006-network-security-groups.sql
docker compose exec -T database psql -U gateway -d expedite_gateway < database/migrations/007-monitoring-events.sql
```

On Ubuntu 22.04/24.04, install Docker Engine and the Docker Compose plugin, then run:

```bash
cp .env.example .env
openssl rand -hex 32
docker compose up --build -d
```

Generate independent values for `POSTGRES_PASSWORD` and `JWT_SECRET` and paste them into `.env` before starting the services. For a public deployment, use HTTPS and set `APP_ORIGIN` and `COOKIE_SECURE=true`.

## Create the first administrator

After the database is healthy, set the bootstrap values in the current PowerShell session and run the one-time bootstrap container. The database does not need a published host port:

```powershell
$env:ADMIN_EMAIL = "admin@example.com"
$env:ADMIN_PASSWORD = "<unique password of at least 14 characters>"
docker compose --profile bootstrap run --rm admin-bootstrap
Remove-Item Env:ADMIN_EMAIL, Env:ADMIN_PASSWORD
```

On Ubuntu, export `ADMIN_EMAIL` and `ADMIN_PASSWORD` in the shell before running `docker compose --profile bootstrap run --rm admin-bootstrap`, then unset both. The script hashes the password and creates a `super_admin` user if the email is unused. It refuses to overwrite an existing account. Do not use the example values as production credentials.

If that account already exists and its password needs changing, set a new, unique `ADMIN_PASSWORD` in `.env` locally and run `docker compose --profile admin-reset run --build --rm admin-reset`. This updates only the existing active `super_admin` account matching `ADMIN_EMAIL`; it does not print the password. Changing `ADMIN_PASSWORD` in `.env` alone does not change an existing account.

## API endpoints in this phase

- `GET /api/health` — API and database health.
- `POST /api/auth/login` — email/password login, rate limited; issues an HTTP-only session cookie.
- `POST /api/auth/logout` and `GET /api/auth/me`.
- `GET /api/applications` — authenticated application listing.
- `GET /api/backend-health` — authenticated live health status for configured backend pool targets.
- `POST /api/applications` — application or super administrator only; validates the domain, persists an initially disabled application, and records an audit event.
- `DELETE /api/applications/:id` — application or super administrator only; permanently removes an application and records an audit event.
- `GET/POST/DELETE /api/ip-rules` — authenticated reads; security or super administrator writes.
- `GET/POST/DELETE /api/domain-rules` — authenticated reads; security or super administrator writes.
- `GET/POST/DELETE /api/port-policies` — authenticated reads; network or super administrator writes.
- `GET/POST/DELETE /api/gateway-configs` — authenticated reads; typed configuration validation and role-checked writes. `kind` selects an Application Gateway, Load Balancer, Edge Delivery, Traffic Manager, or Network Security Group configuration record.
- `POST /api/monitoring/ingest` — accepts normalized self-hosted log batches authenticated with `X-Log-Ingest-Token`.
- `GET /api/monitoring/events` — authenticated local event listing and traffic summaries.
- `POST /api/monitoring/query` — role-checked, read-only local KQL-like query against ingested events.

## Local traffic monitoring

Monitoring is an Azure Monitor–inspired local workspace; it does not connect to Azure and does not require an Azure account, Azure credentials, or Azure resources. Sign in with an Expedite Gateway account to view the workspace. Its data comes only from self-hosted log sources that you configure to send events to this app. No events are fabricated, and saved gateway/NSG/WAF/Front Door settings do not produce live traffic logs or enforce policies.

To enable log ingestion, generate a random token (for example, `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`), put it in `LOG_INGEST_TOKEN` in `.env`, then recreate the API service with `docker compose up -d --force-recreate backend`. Keep the token secret and provide it only to trusted log shippers. The ingest endpoint accepts batches of up to 100 events. Each event includes a `source` (`nginx`, `haproxy`, `bunkerweb`, or `other`), `component` (`application_gateway`, `nsg`, `waf`, or `front_door`), `eventType` (`request`, `flow`, `waf`, or `system`), and `action` (`allowed`, `blocked`, `detected`, `routed`, `denied`, or `unknown`). Optional fields include IP addresses, ports, protocol, request URI/method, status code, message, resource name, CRS rule/category/severity, engine and CRS versions, transaction ID, and ISO timestamp. Sensitive URL query values and common credential patterns in messages are redacted during ingestion.

The Compose WAF automatically sends normalized ModSecurity audit events into Monitoring through the `waf-log-shipper` service. Set a fresh random `LOG_INGEST_TOKEN` in `.env` (do not paste it into chat or logs), then run `docker compose up --build -d backend frontend waf-gateway waf-log-shipper`. The WAF audits every transaction using concurrent JSON records with only selected parts enabled. Request headers are read locally to extract the hostname and user agent; the shipper forwards only allowlisted normalized fields, removes query strings, and never forwards raw headers, cookies, request/response bodies, or matched payload values. Audit files remain in the private shared volume until accepted by the API (HTTP 202), so protect that volume and keep the shipper/backend available. In the UI choose **Monitoring → Component: WAF** for request counts, blocked/allowed counts, unique client IPs, and recent events; use **View details** for method, sanitized URI, matched-rule location, OWASP rule description, user agent, hostname/destination, CRS rule/category/severity, engine/CRS versions, transaction ID, related events from the same IP, and sanitized normalized event JSON. Summary totals cover the selected time range; the event list shows up to 200 recent matches. No sample telemetry is displayed.

Example request for the local self-signed test certificate (replace the token placeholder locally; `-k` is for testing only, do not use it with a production certificate):

```powershell
curl.exe -k -X POST https://localhost/api/monitoring/ingest `
  -H "Content-Type: application/json" `
  -H "X-Log-Ingest-Token: <your-log-ingest-token>" `
  --data-raw '[{"source":"nginx","component":"application_gateway","eventType":"request","action":"allowed","sourceIp":"192.0.2.10","destinationPort":443,"protocol":"https","requestUri":"/health","statusCode":200}]'
```

The query editor supports a bounded, read-only KQL-like subset over `GatewayLogs` (an alias for the local event table): `where`, `project`, `order by`, and `take`. It accepts allowlisted fields and parameterized comparisons only, limits results to the last 30 days and at most 200 rows, and is not full Azure KQL. Example:

```text
GatewayLogs
| where timestamp > ago(1h)
| where component == "waf"
| project timestamp, source, action, source_ip, request_uri, status_code
| order by timestamp desc
| take 100
```

Policy writes validate input and are transactionally audit logged. IP/CIDR rules accept IPv4 and IPv6; domain rules accept DNS hostnames (not full URLs or wildcard patterns); ports are limited to 1–65535 and TCP/UDP/both. The Network Security Groups workspace has separate IP rules and URL filtering sections. IP rules support inbound/outbound Allow/Deny, TCP/UDP/Any, source and destination IP/CIDR (or `*`), source and destination port ranges, enabled state, descriptions, arbitrary priorities, and drag-and-drop ordering. URL rules support exact hostnames, wildcard subdomains, exact HTTP(S) URLs, and path patterns. For the selected Compose enforcement engine, enabled unsupported rules are rejected at policy preview; only inbound HTTP/HTTPS requests routed through the gateway can be enforced. Deployment requires preview and explicit confirmation; status, audit history, rollback, and deactivation are recorded in PostgreSQL. This does not change the host firewall and does not enforce outbound traffic, UDP, or traffic bypassing the gateway.

The Load Balancers page runs HTTP/HTTPS listeners and named TCP/UDP rules in the live `nsg-enforcer` runtime. Targets accept IP/host:port or HTTP(S) URLs with optional base paths. Names are unique within each configuration type; deleting a load balancer also deletes and audits its related rules, releasing their names and runtime ports. Runtime ports are assigned automatically from 20000–20199; the UI polls listener state and shows endpoints using the current host and assigned port. “Active” means a listener is bound, not that every backend has passed a health check. TCP/UDP rules forward to the configured backend port on a selected target. Compose publishes the full range for both protocols; allow it in host and cloud firewalls. Load-balancer traffic on these ports bypasses the WAF and NSG HTTP filtering. HTTPS uses the WAF's self-signed test certificate unless replaced by an uploaded certificate.

The API Management workspace stores API paths and versions, HTTP operations, backend URLs, product-to-API associations, subscription owner/product/state records, and per-API request limits, allowed source CIDRs, and optional JWT issuer/audience validation settings. These are configuration records only: the app does not proxy API traffic, issue subscription keys, or enforce rate limits, IP restrictions, or JWT validation. Backend health probes are the exception to the saved-only gateway configuration: they actively check configured backend pool targets. Backend pool target lines accept `host:port`, `https://host[:port][/base-path]`, or `tcp://host:port`; prepend `Name | ` to give a target a display name. Health probes run at their configured interval, use a default 5-second timeout, mark unhealthy after the configured consecutive failures, and recover after the configured consecutive successes. TCP probes test connection establishment; HTTP/HTTPS probes require the configured status code. Health state is held in backend memory and returns to Unknown after an API restart until probe thresholds are met. Health is displayed only and does not enable, disable, or reroute backends.

Gateway configuration references are validated and saved in dependency order. The Edge Delivery workspace includes endpoint, origin group, custom domain, TLS secret reference, route, constrained rules-engine, cache, and edge WAF records inspired by Azure Front Door concepts. Traffic Manager includes DNS profiles, routing method, health monitor, and endpoints with priority, weight, geographic, and subnet selectors; it does not publish DNS or steer traffic. SSL settings support either external secret-reference metadata or direct PEM certificate/private-key and PFX/PKCS#12 uploads. Uploaded certificates are validated, stored in the restricted `gateway-certs` Docker volume, and reloaded by the live WAF for HTTPS; the passphrase is not stored. HTTP on port 80 requires no certificate and does not redirect to HTTPS. The uploaded certificate must cover the hostname clients use. Replacing an active certificate is supported; its active SSL setting cannot be deleted until replaced. App Gateway listener/routing records and minimum-TLS selections remain saved-only. No gateway routing or edge configuration is applied to live traffic. There is no shell-command execution path or direct control-plane integration with BunkerWeb, HAProxy, Docker sockets, DNS, or host firewalls; monitoring accepts only explicitly submitted normalized events.

## Logo

The UI uses the supplied compact logo mark alongside the Expedite Gateway product name. The complete company wordmark is preserved as a separate asset. Keep the original assets unchanged when adjusting placement or sizing.
## ----------------------------------------------
#docker compose --profile admin-reset run --build --rm admin-reset
# docker compose --profile bootstrap run --build --rm admin-bootstrap

docker compose logs -f       # follow service logs
docker compose down           # stop and remove containers; keeps database data

docker compose logs --since=10m waf-gateway | grep -E 'Access denied|ModSecurity|id "'
docker compose logs --since=10m backend | tail -50
docker compose exec waf-gateway printenv ALLOWED_METHODS
