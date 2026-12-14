# HackCrack Security

Independent defensive security-intelligence and investigator-workspace project. This repository is separate from ClearPathTrader.

## Current implementation
- Authenticated API foundation using Firebase Admin ID-token verification.
- Defensive event correlation for normalized security telemetry.
- Heuristic alerts for repeated authentication failures, possible port scans and TCP connection surges.
- Human-review status workflow for generated alerts.
- Firestore persistence for security events, alerts and audit events.
- Offline Python JSONL analyzer for authorized firewall and authentication logs.
- Node regression tests for detection rules.
- Cloud Run container definition.

## Detection API
All routes below require a valid Firebase ID token in the Authorization Bearer header:
- `POST /api/security/events` — ingest a normalized event.
- `GET /api/security/alerts` — list recent alerts.
- `POST /api/security/alerts/:id/review` — set `reviewed`, `false_positive` or `escalated`.

Allowed event types: `auth_failed`, `connection_attempt`, `firewall_deny`, `http_rate_limit`. Include `source_ip`; optional fields are `destination_port`, `protocol`, `timestamp`, and `sensor_id`. Event timestamps must be within five minutes of ingestion.

## Offline Python analyzer
Run:
```bash
python tools/log_ids.py tools/sample-security-events.jsonl
```
The analyzer accepts normalized JSONL logs supplied by an authorized operator. It does not sniff packets, scan hosts, contact IPs, or access systems.

## Important limitations
- These are heuristic detections, not proof of an attack or identity.
- A source IP identifies an observed network endpoint, not a confirmed person.
- A TCP connection surge is not confirmation of a SYN flood; packet-level validation requires properly configured, authorized network telemetry.
- The API correlation window is process-local. Production deployments need a shared, bounded event store or streaming engine for cross-instance correlation.
- This is a defensive telemetry foundation, not a finished SOC/SOAR or law-enforcement system.
- Phone numbers and email addresses do not reveal a sender's live IP. IP geolocation is approximate and does not prove physical location.

## Public repository safety
Never commit API keys, tokens, passwords, private keys, service-account files, real case records, screenshots, evidence or personal data. Configure credentials through Google Secret Manager. Configure Firebase Authentication, Firestore least-privilege rules, Cloud Run IAM, exact CORS origins, persistent rate limiting, secure evidence storage, retention/deletion controls, tamper-evident audit records, monitoring and independent security testing before production.

## Deployment
The intended architecture is a separately hosted frontend and a Google Cloud Run API. This repository currently contains the backend security-monitoring foundation and offline analyzer. Frontend integration, sensor deployment, operational case management, evidence custody and production hardening remain separate implementation tasks.
