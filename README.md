# HackCrack Security

Independent defensive security-intelligence and investigator-workspace project. Separate from ClearPathTrader.

## Current repository features
- Responsive React investigator dashboard with Firebase email/password sign-in.
- API requests authenticated with Firebase ID tokens.
- Backend authorization requires a Firebase custom claim: `role` set to `admin`, `investigator`, or `analyst`.
- IP, phone and email provider-check scaffolding (IPQualityScore; optional Twilio Lookup for phone line metadata).
- Firestore-backed investigation records, security alerts and threat-indicator register.
- Event correlation for failed-authentication bursts, possible port scans and TCP connection surges.
- Offline Python JSONL log analyzer.
- Optional metadata-only decoy endpoint, disabled unless `ENABLE_DECOY_ENDPOINTS=true`.
- Firestore deny-all client rules; browser data access is intended to go through the authenticated API.

## Investigative limitations
- Phone numbers and email addresses do not reveal the sender's live IP address.
- IP geolocation is approximate and does not prove a person's identity or exact location.
- VPN/proxy/Tor flags, carrier metadata and heuristic alerts are signals for review, not proof of wrongdoing.
- The system does not scan, probe or access third-party systems.
- Decoy observations record request metadata only, not arbitrary request bodies.
- No automatic law-enforcement submissions; human review is required.

## Deployment and setup
See [backend deployment checklist](backend/DEPLOYMENT.md). The intended architecture is a Vercel-hosted frontend and a Google Cloud Run API, with Firebase Authentication and Firestore.

Required frontend variables are listed in `frontend/.env.example`. Backend credentials must be mounted from Google Secret Manager; never place provider credentials in browser variables or source control.

## Production gaps
This is a development foundation, not a production-certified security platform. Configure and test:
- Firebase custom claims for approved investigator roles.
- Cloud Run service identity and least-privilege Firestore/Secret Manager permissions.
- Exact CORS origins and shared rate limiting for multi-instance Cloud Run.
- Shared event correlation performance and Firestore query costs.
- Tamper-evident audit retention, immutable backups, evidence storage and chain of custody.
- Account recovery/MFA, monitoring, data retention/deletion and incident response.
- Provider contract, privacy and legal requirements; independent security testing.

Do not upload real case files, personal information, credentials, API keys, tokens, service-account files or evidence to this public repository.
