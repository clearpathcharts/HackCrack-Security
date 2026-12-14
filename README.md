# HackCrack Security

Independent security-intelligence and investigator-workspace development project. This repository is separate from ClearPathTrader.

## Status
Development starter only. It is not production-certified and is not an official law-enforcement system. Authentication, authorization, cloud configuration, evidence storage, audit integrity, retention controls, monitoring and independent security testing must be completed before operational use.

## Investigative limitations
- A phone number or email address does not reveal a sender's live IP address.
- IP geolocation is approximate and applies to an observed network address; it does not prove a person's physical location or identity.
- VPN, proxy, Tor, carrier and reputation indicators are risk signals for human review, not proof of wrongdoing.
- Phone verification demonstrates access to a number at that moment, not real-world identity.
- Do not automatically submit reports to law enforcement. Require authorized human review and preserve source attribution and limitations.

## Public repository safety
Never commit API keys, access tokens, passwords, private keys, service-account files, real case records, screenshots, evidence or personal data. Store provider credentials server-side in a managed secret store. Use blank example configuration only.

## Intended architecture
Vercel-hosted frontend with a Google Cloud Run API. Configure Firebase Authentication and Firestore with least-privilege access, exact CORS origins, server-side authorization, persistent rate limiting, secure evidence storage, documented retention/deletion controls and tamper-evident audit records before launch.
