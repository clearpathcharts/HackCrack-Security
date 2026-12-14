# HackCrack — Technical and Investigative Operations Guide

## Purpose and status
HackCrack is a defensive security-intelligence and investigator-support application. It is not a law-enforcement agency system, does not make legal determinations, and does not independently establish identity, intent, or criminal conduct. Any use by an agency must be approved by that agency's legal, privacy, security, procurement, and records-management teams.

This repository is a development foundation. It is not a certified forensic platform. Do not rely on it as the sole evidence repository or submit its output as conclusive proof.

## Phone-number lookup: what happens
1. An operator enters a phone number in international E.164 format (for example, +14155552671).
2. The browser sends the number to the HackCrack API over HTTPS.
3. The API validates the format and applies a request limit.
4. The API calls Twilio Lookup v2 using credentials held only in backend secret configuration.
5. The provider may return number validity, country/national format, and line-type/carrier metadata when supported and available.
6. The API returns the provider response fields to the browser.

### What this does not do
- It does not identify the subscriber or prove who used the number.
- It does not retrieve call records, SMS content, subscriber account records, or device location.
- It does not reveal the sender's originating IP address.
- It does not establish ownership, intent, fraud, or criminality.
- A VoIP classification is a metadata signal, not proof of abuse.

Provider data can be incomplete, stale, unavailable, or inaccurate. Results must be recorded as provider-supplied metadata with provider and retrieval timestamp, then independently corroborated where legally authorized.

## IP and email limitations
A phone number or email address does not expose a sender's live IP. An IP address can be analyzed only when it was actually observed by a system under lawful control (for example, a service's own access log) or supplied through an authorized process. IP geolocation is approximate and may identify a network exit point, VPN, proxy, mobile gateway, or ISP infrastructure rather than a person's physical location.

## Evidence handling and chain of custody
The current build does not provide a complete evidence locker, immutable audit chain, forensic image acquisition, cryptographic hash-chaining, trusted timestamping, or certified chain-of-custody workflow. Do not upload original evidence or depend on this system for evidentiary preservation until those controls are implemented and independently tested.

A production evidence workflow should preserve originals, calculate cryptographic hashes at intake, record collector identity and authority, source, date/time in UTC, transfer history, access history, transformations, and export history. Maintain immutable backups and documented retention/deletion rules. Any derived copy should be linked to the original and clearly labeled.

## Security and access controls
- The browser must never contain Twilio or other provider secrets.
- Provider credentials belong in a managed secret store (for example, Google Secret Manager) and must be available only to the backend runtime identity.
- Public web pages must not expose case records, alerts, evidence, or sensitive indicators.
- API operations involving private data must require authenticated, role-authorized users.
- Apply least privilege, MFA, audit logging, rate limits, monitoring, secure backups, and tested incident response.
- Do not place real case data, personal information, API keys, tokens, service-account files, or evidence in this public repository.

## Agency use and legal process
HackCrack does not automatically contact or submit information to the FBI, IC3, or foreign authorities. Personnel must follow their agency's legal process, disclosure rules, records schedules, cross-border data requirements, and evidence submission procedures. Provider records should be obtained through the provider's approved legal process when required; a third-party lookup result is not a substitute for subscriber records or legal process.

## Current deployment dependencies
The frontend is hosted on Vercel. The API is designed for Google Cloud Run and uses Firebase Admin/Firestore. A successful frontend deployment does not mean the backend is deployed or configured. Phone lookup requires Twilio Account SID and Auth Token configured as backend secrets, plus a reachable API base URL and correct CORS origin. Never add those credentials to Vercel browser variables or source control.

## Validation checklist before operational use
- [ ] Cloud Run API deployed and health endpoint verified.
- [ ] Twilio secrets stored in Google Secret Manager and mounted only into backend runtime.
- [ ] Exact frontend origin configured in backend CORS.
- [ ] Rate limiting tested across multiple backend instances.
- [ ] API authentication and role authorization tested for every private route.
- [ ] Public endpoints tested to ensure they return no private case data.
- [ ] Privacy impact, lawful basis, retention, disclosure, and provider terms reviewed.
- [ ] Evidence preservation and chain-of-custody controls implemented and independently tested.
- [ ] Security assessment, dependency audit, penetration test, and incident response exercise completed.
- [ ] Agency legal, privacy, records, and security approval documented.
