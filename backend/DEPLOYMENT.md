# HackCrack API deployment checklist

## Before deployment
1. Create a dedicated Google Cloud project for HackCrack (do not reuse ClearPathTrader production resources).
2. Enable Cloud Run, Cloud Build, Artifact Registry, Firestore and Secret Manager APIs.
3. Create the Firestore database in the intended region.
4. Deploy the deny-all `firestore.rules` rules before connecting any browser client.
5. Create a dedicated runtime service account and grant only Firestore access required by this API and Secret Manager accessor for named provider secrets.
6. Configure Firebase Authentication and create investigator accounts.
7. Set Firebase custom claims for each approved user, for example `{ role: "investigator" }`. Only `admin`, `investigator`, and `analyst` roles pass the API authorization middleware. Do not grant roles from client-side code.
8. Store provider credentials as Secret Manager secrets. Do not place them in source control or frontend environment variables.
9. Set `GCP_PROJECT_ID`, `FRONTEND_ORIGIN`, and provider secret environment mappings for the Cloud Run service.
10. Set `ENABLE_DECOY_ENDPOINTS=true` only after reviewing the decoy endpoint, logging policy, abuse controls and legal authorization. It is disabled by default.
11. Deploy Cloud Run without unauthenticated invocation. The Firebase ID token is separately verified by the application.
12. Configure the Vercel frontend environment variables using the blank `.env.example` template.

## Required environment
- `GCP_PROJECT_ID`: isolated HackCrack project ID.
- `FRONTEND_ORIGIN`: exact production frontend origin(s), comma-separated.
- `IPQS_API_KEY`: optional provider credential, mounted from Secret Manager.
- `TWILIO_ACCOUNT_SID` and `TWILIO_AUTH_TOKEN`: optional phone lookup credentials, mounted from Secret Manager.
- `ENABLE_DECOY_ENDPOINTS`: optional; defaults off.

## Important production gaps
- Rate limiting currently uses process memory. Use a shared store before scaling Cloud Run instances.
- Audit hashes are per-record integrity hints, not a tamper-proof append-only ledger. Use restricted retention, export to immutable storage and independent verification.
- Investigator roles are Firebase custom claims and must be provisioned by a trusted administrator.
- Add automated backup/restore tests, alert monitoring, data retention and deletion workflows, provider terms review, privacy/legal review and an independent penetration test.
- Do not collect or store arbitrary payloads in decoy endpoints. The current decoy records only request metadata.
- The event correlation logic is bounded by a query limit and must be load-tested against expected event volume before production.

## Cloud Build
The sample `cloudbuild.yaml` is a starting point. Review the region, image repository, service account, environment variables and IAM grants before running it. The sample intentionally uses a placeholder frontend origin and a dedicated runtime identity.
