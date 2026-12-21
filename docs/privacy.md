# Privacy

SOCRIX is built to process SOC records without exposing the people in them.

## What the software handles

| Data | Content | Personal data handling |
|---|---|---|
| Alerts | IDs, times, severity, technique, detector, asset, disposition, analyst | Analyst replaced by a keyed HMAC-SHA256 pseudonym at intake |
| Workflow | Case steps and actor | Actor replaced by a keyed pseudonym at intake |
| Case notes | Free text | E-mail addresses, IPv4 addresses, user names and the submission's own analyst names redacted at intake; left out of the offline report unless `--include-notes` is set |
| Assets, escalations | IDs, criticality, tiers | None |
| Audit log | Events, versions, hashes | None |
| Dashboard preferences | Light or dark theme, stored in the browser's `localStorage` | None |

Pseudonyms are stable within a CSE and unlinkable across CSEs. The key comes from `SOCRIX_PSEUDONYM_KEY` and is never stored in the repository.

## What the software does not do

- No accounts, sign-in, cookies or analytics.
- No network calls to other hosts at run time. The local dashboard talks only to its own server on 127.0.0.1, uses bundled fonts and makes no requests to other sites. The offline report blocks every network request.
- On the published site, GitHub serves the page and may log visitor IP addresses.
- No external AI or language-model service.

## Repository safeguards

- Commits use the GitHub-provided no-reply address and UTC dates.
- A pre-commit and pre-push privacy check blocks personal identifiers, local paths, device names and non-UTC commit dates. Its denylist is local, stored as keyed fingerprints and never committed.
- CI runs gitleaks and the same privacy check on every push and pull request.
