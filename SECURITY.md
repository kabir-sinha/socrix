# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub: **Security** → **Report a vulnerability**, or <https://github.com/kabir-sinha/socrix/security/advisories/new>. Do not open a public issue.

Include the affected file or commit, steps to reproduce and the impact. Reports are acknowledged within 7 days.

## Supported versions

The latest release and the `main` branch receive security fixes.

## Scope

The API serves read-only GET endpoints on 127.0.0.1 by default, accepts only local host names, rejects cross-site requests to endpoints that write the audit log, and sends a Content-Security-Policy with every page. The interactive API documentation is switched off.

The offline report is a single HTML file with a Content-Security-Policy that blocks every network request. The published site (https://kabir-sinha.github.io/socrix/) serves the same report as static files.

## Data handling

- The repository holds no credentials, keys or personal data. gitleaks and the privacy check run in CI; the privacy check also runs in the local git hooks.
- Never commit real Critical Sector Entity or SOC data. Use `socrix demo` or the public Microsoft GUIDE dataset.
- Set `SOCRIX_PSEUDONYM_KEY` before ingesting any non-demonstration submission; SOCRIX refuses to ingest such data with the demonstration key.
- Everything under `data/` except `data/reference/` is generated and not committed.
