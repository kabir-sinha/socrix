# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [1.1.0] - 2026-12-22

### Added
- Information buttons for SAI, concern, P(top 3), the Wilson lower bound and the peer group.
- Numbered tables with a source line; labelled axes on every chart; page titles and an icon in the browser tab.
- Design test: contrast of every colour pair in both themes, type scale, wording and number format.
- Site checker rules for embedded fonts, a favicon that is not a data URI, and long dashes.

### Changed
- Dashboard design: flat sections, system fonts, one type scale, one concern scale for light and dark, and shorter text.
- The overview opens with one table of headline figures; review packs are grouped by indicator, with random controls apart.
- On a narrow page, wide tables become blocks of labelled values, so no text is cut off.
- Explanations use words instead of operators ("at least 70%", "acknowledge, then close").
- Concern is a whole number on every page, percentages have one decimal, and a missing value is always "n/a".
- A new page starts at the top with its heading focused; Back and Forward return to the old position.
- Team and event details are on the About page only; the data stamp is on Audit and lineage only.
- Script and style hashes for the Content-Security-Policy are read with an HTML parser.
- README rewritten; hyphens replace long dashes in every file.
- All published values are unchanged.

### Removed
- Bundled fonts and their licence texts.

## [1.0.0] - 2026-12-21

### Added
- Evidence states: "no comparable peers", "evidence not supplied" and "no usable submission", none of them scored as behaviour.
- Completeness finding (NS-08) when required evidence is not supplied: case records, workflow, escalations or every case note.
- Expected roster: an entity without a usable submission stays visible, with a completeness finding and a place in the "Missing submissions" list.
- Review group, entities with P(top 3) of at least 30%, shown before the exact rank.
- `socrix export --evidence`: Parquet snapshot of the evidence tables with a SHA-256 manifest, recorded in the audit log.
- Audit-log head hash and entry count in every score run and report; file locking for audit writes.
- Content-Security-Policy, host allow-list and cross-site request checks for the local server; CSP in the offline report.
- Redaction of e-mail addresses, IPv4 addresses and user names in case notes at intake; notes left out of the offline report unless `--include-notes` is set.
- Optional keyed audit chain (`SOCRIX_AUDIT_KEY`) and a digest of every input receipt in each score run.
- Data stamp (as-of date; engine, catalogue and ATT&CK versions; SHA-256 over the inputs, entity profiles included, and of the settings, catalogue and ATT&CK file) in results, the report and the dashboard footer.
- Browser audit script: axe-core on every view in both themes and two widths, a keyboard-only pass and a markup-injection check.
- Holdout validation on 20 seeds never used before, run once with the catalogue and settings frozen.
- Golden-numbers test for the demonstration run and one facts file behind the dashboard's validation figures.
- `socrix export --site`: static site for GitHub Pages with a checker for its CSP, links and content; Pages workflow.
- Privacy page in the dashboard; workload shown as a distribution labelled by rank within each period.
- Privacy guard and git hooks; CI with gitleaks, the privacy check and pip-audit.

### Changed
- The score has one name everywhere: Supervisory Attention Index (SAI).
- Catalogue version 2026.12.
- Ingest builds and checks the evidence store in a temporary file and replaces the old one in a single step.
- MITRE ATT&CK reference updated to Enterprise v20.1 (pinned release, SHA-256 checked); all validation results unchanged.
- Python 3.12 or later; CI on Python 3.12 and 3.15 with hash-pinned dependencies.
- Alert and case IDs namespaced by entity at intake; duplicate cases and invalid dispositions go to the reject log.
- `SOCRIX_HOME` defaults to the working folder, and deletes outside it are refused.
- Review-pack control samples can be drawn with a per-run keyed seed (`SOCRIX_SAMPLE_KEY`), with the run ID recorded in the audit log; the demonstration keeps its fixed seed.
- International number format and UTC throughout.

### Removed
- Interactive API documentation page.

[1.1.0]: https://github.com/kabir-sinha/socrix/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/kabir-sinha/socrix/releases/tag/v1.0.0
