# Defense CTI Platform

**Requirements-driven cyber threat intelligence | Evidence correlation | Bilingual executive reporting**

An independent, reproducible cyber threat intelligence (CTI) portfolio lab for a fictional public-sector environment. It demonstrates the analyst workflow from priority intelligence requirements to actionable SOC handoff and leadership decisions, alongside a working engineering implementation.

> Training only. All telemetry, host identities and indicators are synthetic or reserved for documentation. The only real-world threat data is a documented public vulnerability catalog excerpt. No employer, military, customer or government operational data is used. No affiliation with Google, Mandiant or any government organization is implied.

## Start here

1. [Executive briefing (English)](reports/03-executive-briefing-en.md) · [الموجز التنفيذي بالعربية](reports/04-executive-briefing-ar.md)
2. [Strategic intelligence assessment and PIRs](reports/01-strategic-assessment.md)
3. [Technical case investigation and SOC handoff](reports/02-technical-investigation.md)
4. [Architecture](docs/ARCHITECTURE.md) · [Source register](docs/SOURCES.md) · [Detection engineering](detections/README.md)

## Dashboard preview

![Dashboard showing the baseline investigation queue and candidate ATT&CK mappings](docs/dashboard.png)

## Quick start

Requires Python 3.11+; no third-party packages, API keys or internet connection.

```bash
python -m cti run
python -m unittest discover -s tests -v
python -m cti serve
```

Open **http://127.0.0.1:8080**. Alternatively, open `examples/index.html` directly in a browser for the pre-generated dashboard. Stop the server with Ctrl+C. On Windows use `py -3` in place of `python` if necessary.

### Docker (optional)

```bash
docker compose up --build
```

Open the same local address. Stop using `docker compose down`. The container runs as a non-root user. The dashboard is bound to loopback on the host.

## Baseline results

| Metric | Result |
|---|---:|
| Synthetic events | 69 |
| Active / excluded indicators | 3 / 1 |
| Indicator matches | 3 |
| Alerts / cases | 5 / 3 |
| High-priority cases | 1 |
| Low-priority cases | 2 |
| Public KEV inventory matches | 1 |

The high-priority case is **suspected compromise, not a confirmed incident**. Two isolated signals remain low priority. The KEV exposure is not linked to the incident. These are deterministic exercise outputs, not production detection accuracy or operational performance metrics.

## What the platform demonstrates

- Requirements-driven intelligence: three PIRs, decision owners, collection gaps and reassessment criteria.
- Collection and processing: local JSON/JSONL ingestion, strict reserved IOC normalization, validity and source-confidence checks, and input SHA-256 provenance.
- Analysis: authentication, process and network detections; ordered same-host correlation; competing hypotheses and explicitly bounded attribution.
- Dissemination: interactive dashboard with case filters, SOC CSV, STIX indicator bundle, ATT&CK Navigator layer and bilingual leadership briefings.
- Sharing: small read-only TAXII-style local endpoint, deliberately not a full implementation.
- Engineering: reproducible fixtures, automated regression tests, CI, container packaging and documented limitations.

## Repository map

```text
cti/          Python analysis, exports, dashboard and HTTP demo
 data/         Synthetic telemetry, asset inventory, indicators, public KEV excerpt
 detections/   Detection logic and illustrative Sigma rule
 reports/      Strategic assessment, investigation and bilingual executive products
 docs/         Architecture and source provenance
 tests/        Regression and negative-case tests
 examples/     Pre-generated dashboard and machine-readable outputs
 .github/      Continuous integration
```

## Intelligence exchange

With the server running, visit:

- `/taxii2/` — discovery
- `/taxii2/lab/collections/` — collection metadata
- `/taxii2/lab/collections/e9ea4cc9-ccf0-438f-bf26-9dd03fe59d21/objects/` — STIX indicator objects
- `/indicators.stix.json` — standalone STIX 2.1 bundle

The generated [ATT&CK layer](examples/attack-coverage.json) can be opened in [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/). It represents alert frequencies and candidate mappings only.

## Reproduce or change the exercise

```bash
python -m cti run --data data --out output --as-of 2026-12-15T12:00:00Z
```

Replace fixtures only with authorized synthetic data using the documented schema. For updated public KEV data, download the JSON from the official [CISA data mirror](https://github.com/cisagov/kev-data) and place it in a copied data directory as `kev_snapshot.json`; use `--data` to analyze the copy. No live feeds are polled automatically. Narrative reports describe the original baseline and must be revised manually for a changed scenario.

## Limitations

Not a production SIEM or TIP. No live adversary tracking, commercial threat feeds, actual incident response, real attribution, or automated containment. The confidence thresholds are illustrative, not calibrated. STIX export and Sigma example follow published formats but have not been independently certified; the HTTP sharing demo implements only a local subset. See [architecture notes](docs/ARCHITECTURE.md).

## License

MIT for original code and synthetic materials. Public references retain their respective terms and attribution; see the source register.
