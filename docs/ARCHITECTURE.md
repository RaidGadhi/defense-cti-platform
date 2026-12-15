# Architecture and design decisions

```mermaid
flowchart LR
  A[Reserved lab IOC feed] --> D[Normalize / validity filter]
  B[Synthetic auth host network events] --> E[Detection and correlation]
  D --> E
  C[Public KEV excerpt + fictional inventory] --> F[Exposure matching]
  E --> G[Evidence linked cases]
  F --> H[Exposure queue]
  G --> I[JSON / CSV / HTML]
  H --> I
  D --> J[STIX bundle]
  J --> K[Local TAXII-style endpoint]
  I --> L[Analyst and leadership products]
```

## Data contract

- `events.jsonl`: unique `id`, timezone-aware `ts`, `host`, `kind`; auth uses `user`, `src_ip`, `outcome`; process uses `image`, `encoded_command`; network uses `domain`, `dest_ip`, `protocol`.
- `indicators.json`: `id`, `type`, `value`, `source`, `confidence` (0–100), `valid_from`, `valid_until` (exclusive).
- `assets.json`: host, role, criticality, reported CVEs. Inventory is unverified.
- `kev_snapshot.json`: CISA-format `vulnerabilities` array with CVE ID, vendor, product and action.

## Decisions

Deterministic cut-off rather than wall clock; no network requests by default. A case requires same-host ordering within 30 minutes, with network source confidence at least 70. Asset criticality changes triage priority, not analytic certainty. One event may match multiple IOCs, but remains one alert. Validity is checked both at the analysis cut-off and observation time. Expired intelligence is excluded by policy; a real forensic workflow may retain historical intelligence separately.

The engine is deliberately transparent rather than ML-based. It demonstrates requirement-led decisions with evidence, not opaque scoring. Confidence is ordinal and not statistically calibrated. The reports are analyst-authored samples tied to the baseline dataset; changing input data does not automatically rewrite narrative judgments.

## Security and deployment boundary

Local demo, standard-library Python, no scanning, live enrichment, execution of commands from telemetry, authentication, production secrets or response automation. Docker runs unprivileged and maps the port to loopback. The HTTP service is a restricted read-only demonstration, not suitable for untrusted networks. It lacks full TAXII negotiation, pagination, authentication, filtering, and interoperability tests. The static dashboard avoids external assets and uses textContent for data rendering. The project is not a substitute for a SIEM, TIP or incident response process.
