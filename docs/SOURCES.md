# Source register and handling

| Reference | Purpose | Scope / limitations |
|---|---|---|
| [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) / [official data mirror](https://github.com/cisagov/kev-data) | Known exploitation context | Local curated excerpt, not a complete or current feed |
| [NVD CVE-2021-44228](https://nvd.nist.gov/vuln/detail/CVE-2021-44228) | Cross-check catalog entry and remediation | Not evidence that a fictional asset is vulnerable |
| [MITRE T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts | Candidate mapping, not confirmation |
| [MITRE T1059.001](https://attack.mitre.org/techniques/T1059/001/) | PowerShell | Candidate mapping |
| [MITRE T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Web Protocols | Candidate mapping |
| [OASIS STIX 2.1](https://oasis-open.github.io/cti-documentation/resources.html) | Exchange objects | Limited indicator export |
| [OASIS TAXII 2.1](https://oasis-open.github.io/cti-documentation/taxii/intro.html) | Local sharing demo | Read-only subset; not certified compliant |
| [Sigma specification](https://sigmahq.io/sigma-specification/) | Portable detection syntax | Illustrative rule, not compiled here |
| [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737) / [RFC 2606](https://www.rfc-editor.org/rfc/rfc2606) | Reserved addresses and names | Synthetic indicators only |
| [Mandiant consulting overview](https://cloud.google.com/security/consulting) | General consulting context | Independent project, not affiliated or endorsed |

LAB-FEED-01 and all events are invented. Source confidence is assigned for the exercise. The KEV excerpt is manually curated from public records; remediation text is paraphrased. The pipeline hashes inputs on every run. No external service, API key, confidential document, real IOC, or real telemetry is required.
