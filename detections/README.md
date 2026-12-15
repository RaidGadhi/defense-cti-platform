# Detection engineering

| ID | Logic | Evidence | Caveat |
|---|---|---|---|
| AUTH-01 | 3+ failures then success within 10 min, same host/user/source | auth event IDs | Password resets or mistyped passwords |
| HOST-01 | PowerShell image + normalized encoded_command flag | process event ID | Legitimate automation |
| NET-01 | Exact normalized active IOC match on HTTP(S) | network event + IOC IDs | Shared or stale indicators; no attribution |

The Python implementation uses normalized synthetic fields. The Sigma rule is an **illustrative SIEM translation** of HOST-01 for raw Windows process creation logs, not the engine itself. It is not claimed to have been validated against a production SIEM or a full Sigma compiler. AUTH-01 and NET-01 are documented as custom correlation/enrichment rules instead of pretending that a static Sigma rule can perform all lookups.
