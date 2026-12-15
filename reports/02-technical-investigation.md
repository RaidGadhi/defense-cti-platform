# Technical investigation | DCTI-IR-001

**Case:** CASE-001 / WS-01 / LAB-CLUSTER-01  
**Cut-off:** 2026-12-15 12:00 UTC  
**Disposition:** High priority; suspected compromise, not confirmed.  
**Analytic confidence:** Moderate. Training-only evidence.

## Executive finding

The rules correlate authentication failures followed by success, an encoded PowerShell event, and an HTTPS indicator match on the same fictional host within 13 minutes. This meets the lab's high-priority triage threshold. It is not proof of malicious execution, command and control, or attribution.

## Evidence timeline (UTC)

| Time | Event | Observed fact | Interpretation |
|---|---|---|---|
| 09:00 | E001 | Login failure | One failed attempt |
| 09:02 | E002 | Login failure | Repeated attempt |
| 09:04 | E003 | Login failure | Third failure |
| 09:05 | E004 | Login success, same user/source/host | AUTH-01; possible account misuse (T1078) |
| 09:09 | E005 | Encoded PowerShell flag | HOST-01; possible scripted execution (T1059.001) |
| 09:13 | E006 | HTTPS matched two reserved indicators | NET-01; possible web communication of concern (T1071.001) |

Source IP: `192.0.2.44` (documentation-only); user: `lab-user`. Network matches: `telemetry-sync.example` (IOC-001, confidence 80) and `203.0.113.77` (IOC-002, confidence 85). The two indicator hits are **one network event**, not two independent confirmations. E006 is the final observation, not the proven end of an incident.

## Scope and negative findings

- WS-02 / E007: encoded PowerShell without correlated authentication or network signal; possible authorized maintenance. Review ticket and process ancestry.
- WS-03 / E008: low-confidence IOC match; triage, no automatic block. E009 matches an expired indicator and is excluded by policy.
- APP-01: separate vulnerability inventory match; no alert and no incident linkage established.
- No process content, data access, exfiltration, persistence, malicious file, or evidence of a real actor is present. No actual attack was conducted.

## SOC handoff

1. Preserve original identity, endpoint and proxy logs; record evidence hashes, access authorization and collection timestamps. The included dataset hashes establish fixture reproducibility, not legal chain of custody.
2. Verify account authorization, MFA outcome, change ticket, device ownership and whether successful authentication is expected.
3. Review process parent, signer, command-line metadata and authorized automation history; do not execute unknown content.
4. Review proxy session context, destination ownership and other corroborating logs. Do not contact the reserved indicators.
5. If unauthorized activity is substantiated, coordinate isolation or account restrictions with service owner and incident commander; balance availability impact and evidence preservation.
6. Close or escalate with written rationale; review similar authorized activity to tune thresholds.

## Detection traceability

The [analysis JSON](../examples/analysis.json) contains every event and alert with evidence IDs and input SHA-256 hashes. The [SOC CSV](../examples/soc-alerts.csv) supports triage handoff. The [Sigma example](../detections/powershell_encoded.yml) is a candidate translation for raw Windows event fields, not a production-validated rule.

## Analytic alternatives and collection gaps

Authorized maintenance, password recovery, shared indicators, and logging errors are plausible. Obtain process lineage, authentication context and proxy logs before changing disposition. No automated response is implemented. Reopen if evidence invalidates the current assessment.
