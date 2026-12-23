# Evidence Register: Chapter 01

| ID | Source | UTC | Observation | Confidence |
|---|---|---|---|---|
| DFIR-001-E01 | AGWAccessLogs | 2026-12-06 18:46:01 | First documented request from 37.27.52.19 | Confirmed |
| DFIR-001-E02 | AGWAccessLogs | 2026-12-06 18:46:13 | Normal tracking request 1,234 bytes vs injected Boolean request 216,335 bytes | Confirmed response-size difference |
| DFIR-001-E03 | AGWAccessLogs | 2026-12-06 18:56:12-18:56:27 | UNION and PostgreSQL enumeration probes | Confirmed requests |

Raw evidence exports and sensitive HTTP response bodies are intentionally excluded. Reproduce the results using the KQL files and preserve original transaction IDs privately.
