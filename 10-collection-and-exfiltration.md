# 10. Sensitive collection and HTTP exfiltration

**Finding:** ARTEX-DFIR-010  
**Date:** 6 December 2026 (UTC), except where explicitly stated  
**Approximate window:** 20:16:24-23:56:07 UTC  
**Evidence sources:** AGWAccessLogs; SecurityEvent; DeviceFileEvents  
**MITRE ATT&CK leads:** T1041

## Investigative question

What does the defender telemetry establish about sensitive collection and http exfiltration?

## Evidence-based reconstruction

f.ASHX served files requested from local and SMB paths, including NTDS database, registry hives, finance files, browser artifacts and staged archives. Across 504 requests, 502 returned HTTP 200 and SentBytes summed to 151,056,727 bytes (144.06 MiB). The largest single response was ntds.dit at 100,663,547 bytes.

## Assessment

Substantial unauthorized response transfer is high-confidence. SentBytes is not a deduplicated file-content volume; subsequent use of the data is unknown.

## Detection engineering implications

Correlate the named sources across the specified window. Use the queries in `queries/` as reproducible investigative starting points. For production alerting, tune by environment, permitted administrative activity, baseline volume and account roles.

## Evidence handling and limitations

This chapter is based on the shared investigation results and public simulation data. It does not include raw credential values or offensive binaries. Preserve original record IDs, source files, full timestamps, and unredacted material in a restricted evidence store rather than this public repository. UTC is the evidence timezone; UAE GST = UTC+4.

**Reference:** [AIR-DS-2026-001 by Renzon Cruz](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain), v1.1.0.
