# 09. Kubernetes pod creation and image-poisoning question

**Finding:** ARTEX-DFIR-009  
**Date:** 6 December 2026 (UTC), except where explicitly stated  
**Approximate window:** 23:32:21-23:37:55 UTC  
**Evidence sources:** Syslog  
**MITRE ATT&CK leads:** T1609

## Investigative question

What does the defender telemetry establish about kubernetes pod creation and image-poisoning question?

## Evidence-based reconstruction

Four successful create operations for pentest-hijack-check in payments originated from lnx01 as payments:deployer. The audit source was Metadata level.

## Assessment

Unauthorized-looking pod creation is confirmed. Container image, actual execution, and production image poisoning are not established by available records.

## Detection engineering implications

Correlate the named sources across the specified window. Use the queries in `queries/` as reproducible investigative starting points. For production alerting, tune by environment, permitted administrative activity, baseline volume and account roles.

## Evidence handling and limitations

This chapter is based on the shared investigation results and public simulation data. It does not include raw credential values or offensive binaries. Preserve original record IDs, source files, full timestamps, and unredacted material in a restricted evidence store rather than this public repository. UTC is the evidence timezone; UAE GST = UTC+4.

**Reference:** [AIR-DS-2026-001 by Renzon Cruz](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain), v1.1.0.
