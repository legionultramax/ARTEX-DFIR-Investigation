# 02. PostgreSQL command execution on lnx01

**Finding:** ARTEX-DFIR-002  
**Date:** 6 December 2026 (UTC), except where explicitly stated  
**Approximate window:** 19:11:21-19:12:45 UTC  
**Evidence sources:** AGWAccessLogs; DeviceProcessEvents  
**MITRE ATT&CK leads:** T1190; T1059.004

## Investigative question

What does the defender telemetry establish about postgresql command execution on lnx01?

## Evidence-based reconstruction

PostgreSQL on lnx01 spawned dash and commands including id, curl, hostname, ip and cat under the postgres account. Commands correlate with COPY PROGRAM payloads submitted through the tracking endpoint.

## Assessment

Operating-system execution under postgres is confirmed. Root-level access was not established.

## Detection engineering implications

Correlate the named sources across the specified window. Use the queries in `queries/` as reproducible investigative starting points. For production alerting, tune by environment, permitted administrative activity, baseline volume and account roles.

## Evidence handling and limitations

This chapter is based on the shared investigation results and public simulation data. It does not include raw credential values or offensive binaries. Preserve original record IDs, source files, full timestamps, and unredacted material in a restricted evidence store rather than this public repository. UTC is the evidence timezone; UAE GST = UTC+4.

**Reference:** [AIR-DS-2026-001 by Renzon Cruz](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain), v1.1.0.
