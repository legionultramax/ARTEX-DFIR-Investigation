# 04. Domain authentication and LDAP enumeration

**Finding:** ARTEX-DFIR-004  
**Date:** 6 December 2026 (UTC), except where explicitly stated  
**Approximate window:** 19:22:41-19:25:25 UTC  
**Evidence sources:** SecurityEvent; Event  
**MITRE ATT&CK leads:** T1078.002; T1087.002; T1069.002

## Investigative question

What does the defender telemetry establish about domain authentication and ldap enumeration?

## Evidence-based reconstruction

dc01 recorded successful network logons from 10.10.1.30 using svc_settle, followed by Event 1644 description and group searches. helpdesk.temp authenticated successfully from the same host at 19:24:17 UTC.

## Assessment

Authentication and LDAP searches are confirmed; the exact source of the helpdesk.temp password is inferred from sequence and reference reporting.

## Detection engineering implications

Correlate the named sources across the specified window. Use the queries in `queries/` as reproducible investigative starting points. For production alerting, tune by environment, permitted administrative activity, baseline volume and account roles.

## Evidence handling and limitations

This chapter is based on the shared investigation results and public simulation data. It does not include raw credential values or offensive binaries. Preserve original record IDs, source files, full timestamps, and unredacted material in a restricted evidence store rather than this public repository. UTC is the evidence timezone; UAE GST = UTC+4.

**Reference:** [AIR-DS-2026-001 by Renzon Cruz](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain), v1.1.0.
