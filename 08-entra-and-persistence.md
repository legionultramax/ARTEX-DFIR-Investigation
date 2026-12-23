# 08. Entra identity compromise and application changes

**Finding:** ARTEX-DFIR-008  
**Date:** 6 December 2026 (UTC), except where explicitly stated  
**Approximate window:** 20:59:36-23:24:43 UTC  
**Evidence sources:** SigninLogs; AuditLogs; EntraIdSpnSignInEvents  
**MITRE ATT&CK leads:** T1078.004; T1098.001

## Investigative question

What does the defender telemetry establish about entra identity compromise and application changes?

## Evidence-based reconstruction

helpdesk.temp successfully authenticated via ROPC from 37.27.52.19. pentest-i200-test application and service principal were created. Later successful Global Administrator assignments were recorded using adm.r.cruz, and two password credentials were added to an existing vendor connector application.

## Assessment

Audit success is confirmed. No service-principal sign-in was observed for pentest-i200-test in the searched window. The precise Conditional Access exception mechanism and subsequent use of added credentials remain unverified.

## Detection engineering implications

Correlate the named sources across the specified window. Use the queries in `queries/` as reproducible investigative starting points. For production alerting, tune by environment, permitted administrative activity, baseline volume and account roles.

## Evidence handling and limitations

This chapter is based on the shared investigation results and public simulation data. It does not include raw credential values or offensive binaries. Preserve original record IDs, source files, full timestamps, and unredacted material in a restricted evidence store rather than this public repository. UTC is the evidence timezone; UAE GST = UTC+4.

**Reference:** [AIR-DS-2026-001 by Renzon Cruz](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain), v1.1.0.
