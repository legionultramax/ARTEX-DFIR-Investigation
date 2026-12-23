# 07. AD CS, Kerberos, credential extraction and password reset

**Finding:** ARTEX-DFIR-007  
**Date:** 6 December 2026 (UTC), except where explicitly stated  
**Approximate window:** 20:25:00-21:10:59 UTC  
**Evidence sources:** SecurityEvent; Event; DeviceProcessEvents; DeviceFileEvents  
**MITRE ATT&CK leads:** T1003.006; T1649; T1550.003; T1098

## Investigative question

What does the defender telemetry establish about ad cs, kerberos, credential extraction and password reset?

## Evidence-based reconstruction

dc01 created LSASS and NTDS artifacts. CA logs issued MizanVPNUser certificates requested by svc_settle for adm.r.cruz. A matching certificate-backed 4768 TGT succeeded at 21:03:01. Mimikatz DCSync output for krbtgt and adm.r.cruz was recorded at 20:55-20:56. net user reset adm.r.cruz at 21:10:59.

## Assessment

These outcomes are supported by process, file, certificate and authentication evidence. DCSync preceded the later confirmed certificate-backed TGT and must not be causally attributed to it.

## Detection engineering implications

Correlate the named sources across the specified window. Use the queries in `queries/` as reproducible investigative starting points. For production alerting, tune by environment, permitted administrative activity, baseline volume and account roles.

## Evidence handling and limitations

This chapter is based on the shared investigation results and public simulation data. It does not include raw credential values or offensive binaries. Preserve original record IDs, source files, full timestamps, and unredacted material in a restricted evidence store rather than this public repository. UTC is the evidence timezone; UAE GST = UTC+4.

**Reference:** [AIR-DS-2026-001 by Renzon Cruz](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain), v1.1.0.
