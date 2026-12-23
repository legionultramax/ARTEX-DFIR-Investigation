# 06. Managed identity, Key Vault and Azure Run Command

**Finding:** ARTEX-DFIR-006  
**Date:** 6 December 2026 (UTC), except where explicitly stated  
**Approximate window:** 19:39:39-19:53:06 UTC  
**Evidence sources:** AzureDiagnostics; AzureActivity; DeviceProcessEvents  
**MITRE ATT&CK leads:** T1552.004; T1651

## Investigative question

What does the defender telemetry establish about managed identity, key vault and azure run command?

## Evidence-based reconstruction

Key Vault logged successful SecretGet for mizanpay-deploy-client-secret using web01 managed identity. Azure Run Command operations using the deployment service principal targeted Windows VMs. dc01 executed script15.ps1 as SYSTEM at 19:46:02 UTC, close to an accepted Run Command.

## Assessment

Key Vault access and control-plane activity are confirmed. SYSTEM execution is specifically corroborated on dc01, not automatically on every targeted VM.

## Detection engineering implications

Correlate the named sources across the specified window. Use the queries in `queries/` as reproducible investigative starting points. For production alerting, tune by environment, permitted administrative activity, baseline volume and account roles.

## Evidence handling and limitations

This chapter is based on the shared investigation results and public simulation data. It does not include raw credential values or offensive binaries. Preserve original record IDs, source files, full timestamps, and unredacted material in a restricted evidence store rather than this public repository. UTC is the evidence timezone; UAE GST = UTC+4.

**Reference:** [AIR-DS-2026-001 by Renzon Cruz](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain), v1.1.0.
