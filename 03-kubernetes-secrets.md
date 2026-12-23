# 03. Kubernetes service-account and secret access

**Finding:** ARTEX-DFIR-003  
**Date:** 6 December 2026 (UTC), except where explicitly stated  
**Approximate window:** 19:14:48-19:19:02 UTC  
**Evidence sources:** Syslog; DeviceProcessEvents  
**MITRE ATT&CK leads:** T1552.001

## Investigative question

What does the defender telemetry establish about kubernetes service-account and secret access?

## Evidence-based reconstruction

The compromised lnx01 host used /opt/mizan-deploy/kubeconfig as payments:deployer. Kubernetes audit records show allowed HTTP 200 GET requests for settlement-ad and other payments secrets from 10.10.1.30.

## Assessment

API retrieval is confirmed. The audit metadata does not reveal secret values.

## Detection engineering implications

Correlate the named sources across the specified window. Use the queries in `queries/` as reproducible investigative starting points. For production alerting, tune by environment, permitted administrative activity, baseline volume and account roles.

## Evidence handling and limitations

This chapter is based on the shared investigation results and public simulation data. It does not include raw credential values or offensive binaries. Preserve original record IDs, source files, full timestamps, and unredacted material in a restricted evidence store rather than this public repository. UTC is the evidence timezone; UAE GST = UTC+4.

**Reference:** [AIR-DS-2026-001 by Renzon Cruz](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain), v1.1.0.
