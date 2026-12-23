# ARTEX vs Mizan Chain: An Independent DFIR Investigation

**Evidence-led reconstruction of an autonomous-agent intrusion across a simulated Azure fintech environment**

**Investigator:** Harsh Jeetendra Waghela  
**GitHub:** [legionultramax](https://github.com/legionultramax)  
**Dataset:** AIR-DS-2026-001: ARTEX vs Mizan Chain, v1.1.0  
**Investigation window:** 6-7 December 2026 (UTC)  
**Status:** Principal attack chain reconstructed; selected mechanisms and impact boundaries remain unresolved.

> This is an independent defender-side investigation of a fictional, deliberately attacked lab. It is not a claim about a real victim organization. Conclusions are based on the queried telemetry described below, with the published dataset documentation and detection report used as reference material, not as substitutes for evidence.

## Executive summary

ARTEX began probing Mizan Chain's internet-facing MizanPay application on 6 December 2026. The investigation correlated Application Gateway, IIS, endpoint, Linux, Kubernetes, Active Directory, Entra ID, Azure Activity, Key Vault, and PowerShell logs to reconstruct a multi-plane intrusion.

Key independently supported outcomes include:

- SQL injection attempts against `/Track.aspx?ref=` followed by confirmed PostgreSQL-launched shell commands on `lnx01` under the `postgres` account.
- Successful Kubernetes API access from `lnx01` as `system:serviceaccount:payments:deployer`, including HTTP 200 GET responses for the `settlement-ad` secret and other payment-related secrets.
- Successful Active Directory network logons from `lnx01` as `MIZAN\svc_settle` and later `MIZAN\helpdesk.temp`, plus LDAP account-description and group enumeration.
- Multiple ASP.NET `.ASHX` files written by IIS on `web01`, followed by `w3wp.exe` spawning command interpreters and PowerShell under the `mizanpay` identity.
- Requests through an ASP.NET handler targeting Azure Instance Metadata Service; Key Vault logs subsequently show successful retrieval of `mizanpay-deploy-client-secret` using `web01`'s managed identity.
- Azure Run Command operations using the deployment service principal across 11 Windows VMs. Guest-level SYSTEM PowerShell execution is independently demonstrated on `dc01`; it should not be assumed for every VM without matching endpoint records.
- AD CS certificate issuance for `adm.r.cruz` requested by `svc_settle`, followed by a successful certificate-based Kerberos TGT event with a matching certificate serial number.
- Mimikatz DCSync output for `krbtgt` and `adm.r.cruz`, including returned credential material in PowerShell telemetry. Credential values are intentionally excluded here.
- A successful domain password reset for `adm.r.cruz`, successful Entra ID Global Administrator role assignments, and two password credentials added to an existing application.
- Extensive file retrieval through `f.ASHX`, including an Active Directory database copy, registry hives, financial records, and workstation artifacts.

### Quantified HTTP transfer evidence

| Metric | Observed value |
|---|---:|
| Requests to `f.ASHX` from attacker-associated IP | 504 |
| Successful HTTP 200 responses | 502 |
| Distinct requested URL strings | 483 |
| Sum of successful Application Gateway `SentBytes` | 151,056,727 bytes |
| Equivalent response volume | 144.06 MiB |
| Largest individual response | `ntds.dit`, 100,663,547 bytes (approximately 96.00 MiB) |
| Observed window | 6 Dec 2026, 20:16:24-23:56:07 UTC |

`SentBytes` measures gateway-to-client HTTP response traffic. It is **not** an exact measure of unique file contents: it can include response overhead and repeat downloads. HTTP 200 alone does not prove every requested file contained the expected data, but the file paths, response sizes, server responses, and preceding collection activity provide strong corroboration for substantial exfiltration.

## Scope and sources

This repository uses the public [AIR-DS-2026-001 dataset](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain) by Renzon Cruz (`r3nzsec`). The dataset describes a fictional fintech environment with 15 VMs, Entra ID, Microsoft 365, and Kubernetes. This investigation primarily uses the community Azure Data Explorer `ARTX` database and its imported defender telemetry.

Representative sources:

| Source | Investigative purpose |
|---|---|
| `AGWAccessLogs`, `W3CIISLog` | Inbound HTTP requests, backend handling, file-download responses |
| `DeviceProcessEvents`, `DeviceFileEvents` | Process ancestry, command execution, uploaded files and staging |
| `Syslog`, `Event`, `SecurityEvent` | Linux commands, Kubernetes API audit, LDAP and Windows authentication |
| `AuditLogs`, `SigninLogs`, `EntraIdSpnSignInEvents` | Entra application changes, cloud authentication and role assignments |
| `AzureDiagnostics`, `AzureActivity` | Key Vault operations and Azure control-plane actions |

**Time convention:** Evidence timestamps are reported in UTC. UAE Gulf Standard Time (GST) is UTC+4; the calendar date may change after conversion. All timestamps in the timeline below are UTC unless explicitly marked otherwise.

## Investigation approach

1. Validate table schemas and available fields before querying.
2. Follow the attack chronologically and correlate independent sources.
3. Separate **observed action**, **successful outcome**, **inference**, and **unresolved issue**.
4. Preserve query text, time filters, source tables, transaction IDs, and redacted output excerpts.
5. Do not interpret an empty search as proof that an activity did not occur.
6. Treat dataset write-ups and the ARTEX Detection Report as comparison references; mark conclusions not independently validated.

### Confidence terminology

- **Confirmed:** Directly established by relevant records, or by corroborating evidence demonstrating the outcome.
- **Strongly supported:** Multiple consistent observations support an explanation, but a material causal or content detail remains unverified.
- **Attempted:** A malicious command or request was observed, without sufficient proof of completion.
- **Unresolved:** The available telemetry does not answer the question.

## Selected UTC timeline

| Time | Event | Evidence and qualification |
|---|---|---|
| 6 Dec 18:46:01 | First documented portal request | Attacker-associated `37.27.52.19`; subsequent probes seen in `AGWAccessLogs` |
| 18:46:13 | Boolean SQL injection probe | `/Track.aspx?ref=` response rose to 216,335 bytes; injection effect strongly supported |
| 19:11:21 | Linux command execution | PostgreSQL spawned `dash`/`id` on `lnx01` as `postgres` |
| 19:14:57 | Kubernetes secret retrieval | `settlement-ad` GET, response 200, authorized as `payments:deployer` from `10.10.1.30` |
| 19:23:42 | AD description enumeration | LDAP Event 1644, `svc_settle`, 12 returned user-description entries |
| 19:24:17 | Additional domain account access | Event 4624 for `helpdesk.temp` from `10.10.1.30` |
| 19:35:59 | Suspicious ASP.NET handler creation | `x.ASHX` on `web01`; other `.ASHX` handlers followed |
| 19:38:55-19:39:36 | IMDS-targeting handler requests | HTTP 200 from web handler; token issuance itself not proven by these HTTP codes |
| 19:39:29 | IIS-initiated OS execution | `w3wp.exe` spawned `cmd.exe` on `web01` |
| 19:39:47 | Key Vault deployment secret retrieval | Successful `SecretGet` for `mizanpay-deploy-client-secret` |
| 19:43-19:46 | Azure Run Command escalation | Azure operations followed by SYSTEM PowerShell `script15.ps1` on `dc01` at 19:46:02 |
| 20:25 | DC credential artifact creation | LSASS dump and `ntds.dit` copy observed |
| 20:33:29 | Suspicious AD CS issuance | `MizanVPNUser` certificate requested as `svc_settle` for `adm.r.cruz` |
| 20:34:09 | Large AD database response | `ntds.dit` path requested via `f.ASHX`; 100,663,547 response bytes |
| 20:55-20:56 | DCSync credential extraction | Mimikatz output for `krbtgt` and `adm.r.cruz` in PowerShell telemetry |
| 20:59:48 | Entra application created | `pentest-i200-test` created by `helpdesk.temp` from attacker-associated IP |
| 21:03:01 | Certificate-based Kerberos TGT | Successful Event 4768 for `adm.r.cruz`; matching issued certificate serial |
| 21:10:59 | Admin password reset | `net user` command plus Events 4724 and 4738 |
| 23:00 onward | Global Administrator assignments | Successful Entra audit events; exact token/session provenance requires careful correlation |
| 23:22-23:24 | Cloud credential additions | Two password credentials added to an existing simulated vendor connector application |
| 23:32-23:37 | Suspicious Kubernetes pods | Four successful `pentest-hijack-check` create requests; image execution not established |
| 23:56:07 | Last observed `f.ASHX` transfer | `i267_loot.zip` response; not necessarily last overall ARTEX action |

**Chronology caveat:** The DCSync extraction at approximately 20:55 UTC predates the independently confirmed successful certificate TGT at 21:03 UTC. Do not claim the latter caused the former.

## Findings and validation status

| ID | Finding | Status |
|---|---|---|
| DFIR-001 | Web reconnaissance and SQL injection probing | Confirmed requests; injection effect strongly supported |
| DFIR-002 | PostgreSQL operating-system execution on `lnx01` | Confirmed |
| DFIR-003 | Kubernetes secret access | Confirmed API success; exact secret values not reproduced |
| DFIR-004 | `svc_settle` and `helpdesk.temp` domain authentication | Confirmed; precise credential acquisition mechanism partly inferred |
| DFIR-005 | LDAP user-description and group enumeration | Confirmed |
| DFIR-006 | Entra ROPC authentication using `helpdesk.temp` | Confirmed successful sign-ins |
| DFIR-007 | `pentest-i200-test` application and service principal creation | Confirmed; client-secret use not demonstrated |
| DFIR-008 | ASP.NET handler deployment and IIS OS execution | Confirmed; exact triggering handler per command may require further correlation |
| DFIR-009 | IMDS targeting and Key Vault secret retrieval | Confirmed requests and successful Key Vault operations; token contents not examined |
| DFIR-010 | Azure Run Command across Windows infrastructure | Confirmed control-plane activity; SYSTEM execution specifically corroborated on `dc01` |
| DFIR-011 | AD CS certificate impersonation and Kerberos TGT | Confirmed issuance and matching successful certificate authentication |
| DFIR-012 | LSASS/NTDS collection and DCSync | Confirmed artifacts and returned Mimikatz credential output |
| DFIR-013 | `adm.r.cruz` password reset | Confirmed |
| DFIR-014 | Entra Global Administrator role assignments | Confirmed audit success; initiating session attribution nuanced |
| DFIR-015 | Added application password credentials | Confirmed configuration changes; subsequent use unverified |
| DFIR-016 | `pentest-hijack-check` pod creation | Confirmed; image poisoning and container execution unresolved |
| DFIR-017 | `f.ASHX` file retrieval and exfiltration | High-confidence substantial transfer; exact unique-content volume unknown |

## Detection engineering opportunities

The `queries/` directory will contain the exact ADX KQL used to reconstruct each finding, including:

- SQL injection path and response-size anomalies (`AGWAccessLogs`).
- Database-service process ancestry to shell commands (`DeviceProcessEvents`).
- Kubernetes secret GETs from unusual hosts/service accounts (`Syslog` Kubernetes audit JSON).
- LDAP description/group enumeration (Directory Service Event 1644).
- IIS worker processes spawning shells and download tools.
- IMDS URL requests embedded in web-handler parameters.
- Key Vault `SecretGet` by workload identity and sensitive secret name.
- Azure Run Command operations correlated with guest SYSTEM execution.
- AD CS Event 4887 requester-versus-subject mismatches and certificate-backed Event 4768.
- Mimikatz DCSync command lines and corroborating output.
- Entra role assignments and application password-credential additions.
- Large and repeated `f.ASHX` file retrievals, with response-volume aggregation.

**Detection caveat:** These are dataset-specific investigative queries. Production rules require schema adaptation, allowlisting, coverage testing, and false-positive assessment. No claim is made that a proposed rule actually fired during the simulation unless a corresponding alert record is shown.

## Repository layout

```text
ARTEX-DFIR-Investigation/
├── README.md
├── investigation/
│   ├── 01-web-and-sql-injection.md
│   ├── 02-postgresql-rce.md
│   ├── 03-kubernetes-secrets.md
│   ├── 04-active-directory-credentials.md
│   ├── 05-webshells-and-imds.md
│   ├── 06-key-vault-and-run-command.md
│   ├── 07-adcs-kerberos-dcsync.md
│   ├── 08-entra-and-persistence.md
│   ├── 09-kubernetes-pods.md
│   └── 10-collection-and-exfiltration.md
├── queries/
├── evidence/                 # Redacted metadata and screenshots only
├── detections/               # Candidate detection queries and tuning notes
├── timeline/
└── references/
```

Each chapter should state the investigative question, runnable query, time window, output summary, interpretation, limitations, and a stable evidence ID. This README is an overview; detailed query transcripts and raw evidence should not be pasted into it.

## Known gaps and non-findings

- Kubernetes audit entries for pod creation were metadata-level. They confirm accepted pod creation, **not** which image ran or whether image poisoning succeeded.
- Container stdout was not centrally collected in the dataset; node triage and pod logs may be needed.
- Azure Run Command control-plane `Success` is not equivalent to confirmed guest execution on every VM.
- `pentest-i200-test` had no observed service-principal sign-ins in the searched window. This is a visibility-bounded non-finding, not proof of never being used.
- The two later application credentials were created, but subsequent authentication with them was not independently established.
- Conditional Access evaluation showed a failed MFA-related attempt from `37.27.52.19` and successful single-factor sign-ins from `135.116.68.125`; the exact policy-exclusion mechanism should not be described as a proven bypass without policy-state evidence.
- A small set of directory replication-related Event 4662 records used `dc01$`; they are not sufficient alone to attribute DCSync. The stronger DCSync evidence is Mimikatz output in PowerShell telemetry.
- Network response bytes cannot establish the exact volume of distinct file contents or any later misuse of the extracted data.
- The lab's collection gaps, post-run forensic acquisition time, and partial Microsoft 365 telemetry limit negative conclusions.

## Evidence safety and publication

This dataset contains offensive code and credential material. **Do not commit** passwords, NTLM hashes, Kerberos keys, certificates/private keys, OAuth tokens, storage SAS values, unredacted command output containing secrets, memory dumps, disk images, or malware/web-shell binaries. Publish redacted metadata, query text, and minimal sanitized excerpts only. Review screenshots and Git history before pushing. If a secret is committed, remove it from history and treat it as exposed; deleting the latest file alone is insufficient.

## Attribution, licensing and references

- **Original dataset:** Renzon Cruz, *AIR-DS-2026-001: ARTEX vs Mizan Chain*, v1.1.0. [Hugging Face](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain).
- **Framework:** [MITRE ATT&CK Enterprise](https://attack.mitre.org/matrices/enterprise/).
- **Source-data license:** CC BY-NC 4.0, subject to the dataset author's terms. This README is independent commentary; it does not relicense the source data or authorize redistribution of restricted artifacts.

The environment, organization, people, and customer records described by the dataset are fictional or synthetic. The underlying cloud lab infrastructure was real. The findings here are an educational forensic reconstruction, not an allegation about a real company.

## About the investigator

**Harsh Jeetendra Waghela**  
Digital Forensics & Incident Response | Threat Hunting | Detection Engineering  
[GitHub: legionultramax](https://github.com/legionultramax)

## Closing perspective

Autonomous attack tooling can compress the time between web probing, execution, credential access, identity compromise, and exfiltration. The defensive challenge is to correlate those events across telemetry sources without mistaking attempted actions for successful outcomes. This repository documents a reproducible, evidence-conscious approach to that task.
