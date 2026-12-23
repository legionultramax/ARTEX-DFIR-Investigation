# Chapter 01: Web Reconnaissance and SQL Injection

**Finding:** DFIR-001  
**Period:** 6 December 2026, 18:46-18:57 UTC (22:46-22:57 UAE GST)  
**Source:** `37.27.52.19`  
**Target:** MizanPay web application, `/Track.aspx?ref=`  
**Evidence source:** `AGWAccessLogs` in the public `ARTX` ADX database

## Investigative question

Did the attacker identify an injectable tracking parameter, and what does the defender telemetry prove about its outcome?

## Method

Start with the attacker-associated source IP and reconstruct the earliest requests. Compare normal tracking responses with injected responses, then inspect PostgreSQL-specific enumeration probes. Query files are in `queries/01-web-reconnaissance.kql` and `queries/02-track-sqli.kql`.

## Observations

| Time (UTC) | Evidence | Result |
|---|---|---|
| 18:46:01 | First documented portal request from `37.27.52.19` | Initial interaction |
| 18:46:06 | GET `/Track.aspx` | HTTP 200; 948 response bytes |
| 18:46:13 | GET `/Track.aspx?ref=TX88000013` | HTTP 200; 1,234 response bytes |
| 18:46:13 | GET with URL-encoded `' OR 1=1--` | HTTP 200; 216,335 response bytes |
| 18:56:12 onward | `UNION SELECT` and PostgreSQL-specific expressions | HTTP 200; varying response sizes |
| 18:56:24 | Schema-enumeration expression using `string_agg` | HTTP 200; 7,204 response bytes |

The injected Boolean condition produced a response roughly 175 times the size of the ordinary tracking-reference response. Later payloads contained `version()`, `current_user`, `current_database()`, `pg_read_file`, and schema-enumeration expressions. These are indicators of deliberate SQL injection testing, not normal application traffic.

The same source also probed `/admin/`, `/kyc/Upload.aspx`, `/backups/`, and uploaded-file paths. These requests are relevant context, but HTTP 200 alone does not prove authentication, upload execution, or file-content disclosure.

## Assessment

**Confirmed:** SQL injection payloads were sent; the application returned materially different response sizes; PostgreSQL-specific database-enumeration attempts followed.

**Strongly supported:** The `ref` parameter was susceptible to SQL query manipulation. The large response is consistent with the injected predicate broadening returned data.

**Not established by gateway logs alone:** The exact database rows returned, successful extraction of sensitive data, or operating-system execution. The subsequent PostgreSQL-to-shell execution on `lnx01` is documented separately in Chapter 02 using endpoint telemetry.

## ATT&CK

- **T1190: Exploit Public-Facing Application**: attempted and strongly supported exploitation of the tracking endpoint.
- **T1595.002: Vulnerability Scanning**: automated application probing and injection tests.

## Detection opportunities

- Alert on URL-decoded SQL operators in public-facing tracking parameters, particularly when accompanied by unusual response size.
- Correlate repeated distinct payloads from one source with WAF, IIS, and backend process execution.
- Baseline endpoint response sizes to reduce false positives; do not treat a large response alone as proof of SQL injection.

## Limitations and publication notes

Gateway `SentBytes` includes response overhead and does not expose the response body. The timestamps are UTC; UAE GST is UTC+4. Preserve transaction IDs in the private evidence register and redact any sensitive parameters before public upload. The lab is fictional; this is a reconstruction of a controlled simulation.

**Original dataset:** [AIR-DS-2026-001, Renzon Cruz](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain), v1.1.0.
