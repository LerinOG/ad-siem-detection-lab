# AD + SIEM Detection Lab — Password-Spray Simulation & Automated Triage

## Overview
A home-lab detection engineering project built to practice end-to-end SOC analyst workflows: deploying a SIEM, simulating a real-world attack technique, investigating the resulting alerts, and automating triage.

## Environment
- **Active Directory** — Windows domain controller (`OGLAB.LOCAL`)
- **Wazuh SIEM** — deployed on Ubuntu Server, with Sysmon-enabled Windows endpoint logging
- **Attack simulation host** — Ubuntu Linux, running a custom Python password-spray script

## What I Built
1. **Detection infrastructure** — Configured Wazuh to ingest Windows Security logs and Sysmon events (process creation, registry changes, file events) from a domain-joined Windows server, giving real-time visibility into endpoint and authentication activity.

2. **Attack simulation** — Wrote a Python script (`password_spray.py`) that simulates a password-spray attack against Active Directory: multiple accounts, a rotating set of common passwords, low attempts per account to mimic real attacker pacing (as opposed to a noisy single-account brute force).

3. **Detection & investigation** — Wazuh's correlation engine detected the attack pattern automatically, firing a level-10 alert mapped to **MITRE ATT&CK T1110 (Brute Force / Credential Access)**. Investigated the full timeline: 6 failed NTLM authentication attempts across 3 accounts, followed by 3 successful logons — confirming the simulated compromise.

4. **False-positive triage** — During the exercise, also investigated two unrelated Sysmon alerts (a high-severity "suspicious file drop" and a medium-severity "PrintNightmare-pattern" alert) and correctly identified both as benign — a PowerShell script-policy artifact and legitimate RDP printer-redirection activity, respectively.

5. **Automated triage** — Built a Python script (`wazuh_triage.py`) that queries the Wazuh Indexer REST API directly, pulls authentication events (event IDs 4624/4625) from a configurable time window, and automatically flags any account showing a fail-then-succeed pattern — turning a manual log-review task into a one-command report.

## Detection Timeline

| Time | Event |
|---|---|
| T+0:00 – T+1:23 | 6x failed NTLM logons (Event ID 4625) across 3 accounts, single source IP |
| T+1:24 | Wazuh fires correlation alert — "Multiple Windows Logon Failures" (Rule 60204, Level 10, MITRE T1110) |
| T+1:36 – T+1:40 | 3x successful NTLM logons (Event ID 4624) — simulated compromise confirmed |

## Files
- `password_spray.py` — attack simulation script
- `wazuh_triage.py` — automated alert triage via Wazuh Indexer API
- `sysmon_config_snippet.xml` — the Wazuh agent config addition enabling Sysmon log ingestion

## Skills Demonstrated
SIEM deployment & administration, Windows/AD security logging, attack simulation, log correlation & triage, false-positive analysis, MITRE ATT&CK mapping, detection automation, Python + REST API integration

## Setup Notes
The triage script authenticates using an environment variable rather than a hardcoded credential:
```bash
export WAZUH_INDEXER_PASSWORD='your-password-here'
python3 wazuh_triage.py
```
