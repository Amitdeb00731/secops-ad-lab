# SecOps AD Lab: detecting identity attacks across a corporate domain

A bank-style Active Directory lab built to answer one question: if an attacker moved
through the domain, would I see it, and could I show which control would have stopped
it. A five-stage intrusion is simulated with Atomic Red Team, mapped to MITRE ATT&CK,
detected in a SIEM, and reported, with the one attack that was blocked outright made
visible too. The first build in the portfolio.

### ▶ Live portfolio site: https://amitdeb00731.github.io/secops-ad-lab/

An interactive walkthrough: the lab architecture, each phase with how it was proven,
the five-stage simulated intrusion with its detections, the before and after
hardening, and the phishing-triage analyst module.

## Start here

| If you are a... | Read |
| --- | --- |
| Recruiter or reviewer, short on time | the [live site](https://amitdeb00731.github.io/secops-ad-lab/), then the [incident report](report/incident-report.md) |
| Risk, audit or governance reader | [`report/business-companion.md`](report/business-companion.md) and [`report/incident-report.md`](report/incident-report.md) |
| Engineer or detection reviewer | the five phase guides in [`docs/`](docs/00-host-setup.md), the [Wazuh rules](detections/wazuh/local_rules.xml) and the [Sigma rules](detections/sigma/) |

## The business problem

Almost every bank runs on Microsoft Active Directory, and most serious breaches move
through it: an attacker gains one workstation, harvests credentials, and moves sideways
until they control the domain. At that point every important business service that
depends on the domain is at risk.

This project asks one question: **if that happened in a small corporate network, would
I see it, and could I show which control would have stopped it?**

## What this lab shows

- **Enterprise infrastructure:** a working AD domain with tiered admin accounts, OUs,
  Group Policy and domain-joined endpoints.
- **Visibility:** Sysmon and Windows audit logs centralised in a SIEM (Wazuh), with a
  documented telemetry coverage table.
- **Hardening:** a CIS benchmark baseline measured before and after, with the risk
  rationale for each change.
- **Detection engineering:** five adversary techniques simulated with Atomic Red Team,
  each mapped to MITRE ATT&CK, with a detection rule written, tuned, and honestly
  scored, one of them blocked outright by a hardening control and the block turned into
  its own alert.
- **Risk communication:** an incident-style report and a one-page business companion,
  framed against UK operational resilience (PRA/FCA important business services and
  impact tolerances).
- **Phishing triage (analyst module):** ten real phishing samples triaged end to end,
  with a repeatable method and a reusable read-only tool, covering the initial-access
  stage that precedes the domain attacks.

## Architecture

```mermaid
flowchart LR
  subgraph LAB["Isolated lab network (host-only, no internet route)"]
    DC01["DC01<br/>Windows Server 2022<br/>AD DS + DNS"]
    WS01["WS01<br/>Windows 11 Enterprise<br/>domain-joined, ART host"]
    SIEM01["SIEM01<br/>Wazuh 4.14"]
  end
  WS01 -->|"Kerberos / LDAP / SMB"| DC01
  DC01 -->|"logs (agent)"| SIEM01
  WS01 -->|"logs (agent)"| SIEM01
```

## Phases

| Phase | Focus | Status |
| --- | --- | --- |
| 1 | Domain (AD, tiering, OUs, GPO) | Complete |
| 2 | Visibility (Sysmon, audit policy, Wazuh) | Complete |
| 3 | Hardening (CIS baseline, before/after) | Complete |
| 4 | Simulate and detect (five techniques, Wazuh + Sigma) | Complete |
| 5 | Report (incident report, business companion) | Complete |
| + | Analyst module: phishing triage (ten real samples) | Complete |

## Results: the simulated intrusion

Five ATT&CK techniques, each simulated with Atomic Red Team and detected in Wazuh,
consolidated into one illustrative incident (IR-2026-001):

| Stage | MITRE ATT&CK | Detection | Result |
| --- | --- | --- | --- |
| Account & group discovery | T1087.002 / T1069.002 | Wazuh 100211 + Sigma | Detected |
| Kerberoasting | T1558.003 | Wazuh 100220 + Sigma | Detected |
| LSASS credential dumping | T1003.001 | Wazuh 100231 + Sigma | Blocked and detected |
| SMB admin-share lateral movement | T1021.002 | Wazuh 100240 + Sigma | Detected |
| Scheduled-task persistence | T1053.005 | Wazuh 100250 / 100251 + Sigma | Detected |

Hardening moved the CIS check-pass rate from 29 to 38 per cent on DC01 and 27 to 33 per
cent on WS01 (a measure of improvement, not formal CIS certification). Detection latency
across all stages was under one minute.

## Repository layout

```
docs/             the five phase write-ups and architecture diagram
detections/
  wazuh/          custom rules (local_rules.xml)
  sigma/          portable versions of each detection
config/           Sysmon config, audit policy, GPO exports
evidence/         per-phase evidence and coverage matrices
report/           incident report, business companion
phishing-triage/  analyst module: ten real samples triaged, method, tool
```

## Scope and safety

Everything here runs in an isolated, self-contained lab I own, on a host-only network
with no internet route. Simulations use the open-source Atomic Red Team library against
my own VMs only, each technique run and reverted individually and consolidated into one
illustrative timeline, executed locally on WS01 so they exercise endpoint controls and
telemetry. No real credentials, personal data, or external systems are involved. The
CIS figures measure improvement against a benchmark, not formal certification. The
phishing samples are from a public, citable dataset, every indicator defanged and no
live attachment re-hosted.

## A note on records

The detailed engineering lab notes (the gritty troubleshooting log) are kept in the
private working record rather than here, so this repository reads as a clean project
demonstration. Every detection claim is cited to a captured event under `evidence/`.

## About me

Built by **Amit Kiran Deb**, MSc graduate with a background in OT security (IEC 62443,
Purdue model), aiming at cyber security and technology-risk roles in financial
services. [GitHub](https://github.com/Amitdeb00731) · [LinkedIn](https://www.linkedin.com/in/amit-deb-038b642b5/)
