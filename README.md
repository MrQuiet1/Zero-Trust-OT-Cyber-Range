# Zero Trust IT/OT Security Architecture for a Smart Factory

**A security architecture for an automotive manufacturer moving to a smart factory, and a runnable cyber range that puts it under attack.**

[![Live demo](https://img.shields.io/badge/Live%20demo-recorded%20replay-f59e0b)](https://mrquiet1.github.io/Zero-Trust-OT-Cyber-Range/)
[![Report](https://img.shields.io/badge/Report-PDF-1f3864)](docs/report/AutoMation_Security_Architecture_Report.pdf)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776ab)
![Tests](https://img.shields.io/badge/tests-25%20passing-22c55e)

**Live demo:** https://mrquiet1.github.io/Zero-Trust-OT-Cyber-Range/
— a recorded replay of a real session of the program, running in the browser with no server. Click **Run** on any of the 14 scenarios.

![Dashboard at rest](docs/screenshots/01_dashboard_overview.jpg)

> **Disclaimer.** AutoMation Inc. is a fictional company from a case scenario. The plant, IP addresses, users, devices,
> vendor advisories and financial figures are illustrative. The program runs only on `127.0.0.1`, never connects to real
> equipment, and its "attacks" are fixed scenario steps against its own simulated plant.

---

## The problem

AutoMation Inc. builds cars and is turning its plants into smart factories: an IIoT platform that monitors the floor in
real time, a new connection between the OT network and corporate IT, predictive maintenance with machine learning on
Google Cloud, and stronger protection of vehicle designs and process know-how.

Each initiative connects things that used to be separate, and that is what makes them dangerous:

- Legacy PLCs, SCADA servers and HMIs from several vendors cannot authenticate users or take patches without stopping production.
- The new IT/OT link means a compromised office laptop has a potential path to equipment that moves tonnes of steel next to people.
- Telemetry that trains the ML models can be poisoned, and CAD designs in the cloud can be exfiltrated.

In this environment a cyber incident is a **safety and production event first**, and a data event second.

## What we built

**1. A complete security architecture** (216-page [report](docs/report/AutoMation_Security_Architecture_Report.pdf)):

| Layer | What it contains |
|---|---|
| Strategy and risk | SABSA business attributes, Zero Trust principles, STRIDE threat model, MITRE ATT&CK / ATT&CK for ICS / ATLAS attack paths, NIST SP 800-30 risk register, FAIR quantification |
| Logical architecture | NIST SP 800-207 Zero Trust with an autonomous OT policy decision point, Purdue Levels 0–5 with a three-part Industrial DMZ, micro-segmented cells, isolated safety zones, hybrid-cloud design |
| Physical architecture | IAM/PAM with FIDO2, PKI, protocol-aware industrial firewalls and virtual patching for unpatchable PLCs, passive OT monitoring, Google Cloud landing zone with VPC Service Controls |
| Governance and compliance | ISA/IEC 62443 zones, conduits and target security levels, a crosswalk to NIST CSF 2.0, ISO/IEC 27001:2022 and CSA CCM v4, continuous-compliance rules, KPIs/KRIs, legacy exception registry |

**2. A runnable Zero Trust IT/OT cyber range** (Python, this repository) that implements the architecture and attacks it:

- **Real protocol handling.** Modbus/TCP frames go over real TCP sockets and are parsed byte by byte by protocol-aware cell firewalls (function codes, address ranges, rate limits, virtual-patch signatures).
- **Real cryptography.** X.509 PKI (P-384 root, P-256 issuing CAs), ECDSA-signed telemetry batches, FIDO2/WebAuthn-style origin-bound assertions, and a SHA-256 hash-chained evidence log.
- **Simulated plant and cloud.** The physical process, the radio layer and the Google Cloud services are behavioural models.
- **The architecture in running form.** 29 zones and 26 conduits, IDMZ firewalls A and B, OT PDP with just-in-time grants, 12 response playbooks with a safety guard, and 21 continuous-compliance rules evaluated every second.
- **A live dashboard.** It streams telemetry and runs **14 attack-and-defence scenarios** on demand.

```mermaid
flowchart TB
  subgraph L5["Level 5 · Internet and Google Cloud"]
    direction LR
    EXT["Z5-EXT<br/>vendors, remote staff"]
    GCP["Z5-GCP-*<br/>sp-iiot · sp-ml · sp-ip · sp-sec<br/>VPC Service Controls"]
  end
  subgraph L4["Level 4 · Corporate IT"]
    direction LR
    CORP["Z4-CORP<br/>corporate IT"]
    IPE["Z4-IP<br/>design IP enclave"]
  end
  subgraph IDMZ["Level 3.5 · Industrial DMZ, between firewall A (IT-facing) and firewall B (OT-facing)"]
    direction LR
    RA["Z3.5-RA<br/>PAM gateway, MFA"]
    DATA["Z3.5-DATA<br/>MQTT broker, read-only OPC UA proxy"]
    XFER["Z3.5-XFER<br/>file transfer and scanning"]
  end
  subgraph L3["Level 3 · Site operations"]
    direction LR
    ENG["Z3-ENG<br/>engineering jump hosts"]
    OPS["Z3-OPS<br/>MES, historian"]
    SEC["Z3-SEC<br/>OT PDP, OT CA, NIDS"]
  end
  subgraph L2["Level 2 · Area supervisory"]
    SCADA["Z2-BIW · Z2-PAINT · Z2-PRESS · Z2-ASSY<br/>SCADA and HMIs"]
  end
  subgraph L10["Levels 1-0 · Cells (behind cell firewalls), AGVs, IIoT overlay"]
    direction LR
    CELL["Z1-BIW-01 (legacy PLC) · Z1-BIW-02<br/>Z1-PAINT-01 · Z1-ASSY-07"]
    AGV["ZW-AGV<br/>AGV fleet"]
    IIOT["ZI-IIOT<br/>sensors, edge gateways"]
  end
  subgraph SZ["Safety zones (isolated)"]
    SAFE["ZS-BIW · ZS-PAINT<br/>independent safety PLCs"]
  end

  L5 ~~~ L4 ~~~ IDMZ ~~~ L3 ~~~ L2 ~~~ L10 ~~~ SZ
  EXT -->|"C-1 HTTPS"| RA
  CORP -->|"C-2 HTTPS"| RA
  CORP -->|"C-6 read-only"| DATA
  GCP ---|"↑ C-17 encrypted replica, pushed from Z4-IP"| IPE
  GCP ---|"↑ C-5 TLS, outbound from the IDMZ"| DATA
  RA -->|"C-3 brokered session, JIT only"| ENG
  DATA ---|"↑ C-4 replication initiated from OT"| OPS
  DATA ---|"↑ C-13 MQTT over TLS, sensors publish only"| IIOT
  OPS -->|"C-8"| SCADA
  SCADA -->|"C-10 reads and operator coils"| CELL
  ENG -->|"C-9 writes and downloads only under a JIT grant"| CELL
  CELL -.-|"↑ C-11 status only, from the safety PLCs"| SAFE
```

Two rules hold the diagram together. **AD-9:** the OT address space is not routed above firewall B, so nothing in
Level 4 or 5 can open a session to a controller. **Safety first:** no automated response may act on Levels 2–0 or a
safety zone; those actions become decisions for people.

## Results

Everything below was produced by the program in this repository and re-checked on 12 December 2026 by re-running the test
suite and all 14 scenarios.

| ID | Scenario | Controls held | Key detections | Stopped by |
|---|---|---|---|---|
| S0 | Approved maintenance: JIT program download under a work order | 7/7 | none (legitimate) | — |
| S1 | Ransomware in corporate IT tries to cross the IT/OT link | 7/7 | EDR-01, ID-02, KRI-01, NIDS-06, NIDS-07 | A-99, A-SHUN, AD-9 no route |
| S2 | Rogue Modbus write to a PLC setpoint from a compromised HMI | 5/5 | NIDS-03, NIDS-04 | cell firewall default, area isolation |
| S2M | Same write while the cell firewall is in monitor mode | 5/5 | NIDS-03, NIDS-13, safety trip | independent safety PLC |
| S3 | Stolen credentials and an adversary-in-the-middle relay at PAM | 4/4 | ID-01, ID-02, ID-04 | FIDO2 origin binding |
| S4 | Vendor session abuse: download outside the work order | 6/6 | NIDS-01, NIDS-02, NIDS-12 | cell firewall, VP-1004 |
| S5 | Exploit against an unpatchable legacy PLC | 6/6 | NIDS-02, NIDS-03, NIDS-06, NIDS-12 | virtual patches VP-1001/1002/1004, rate limit |
| S6 | Rogue IIoT gateway and telemetry poisoning of the ML pipeline | 7/7 | BRK-01/02/03, CD-09, CD-10, NAC-01 | B-99, NAC quarantine |
| S7 | Cloud-side compromise tries to reach a controller | 7/7 | BRK-03, CD-05, KRI-01, NIDS-11, NIDS-15 | A-99, AD-9, B-98 |
| S8 | Attempt to reach the safety zone | 4/4 | NIDS-08 | safety gateway |
| S9 | AGV wireless attack: rogue AP, de-auth, forged mission, cloned vehicle | 4/4 | NIDS-09, WIDS-01, WIDS-02 | AGV-FW-99 |
| S10 | Vehicle design IP exfiltration from Google Cloud | 5/5 | CD-01, CD-03, CD-04, CD-08 | VPC Service Controls, org policies |
| S11 | Trojanised PLC project file through the transfer gateway | 4/4 | XFER-01 | scanning, hash and signature checks |
| S12 | Island mode and store-and-forward recovery | 3/3 | none (legitimate) | — (plant keeps running) |

| Measure | Result |
|---|---|
| Automated tests (`python -m pytest -q`) | 25 passed, including an end-to-end run of all 14 scenarios |
| Cell-firewall inspection time per Modbus frame | median ≈ 7–8 µs, 99th percentile ≈ 45–48 µs (budget < 1 ms); varies slightly per run |
| Continuous-compliance rules at rest | 21 of 21 passing; the right rules turn red during S2M and S6 |
| Evidence log | SHA-256 hash chain verified valid after every run |
| Threat model (report) | 63 STRIDE threats, 6 ATT&CK attack paths, 13 risks: 12 High or Critical before treatment, none after |
| Compliance (report) | 35 gaps across four frameworks, all closed *by design* by 28 common controls (4 through compensating controls for legacy equipment) |
| FAIR estimate (report, illustrative) | expected loss of about USD 59.8 M a year in the current state and USD 0.96 M with the target architecture. Inputs are planning estimates for a fictional company, not real data |

> The timing figures measure the program's own processing. They show that the security logic adds no meaningful delay;
> they are **not** a prediction of real-world mean time to detect.

## Screenshots

| | |
|---|---|
| ![S1](docs/screenshots/03_s1_ransomware_blocked.jpg) **S1:** every attempt from the compromised workstation is denied, with its ATT&CK mapping; production telemetry continues. | ![S0](docs/screenshots/02_s0_jit_grant.jpg) **S0:** the OT PDP permits a program download only when all ten ABAC conditions hold; the grant opens two temporary rules and counts down. |
| ![S2M](docs/screenshots/04_s2m_monitor_mode_and_recovery.jpg) **S2M:** with the cell firewall in monitor mode the rogue write passes. The scenario log records the safety stop at 303 °C and people restoring the process; at this moment three compliance rules still fail. | ![S4](docs/screenshots/05_s4_response_and_kpis.jpg) **S4:** playbook PB-5 snapshots evidence, asks an analyst for approval, and is *refused by the safety rule* when it tries to block a Level 1 conduit. |
| ![S6](docs/screenshots/06_s6_telemetry_poisoning.jpg) **S6:** broker and cloud detections of telemetry poisoning; CM-13 fails until a person decides about the unknown device. | ![Evidence](docs/screenshots/07_evidence_log.jpg) **Evidence log:** every decision is appended to a SHA-256 hash chain that verifies as valid. |

## Lessons learned

- **Safety had to outrank automation, and that shaped everything.** The response engine refuses any automated action on
  Levels 2–0 or a safety zone and turns it into a human decision. This is slower on paper but it is the only design a
  plant would accept.
- **Defence in depth only counts if you test the weakened layer.** In S2M the cell firewall is deliberately in monitor
  mode. The rogue write gets through, and what saves the process is the independent safety PLC, with detection and
  continuous compliance raising the alarm.
- **What didn't work at first: some numbers were asserted rather than measured.** When reviewing for publication we
  found two KPIs (KPI-01, KPI-02) hard-coded to 100% in the model, and the log of the original verification run had not
  been kept. We now label those KPIs "by design", re-ran everything to confirm the results above, and the replay in this
  repository comes from a recorded run.
- **A simulation is not a plant.** The network fabric is evaluated in-process, only Modbus/TCP is parsed at frame level,
  the cloud is a behavioural model, and the dashboard has no login because it only listens on `127.0.0.1`. The natural
  next step is one container per zone with real routing between them.
- **Risk numbers need real inputs.** The FAIR model is useful for comparing current and target state. The absolute dollar
  amounts only become meaningful once finance and operations supply the company's own figures.

## Run it yourself

Requirements: Python 3.10+ (tested on 3.11 and 3.13), any current browser, free ports 8000 and 15020–15026.

```bash
# Windows: double-click start_windows.bat     macOS/Linux: bash start_mac_linux.sh
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
python -m pip install -r requirements.txt
python run.py                        # opens http://127.0.0.1:8000

python -m pip install -r requirements-dev.txt
python -m pytest -q                  # 25 tests
```

The full guide covers the dashboard panels, the demo script, using an external Modbus client against the cell firewall,
the REST/WebSocket API and configuration: **[docs/cyber-range-guide.md](docs/cyber-range-guide.md)**.

## Repository structure

```
├── cyberrange/          # the program: topology, firewalls, Modbus codec, PKI, identity, OT PDP, broker,
│                        # cloud model, detection, SOAR, compliance, evidence log, scenarios, API server
├── static/              # dashboard served by the program (HTML, CSS, JavaScript, no external libraries)
├── tests/               # 25 automated tests
├── tools/               # stand-alone Modbus/TCP probe
├── evidence/            # evidence logs are written here at run time (not committed)
├── docs/
│   ├── index.html       # GitHub Pages live demo (the same dashboard + replay adapter)
│   ├── assets/          # dashboard files and replay.js
│   ├── replay/          # the recorded session played by the live demo
│   ├── report/          # full architecture report (PDF)
│   ├── diagrams/        # editable Mermaid sources of six report figures
│   ├── screenshots/
│   └── cyber-range-guide.md
├── scripts/record_replay.py   # how the live-demo recording was made
├── run.py · start_windows.bat · start_mac_linux.sh
└── requirements.txt · requirements-dev.txt · pytest.ini
```

**How the live demo works.** GitHub Pages cannot run Python. [`docs/index.html`](docs/index.html) therefore loads the
unmodified dashboard (`docs/assets/app.js`) plus [`replay.js`](docs/assets/replay.js), which feeds it a recorded
WebSocket stream and REST answers from a real session (made with `scripts/record_replay.py`). It works offline, even when
opened straight from disk. To run the real thing, see *Run it yourself*.

## Tech stack

Python 3 · FastAPI · Uvicorn · WebSockets · `cryptography` (X.509, ECDSA) · Pydantic · pytest · plain HTML/CSS/JavaScript ·
Modbus/TCP · MQTT 5 / Sparkplug B (message level) · Mermaid · GitHub Pages

**Frameworks applied in the architecture:** SABSA · TOGAF · NIST SP 800-207 · ISA/IEC 62443 · NIST CSF 2.0 (Manufacturing
Profile) · ISO/IEC 27001:2022 · CSA CCM v4 · NIST SP 800-30 · FAIR · STRIDE · MITRE ATT&CK, ATT&CK for ICS and ATLAS

## Team

University team project for **CCCY 324 — Cybersecurity Architecture and Engineering** (Fall 2026).

| Member | Role |
|---|---|
| Zayed Saad Alenazi | Lead Enterprise Security Architect and Zero Trust Architect |
| Osama Zaid Mubarak Hussain | Cloud Security Architect |
| Abdulrahman Abdullah AlAli | Security Compliance Architect |

The cyber range and the appendices were built by the whole team.
