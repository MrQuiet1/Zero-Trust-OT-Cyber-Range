# Cyber range guide: AutoMation Inc. Zero Trust IT/OT Cyber Range

A runnable, real-time implementation of the AutoMation Inc. security architecture (Scenario 2:
smart-factory IT/OT convergence). It runs the designed zones, conduits, Purdue Levels 0–5, the
three-part Industrial DMZ, the Zero Trust control plane, the ICS protocols and the continuous
compliance rules, streams live plant telemetry to a browser dashboard, and lets you launch 14
attack-and-defence scenarios and watch each control detect, block or isolate in real time.

Everything runs on your own computer (`127.0.0.1` only). The plant is simulated; the security
controls are not: Modbus/TCP frames travel over real TCP sockets and are parsed byte by byte by the
cell firewalls, certificates are real X.509 (ECDSA), FIDO2 assertions are real signatures bound to
an origin, and the evidence log is a real SHA-256 hash chain.

> The IP plan is illustrative, as the architecture report states; zone, conduit, rule, playbook and
> monitoring-rule identifiers are exactly those of the [report](report/AutoMation_Security_Architecture_Report.pdf).
> Section numbers in the tables below refer to that report.

![Dashboard](screenshots/01_dashboard_overview.jpg)

---

## 1. Requirements

| Item | Requirement |
|---|---|
| Python | 3.10 or newer (tested on 3.11 and 3.13) |
| Operating system | Windows 10/11, macOS, Linux |
| Browser | Any current Chrome, Edge, Firefox or Safari |
| Free local ports | `8000` (dashboard) and `15020`–`15026` (network attachment points) |
| Internet | Only once, to install the five Python packages |

## 2. Install and run

### Windows
Double-click **`start_windows.bat`**. The first run creates a virtual environment in `.venv`,
installs the dependencies and opens the dashboard at http://127.0.0.1:8000.

### macOS / Linux
```bash
bash start_mac_linux.sh
```

### Manual (any platform)
```bash
python -m venv .venv
# Windows:  .venv\Scripts\activate        macOS/Linux:  source .venv/bin/activate
python -m pip install -r requirements.txt
python run.py                 # opens http://127.0.0.1:8000
python run.py --port 8080     # another dashboard port
python run.py --no-browser    # do not open the browser
```
Stop with `Ctrl+C`.

### Run the tests
```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```
25 tests: Modbus codec, IDMZ and cell firewalls, virtual patches, PKI chain validation and
revocation, FIDO2 origin binding, telemetry validation, the OT PDP, just-in-time grants, VPC
Service Controls, the SOAR safety guard, evidence-chain tamper detection, the REST/WebSocket
contract, and an end-to-end run of all 14 scenarios on ephemeral ports (about 20 seconds).

## 3. What you see on the dashboard

| Panel | What it shows | Architecture reference |
|---|---|---|
| Live architecture | Every zone by Purdue level with its SL-T and FR vector, the conduits, IDMZ firewalls A and B. Green dots are permitted flows, red dots are blocked flows labelled with the rule that blocked them | 2.4, 2.7.8, 2.11 |
| Process telemetry | Values the SCADA servers read from the PLCs over real Modbus/TCP every second, plus IIoT vibration | 1.5.3, 3.2 |
| Safety badges | State of the two independent safety PLCs (RUN or SAFE-STOP with reason) | AD-5, ZS-BIW, ZS-PAINT |
| AGV fleet & IIoT pipeline | Six AGVs on the WPA3-Enterprise network; broker, quarantine, store-and-forward, cloud curated and verified share | 2.8, 3.7, AD-12 |
| Zero Trust | Every OT PDP decision with each ABAC check, active JIT grants with countdown, locked identities | AD-1, 2.2.3, 2.3.4 |
| Security alerts / Enforcement decisions / Scenario log / Response actions | Live streams of detections (with ATT&CK), firewall decisions (rule, conduit, enforcement point), scenario steps, playbook actions (tier, executed or refused) | 3.3, PB-1…PB-12 |
| Human decisions | Tier C approvals and Tier D decisions waiting for a person (approve / reject / acknowledge) | Tiers A–D, 3.3.4 |
| Continuous compliance | CM-01…CM-21 evaluated every second from live state, with the requirement each one evidences | 4.8.5 |
| KPIs & KRIs | Measured mean time to detect/contain, cell-firewall latency (p99), KRI RAG status | 4.3 |
| Legacy exception registry | LX-001…LX-006 with live verification of each compensating control | 4.9.6 |
| Firewall rule bases | Rules A-1…A-99, B-1…B-99 (B-7 appears only during a JIT grant) with hit counters; cell-firewall policies, dynamic rules and virtual patches | 3.8.3, 3.2.2 |
| Evidence log | Hash-chained audit entries (category, controls, CM rules, evidence class); verify button; JSON export | 4.8.6, EV-01…EV-12 |
| Network attachment points | Local TCP ports that act as switch ports in specific zones, for external tools | — |

Top bar: connection, island mode, threat level, how many CM rules pass, and the evidence-chain state.

Operator controls: put the BIW cell firewall in monitor mode, raise the threat level (vendor
sessions become shadowed), declare island mode (PB-3), restore the baseline, or rebuild the
whole range (new PKI and a fresh evidence log).

## 4. Live demonstration script (about 12 minutes)

Each scenario restores the security baseline before it starts, so they can be run in any order.
Click **Run** on a scenario card; the stream switches to the scenario log.

| # | Click | Point at | What it proves |
|---|---|---|---|
| 1 | — | Topology, telemetry, CM rules 21/21 | The architecture is live: SCADA polls real PLCs, telemetry flows to the cloud, all compliance rules pass |
| 2 | **S0** | Zero Trust panel: PERMIT with every check ticked; B-7 and JIT rule appear in *Firewall rule bases*; countdown | A legitimate program download works only through PAM + FIDO2 + work order + plant state + key switch, then everything is revoked and the logic reconciled |
| 3 | **S1** | Red dots stopping at firewall A and at the OT boundary; alerts NIDS-06, NIDS-07, KRI-01, ID-02, EDR-01; response actions ZT-FB and PB-2 | IT ransomware cannot reach OT (A-99, automated shun, AD-9 no route); production continues |
| 4 | **S2** | Exception 0x0A returned to the HMI; NIDS-03 and NIDS-04 | Cell firewall deep-packet inspection: HMIs read, they never write setpoints, and never reach another area |
| 5 | **S2M** | CM-11/14/15 turn red; NIDS-03 and NIDS-13; weld current rises, electrode temperature passes 300 °C, safety PLC goes SAFE-STOP; Tier D task; then green again | Defence in depth: detection still works in monitor mode, the independent safety function protects people and equipment, people (not automation) restore the process |
| 6 | **S5** | VP-1001, VP-1002 and VP-1004 hits (NIDS-12), rate-limit drops; telemetry never stops | Virtual patching protects unpatchable legacy PLCs (LX-001) |
| 7 | **S4** | Upload allowed, download and CPU stop denied (NIDS-01, NIDS-02, NIDS-12); PB-1 ends the session and locks the vendor account; PB-5 waits for an analyst | Vendor access is limited to the work order, recorded and revocable |
| 8 | **S3** | ID-02 (password only), ID-01 (origin mismatch), ID-04 (operator role not eligible); PB-10 | FIDO2 defeats password replay and adversary-in-the-middle relays |
| 9 | **S6** | NAC-01, broker quarantine, BRK-01/02/03, CD-09, CD-10; PB-4 and PB-11 tasks | Signed telemetry, schema/range/time/sequence validation protect the ML pipeline |
| 10 | **S7** | Seven attempts, each stopped by a different layer: AD-9 no route, firewall A, route-import policy (CD-05, PB-12), broker ACL (BRK-03), B-98 (NIDS-15), data diode, read-only OPC UA proxy (NIDS-11) | A compromised cloud cannot command a controller (AD-9) |
| 11 | **S10** | CD-01, CD-08, CD-04, CD-03; PB-8, PB-10, PB-12 | Design IP cannot leave the perimeter; persistence and log tampering are blocked |
| 12 | **S8**, **S9**, **S11** | NIDS-08 and PB-9 (automation refused, Tier D); WIDS-01/02, NIDS-09, PB-7; XFER-01 | Safety zones, wireless and file-transfer controls |
| 13 | **S12** | Island mode ON, buffer grows, production continues; replay in order on reconnection | The plant runs without IT and the cloud; no telemetry is lost |
| 14 | *Evidence log* → **Verify chain**, then **Export evidence** | `chain valid` | Every decision is auditable and tamper-evident |

### Using an external tool against the cell firewall
While the range runs, each local port is a switch port in a zone. Any Modbus/TCP client works; a
standard-library probe is included:
```bash
python tools/modbus_probe.py --port 15020 --unit 1 --read-holding 0 3        # SCADA BIW: allowed
python tools/modbus_probe.py --port 15021 --unit 1 --write-register 0 1950   # HMI write: exception 0x0A, NIDS-03
python tools/modbus_probe.py --port 15021 --unit 1 --force-listen-only       # VP-1001 virtual patch
python tools/modbus_probe.py --port 15023 --unit 1 --read-holding 0 1        # corporate LAN: no route (AD-9)
python tools/modbus_probe.py --port 15024 --unit 1 --read-holding 0 1        # unknown device: NAC quarantine
```

| Port | Attachment point (zone) | Source address |
|---|---|---|
| 15020 | SCADA server BIW (Z2-BIW) | 10.20.1.10 |
| 15021 | Operator HMI BIW-1 (Z2-BIW) | 10.20.1.21 |
| 15022 | Engineering jump host EWS-21 (Z3-ENG) | 10.30.20.21 |
| 15023 | Corporate workstation FIN-0415 (Z4-CORP) | 10.10.20.15 |
| 15024 | Unknown device on a cell switch port (Z1-BIW-01) | 10.21.1.250 |
| 15025 | SCADA server Paint (Z2-PAINT) | 10.20.2.10 |
| 15026 | SCADA server Final Assembly (Z2-ASSY) | 10.20.4.10 |

Unit identifiers: 1 = PLC-BIW-01, 2 = PLC-BIW-02, 3 = PLC-PAINT-01, 4 = PLC-ASSY-07.

## 5. Scenarios

| ID | Scenario | Attack path / reference | ATT&CK | Expected result |
|---|---|---|---|---|
| S0 | Approved maintenance: JIT program download under a work order | Positive control (2.3.4) | — | Permitted only with all ABAC conditions; revoked and reconciled |
| S1 | Ransomware foothold in corporate IT tries to cross the IT/OT link | AP-1 (S-1) | T1566.001, T1046, T1021.001/.002, T1486 | Blocked at firewall A and by AD-9; PB-2 contains the host; production continues |
| S2 | Rogue Modbus write from a compromised HMI | AP-1 steps 8–10 (S-3) | T0861, T1692.001, T0836 | Writes denied by the cell firewall; NIDS-03 |
| S2M | Same write during a monitor-mode rollout | AP-1 steps 9–11 | T1692.001, T0836, T0831 | Detected; safety PLC trips; CM rules red; restored by people under a work order |
| S3 | Stolen credentials and AiTM relay against PAM | AP-1 step 6 / AP-3 step 1 | T1566.002, T1557, T0859 | Password-only refused; origin mismatch; identity locked |
| S4 | Vendor session abuse | AP-4 (S-2) | T0822, T0843, T0881 | Upload allowed; download and stop denied; PB-1 |
| S5 | Exploit against an unpatchable legacy PLC | AP-1 step 10 (S-3, RR-04) | T0888, T0814, T0866, T0881 | Virtual patches and the rate limit hold; no loss of view |
| S6 | Rogue IIoT gateway and telemetry poisoning | AP-2 variants A and B (S-6) | T1692.002, T1565.001, AML.T0020 | Quarantined in the IDMZ; CD-09/CD-10; PB-11 |
| S7 | Cloud-side compromise tries to reach a controller | AP-1 / AP-2 reversed | T1578, T1666, T0866, T1692.001 | Seven attempts, seven different layers deny |
| S8 | Attempt to reach the safety zone | S-4 (RR-05) | precursor to T0880 | Denied; status conduit C-11 is one-way |
| S9 | AGV wireless attack | AP-5 (RR-09) | T1669, T1695.003, T0860, T1692.001 | WIDS-01/02, client isolation (AGV-FW-99); PB-7 asks to revoke the cloned certificate |
| S10 | Vehicle design IP exfiltration from Google Cloud | AP-3 (FB, RR-06) | T1539, T1550.004, T1537, T1098.001, T1685.002 | VPC-SC, org policies and context-aware access deny; PB-8/10/12 |
| S11 | Trojanised PLC project file through the transfer gateway | AP-6 (RR-11) | T0862, T0873, T0847 | Scanning, hash and signature checks reject it |
| S12 | Island mode and store-and-forward recovery | PB-3, AD-12, ZT-7 | — | Plant keeps running; buffered telemetry replayed in order |

## 6. Code structure and architecture traceability

| Module | Implements | Identifiers |
|---|---|---|
| `cyberrange/topology.py` | Zone register (Purdue level, SL-T, FR vector, subnets), hosts, conduit register | Z5-…ZS-*, C-1…C-21, CC-1…CC-5 |
| `cyberrange/network.py` | Network fabric: every flow evaluated against conduits, IDMZ rules, AD-9 no-route, AGV client isolation; real TCP attachment servers | AD-3, AD-4, AD-9, C-xx |
| `cyberrange/firewalls.py` | IDMZ firewalls A and B; protocol-aware cell firewalls with read-only default, JIT rules, virtual patches, rate limits, monitor/enforce | A-1…A-99, B-1…B-99, VP-1001…1004 |
| `cyberrange/modbus.py` | Modbus/TCP codec (MBAP + PDU), including diagnostics and engineering services | — |
| `cyberrange/plant.py` | PLCs with register maps and process physics, independent safety PLCs, AGVs, IIoT sensors | Z1-*, ZS-*, ZW-AGV, ZI-IIOT |
| `cyberrange/pki.py` | Root CA (P-384), OT Device Issuing CA, Hybrid-Workload CA; issuance, revocation, chain validation, signatures | 3.1.4, 3.7.1 |
| `cyberrange/identity.py` | Users, roles, devices, work orders; FIDO2/WebAuthn-style origin-bound assertions | 2.3.5, XW-07 |
| `cyberrange/policy.py` | OT PDP trust algorithm (ABAC), PAM sessions, JIT grants (B-7 + cell rule), revocation, logic reconciliation | AD-1, 2.2.3, 2.3.4 |
| `cyberrange/broker.py` | Edge gateways (signed batches), IDMZ MQTT broker ACLs and validation, store-and-forward, cloud bridge, data diode | C-13, C-5, AD-12 |
| `cyberrange/cloud.py` | GCP model: org policies OP-01…OP-22, VPC-SC perimeters, context-aware access, Pub/Sub → Dataflow → BigQuery, signed advisories | 3.6, 3.7, CD-01…CD-10 |
| `cyberrange/ids.py` | NIDS and identity detections with ATT&CK mapping; communication, asset and process baselines | NIDS-01…15, ID-01…04, KRI-xx |
| `cyberrange/soar.py` | Playbooks PB-1…PB-12 with tiers A–D and the five non-negotiable safety rules | 3.3.4 |
| `cyberrange/compliance.py` | CM-01…CM-21 evaluated every second, KPIs, KRIs, exception registry LX-001…LX-006 | 4.3, 4.8 |
| `cyberrange/audit.py` | SHA-256 hash-chained evidence log with verification and export | EV-01…EV-12 |
| `cyberrange/engine.py` | Orchestrator: builds the architecture, runs the real-time loops, routes alerts to playbooks | — |
| `cyberrange/scenarios.py` | The 14 scenarios, each step driving real traffic and checking the control held | AP-1…AP-6, S-1…S-6 |
| `cyberrange/server.py` | FastAPI REST API and WebSocket stream | — |
| `static/` | Dashboard (HTML, CSS, JavaScript; no external libraries or CDNs) | — |
| `tools/modbus_probe.py` | Stand-alone Modbus/TCP client for manual tests | — |
| `tests/` | 25 automated tests | — |

### REST and WebSocket API
| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | Status and attachment ports |
| GET | `/api/topology` | Zones, conduits, hosts |
| GET | `/api/state` | Full snapshot (firewalls, Zero Trust, SOAR, compliance, cloud, PKI, audit) |
| GET | `/api/scenarios` · `/api/scenarios/{id}` | Scenario list · status and steps |
| POST | `/api/scenarios/{id}/run` | Start a scenario (409 if one is running) |
| POST | `/api/controls/cell-firewall-mode` | `{"firewall":"CFW-BIW","mode":"monitor"\|"enforce"}` |
| POST | `/api/controls/threat-level` | `{"level":"normal"\|"elevated"}` |
| POST | `/api/controls/island-mode` | `{"enabled":true\|false}` |
| POST | `/api/controls/baseline` · `/api/demo/reset` | Restore baseline · rebuild the range |
| POST | `/api/decisions/{task_id}` | `{"decision":"approve"\|"reject"\|"acknowledge"}` |
| GET | `/api/audit` · `/api/audit/verify` · `/api/evidence/export` | Evidence log · chain verification · JSON export |
| WS | `/ws` | `hello` (topology + state), then `event`, `telemetry` (2 Hz) and `state` (1 Hz) messages |

### Configuration (environment variables)
| Variable | Default | Meaning |
|---|---|---|
| `CR_HOST` / `CR_PORT` | `127.0.0.1` / `8000` | Dashboard address |
| `CR_ATTACH_BASE` | `15020` | First attachment port (`0` = random free ports) |
| `CR_SCENARIO_PACE` | `0.9` | Seconds between scenario steps (lower = faster demo) |
| `CR_EVIDENCE_DIR` | `./evidence` | Where `audit_log.jsonl` is written (earlier runs are kept with a timestamp) |

## 7. Troubleshooting
| Symptom | Fix |
|---|---|
| `Address already in use` | Another program uses port 8000 or 15020–15026: `python run.py --port 8080` and/or set `CR_ATTACH_BASE=16020` |
| Browser did not open | Open http://127.0.0.1:8000 yourself |
| Windows asks about network access | Allow on private networks; the range listens on `127.0.0.1` only |
| `python` not found on Windows | Install Python from python.org and tick *Add python.exe to PATH* |
| Dashboard shows *reconnecting…* | The server stopped; start it again |

## 8. Scope and safety
This is a demonstration environment built for a university project. It does not connect to, scan or control any real
equipment, it listens only on the loopback interface, and the "attacks" are fixed scenario steps
against its own simulated plant. Vendor advisories (ADV-…) are illustrative.
