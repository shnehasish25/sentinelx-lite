<div align="center">

# 🛡️ SENTINELX LITE
### From Raw Security Logs to Evidence-Driven Incident Investigation

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](#-license)
[![Build Status](https://img.shields.io/badge/Build-Passing-10b981.svg?style=flat-square)](#development--build)
[![Security Tests](https://img.shields.io/badge/Tests-28%2F28%20Passing-emerald.svg?style=flat-square)](#automated-validation--tests)
[![TypeScript](https://img.shields.io/badge/TypeScript-Strict%205.x-3178c6.svg?style=flat-square)](https://www.typescriptlang.org/)
[![React 18](https://img.shields.io/badge/React-18-61dafb.svg?style=flat-square)](https://react.dev/)
[![Vite](https://img.shields.io/badge/Vite-5.4-646cff.svg?style=flat-square)](https://vitejs.dev/)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-v14%20Mapped-red.svg?style=flat-square)](https://attack.mitre.org/)
[![Deterministic](https://img.shields.io/badge/Engine-100%25%20Deterministic-purple.svg?style=flat-square)](#how-it-works)

<p align="center">
  <b>A lightweight, explainable cybersecurity SOC investigation platform designed to reconstruct multi-stage attack chains, evaluate supporting vs. benign counter-evidence, identify investigation gaps, and guide analysts to the next best forensic action.</b>
</p>

[Live Demo](#quick-start) • [Evidence Intelligence Engine](#-signature-feature-evidence-intelligence-engine) • [Architecture](#integration-architecture) • [Comparison vs. SIEMs](#-sentinelx-lite-vs-traditional-siems-eg-splunk) • [Test Suite](#automated-validation--tests)

---

![SentinelX Lite Overview Dashboard](docs/screenshots/overview.png)

</div>

---

## 📌 Executive Summary & Product Positioning

Traditional Security Information and Event Management (SIEM) systems excel at collecting petabytes of logs and firing discrete alerts. However, they stop at: **"An alert fired."** 

Tier-1 and Tier-2 SOC analysts are left overwhelmed with alert fatigue, manually piecing together:
- *What is the full story connecting these alerts?*
- *Could this activity be legitimate (e.g. password typo, authorized VPN, IT change ticket)?*
- *What critical evidence is still missing before taking disruptive containment actions?*
- *What exact forensic step should I execute next?*

**SENTINELX LITE** bridges this gap. It operates as an **Evidence-Driven Investigation Workspace** that consumes raw telemetry (JSON/CSV), isolates entity boundaries (`username` + `source_ip`), reconstructs the chronological attack lifecycle, balances guilt against innocence hypotheses, and gives analysts a prioritized action checklist with copyable forensic commands.

---

## ⚡ Key Features

| Capability | What It Does |
| :--- | :--- |
| **Chronological Attack Story** | Reconstructs 4-phase sequential narratives with *"Why It Matters"* and verified log facts. |
| **Evidence vs. Counter-Evidence** | Evaluates **Supporting Facts** against explicit **Benign Hypotheses** to prevent false shutdowns. |
| **Missing Evidence Identification** | Automatically surfaces diagnostic investigation gaps before taking action. |
| **Interactive Relationship Graph** | Pure React SVG node-link graph mapping IPs, Users, Assets, Events, and Tier-0 Resources. |
| **Ranked Next Best Actions** | Provides prioritized investigation steps with one-click copyable PowerShell/SIEM queries. |
| **Transparent Risk Scoring** | Deterministic weights (+20, +25, +30, +25 capped at 100) with zero black-box ML hallucination. |
| **5-Stage Analyst Determinations** | Records verdicts (`True Positive`, `False Positive`, etc.) without mutating raw event logs. |
| **One-Click Forensic Export** | Generates audit-ready 10-section forensic investigation reports in Markdown (`.md`) and JSON. |

---

## 🌟 Signature Feature: Evidence Intelligence Engine

The core innovation of SentinelX Lite is the **Evidence Intelligence Engine** located inside the Incident Investigation Workspace:

![Incident Investigation Workspace](docs/screenshots/investigations.png)

### 1. Chronological Attack Story Reconstruction
Instead of disconnected alert cards, verified security events are connected into an explainable 4-phase killchain:
1. **Phase 1: Credential Brute-Force (`DET-001`)** — Rapid authentication failures targeting initial access.
2. **Phase 2: Authentication Foothold (`DET-002`)** — Valid session authenticated immediately following repeated failures.
3. **Phase 3: Privilege Boundary Escalation (`DET-003`)** — Windows Security Event 4728/4732 adding user to privileged administrative groups (`Domain Admins`).
4. **Phase 4: Sensitive Asset Exploitation (`DET-004`)** — Critical OS memory dumping (`lsass.exe`) or volume shadow deletion (`vssadmin`).

Every single step provides:
- Exact UTC Timestamp & Event ID
- Human-readable description
- **Why It Matters** (Tactical SOC context)
- **Verified Factual Evidence** directly extracted from raw logs
- Previous and subsequent linked event references

---

### 2. Evidence vs. Counter-Evidence Matrix

Most security tools assume guilt. **SentinelX Lite actively tests hypotheses of innocence**:

![Evidence vs Counter-Evidence Matrix](docs/screenshots/evidence-matrix.png)

- **Column 1 — Supporting Evidence**: Concrete facts corroborated by triggered detection rules and event logs.
- **Column 2 — Benign Hypotheses (`[HYPOTHESIS TO VERIFY]` badge)**:
  - *User mistyped password repeatedly before remembering correct credentials?*
  - *Does the source IP belong to an authorized corporate VPN or partner CIDR?*
  - *Was the privilege modification part of a scheduled IT change window?*
- **Column 3 — Missing Evidence (Investigation Gaps)**:
  - Highlights what logs or tickets are missing (e.g. ITSM change ticket search, Sysmon parent process tree, MFA push response).

---

### 3. Interactive Evidence Relationship Graph

A lightweight, zero-dependency SVG visualization showing real entity topology:

![Interactive Evidence Relationship Graph](docs/screenshots/investigation-graph.png)

- **Directional Links**: `ORIGINATES_FROM`, `TARGETS_ASSET`, `EXECUTES`, `TRIGGERS_RULE`, `ELEVATES_TO`, `CORRELATED_INTO`.
- **Interactive Inspector**: Clicking on any node (IP, User Account, Event, Alert, Incident, or Sensitive Resource) highlights connected paths and opens the **Evidence Inspector** drawer with raw telemetry attributes.
- **Filter Chips**: Toggle between `ALL`, `ENTITIES`, `TELEMETRY`, and `DETECTIONS`.

---

## 🆚 SENTINELX LITE vs. Traditional SIEMs (e.g., Splunk)

| Capability / Factor | Traditional SIEMs (e.g., Splunk / QRadar) | SENTINELX LITE |
| :--- | :--- | :--- |
| **Primary Goal** | Big data log storage, ingestion & search query indexing. | Evidence-driven incident triage, reconstruction & decision workflow. |
| **Alert Delivery** | Fires independent alerts resulting in **Alert Fatigue**. | Strict entity correlation (`username` + `IP`) into cohesive **Incidents**. |
| **Attack Narrative** | Analyst must manually query and connect events via SPL. | Automatically builds a 4-phase chronological **Attack Story**. |
| **Innocence Testing** | Assumes guilt; triggers on signature matches only. | **Evidence vs. Counter-Evidence**: Evaluates benign explanations. |
| **Investigation Gaps** | Shows only ingested data; does not identify missing clues. | Actively highlights **Missing Evidence** needed before containment. |
| **Next Step Guidance** | Leaves junior analysts wondering what to do next. | Provides prioritized **Next Best Actions** with copyable commands. |
| **Infrastructure** | Heavy indexers, search heads, JVM clusters, expensive licenses. | Agile client-side workspace; runs anywhere with zero database overhead. |
| **Audit Integrity** | Analyst notes often stored in external ticketing systems. | Analyst verdicts recorded separately without mutating raw log telemetry. |

---

## 🔬 Deterministic Detection Rules

SentinelX Lite uses fully transparent, auditable detection rules mapped to the MITRE ATT&CK framework:

| Rule ID | Rule Name | Detection Criteria | Weight | MITRE Technique |
| :--- | :--- | :--- | :---: | :--- |
| **`DET-001`** | **Brute Force Detection** | $\ge 5$ failed login attempts matching same `username` & `source_ip` within rolling 120s. | **+20** | `T1110` (Brute Force) |
| **`DET-002`** | **Successful Login After Failures** | $\ge 3$ failed logins followed by successful login for same identity within 10 minutes. | **+25** | `T1078` (Valid Accounts) |
| **`DET-003`** | **Privilege Modification** | Windows Security Event IDs `4728` or `4732` targeting configured privileged security groups. | **+30** | `T1098` (Account Manipulation) |
| **`DET-004`** | **Sensitive Resource Access** | Unauthorized or unusual access against sensitive OS assets (`lsass.exe`, `vssadmin`, `secrets.kdbx`). | **+25** | `T1003.001` (OS Credential Dumping) |

> **Score Calculation**: Additive scoring strictly capped at **100**. Duplicate alerts for the same activity phase do not artificially inflate the risk score.

---

## 🖼️ Application Tour & Interface

<details open>
<summary><b>Click to expand Platform Views</b></summary>
<br />

### 1. Alert Center
Consolidated stream of all triggered detection rules with severity filtering, MITRE ATT&CK technique tags, and direct navigation into incident dossiers.

![Alert Center](docs/screenshots/alert-center.png)

---

### 2. Log Analyzer & Ingestion Engine
Drag-and-drop log ingestion supporting `.json`, `.ndjson`, and `.csv` files. Includes live full-text search, severity filters, payload inspector, and one-click demo dataset loading.

![Log Analyzer](docs/screenshots/log-analyzer.png)

---

### 3. Global Threat Map
Visual cluster mapping external source IPs to internal victim accounts, target domain controllers, and high-risk security events.

![Threat Map](docs/screenshots/threat-map.png)

---

### 4. Incident Response Center & Containment Playbook
Actionable containment toggles (Revoke Kerberos Tickets, Isolate Workstation, Null-Route IP, Acquire Volatile Memory) with immutable analyst decision audit logging.

![Response Center](docs/screenshots/response-center.png)

</details>

---

## 🏗️ Architecture & Project Structure

```
sentinelx-lite/
├── src/
│   ├── components/                 # UI primitives (Header, Sidebar, Badges, StatCards)
│   │   └── investigation/
│   │       └── EvidenceRelationshipGraph.tsx   # Interactive SVG relationship graph
│   ├── pages/                      # Primary SOC analyst consoles
│   │   ├── Overview.tsx            # SOC KPIs, severity donuts, and activity streams
│   │   ├── LogAnalyzer.tsx         # Raw log ingestion (CSV/JSON), filtering, and inspector
│   │   ├── AlertCenter.tsx         # Detection alerts and MITRE technique tagging
│   │   ├── Investigations.tsx      # Evidence Intelligence Engine, Attack Story, Reports
│   │   ├── ThreatMap.tsx           # Global entity topology view
│   │   └── ResponseCenter.tsx      # Containment toggles and analyst verdict audit
│   ├── charts/                     # Recharts responsive visualizers
│   ├── security/                   # Cybersecurity Subsystem
│   │   ├── security-types.ts       # Domain schemas (Events, Alerts, Incidents, Reports)
│   │   ├── detection-rules.ts      # Deterministic DET-001 through DET-004 logic
│   │   ├── correlation-engine.ts   # Entity boundary correlation (User + IP grouping)
│   │   ├── evidence-intelligence.ts# Attack Story builder, Benign Hypotheses, Missing Gaps
│   │   ├── risk-scoring.ts         # Transparent additive scoring engine (0-100)
│   │   ├── mitre-mapping.ts        # MITRE ATT&CK tactic/technique catalog
│   │   ├── investigation-report.ts # 10-section forensic report builder & Markdown export
│   │   ├── security-adapter.ts     # Unified facade API and normalization parser
│   │   └── demo-events.json        # 50-event standardized telemetry dataset
│   ├── App.tsx                     # Main layout & hash navigation controller
│   └── main.tsx                    # React mounting entry point
├── docs/screenshots/               # High-resolution production screenshots
├── test-detection-suite.ts         # Automated security verification test harness
├── tailwind.config.js              # Obsidian black SOC theme styling
└── package.json
```

---

## 🧪 Automated Validation & Tests

The project includes an automated test suite verifying detection thresholds, correlation boundaries, scenario evaluations, and report generation:

```bash
# Execute test suite via Node/esbuild
cd sentinelx-lite
./node_modules/.bin/esbuild test-detection-suite.ts --bundle --platform=node --outfile=test.cjs && node test.cjs && rm test.cjs
```

### Verified Scenarios (28 / 28 Tests Passing):
- **Scenario A (Possible Account Compromise)**: Verifies 4-phase sequence, `Strong Evidence` (92%) rating, missing VPN context identification, and host isolation guidance.
- **Scenario B (Benign Login Activity)**: Verifies that normal authentication and minor typos produce `0 Critical Incidents` and never claim compromise.
- **Scenario C (Incomplete Evidence)**: Verifies that isolated brute-force attempts without lateral movement produce `Limited Evidence` (35%) without inventing attack steps.
- **Forensic Chain-of-Custody**: Verifies that recording analyst determinations (`True Positive`, `False Positive`, etc.) never mutates underlying raw event records.

---

## 🚀 Quick Start & Installation

### Prerequisites
- [Node.js](https://nodejs.org/) (v18.x or later)
- [npm](https://www.npmjs.com/) (v9.x or later)

### Setup Instructions

```bash
# 1. Clone the repository
git clone https://github.com/shnehasish25/sentinelx-lite.git
cd sentinelx-lite

# 2. Install dependencies
npm install

# 3. Start local development server
npm run dev
```

Open **`http://localhost:5173`** in your browser. The standardized 50-event adversary dataset is pre-loaded by default.

### Direct Section Navigation
- Overview: `http://localhost:5173/#overview`
- Investigations (Attack Story): `http://localhost:5173/#investigations`
- Evidence vs. Counter-Evidence: `http://localhost:5173/?subtab=counter#investigations`
- Interactive Relationship Graph: `http://localhost:5173/?subtab=graph#investigations`
- Alert Center: `http://localhost:5173/#alerts`
- Log Analyzer: `http://localhost:5173/#logs`
- Response Center: `http://localhost:5173/#response`

### Production Build
```bash
# TypeScript verification & optimized production build
npm run build

# Preview production build locally
npm run preview
```

---

## 📄 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

---

<div align="center">
  <sub>Built for Security Operations Centers & Incident Response Teams. Powered by React, Vite, TypeScript & Tailwind CSS.</sub>
</div>
