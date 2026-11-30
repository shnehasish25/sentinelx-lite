# SENTINELX LITE

> **Tagline:** From Raw Security Logs to Evidence-Driven Incident Investigation.

SENTINELX LITE is a cybersecurity SOC (Security Operations Center) investigation platform. It ingests raw telemetry (JSON, NDJSON, CSV), applies deterministic security correlation rules, maps findings directly to the **MITRE ATT&CK** matrix, and provides an analyst workspace for evidence-driven threat triage and active containment.

---

## Architecture Overview

```
sentinelx-lite/
├── src/
│   ├── components/         # Reusable UI components (Sidebar, Header, StatCard, Badge)
│   ├── pages/              # Primary SOC views
│   │   ├── Overview.tsx           # SOC metrics, severity & activity charts, event feeds
│   │   ├── LogAnalyzer.tsx        # File ingestion (JSON/CSV), filtering, raw payload inspector
│   │   ├── AlertCenter.tsx        # Detection rule alerts, MITRE tags, status management
│   │   ├── Investigations.tsx     # Incident dossier, timeline, evidence cards, playbooks
│   │   ├── ThreatMap.tsx          # Interactive SVG entity relationship graph
│   │   └── ResponseCenter.tsx     # Containment actions & analyst determination logs
│   ├── charts/             # Recharts visualizations (Severity donut, Activity timeline)
│   ├── data/
│   │   └── demo-events.json       # Realistic multi-stage attack telemetry dataset
│   ├── security/
│   │   ├── security-types.ts      # TypeScript interfaces (Event, Alert, Incident, Report)
│   │   └── security-engine.ts     # Deterministic correlation rules & ingestion parser
│   ├── App.tsx             # Root application orchestrator
│   ├── main.tsx            # React DOM mounting
│   └── index.css           # Tailwind directives & SOC theme styling
├── public/                 # Static assets & icons
├── index.html              # HTML shell with Google Fonts (Plus Jakarta Sans, JetBrains Mono)
├── tailwind.config.js      # Cybersecurity dark theme palette configuration
├── tsconfig.json           # Strict TypeScript configuration
└── package.json            # Dependencies & build scripts
```

---

## Integration Architecture (`src/security/`)

The platform is designed with clean architectural boundaries to allow a separate deterministic or ML-driven cybersecurity engine to be swapped in seamlessly without touching the UI layer:

- **`security-types.ts`**:
  - `SecurityEvent`: Normalized log schema (Timestamp, Category, EventType, Username, Source/Dest IP, Hostname, Details, RawMessage, Severity).
  - `SecurityAlert`: Triggered detection rule alert with MITRE ATT&CK mapping and explanation.
  - `SecurityIncident`: Correlated threat entity tracking multi-stage attack chains, aggregate risk score (0-100), severity, and evidence lists.
  - `InvestigationReport`: Forensic dossier containing executive summaries, scope, timeline, and containment checklists.

- **`security-engine.ts`**:
  - `analyzeSecurityEvents(events: SecurityEvent[]): SecurityEngineResult`
  - `parseLogDataset(rawContent: string, filename: string)`: Multi-format log parser supporting JSON arrays, NDJSON, and CSV headers.
  - Built-in deterministic rules:
    1. **RULE-AUTH-001**: Brute Force Authentication Pattern (`T1110`)
    2. **RULE-PROC-002**: Suspicious Obfuscated PowerShell / Process Spawn (`T1059.001`)
    3. **RULE-CRED-003**: LSASS Memory Dump & Credential Harvesting (`T1003.001`)
    4. **RULE-PRIV-004**: Unauthorized Domain Admins Escalation (`T1098`)
    5. **RULE-C2-005**: Outbound C2 Beaconing Channel (`T1071.001`)
    6. **RULE-RANSOM-006**: Volume Shadow Deletion & Mass File Encryption (`T1490`, `T1486`)
    7. **RULE-CLOUD-007**: Cloud IAM Privilege Abuse & Public Storage (`T1525`)
    8. **RULE-NET-008**: External Perimeter Port Scanning Sweep (`T1046`)

---

## Features

1. **Overview Dashboard**:
   - High-level KPIs: Total Events Analyzed, Suspicious Alerts, Critical Incidents, Resolved Incidents.
   - Severity distribution donut chart and detection activity timeline.
   - Quick-access streams for recent incidents and raw telemetry events.

2. **Log Analyzer**:
   - Drag-and-drop file upload zone for `.json`, `.csv`, and `.txt` files.
   - One-click **"Load Demo Dataset"** button for instant adversary simulation.
   - Real-time search by user, IP, hostname, or event type.
   - Category and severity filters with pagination.
   - Deep log inspection drawer with formatted JSON copying.

3. **Alert Center**:
   - Real-time detection alerts mapped to MITRE ATT&CK techniques.
   - Filtering by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) and status.
   - One-click navigation into correlated Incident workspace.

4. **Incident Investigation Workspace**:
   - Multi-incident switcher with dynamic threat risk score meters (0-100).
   - Corroborating evidence cards and chronological attack progression timeline.
   - MITRE ATT&CK killchain technique chips with descriptions.
   - Interactive investigation checklist.

5. **Threat Map**:
   - Custom SVG interactive entity relationship graph.
   - Visual nodes connecting Users, Hostnames, External IPs, and Security Events.
   - Filter by entity type, zoom/pan controls, and click-to-inspect entity drawer.

6. **Response Center**:
   - Functional analyst determinations: **Mark True Positive**, **Mark False Positive**, **Escalate**, and **Mark Resolved**.
   - Immediate state updates reflected across global metrics.
   - Direct containment execution toggles: User Lock, Host Network Isolation, IP Null-Route, and Volatile Memory Acquisition.
   - Immutable analyst audit trail log.

---

## Development & Build

```bash
# Install dependencies
npm install

# Start development server
npm run dev

# Run TypeScript checks & production build
npm run build

# Preview production build
npm run preview
```
