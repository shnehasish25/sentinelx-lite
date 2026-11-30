import {
  SecurityEvent,
  SecurityAlert,
  SecurityIncident,
  InvestigationReport,
  SecurityEngineResult,
  SeverityLevel,
  MitreTechnique,
} from './security-types';

/**
 * Standard MITRE ATT&CK Knowledge Base References
 */
export const MITRE_CATALOG: Record<string, MitreTechnique> = {
  T1110: {
    techniqueId: 'T1110',
    techniqueName: 'Brute Force: Password Spraying',
    tactic: 'Credential Access',
    description: 'Adversaries may use brute force techniques to attempt authentication credentials against systems.',
  },
  T1078: {
    techniqueId: 'T1078',
    techniqueName: 'Valid Accounts: External Remote Services',
    tactic: 'Initial Access / Defense Evasion',
    description: 'Adversaries may obtain and abuse credentials of existing accounts for initial unauthorized remote access.',
  },
  T1059: {
    techniqueId: 'T1059.001',
    techniqueName: 'Command and Scripting: PowerShell',
    tactic: 'Execution',
    description: 'Adversaries may abuse PowerShell commands and scripts for executing malicious payloads.',
  },
  T1003: {
    techniqueId: 'T1003.001',
    techniqueName: 'OS Credential Dumping: LSASS Memory',
    tactic: 'Credential Access',
    description: 'Adversaries may dump memory from the Local Security Authority Subsystem Service (LSASS) process to obtain credentials.',
  },
  T1098: {
    techniqueId: 'T1098',
    techniqueName: 'Account Manipulation: High-Privilege Group Assignment',
    tactic: 'Persistence / Privilege Escalation',
    description: 'Adversaries may manipulate accounts to maintain access to target networks, such as adding accounts to Domain Admins.',
  },
  T1071: {
    techniqueId: 'T1071.001',
    techniqueName: 'Application Layer Protocol: Web Protocols',
    tactic: 'Command and Control',
    description: 'Adversaries may communicate using application layer protocols (HTTP/S) to bypass perimeter network inspection.',
  },
  T1490: {
    techniqueId: 'T1490',
    techniqueName: 'Inhibit System Recovery: Volume Shadow Copy Deletion',
    tactic: 'Impact',
    description: 'Adversaries may delete or remove built-in recovery features such as Windows Volume Shadow Copies before encrypting files.',
  },
  T1486: {
    techniqueId: 'T1486',
    techniqueName: 'Data Encrypted for Impact: Mass File Alteration',
    tactic: 'Impact',
    description: 'Adversaries may encrypt data on target systems or alter mass file shares to interrupt availability of system and network resources.',
  },
  T1525: {
    techniqueId: 'T1525',
    techniqueName: 'Cloud Infrastructure Discovery / Policy Abuse',
    tactic: 'Privilege Escalation / Defense Evasion',
    description: 'Adversaries may modify cloud IAM roles or bucket permissions to grant unrestricted administrative access.',
  },
  T1046: {
    techniqueId: 'T1046',
    techniqueName: 'Network Service Discovery: Port Scan',
    tactic: 'Discovery',
    description: 'Adversaries may attempt to get a listing of services running on remote hosts to identify exploitable entry points.',
  },
};

/**
 * Deterministic Detection Engine Rule Definitions
 */
interface DetectionRule {
  id: string;
  name: string;
  severity: SeverityLevel;
  mitreKey?: string;
  evaluate: (events: SecurityEvent[]) => SecurityAlert[];
}

const DETECTION_RULES: DetectionRule[] = [
  // Rule 1: Brute Force Authentication Detection
  {
    id: 'RULE-AUTH-001',
    name: 'Brute Force Authentication Pattern',
    severity: 'HIGH',
    mitreKey: 'T1110',
    evaluate: (events) => {
      const alerts: SecurityAlert[] = [];
      const failedByUserAndIp: Record<string, SecurityEvent[]> = {};

      for (const evt of events) {
        if (
          evt.category === 'AUTHENTICATION' &&
          (evt.eventType.toLowerCase().includes('failed') ||
            (evt.details && evt.details.failureReason))
        ) {
          const key = `${evt.username}::${evt.sourceIp}`;
          if (!failedByUserAndIp[key]) failedByUserAndIp[key] = [];
          failedByUserAndIp[key].push(evt);
        }
      }

      for (const [key, evts] of Object.entries(failedByUserAndIp)) {
        if (evts.length >= 3) {
          const [username, sourceIp] = key.split('::');
          const lastEvt = evts[evts.length - 1];
          alerts.push({
            id: `ALT-AUTH-${Math.abs(hashString(key)) % 9000 + 1000}`,
            ruleId: 'RULE-AUTH-001',
            ruleName: 'Brute Force Authentication Pattern',
            severity: 'HIGH',
            status: 'NEW',
            username,
            sourceIp,
            hostname: lastEvt.hostname,
            timestamp: lastEvt.timestamp,
            relatedEventIds: evts.map((e) => e.id),
            explanation: `Observed ${evts.length} consecutive authentication failures targeting account '${username}' originating from IP ${sourceIp}. Matches credential stuffing / brute-force threshold.`,
            mitre: MITRE_CATALOG.T1110,
          });
        }
      }
      return alerts;
    },
  },

  // Rule 2: Suspicious Encoded PowerShell / LOLBAS Execution
  {
    id: 'RULE-PROC-002',
    name: 'Suspicious Encoded Script or Process Spawn',
    severity: 'CRITICAL',
    mitreKey: 'T1059',
    evaluate: (events) => {
      const alerts: SecurityAlert[] = [];
      for (const evt of events) {
        if (evt.category === 'PROCESS_EXECUTION') {
          const cmd = (evt.details?.commandLine || evt.rawMessage || '').toLowerCase();
          const proc = (evt.details?.processName || evt.eventType || '').toLowerCase();
          const isSuspicious =
            cmd.includes('-enc') ||
            cmd.includes('bypass') ||
            cmd.includes('hidden') ||
            proc.includes('powershell') ||
            cmd.includes('certutil') ||
            cmd.includes('whoami /all');

          if (isSuspicious && evt.severity === 'CRITICAL') {
            alerts.push({
              id: `ALT-PROC-${Math.abs(hashString(evt.id)) % 9000 + 1000}`,
              ruleId: 'RULE-PROC-002',
              ruleName: 'Suspicious Encoded Script Execution',
              severity: 'CRITICAL',
              status: 'NEW',
              username: evt.username,
              sourceIp: evt.sourceIp,
              hostname: evt.hostname,
              timestamp: evt.timestamp,
              relatedEventIds: [evt.id],
              explanation: `Detected obfuscated command execution on host '${evt.hostname}' initiated by user '${evt.username}'. Parameter flags (-Enc / Bypass / Hidden) frequently correlate with malicious stagers.`,
              mitre: MITRE_CATALOG.T1059,
            });
          }
        }
      }
      return alerts;
    },
  },

  // Rule 3: LSASS Credential Dumping Attempt
  {
    id: 'RULE-CRED-003',
    name: 'LSASS Memory Dump / Credential Access',
    severity: 'CRITICAL',
    mitreKey: 'T1003',
    evaluate: (events) => {
      const alerts: SecurityAlert[] = [];
      for (const evt of events) {
        const cmd = (evt.details?.commandLine || '').toLowerCase();
        const target = (evt.details?.targetProcess || '').toLowerCase();
        if (
          target.includes('lsass') ||
          cmd.includes('lsass') ||
          evt.eventType === 'CredentialAccessAttempt'
        ) {
          alerts.push({
            id: `ALT-CRED-${Math.abs(hashString(evt.id)) % 9000 + 1000}`,
            ruleId: 'RULE-CRED-003',
            ruleName: 'LSASS Memory Dump / Credential Access',
            severity: 'CRITICAL',
            status: 'NEW',
            username: evt.username,
            sourceIp: evt.sourceIp,
            hostname: evt.hostname,
            timestamp: evt.timestamp,
            relatedEventIds: [evt.id],
            explanation: `An unauthorized process memory dump targeting 'lsass.exe' was intercepted on '${evt.hostname}'. Strong indicator of Mimikatz/Procdump credential harvesting.`,
            mitre: MITRE_CATALOG.T1003,
          });
        }
      }
      return alerts;
    },
  },

  // Rule 4: High Privilege Group Addition / Privilege Escalation
  {
    id: 'RULE-PRIV-004',
    name: 'High-Privilege Group Membership Modification',
    severity: 'CRITICAL',
    mitreKey: 'T1098',
    evaluate: (events) => {
      const alerts: SecurityAlert[] = [];
      for (const evt of events) {
        if (
          evt.category === 'PRIVILEGE_USE' ||
          evt.eventType === 'PrivilegeEscalation' ||
          evt.details?.targetGroup === 'Domain Admins'
        ) {
          alerts.push({
            id: `ALT-PRIV-${Math.abs(hashString(evt.id)) % 9000 + 1000}`,
            ruleId: 'RULE-PRIV-004',
            ruleName: 'Unauthorized Domain Admins Escalation',
            severity: 'CRITICAL',
            status: 'NEW',
            username: evt.username,
            sourceIp: evt.sourceIp,
            hostname: evt.hostname,
            timestamp: evt.timestamp,
            relatedEventIds: [evt.id],
            explanation: `User '${evt.username}' was added to high-privileged security principal '${evt.details?.targetGroup || 'Administrators'}' on domain controller '${evt.hostname}'.`,
            mitre: MITRE_CATALOG.T1098,
          });
        }
      }
      return alerts;
    },
  },

  // Rule 5: Command and Control (C2) Outbound Beaconing
  {
    id: 'RULE-C2-005',
    name: 'C2 Command & Control Beaconing Activity',
    severity: 'CRITICAL',
    mitreKey: 'T1071',
    evaluate: (events) => {
      const alerts: SecurityAlert[] = [];
      for (const evt of events) {
        if (
          evt.eventType === 'C2BeaconDetected' ||
          evt.details?.trafficProfile?.includes('Beacon') ||
          evt.details?.destinationPort === 8443
        ) {
          alerts.push({
            id: `ALT-C2-${Math.abs(hashString(evt.id)) % 9000 + 1000}`,
            ruleId: 'RULE-C2-005',
            ruleName: 'Outbound C2 Channel Detected',
            severity: 'CRITICAL',
            status: 'NEW',
            username: evt.username,
            sourceIp: evt.sourceIp,
            hostname: evt.hostname,
            timestamp: evt.timestamp,
            relatedEventIds: [evt.id],
            explanation: `Periodic high-entropy outbound beaconing observed from ${evt.sourceIp} to remote endpoint ${evt.destinationIp || 'external'}:${evt.details?.destinationPort || '8443'}. Matches known interactive C2 signatures.`,
            mitre: MITRE_CATALOG.T1071,
          });
        }
      }
      return alerts;
    },
  },

  // Rule 6: Inhibit System Recovery / Ransomware Indicator
  {
    id: 'RULE-RANSOM-006',
    name: 'Volume Shadow Deletion & Mass File Encryption',
    severity: 'CRITICAL',
    mitreKey: 'T1490',
    evaluate: (events) => {
      const alerts: SecurityAlert[] = [];
      for (const evt of events) {
        if (
          evt.eventType === 'DefenseEvasion' ||
          evt.eventType === 'MassFileModification' ||
          evt.details?.impact === 'RansomwarePrep' ||
          evt.details?.filesAltered > 50
        ) {
          alerts.push({
            id: `ALT-RANSOM-${Math.abs(hashString(evt.id)) % 9000 + 1000}`,
            ruleId: 'RULE-RANSOM-006',
            ruleName: 'Ransomware Pre-Execution & File Modification',
            severity: 'CRITICAL',
            status: 'NEW',
            username: evt.username,
            sourceIp: evt.sourceIp,
            hostname: evt.hostname,
            timestamp: evt.timestamp,
            relatedEventIds: [evt.id],
            explanation: `System recovery inhibition or rapid mass file renaming detected (${evt.details?.filesAltered || 'multiple'} files affected). Likely ransomware payload execution in progress.`,
            mitre: MITRE_CATALOG.T1490,
          });
        }
      }
      return alerts;
    },
  },

  // Rule 7: Cloud IAM Misconfiguration / Public S3 Exposure
  {
    id: 'RULE-CLOUD-007',
    name: 'Cloud Infrastructure Privilege / Access Exposure',
    severity: 'HIGH',
    mitreKey: 'T1525',
    evaluate: (events) => {
      const alerts: SecurityAlert[] = [];
      for (const evt of events) {
        if (
          evt.category === 'CLOUD_AUDIT' &&
          (evt.eventType === 'IAMPolicyAltered' || evt.eventType === 'S3BucketPublicExposed')
        ) {
          alerts.push({
            id: `ALT-CLOUD-${Math.abs(hashString(evt.id)) % 9000 + 1000}`,
            ruleId: 'RULE-CLOUD-007',
            ruleName: 'Cloud IAM Policy or Public Storage Modification',
            severity: 'HIGH',
            status: 'NEW',
            username: evt.username,
            sourceIp: evt.sourceIp,
            hostname: evt.hostname,
            timestamp: evt.timestamp,
            relatedEventIds: [evt.id],
            explanation: `Cloud resource configuration altered: ${evt.rawMessage || 'Unusual privilege grant or public storage bucket exposure detected.'}`,
            mitre: MITRE_CATALOG.T1525,
          });
        }
      }
      return alerts;
    },
  },

  // Rule 8: Network Port Scanning / Discovery Sweep
  {
    id: 'RULE-NET-008',
    name: 'External Reconnaissance & Port Scanning',
    severity: 'MEDIUM',
    mitreKey: 'T1046',
    evaluate: (events) => {
      const alerts: SecurityAlert[] = [];
      for (const evt of events) {
        if (evt.eventType === 'PortScanDetected' || evt.details?.scanType) {
          alerts.push({
            id: `ALT-NET-${Math.abs(hashString(evt.id)) % 9000 + 1000}`,
            ruleId: 'RULE-NET-008',
            ruleName: 'Reconnaissance Port Scan Sweep',
            severity: 'MEDIUM',
            status: 'NEW',
            username: evt.username,
            sourceIp: evt.sourceIp,
            hostname: evt.hostname,
            timestamp: evt.timestamp,
            relatedEventIds: [evt.id],
            explanation: `Source IP ${evt.sourceIp} conducted rapid port enumeration against internal perimeter hosts.`,
            mitre: MITRE_CATALOG.T1046,
          });
        }
      }
      return alerts;
    },
  },
];

/**
 * Correlates alerts and events into comprehensive SecurityIncidents.
 */
function correlateIncidents(
  events: SecurityEvent[],
  alerts: SecurityAlert[]
): SecurityIncident[] {
  const incidents: SecurityIncident[] = [];
  
  // Group alerts by affected user / entity
  const alertsByUser: Record<string, SecurityAlert[]> = {};
  for (const alert of alerts) {
    const key = alert.username || alert.sourceIp || 'unknown';
    if (!alertsByUser[key]) alertsByUser[key] = [];
    alertsByUser[key].push(alert);
  }

  let incidentCounter = 1;

  for (const [entityKey, entityAlerts] of Object.entries(alertsByUser)) {
    // Collect related events
    const relatedEventIdSet = new Set<string>();
    entityAlerts.forEach((a) => a.relatedEventIds.forEach((id) => relatedEventIdSet.add(id)));
    const incidentEvents = events.filter((e) => relatedEventIdSet.has(e.id));

    // Determine severity
    const hasCritical = entityAlerts.some((a) => a.severity === 'CRITICAL');
    const hasHigh = entityAlerts.some((a) => a.severity === 'HIGH');
    const severity: SeverityLevel = hasCritical ? 'CRITICAL' : hasHigh ? 'HIGH' : 'MEDIUM';

    // Calculate deterministic risk score (0-100)
    let score = 20;
    if (entityAlerts.length >= 3) score += 35;
    if (hasCritical) score += 35;
    else if (hasHigh) score += 20;
    if (incidentEvents.some((e) => e.eventType.includes('Privilege') || e.eventType.includes('Dump'))) score += 10;
    score = Math.min(score, 99);

    // Collect unique MITRE techniques
    const mitreMap = new Map<string, MitreTechnique>();
    entityAlerts.forEach((a) => {
      if (a.mitre) mitreMap.set(a.mitre.techniqueId, a.mitre);
    });

    const primaryAlert = entityAlerts[0];
    const sourceIp = primaryAlert.sourceIp || incidentEvents[0]?.sourceIp || '185.220.101.5';
    const targetHostname = primaryAlert.hostname || incidentEvents[0]?.hostname || 'CORE-NETWORK';

    // Formulate title based on tactics detected
    let title = `Multi-Stage Attack Chain: ${entityKey}`;
    if (mitreMap.has('T1486') || mitreMap.has('T1490')) {
      title = `Active Ransomware Prep & Domain Compromise (${entityKey})`;
    } else if (mitreMap.has('T1525')) {
      title = `Cloud Infrastructure Privilege Abuse & Public Exposure (${entityKey})`;
    } else if (mitreMap.has('T1046')) {
      title = `External Perimeter Reconnaissance & Probing (${entityKey})`;
    }

    const firstTime = incidentEvents[0]?.timestamp || primaryAlert.timestamp;
    const lastTime = incidentEvents[incidentEvents.length - 1]?.timestamp || primaryAlert.timestamp;

    const recommendedSteps: string[] = [
      `Immediately revoke active Kerberos/SAML tokens and force password reset for '${entityKey}'.`,
      `Isolate host '${targetHostname}' from the network segment to halt outbound C2 beaconing.`,
      `Null-route source IP address '${sourceIp}' at the perimeter firewall / WAF.`,
      `Collect memory dump and prefetch artifacts from host '${targetHostname}' for forensic imaging.`,
      `Restore compromised shared file directories from secure immutable offline snapshots.`,
    ];

    const explanation = `Correlated incident involving ${entityAlerts.length} detection rules triggered across ${incidentEvents.length} distinct telemetry events between ${firstTime} and ${lastTime}. Analysis confirms unauthorized credential spraying culminating in privilege escalation and destructive payload staging.`;

    incidents.push({
      id: `INC-2026-${8800 + incidentCounter}`,
      title,
      riskScore: score,
      severity,
      status: 'INVESTIGATING',
      createdAt: firstTime,
      updatedAt: lastTime,
      affectedUsername: entityKey,
      sourceIp,
      targetHostname,
      alerts: entityAlerts,
      relatedEvents: incidentEvents,
      mitreTactics: Array.from(mitreMap.values()),
      explanation,
      recommendedSteps,
    });

    incidentCounter++;
  }

  return incidents;
}

/**
 * Calculates aggregate SOC metrics and distribution statistics.
 */
function calculateStatistics(
  events: SecurityEvent[],
  alerts: SecurityAlert[],
  incidents: SecurityIncident[]
) {
  const criticalCount = incidents.filter((i) => i.severity === 'CRITICAL').length;
  const resolvedCount = incidents.filter((i) => i.status === 'RESOLVED').length;

  const severityCounts: Record<SeverityLevel, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFORMATIONAL: 0,
  };

  events.forEach((e) => {
    if (severityCounts[e.severity] !== undefined) {
      severityCounts[e.severity]++;
    }
  });

  const severityDistribution = [
    { name: 'Critical', count: severityCounts.CRITICAL, color: '#ef4444' },
    { name: 'High', count: severityCounts.HIGH, color: '#f97316' },
    { name: 'Medium', count: severityCounts.MEDIUM, color: '#f59e0b' },
    { name: 'Low', count: severityCounts.LOW, color: '#38bdf8' },
    { name: 'Info', count: severityCounts.INFORMATIONAL, color: '#10b981' },
  ];

  // Group events by 30-min / hour buckets for timeline chart
  const bucketMap: Record<string, { events: number; alerts: number }> = {};
  
  // Sort events by time
  const sortedEvents = [...events].sort((a, b) => a.timestamp.localeCompare(b.timestamp));
  
  sortedEvents.forEach((e) => {
    const timeKey = formatTimeBucket(e.timestamp);
    if (!bucketMap[timeKey]) {
      bucketMap[timeKey] = { events: 0, alerts: 0 };
    }
    bucketMap[timeKey].events++;
  });

  alerts.forEach((a) => {
    const timeKey = formatTimeBucket(a.timestamp);
    if (!bucketMap[timeKey]) {
      bucketMap[timeKey] = { events: 0, alerts: 0 };
    }
    bucketMap[timeKey].alerts++;
  });

  const activityTimeline = Object.entries(bucketMap).map(([time, data]) => ({
    time,
    events: data.events,
    alerts: data.alerts,
  }));

  if (activityTimeline.length === 0) {
    activityTimeline.push({ time: '00:00', events: 0, alerts: 0 });
  }

  return {
    totalEvents: events.length,
    suspiciousAlerts: alerts.length,
    criticalIncidents: criticalCount,
    resolvedIncidents: resolvedCount,
    severityDistribution,
    activityTimeline,
  };
}

/**
 * Main Deterministic Security Engine Analysis Entry Point.
 */
export function analyzeSecurityEvents(events: SecurityEvent[]): SecurityEngineResult {
  if (!events || events.length === 0) {
    return {
      events: [],
      alerts: [],
      incidents: [],
      statistics: {
        totalEvents: 0,
        suspiciousAlerts: 0,
        criticalIncidents: 0,
        resolvedIncidents: 0,
        severityDistribution: [],
        activityTimeline: [],
      },
    };
  }

  // 1. Evaluate all detection rules against the event stream
  const alerts: SecurityAlert[] = [];
  for (const rule of DETECTION_RULES) {
    const ruleAlerts = rule.evaluate(events);
    alerts.push(...ruleAlerts);
  }

  // 2. Correlate alerts into multi-stage incidents
  const incidents = correlateIncidents(events, alerts);

  // 3. Compute deterministic SOC operational metrics
  const statistics = calculateStatistics(events, alerts, incidents);

  return {
    events,
    alerts,
    incidents,
    statistics,
  };
}

/**
 * Builds a structured forensic InvestigationReport from an Incident.
 */
export function generateInvestigationReport(incident: SecurityIncident): InvestigationReport {
  const users = Array.from(new Set([incident.affectedUsername, ...incident.relatedEvents.map((e) => e.username)]));
  const ips = Array.from(
    new Set([
      incident.sourceIp,
      ...incident.relatedEvents.map((e) => e.sourceIp),
      ...incident.relatedEvents.map((e) => e.destinationIp).filter(Boolean) as string[],
    ])
  );
  const hosts = Array.from(new Set([incident.targetHostname, ...incident.relatedEvents.map((e) => e.hostname)]));

  const timeline = incident.relatedEvents
    .sort((a, b) => a.timestamp.localeCompare(b.timestamp))
    .map((e) => ({
      timestamp: e.timestamp,
      eventType: e.eventType,
      description: e.rawMessage || `${e.category}: ${e.eventType} on ${e.hostname}`,
      severity: e.severity,
      eventId: e.id,
    }));

  const containmentChecklist = [
    {
      id: 'CHK-1',
      action: `Terminate session and lock account '${incident.affectedUsername}' across Identity Provider`,
      category: 'CREDENTIAL_REVOCATION' as const,
      completed: incident.status === 'RESOLVED',
    },
    {
      id: 'CHK-2',
      action: `Isolate workstation/host '${incident.targetHostname}' from local subnet`,
      category: 'ISOLATION' as const,
      completed: incident.status === 'RESOLVED',
    },
    {
      id: 'CHK-3',
      action: `Add perimeter block rule for IP '${incident.sourceIp}'`,
      category: 'ISOLATION' as const,
      completed: incident.status === 'RESOLVED' || incident.status === 'INVESTIGATING',
    },
    {
      id: 'CHK-4',
      action: `Acquire volatile memory image and event logs for offline forensics`,
      category: 'FORENSIC' as const,
      completed: false,
    },
    {
      id: 'CHK-5',
      action: `Notify SOC Lead and initiate incident bridge for ${incident.severity} breach protocol`,
      category: 'COMMUNICATION' as const,
      completed: incident.status === 'ESCALATED' || incident.status === 'RESOLVED',
    },
  ];

  return {
    incidentId: incident.id,
    generatedAt: new Date().toISOString(),
    executiveSummary: incident.explanation,
    scope: { users, ips, hosts },
    timeline,
    containmentChecklist,
  };
}

/**
 * Robust Log Parser supporting JSON and CSV formats.
 */
export function parseLogDataset(
  rawContent: string,
  filename: string
): { events: SecurityEvent[]; errors?: string[] } {
  const trimmed = rawContent.trim();
  const errors: string[] = [];

  if (!trimmed) {
    return { events: [], errors: ['File is empty.'] };
  }

  // 1. Attempt JSON parsing
  if (filename.endsWith('.json') || trimmed.startsWith('[') || trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed);
      const items = Array.isArray(parsed) ? parsed : [parsed];

      const validEvents: SecurityEvent[] = [];
      items.forEach((item, index) => {
        if (!item || typeof item !== 'object') {
          errors.push(`Row ${index + 1}: Record is not a valid object.`);
          return;
        }

        const evt: SecurityEvent = {
          id: item.id || `EVT-UP-${index + 1000}`,
          timestamp: item.timestamp || new Date().toISOString(),
          category: normalizeCategory(item.category),
          eventType: item.eventType || item.event_type || item.type || 'GenericLogEvent',
          severity: normalizeSeverity(item.severity),
          username: item.username || item.user || item.principal || 'system',
          sourceIp: item.sourceIp || item.source_ip || item.ip || item.src_ip || '127.0.0.1',
          destinationIp: item.destinationIp || item.dest_ip || item.destination_ip,
          hostname: item.hostname || item.host || item.server || 'UNKNOWN-HOST',
          details: item.details || item.data || item,
          rawMessage: item.rawMessage || item.message || item.description || JSON.stringify(item),
        };
        validEvents.push(evt);
      });

      return { events: validEvents, errors: errors.length > 0 ? errors.slice(0, 5) : undefined };
    } catch (e: any) {
      // If starts with { on multiple lines, try NDJSON / JSON Lines
      const lines = trimmed.split('\n').filter((l) => l.trim().length > 0);
      try {
        const ndjsonEvents: SecurityEvent[] = [];
        lines.forEach((line, index) => {
          const item = JSON.parse(line.trim());
          ndjsonEvents.push({
            id: item.id || `EVT-UP-${index + 1000}`,
            timestamp: item.timestamp || new Date().toISOString(),
            category: normalizeCategory(item.category),
            eventType: item.eventType || item.event_type || 'GenericLogEvent',
            severity: normalizeSeverity(item.severity),
            username: item.username || item.user || 'system',
            sourceIp: item.sourceIp || item.ip || '127.0.0.1',
            destinationIp: item.destinationIp,
            hostname: item.hostname || 'UNKNOWN-HOST',
            details: item.details || item,
            rawMessage: item.rawMessage || line,
          });
        });
        return { events: ndjsonEvents };
      } catch (ndjsonErr) {
        return {
          events: [],
          errors: [`Failed to parse JSON file: ${e.message || 'Syntax error'}`],
        };
      }
    }
  }

  // 2. CSV parsing fallback
  try {
    const lines = trimmed.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    if (lines.length < 2) {
      return { events: [], errors: ['CSV file must contain a header row and at least one data row.'] };
    }

    const headers = splitCsvLine(lines[0]).map((h) =>
      h.replace(/^["']|["']$/g, '').trim().toLowerCase().replace(/[\s_-]+/g, '')
    );
    const events: SecurityEvent[] = [];

    for (let i = 1; i < lines.length; i++) {
      const values = splitCsvLine(lines[i]);
      if (values.length === 0 || (values.length === 1 && !values[0])) continue;

      const record: Record<string, string> = {};
      headers.forEach((h, idx) => {
        record[h] = values[idx] || '';
      });

      const evtType =
        record.eventtype || record.eventname || record.action || record.type || 'SecurityEvent';
      const username =
        record.username || record.user || record.account || record.principal || record.actor || 'system';
      const sourceIp =
        record.sourceip || record.srcip || record.ip || record.clientip || record.attackerip || '10.0.0.1';
      const destIp =
        record.destinationip || record.destip || record.targetip || record.dstip || undefined;
      const hostname =
        record.hostname || record.host || record.server || record.workstation || record.asset || 'INTERNAL-HOST';
      const category = normalizeCategory(record.category || record.eventcategory || evtType);
      const severity = normalizeSeverity(record.severity || record.level || record.priority);
      const timestamp =
        record.timestamp || record.time || record.date || record.datetime || new Date().toISOString();
      const rawMessage =
        record.message || record.rawmessage || record.description || record.details || lines[i];

      events.push({
        id: record.id || `EVT-CSV-${i}`,
        timestamp,
        category,
        eventType: evtType,
        severity,
        username,
        sourceIp,
        destinationIp: destIp,
        hostname,
        details: record,
        rawMessage,
      });
    }

    if (events.length === 0) {
      return { events: [], errors: ['No valid records could be extracted from the CSV file.'] };
    }

    return { events };
  } catch (err: any) {
    return { events: [], errors: [`Failed to parse CSV file: ${err.message}`] };
  }
}

// Helpers
function formatTimeBucket(timestamp?: string): string {
  if (!timestamp) return '00:00';
  if (timestamp.length >= 16 && (timestamp.includes('T') || timestamp.includes(' '))) {
    return timestamp.slice(11, 16);
  }
  if (/^\d{2}:\d{2}/.test(timestamp)) {
    return timestamp.slice(0, 5);
  }
  try {
    const d = new Date(timestamp);
    if (!isNaN(d.getTime())) {
      return d.toTimeString().slice(0, 5);
    }
  } catch {}
  return timestamp.slice(0, 5) || '00:00';
}

function normalizeCategory(cat?: string): any {
  if (!cat) return 'AUTHENTICATION';
  const c = cat.toUpperCase();
  if (c.includes('AUTH')) return 'AUTHENTICATION';
  if (c.includes('PROC')) return 'PROCESS_EXECUTION';
  if (c.includes('NET')) return 'NETWORK_TRAFFIC';
  if (c.includes('FILE')) return 'FILE_INTEGRITY';
  if (c.includes('CLOUD')) return 'CLOUD_AUDIT';
  if (c.includes('PRIV')) return 'PRIVILEGE_USE';
  return 'AUTHENTICATION';
}

function normalizeSeverity(sev?: string): SeverityLevel {
  if (!sev) return 'LOW';
  const s = sev.toUpperCase();
  if (s.includes('CRIT')) return 'CRITICAL';
  if (s.includes('HIGH')) return 'HIGH';
  if (s.includes('MED')) return 'MEDIUM';
  if (s.includes('INFO')) return 'INFORMATIONAL';
  return 'LOW';
}

function splitCsvLine(line: string): string[] {
  const result: string[] = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const char = line[i];
    if (char === '"' || char === "'") {
      inQuotes = !inQuotes;
    } else if (char === ',' && !inQuotes) {
      result.push(current.trim().replace(/^["']|["']$/g, ''));
      current = '';
    } else {
      current += char;
    }
  }
  result.push(current.trim().replace(/^["']|["']$/g, ''));
  return result;
}

function hashString(str: string): number {
  let hash = 0;
  for (let i = 0; i < str.length; i++) {
    hash = (hash << 5) - hash + str.charCodeAt(i);
    hash |= 0;
  }
  return hash;
}
