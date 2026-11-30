import {
  SecurityIncident,
  SecurityAlert,
  EvidenceIntelligence,
  AttackStoryStep,
  SupportingEvidenceItem,
  BenignHypothesis,
  MissingEvidenceItem,
  ConfidenceAssessment,
  NextBestAction,
  RelationshipGraphData,
  RelationshipNode,
  RelationshipLink,
} from './security-types';
import { getEventEpoch } from './detection-rules';

/**
 * Builds the chronological Attack Story Reconstruction from verified telemetry
 */
function buildAttackStory(incident: SecurityIncident): AttackStoryStep[] {
  const events = [...(incident.relatedEvents || [])].sort(
    (a, b) => getEventEpoch(a.timestamp) - getEventEpoch(b.timestamp)
  );

  if (events.length === 0) {
    return [];
  }

  // Create alert lookup map for each event ID
  const eventAlertMap = new Map<string, SecurityAlert>();
  for (const alert of incident.alerts || []) {
    const ids = alert.relatedEventIds || alert.evidence_event_ids || [];
    for (const id of ids) {
      if (!eventAlertMap.has(id)) {
        eventAlertMap.set(id, alert);
      }
    }
  }

  const steps: AttackStoryStep[] = [];

  for (let i = 0; i < events.length; i++) {
    const evt = events[i];
    const alert = eventAlertMap.get(evt.id);
    const ruleId = alert?.ruleId || alert?.rule_id;
    const ruleName = alert?.ruleName || alert?.title;

    let phase: AttackStoryStep['phase'] = 'ACTIVITY';
    let phaseLabel = 'Contextual Telemetry';
    let whyItMatters = 'Baseline system activity establishing timeline context for the incident.';
    let verifiedFact = `Event ${evt.id}: ${evt.eventType || evt.category} recorded on host ${evt.hostname}.`;

    const lowerType = (evt.eventType || '').toLowerCase();
    const lowerRaw = (evt.rawMessage || evt.description || '').toLowerCase();
    const eventCode = String(evt.event_code || '');

    if (
      ruleId === 'DET-001' ||
      ruleId === 'RULE-AUTH-001' ||
      lowerType.includes('failed') ||
      lowerRaw.includes('failed') ||
      lowerRaw.includes('bad password')
    ) {
      phase = 'RECON_BRUTEFORCE';
      phaseLabel = 'Phase 1: Credential Brute-Force';
      whyItMatters =
        'Repeated failed login bursts from an external or anomalous IP indicate automated or dictionary-based password guessing targeting initial access.';
      verifiedFact = `Failed authentication attempt for '${evt.username}' originating from IP '${evt.sourceIp}'.`;
    } else if (
      ruleId === 'DET-002' ||
      ((lowerType.includes('success') || lowerRaw.includes('successful')) && i > 0)
    ) {
      phase = 'INITIAL_ACCESS';
      phaseLabel = 'Phase 2: Authentication Foothold';
      whyItMatters =
        'A valid session was authenticated immediately following repeated authentication failures, signifying potential password compromise and initial breach.';
      verifiedFact = `Successful logon established for user '${evt.username}' from previously failing source IP '${evt.sourceIp}'.`;
    } else if (
      ruleId === 'DET-003' ||
      ruleId === 'RULE-PRIV-004' ||
      eventCode === '4728' ||
      eventCode === '4732' ||
      lowerType.includes('privilege') ||
      lowerRaw.includes('member added') ||
      lowerRaw.includes('domain admins')
    ) {
      phase = 'PRIVILEGE_ESCALATION';
      phaseLabel = 'Phase 3: Privilege Boundary Escalation';
      whyItMatters =
        'The account was granted membership in a privileged administrative security group, elevating permissions across domain services.';
      const targetGroup = evt.details?.targetGroup || 'Privileged Security Group';
      const actor = evt.details?.actorAccount || evt.username;
      verifiedFact = `Windows Security Event ${eventCode || '4728'}: Account added to high-privilege group '${targetGroup}' by actor '${actor}'.`;
    } else if (
      ruleId === 'DET-004' ||
      ruleId === 'RULE-CRED-003' ||
      ruleId === 'RULE-RANSOM-006' ||
      lowerRaw.includes('lsass') ||
      lowerRaw.includes('shadow') ||
      lowerRaw.includes('vssadmin') ||
      lowerRaw.includes('secrets') ||
      evt.details?.authorized === false ||
      evt.details?.unusual === true
    ) {
      phase = 'RESOURCE_EXPLOIT';
      phaseLabel = 'Phase 4: Sensitive Asset Exploitation';
      whyItMatters =
        'Targeted access to critical operating system memory (LSASS), backup snapshots, or unauthorized storage shares indicates credential harvesting or data staging.';
      const targetRes =
        evt.details?.targetProcess ||
        evt.details?.resource ||
        evt.details?.path ||
        'Sensitive OS Resource';
      verifiedFact = `Unauthorized access attempt directed against sensitive target '${targetRes}' on ${evt.hostname}.`;
    }

    steps.push({
      stepNumber: i + 1,
      timestamp: evt.timestamp,
      eventId: evt.id,
      eventType: evt.eventType || evt.category,
      ruleId,
      ruleName,
      phase,
      phaseLabel,
      actor: evt.username || incident.affectedUsername,
      target: evt.hostname || incident.targetHostname,
      description: evt.rawMessage || evt.description || `${evt.category}: ${evt.eventType}`,
      whyItMatters,
      previousEventId: i > 0 ? events[i - 1].id : undefined,
      nextEventId: i < events.length - 1 ? events[i + 1].id : undefined,
      verifiedFact,
    });
  }

  return steps;
}

/**
 * Builds the Supporting Evidence items from verified alerts and logs
 */
function buildSupportingEvidence(
  incident: SecurityIncident,
  attackStory: AttackStoryStep[]
): SupportingEvidenceItem[] {
  const items: SupportingEvidenceItem[] = [];

  // 1. Group alerts by triggered rule
  const alertRules = new Map<string, SecurityAlert>();
  for (const alert of incident.alerts || []) {
    const key = alert.ruleId || alert.rule_id || 'UNKNOWN';
    if (!alertRules.has(key)) {
      alertRules.set(key, alert);
    }
  }

  // Auth failure evidence
  const authFailSteps = attackStory.filter((s) => s.phase === 'RECON_BRUTEFORCE');
  if (authFailSteps.length > 0) {
    items.push({
      id: 'EV-SUP-01',
      title: 'Repeated Authentication Failures',
      category: 'Credential Access / Brute Force',
      finding: `${authFailSteps.length} rapid failed logon attempts recorded targeting '${incident.affectedUsername}' from source IP '${incident.sourceIp}'.`,
      eventIds: authFailSteps.map((s) => s.eventId),
      ruleId: 'DET-001',
      verifiableFact: `Log timestamps span ${authFailSteps[0].timestamp.slice(11, 19)} to ${authFailSteps[authFailSteps.length - 1].timestamp.slice(11, 19)} UTC from single ingress IP ${incident.sourceIp}.`,
      severity: 'MEDIUM',
    });
  }

  // Auth success evidence
  const authSuccessSteps = attackStory.filter((s) => s.phase === 'INITIAL_ACCESS');
  if (authSuccessSteps.length > 0) {
    items.push({
      id: 'EV-SUP-02',
      title: 'Successful Authentication Following Multiple Failures',
      category: 'Initial Foothold',
      finding: `Account '${incident.affectedUsername}' successfully logged on from '${incident.sourceIp}' directly after repeated logon failures.`,
      eventIds: authSuccessSteps.map((s) => s.eventId),
      ruleId: 'DET-002',
      verifiableFact: `Logon type valid session generated at ${authSuccessSteps[0].timestamp.slice(11, 19)} UTC matching identical source IP ${incident.sourceIp}.`,
      severity: 'HIGH',
    });
  }

  // Privilege escalation evidence
  const privSteps = attackStory.filter((s) => s.phase === 'PRIVILEGE_ESCALATION');
  if (privSteps.length > 0) {
    items.push({
      id: 'EV-SUP-03',
      title: 'Privileged Security Group Modification',
      category: 'Privilege Escalation',
      finding: `Account modification event detected adding user to privileged administrative security group.`,
      eventIds: privSteps.map((s) => s.eventId),
      ruleId: 'DET-003',
      verifiableFact: privSteps[0].verifiedFact,
      severity: 'CRITICAL',
    });
  }

  // Sensitive resource access evidence
  const resourceSteps = attackStory.filter((s) => s.phase === 'RESOURCE_EXPLOIT');
  if (resourceSteps.length > 0) {
    items.push({
      id: 'EV-SUP-04',
      title: 'Unauthorized Sensitive Resource Access',
      category: 'Credential Harvesting / Execution',
      finding: `Critical system resource or memory process accessed with unauthorized or unusual flags.`,
      eventIds: resourceSteps.map((s) => s.eventId),
      ruleId: 'DET-004',
      verifiableFact: resourceSteps[0].verifiedFact,
      severity: 'HIGH',
    });
  }

  // Fallback if no specific phase steps
  if (items.length === 0) {
    items.push({
      id: 'EV-SUP-GEN',
      title: 'Corroborating Telemetry Records',
      category: 'System Activity',
      finding: `${incident.relatedEvents.length} security events correlated for identity '${incident.affectedUsername}'.`,
      eventIds: incident.relatedEvents.map((e) => e.id),
      verifiableFact: `Activity observed on host '${incident.targetHostname}' associated with IP '${incident.sourceIp}'.`,
      severity: incident.severity,
    });
  }

  return items;
}

/**
 * Builds explicit Potential Benign Hypotheses (labeled as hypotheses, not facts)
 */
function buildBenignHypotheses(
  incident: SecurityIncident,
  attackStory: AttackStoryStep[]
): BenignHypothesis[] {
  const hypotheses: BenignHypothesis[] = [];
  const phases = new Set(attackStory.map((s) => s.phase));

  if (phases.has('RECON_BRUTEFORCE')) {
    hypotheses.push({
      id: 'HYP-01',
      hypothesis: 'User Mistyped Password / Stale Cached Credentials',
      basis: `The user '${incident.affectedUsername}' may have entered an expired or mistyped password multiple times before entering the correct credential.`,
      verificationQuestion: `Has user '${incident.affectedUsername}' reported a forgotten password or recent credential rotation on their mobile/workstation?`,
      isHypothesis: true,
    });

    hypotheses.push({
      id: 'HYP-02',
      hypothesis: 'Authorized Corporate VPN / Dynamic Egress Gateway',
      basis: `Source IP '${incident.sourceIp}' may belong to an approved corporate VPN pool, partner gateway, or employee home ISP.`,
      verificationQuestion: `Does source IP '${incident.sourceIp}' resolve to an enterprise VPN gateway or registered corporate CIDR range?`,
      isHypothesis: true,
    });
  }

  if (phases.has('PRIVILEGE_ESCALATION')) {
    hypotheses.push({
      id: 'HYP-03',
      hypothesis: 'Scheduled IT Maintenance / Pre-Approved Change Ticket',
      basis: `The group membership update (Windows Event 4728/4732) may correspond to an authorized IT helpdesk request, role transition, or on-call elevation.`,
      verificationQuestion: `Is there an active ITSM/Jira change ticket or emergency maintenance authorization for elevating '${incident.affectedUsername}'?`,
      isHypothesis: true,
    });
  }

  if (phases.has('RESOURCE_EXPLOIT')) {
    hypotheses.push({
      id: 'HYP-04',
      hypothesis: 'Authorized Diagnostic Tool or Endpoint Management Scan',
      basis: `Sensitive process access (e.g. LSASS or system shadow copies) might originate from an authorized security agent, backup job, or troubleshooting utility.`,
      verificationQuestion: `Was a scheduled backup routine or vulnerability management scan running on '${incident.targetHostname}' during this window?`,
      isHypothesis: true,
    });
  }

  if (hypotheses.length === 0) {
    hypotheses.push({
      id: 'HYP-DEF',
      hypothesis: 'Routine System Interaction',
      basis: `Events may represent unannounced normal operational tasks executed by administrative staff.`,
      verificationQuestion: `Has the system owner confirmed operational intent for this timeframe?`,
      isHypothesis: true,
    });
  }

  return hypotheses;
}

/**
 * Builds Missing Evidence Items (Investigation Gaps)
 */
function buildMissingEvidence(
  incident: SecurityIncident,
  attackStory: AttackStoryStep[]
): MissingEvidenceItem[] {
  const gaps: MissingEvidenceItem[] = [];
  const phases = new Set(attackStory.map((s) => s.phase));

  // Gap 1: Ingress & Network Context
  gaps.push({
    id: 'GAP-01',
    gapTitle: 'Ingress Network Ownership & VPN Context',
    investigativeQuestion: `Is source IP '${incident.sourceIp}' an approved corporate VPN endpoint, ZTNA connector, or an unauthorized external IP?`,
    whyItMatters:
      'Without network egress ownership logs, it is impossible to conclusively determine if authentication originated from an adversary or legitimate employee telework.',
    diagnosticCheck: `Cross-reference IP '${incident.sourceIp}' with enterprise VPN connection logs and MaxMind/ASN registry.`,
    priority: 'CRITICAL',
  });

  // Gap 2: Change Management Ticket
  if (phases.has('PRIVILEGE_ESCALATION')) {
    gaps.push({
      id: 'GAP-02',
      gapTitle: 'IT Change Management Authorization Record',
      investigativeQuestion: `Was a formal change request approved to elevate account '${incident.affectedUsername}' to administrative groups?`,
      whyItMatters:
        'Privilege modifications without corresponding change records represent potential unauthorized persistence or insider threat activity.',
      diagnosticCheck: `Search ServiceNow / Jira for approved tickets matching group modification on '${incident.targetHostname}'.`,
      priority: 'CRITICAL',
    });
  }

  // Gap 3: Endpoint Process Lineage
  if (phases.has('RESOURCE_EXPLOIT')) {
    gaps.push({
      id: 'GAP-03',
      gapTitle: 'Endpoint Process Lineage & Hash Verification',
      investigativeQuestion: `What parent process executed the sensitive resource access, and was the binary cryptographically signed?`,
      whyItMatters:
        'Distinguishes legitimate administrative tool executions from injected credential dumpers (e.g., Mimikatz, Procdump).',
      diagnosticCheck: `Examine Sysmon Event ID 1 (Process Create) or EDR execution tree for parent PID and binary SHA256 hash.`,
      priority: 'HIGH',
    });
  }

  // Gap 4: Out-of-Band User Confirmation
  gaps.push({
    id: 'GAP-04',
    gapTitle: 'Out-of-Band User Verification',
    investigativeQuestion: `Has the user '${incident.affectedUsername}' confirmed via phone or manager that they performed these actions at this timestamp?`,
    whyItMatters:
      'Direct human confirmation immediately validates whether valid credentials were used by the rightful owner or hijacked by an adversary.',
    diagnosticCheck: `Initiate out-of-band verification via corporate Slack/Teams or phone call to verify physical presence.`,
    priority: 'HIGH',
  });

  // Gap 5: Multi-Factor Authentication Telemetry
  gaps.push({
    id: 'GAP-05',
    gapTitle: 'MFA Challenge & Prompt Response Telemetry',
    investigativeQuestion: `Was MFA prompt challenged, approved, or bypassed during the authentication at ${incident.createdAt.slice(11, 19)} UTC?`,
    whyItMatters:
      'Identifies potential MFA fatigue, session hijacking, or legacy protocol bypass.',
    diagnosticCheck: `Query Okta / Azure AD / Duo sign-in logs for MFA challenge status and push notification response details.`,
    priority: 'MEDIUM',
  });

  return gaps;
}

/**
 * Calculates deterministic Investigation Confidence Assessment
 */
function calculateConfidenceAssessment(
  incident: SecurityIncident,
  attackStory: AttackStoryStep[],
  missingEvidence: MissingEvidenceItem[]
): ConfidenceAssessment {
  const phases = new Set(attackStory.map((s) => s.phase));

  // Count distinct categories
  const hasBruteForce = phases.has('RECON_BRUTEFORCE');
  const hasAuthSuccess = phases.has('INITIAL_ACCESS');
  const hasPrivEsc = phases.has('PRIVILEGE_ESCALATION');
  const hasResource = phases.has('RESOURCE_EXPLOIT');

  const categories = [hasBruteForce, hasAuthSuccess, hasPrivEsc, hasResource].filter(Boolean);
  const distinctCount = categories.length;

  // Chronological coherence: events follow logical progression
  let chronologicalCoherence = false;
  if (distinctCount >= 3) {
    const firstBrute = attackStory.findIndex((s) => s.phase === 'RECON_BRUTEFORCE');
    const firstSuccess = attackStory.findIndex((s) => s.phase === 'INITIAL_ACCESS');
    const firstPriv = attackStory.findIndex((s) => s.phase === 'PRIVILEGE_ESCALATION');

    if (
      (firstBrute === -1 || firstSuccess === -1 || firstBrute < firstSuccess) &&
      (firstSuccess === -1 || firstPriv === -1 || firstSuccess < firstPriv)
    ) {
      chronologicalCoherence = true;
    }
  }

  // Identity continuity: all events share the same username and source IP
  const distinctUsers = new Set(incident.relatedEvents.map((e) => (e.username || '').toLowerCase()));
  const distinctIps = new Set(incident.relatedEvents.map((e) => e.sourceIp || e.source_ip));
  const identityContinuity = distinctUsers.size <= 1 && distinctIps.size <= 2;

  let level: ConfidenceAssessment['level'] = 'LIMITED';
  let label = 'Limited Evidence';
  let score = 35;
  let badgeColor = 'text-amber-400 border-amber-800/60 bg-amber-950/20';
  let headline = 'Single-Phase Security Anomaly';
  let rationale =
    'An isolated detection rule was triggered without sufficient evidence of subsequent lateral movement or exploitation in the provided log timeframe.';

  if (distinctCount >= 3 && chronologicalCoherence && identityContinuity) {
    level = 'STRONG';
    label = 'Strong Evidence';
    score = 92;
    badgeColor = 'text-red-400 border-red-800/60 bg-red-950/20';
    headline = 'Coherent Multi-Stage Attack Chain';
    rationale =
      'The incident exhibits a complete, coherent multi-stage attack lifecycle spanning failed logins, successful initial access, privilege modification, and unauthorized sensitive resource access with unbroken entity continuity (user and source IP).';
  } else if (distinctCount >= 2 && identityContinuity) {
    level = 'MODERATE';
    label = 'Moderate Evidence';
    score = 65;
    badgeColor = 'text-orange-400 border-orange-800/60 bg-orange-950/20';
    headline = 'Correlated Multi-Alert Anomaly';
    rationale =
      'Multiple corroborating security indicators detected for the same identity, but one or more killchain phases are absent from current telemetry.';
  } else if (incident.alerts.length === 0 || incident.relatedEvents.length === 0) {
    level = 'INSUFFICIENT';
    label = 'Insufficient Evidence';
    score = 15;
    badgeColor = 'text-zinc-400 border-zinc-800 bg-zinc-950';
    headline = 'Unverified Telemetry Baseline';
    rationale =
      'Insufficient telemetry to establish adversary intent or unauthorized compromise. Additional log sources are required.';
  }

  return {
    level,
    label,
    score,
    badgeColor,
    headline,
    rationale,
    criteria: {
      distinctEvidenceCategories: distinctCount,
      chronologicalCoherence,
      identityContinuity,
      missingContextGapsCount: missingEvidence.length,
      contradictoryEvidenceFound: false,
    },
  };
}

/**
 * Builds prioritized Next Best Actions for the SOC analyst
 */
function buildNextBestActions(
  incident: SecurityIncident,
  attackStory: AttackStoryStep[]
): NextBestAction[] {
  const actions: NextBestAction[] = [];
  const phases = new Set(attackStory.map((s) => s.phase));

  // Action 1: Network Ingress verification
  actions.push({
    rank: 1,
    action: `Verify whether source IP '${incident.sourceIp}' belongs to an authorized corporate VPN or employee remote network.`,
    targetEntity: incident.sourceIp,
    rationale:
      'Validates whether the connection originated from an approved employee endpoint or an adversarial IP before taking intrusive containment actions.',
    category: 'VERIFY_IDENTITY',
    suggestedCommandOrQuery: `Get-NetIPAddress -IPAddress "${incident.sourceIp}" | Select-Object InterfaceAlias, IPAddress`,
  });

  // Action 2: Change Management Audit for privilege escalation
  if (phases.has('PRIVILEGE_ESCALATION')) {
    actions.push({
      rank: 2,
      action: `Cross-reference privilege change event on host '${incident.targetHostname}' with IT change management tickets.`,
      targetEntity: incident.targetHostname,
      rationale:
        'Determines if account elevation was pre-approved through standard change control or initiated without organizational authorization.',
      category: 'AUDIT_PRIVILEGE',
      suggestedCommandOrQuery: `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4728;StartTime=(Get-Date).AddHours(-4)} | Select-Object TimeCreated, Message`,
    });
  }

  // Action 3: Inspect memory and resource access
  if (phases.has('RESOURCE_EXPLOIT')) {
    actions.push({
      rank: 3,
      action: `Inspect process execution tree and network connections on host '${incident.targetHostname}' for credential dumping tools.`,
      targetEntity: incident.targetHostname,
      rationale:
        'Investigates whether LSASS memory access or volume shadow copy queries resulted in credential extraction or file tampering.',
      category: 'HOST_ISOLATION',
      suggestedCommandOrQuery: `Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "*lsass*" -or $_.CommandLine -like "*vssadmin*" }`,
    });
  }

  // Action 4: Out-of-band user confirmation
  actions.push({
    rank: 4,
    action: `Contact user '${incident.affectedUsername}' out-of-band to verify active presence and login legitimacy.`,
    targetEntity: incident.affectedUsername,
    rationale:
      'Direct human confirmation immediately confirms or rules out account compromise without relying on potentially compromised channels.',
    category: 'VERIFY_IDENTITY',
  });

  // Action 5: Evidence preservation
  actions.push({
    rank: 5,
    action: `Preserve relevant Windows Security Event logs (Event IDs 4624, 4625, 4728, 4688) from '${incident.targetHostname}'.`,
    targetEntity: incident.targetHostname,
    rationale:
      'Ensures forensic chain of custody is maintained for incident response post-mortem and threat actor profiling.',
    category: 'PRESERVE_LOGS',
    suggestedCommandOrQuery: `wevtutil epl Security C:\\Forensics\\${incident.id}_Security.evtx`,
  });

  // Action 6: Escalation / Containment
  if (incident.severity === 'CRITICAL' || incident.riskScore >= 75) {
    actions.push({
      rank: 6,
      action: `If out-of-band contact or ticket review fails, proceed to Response Center to isolate host and revoke sessions.`,
      targetEntity: incident.id,
      rationale:
        'Prevents lateral movement across domain boundaries once unauthorized compromise is substantiated.',
      category: 'ESCALATE',
    });
  }

  return actions;
}

/**
 * Builds the interactive Evidence Relationship Graph data structure
 */
function buildRelationshipGraph(
  incident: SecurityIncident,
  attackStory: AttackStoryStep[]
): RelationshipGraphData {
  const nodes: RelationshipNode[] = [];
  const links: RelationshipLink[] = [];
  const nodeSet = new Set<string>();

  const addNode = (node: RelationshipNode) => {
    if (!nodeSet.has(node.id)) {
      nodeSet.add(node.id);
      nodes.push(node);
    }
  };

  const addLink = (link: RelationshipLink) => {
    links.push(link);
  };

  // 1. Source IP Node
  const ipId = `node-ip-${incident.sourceIp}`;
  addNode({
    id: ipId,
    type: 'IP',
    label: incident.sourceIp,
    sublabel: 'Primary Ingress IP',
    severity: 'MEDIUM',
    details: {
      type: 'Source IP Address',
      ip: incident.sourceIp,
      connectedEvents: incident.relatedEvents.filter((e) => e.sourceIp === incident.sourceIp).length,
    },
  });

  // 2. User Account Node
  const userId = `node-user-${incident.affectedUsername}`;
  addNode({
    id: userId,
    type: 'USER',
    label: incident.affectedUsername,
    sublabel: 'Target Identity',
    severity: incident.severity,
    details: {
      type: 'User Account Identity',
      username: incident.affectedUsername,
      primaryHost: incident.targetHostname,
      riskScore: incident.riskScore,
    },
  });

  addLink({
    source: ipId,
    target: userId,
    label: 'AUTHENTICATES_AS',
    type: 'ORIGINATES_FROM',
  });

  // 3. Target Host Node
  const hostId = `node-host-${incident.targetHostname}`;
  addNode({
    id: hostId,
    type: 'HOST',
    label: incident.targetHostname,
    sublabel: 'Target Asset',
    severity: 'HIGH',
    details: {
      type: 'Internal Host / Server',
      hostname: incident.targetHostname,
      domainRole: 'Domain Member / Controller',
    },
  });

  addLink({
    source: userId,
    target: hostId,
    label: 'TARGETS_ASSET',
    type: 'TARGETS',
  });

  // 4. Incident Central Node
  const incidentNodeId = `node-incident-${incident.id}`;
  addNode({
    id: incidentNodeId,
    type: 'INCIDENT',
    label: incident.id,
    sublabel: `${incident.severity} (${incident.riskScore}/100)`,
    severity: incident.severity,
    details: {
      type: 'Correlated Security Incident',
      id: incident.id,
      title: incident.title,
      riskScore: incident.riskScore,
      status: incident.status,
    },
  });

  // 5. Detection Alerts Nodes
  const alertMap = new Map<string, string>();
  for (const alert of incident.alerts || []) {
    const alertId = `node-alert-${alert.id}`;
    if (!alertMap.has(alert.id)) {
      alertMap.set(alert.id, alertId);
      addNode({
        id: alertId,
        type: 'ALERT',
        label: alert.ruleId || alert.rule_id || 'ALERT',
        sublabel: alert.ruleName || alert.title,
        severity: alert.severity,
        details: {
          type: 'Detection Rule Trigger',
          id: alert.id,
          rule: alert.ruleName || alert.title,
          severity: alert.severity,
          explanation: alert.explanation,
        },
      });

      addLink({
        source: alertId,
        target: incidentNodeId,
        label: 'CORRELATED_INTO',
        type: 'ASSOCIATED_WITH',
      });
    }
  }

  // 6. Key Attack Story Steps (Events)
  const keySteps = attackStory.filter(
    (s) => s.phase !== 'ACTIVITY' || attackStory.length <= 4
  );

  for (const step of keySteps) {
    const eventNodeId = `node-event-${step.eventId}`;
    addNode({
      id: eventNodeId,
      type: 'EVENT',
      label: step.eventId,
      sublabel: step.phaseLabel,
      severity: step.phase === 'PRIVILEGE_ESCALATION' ? 'CRITICAL' : step.phase === 'RESOURCE_EXPLOIT' ? 'HIGH' : 'MEDIUM',
      details: {
        type: 'Security Event Record',
        eventId: step.eventId,
        phase: step.phaseLabel,
        timestamp: step.timestamp,
        description: step.description,
        verifiedFact: step.verifiedFact,
      },
    });

    addLink({
      source: userId,
      target: eventNodeId,
      label: 'EXECUTES',
      type: 'ASSOCIATED_WITH',
    });

    if (step.ruleId) {
      const matchingAlert = incident.alerts.find(
        (a) => (a.ruleId || a.rule_id) === step.ruleId
      );
      if (matchingAlert) {
        const matchingAlertId = alertMap.get(matchingAlert.id);
        if (matchingAlertId) {
          addLink({
            source: eventNodeId,
            target: matchingAlertId,
            label: 'TRIGGERS_RULE',
            type: 'TRIGGERS',
          });
        }
      }
    }
  }

  // 7. Sensitive Resources Nodes (e.g. Domain Admins, LSASS)
  const hasPriv = attackStory.some((s) => s.phase === 'PRIVILEGE_ESCALATION');
  if (hasPriv) {
    const privResId = 'node-res-domain-admins';
    addNode({
      id: privResId,
      type: 'RESOURCE',
      label: 'Domain Admins',
      sublabel: 'Privileged AD Group',
      severity: 'CRITICAL',
      details: {
        type: 'Active Directory Security Group',
        name: 'Domain Admins',
        classification: 'Tier-0 Privileged Identity',
      },
    });

    addLink({
      source: hostId,
      target: privResId,
      label: 'CONTAINED_ON',
      type: 'ASSOCIATED_WITH',
    });

    addLink({
      source: userId,
      target: privResId,
      label: 'ELEVATED_TO',
      type: 'ELEVATES_TO',
    });
  }

  const hasLsass = attackStory.some((s) => s.phase === 'RESOURCE_EXPLOIT');
  if (hasLsass) {
    const lsassResId = 'node-res-lsass';
    addNode({
      id: lsassResId,
      type: 'RESOURCE',
      label: 'lsass.exe',
      sublabel: 'OS Credential Memory',
      severity: 'HIGH',
      details: {
        type: 'Protected Subsystem Process',
        target: 'Local Security Authority Subsystem Service (LSASS)',
        risk: 'Credential Dumping Risk',
      },
    });

    addLink({
      source: hostId,
      target: lsassResId,
      label: 'HOSTS_PROCESS',
      type: 'ASSOCIATED_WITH',
    });
  }

  return { nodes, links };
}

/**
 * Main Evidence Intelligence Engine Facade
 */
export function generateEvidenceIntelligence(
  incident: SecurityIncident
): EvidenceIntelligence {
  const attackStory = buildAttackStory(incident);
  const supportingEvidence = buildSupportingEvidence(incident, attackStory);
  const potentialBenignExplanations = buildBenignHypotheses(incident, attackStory);
  const missingEvidence = buildMissingEvidence(incident, attackStory);
  const confidenceAssessment = calculateConfidenceAssessment(
    incident,
    attackStory,
    missingEvidence
  );
  const nextBestActions = buildNextBestActions(incident, attackStory);
  const graphData = buildRelationshipGraph(incident, attackStory);

  return {
    incidentId: incident.id,
    attackStory,
    supportingEvidence,
    potentialBenignExplanations,
    missingEvidence,
    confidenceAssessment,
    nextBestActions,
    graphData,
  };
}
