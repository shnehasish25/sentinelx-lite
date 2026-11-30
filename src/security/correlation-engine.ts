import {
  SecurityEvent,
  SecurityAlert,
  SecurityIncident,
  MitreTechnique,
} from './security-types';
import { calculateIncidentRiskScore } from './risk-scoring';
import { getEventEpoch } from './detection-rules';
import { generateEvidenceIntelligence } from './evidence-intelligence';

/**
 * Correlates alerts and raw events into cohesive SecurityIncidents
 * Strict entity boundaries: Do not combine unrelated users or source IPs.
 */
export function correlateSecurityEvents(
  alerts: SecurityAlert[],
  events: SecurityEvent[]
): SecurityIncident[] {
  if (!alerts || alerts.length === 0) {
    return [];
  }

  // Create lookup map of raw events by ID for validation and retrieval
  const eventMap = new Map<string, SecurityEvent>();
  for (const evt of events) {
    eventMap.set(evt.id, evt);
    if (evt.event_id) {
      eventMap.set(evt.event_id, evt);
    }
  }

  // Group alerts strictly by affected username and source IP
  const alertGroups: Record<string, SecurityAlert[]> = {};

  for (const alert of alerts) {
    const user = (alert.username || 'unknown').toLowerCase();
    const ip = alert.sourceIp || alert.source_ip || 'unknown';
    // Group key combines username and source IP context to avoid combining unrelated entities
    const groupKey = `${user}::${ip}`;

    if (!alertGroups[groupKey]) {
      alertGroups[groupKey] = [];
    }
    alertGroups[groupKey].push(alert);
  }

  const incidents: SecurityIncident[] = [];
  let counter = 1;

  for (const [groupKey, entityAlerts] of Object.entries(alertGroups)) {
    const [username, sourceIp] = groupKey.split('::');

    // Collect and validate all related event IDs (must exist in original dataset)
    const verifiedEventIds = new Set<string>();
    const verifiedEvents: SecurityEvent[] = [];

    for (const alert of entityAlerts) {
      const ids = alert.relatedEventIds || alert.evidence_event_ids || [];
      for (const id of ids) {
        if (eventMap.has(id) && !verifiedEventIds.has(id)) {
          verifiedEventIds.add(id);
          const evt = eventMap.get(id)!;
          verifiedEvents.push(evt);
        }
      }
    }

    // Sort verified events chronologically
    verifiedEvents.sort((a, b) => getEventEpoch(a.timestamp) - getEventEpoch(b.timestamp));

    // Calculate deterministic risk score & severity using standardized weights
    const risk = calculateIncidentRiskScore(entityAlerts);

    // Collect unique MITRE techniques
    const mitreMap = new Map<string, MitreTechnique>();
    entityAlerts.forEach((a) => {
      if (a.mitre) {
        mitreMap.set(a.mitre.techniqueId, a.mitre);
      }
    });

    const ruleIds = new Set(entityAlerts.map((a) => a.ruleId || a.rule_id));
    const targetHost =
      entityAlerts[0]?.hostname || verifiedEvents[0]?.hostname || 'INTERNAL-ASSET';

    // Formulate incident title according to Section 6 specifications
    let title = 'Possible Account Compromise';
    const hasAuthFailure = ruleIds.has('DET-001') || ruleIds.has('RULE-AUTH-001');
    const hasAuthSuccess = ruleIds.has('DET-002');
    const hasPrivEsc = ruleIds.has('DET-003') || ruleIds.has('RULE-PRIV-004');
    const hasSensitive = ruleIds.has('DET-004') || ruleIds.has('RULE-CRED-003') || ruleIds.has('RULE-RANSOM-006');

    if (hasAuthFailure && hasAuthSuccess && (hasPrivEsc || hasSensitive)) {
      title = 'Possible Account Compromise';
    } else if (hasPrivEsc && hasSensitive) {
      title = 'Privilege Escalation and Unauthorized Resource Access';
    } else if (hasPrivEsc) {
      title = 'Unauthorized Privileged Group Escalation';
    } else if (hasAuthSuccess) {
      title = 'Successful Authentication After Repeated Failures';
    } else if (hasAuthFailure) {
      title = 'Sustained Brute Force Authentication Attack';
    } else {
      title = `Security Anomaly Chain (${username})`;
    }

    const firstTime = verifiedEvents[0]?.timestamp || entityAlerts[0]?.timestamp || new Date().toISOString();
    const lastTime = verifiedEvents[verifiedEvents.length - 1]?.timestamp || entityAlerts[entityAlerts.length - 1]?.timestamp || firstTime;

    // Build attack sequence timeline
    const attackSequence = verifiedEvents.map((e) => ({
      timestamp: e.timestamp,
      step: `${e.eventType || e.category} - ${e.rawMessage || e.description || e.action || 'Activity'}`,
      event_id: e.id,
    }));

    const recommendedActions = [
      `Immediately revoke Kerberos tickets and terminate active sessions for '${username}'.`,
      `Enforce network isolation for target host '${targetHost}' pending forensic analysis.`,
      `Block source IP '${sourceIp}' at the perimeter firewall / egress gateway.`,
      `Audit group membership modifications and remove unauthorized accounts from high-privilege groups.`,
      `Review file and sensitive resource access logs from ${firstTime} to ${lastTime}.`,
    ];

    const incidentId = `INC-2026-${8800 + counter}`;

    const newIncident: SecurityIncident = {
      incident_id: incidentId,
      id: incidentId,
      title,
      risk_score: risk.score,
      riskScore: risk.score,
      severity: risk.severity,
      status: 'INVESTIGATING',
      createdAt: firstTime,
      updatedAt: lastTime,
      affectedUsername: username,
      username,
      source_ip: sourceIp,
      sourceIp,
      hostname: targetHost,
      targetHostname: targetHost,
      event_ids: Array.from(verifiedEventIds),
      alerts: entityAlerts,
      relatedEvents: verifiedEvents,
      mitre_techniques: Array.from(mitreMap.values()),
      mitreTactics: Array.from(mitreMap.values()),
      attack_sequence: attackSequence,
      explanation: `Correlated incident involving ${entityAlerts.length} detection alerts across ${verifiedEvents.length} validated events. Telemetry indicates a progressive attack sequence targeting account '${username}' originating from '${sourceIp}'. Contributing factors: ${risk.reasons.join(', ')}.`,
      recommended_actions: recommendedActions,
      recommendedSteps: recommendedActions,
      scoringReasons: risk.reasons,
    };

    // Generate explainable Evidence Intelligence layer
    newIncident.evidenceIntelligence = generateEvidenceIntelligence(newIncident);

    incidents.push(newIncident);

    counter++;
  }

  return incidents;
}
