import {
  SecurityIncident,
  SecurityEvent,
  InvestigationReport,
} from './security-types';
import { generateEvidenceIntelligence } from './evidence-intelligence';

/**
 * Generates an evidence-backed SOC Investigation Report with all 10 required sections
 */
export function buildInvestigationReport(
  incident: SecurityIncident,
  _allEvents: SecurityEvent[] = []
): InvestigationReport {
  // Ensure evidence intelligence is present
  const intel = incident.evidenceIntelligence || generateEvidenceIntelligence(incident);

  const users = Array.from(
    new Set([incident.affectedUsername, ...incident.relatedEvents.map((e) => e.username)].filter(Boolean))
  );
  const ips = Array.from(
    new Set(
      [
        incident.sourceIp,
        ...incident.relatedEvents.map((e) => e.sourceIp),
        ...incident.relatedEvents.map((e) => e.destinationIp).filter(Boolean) as string[],
      ].filter(Boolean)
    )
  );
  const hosts = Array.from(
    new Set([incident.targetHostname, ...incident.relatedEvents.map((e) => e.hostname)].filter(Boolean))
  );

  const timeline = incident.relatedEvents
    .sort((a, b) => a.timestamp.localeCompare(b.timestamp))
    .map((e) => ({
      timestamp: e.timestamp,
      eventType: e.eventType || e.category,
      description: e.rawMessage || e.description || `${e.category}: ${e.eventType} on ${e.hostname}`,
      severity: e.severity,
      eventId: e.id,
    }));

  const triggeredRules = incident.alerts.map((a) => ({
    rule_id: a.ruleId || a.rule_id || 'UNKNOWN',
    title: a.ruleName || a.title || 'Rule Trigger',
    severity: a.severity,
  }));

  const supportingEvidenceIds = Array.from(
    new Set([
      ...(incident.event_ids || []),
      ...incident.relatedEvents.map((e) => e.id),
      ...incident.alerts.flatMap((a) => a.relatedEventIds || a.evidence_event_ids || []),
    ])
  );

  const alternativeBenignExplanations = intel.potentialBenignExplanations.map(
    (h) => `${h.hypothesis}: ${h.basis} (Verification: ${h.verificationQuestion})`
  );

  const recommendedInvestigationSteps = intel.nextBestActions.map(
    (a) => `[Rank ${a.rank}] ${a.action} (Rationale: ${a.rationale})`
  );

  const recommendedContainmentSteps = [
    `Force session revocation and password reset for user '${incident.affectedUsername}'.`,
    `Enforce network isolation for target host '${incident.targetHostname}'.`,
    `Add perimeter firewall deny rule for source IP address '${incident.sourceIp}'.`,
    `Revert unauthorized group membership additions on Domain Controllers.`,
  ];

  const containmentChecklist = [
    {
      id: 'CHK-1',
      action: `Terminate session and lock account '${incident.affectedUsername}' across IdP`,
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
    // 1. Incident summary
    incident_overview: incident.explanation,
    // 2. Risk score and severity
    severity: incident.severity,
    risk_score: incident.riskScore,
    affected_identity: {
      username: incident.affectedUsername,
      source_ip: incident.sourceIp,
      target_hostname: incident.targetHostname,
    },
    // 3. Reconstructed attack timeline
    timeline,
    triggered_detection_rules: triggeredRules,
    // 4. Supporting evidence
    supporting_evidence_event_ids: supportingEvidenceIds,
    supporting_evidence_items: intel.supportingEvidence,
    // 8. Suspected MITRE ATT&CK techniques
    suspected_mitre_attack_techniques: incident.mitreTactics,
    // 5. Potential benign explanations
    alternative_benign_explanations: alternativeBenignExplanations,
    potential_benign_hypotheses: intel.potentialBenignExplanations,
    // 6. Missing evidence
    missing_evidence_gaps: intel.missingEvidence,
    // 7. Investigation confidence assessment
    investigation_confidence_assessment: intel.confidenceAssessment,
    // 9. Next best investigation steps
    recommended_investigation_steps: recommendedInvestigationSteps,
    next_best_investigation_actions: intel.nextBestActions,
    recommended_containment_steps: recommendedContainmentSteps,
    // 10. Analyst decision and notes
    analyst_decision: incident.analystClassification,

    // Frontend compatibility properties
    incidentId: incident.id,
    generatedAt: new Date().toISOString(),
    executiveSummary: incident.explanation,
    scope: { users, ips, hosts },
    containmentChecklist,
    analystDecision: incident.analystClassification?.decision,
  };
}

/**
 * Formats the comprehensive investigation report as GitHub-flavored Markdown
 */
export function formatInvestigationReportAsMarkdown(
  report: InvestigationReport,
  incident: SecurityIncident
): string {
  const intel = incident.evidenceIntelligence || generateEvidenceIntelligence(incident);
  const conf = intel.confidenceAssessment;

  const lines: string[] = [];

  lines.push(`# SENTINELX LITE — FORENSIC INCIDENT INVESTIGATION REPORT`);
  lines.push(`**Incident ID:** ${report.incidentId} | **Generated:** ${report.generatedAt}`);
  lines.push(`**Classification:** CONFIDENTIAL // SECURITY OPERATIONS CENTER`);
  lines.push(``);
  lines.push(`---`);
  lines.push(``);

  // Section 1: Incident Summary
  lines.push(`## 1. Incident Summary`);
  lines.push(`- **Incident Title:** ${incident.title}`);
  lines.push(`- **Target Identity:** \`${report.affected_identity.username}\``);
  lines.push(`- **Primary Ingress IP:** \`${report.affected_identity.source_ip}\``);
  lines.push(`- **Affected Asset:** \`${report.affected_identity.target_hostname}\``);
  lines.push(`- **Current Status:** \`${incident.status}\``);
  lines.push(`- **Executive Summary:** ${report.executiveSummary}`);
  lines.push(``);

  // Section 2: Risk Score & Severity
  lines.push(`## 2. Risk Score & Severity Assessment`);
  lines.push(`- **Calculated Risk Score:** ${report.risk_score} / 100`);
  lines.push(`- **Assigned Severity:** **${report.severity}**`);
  if (incident.scoringReasons && incident.scoringReasons.length > 0) {
    lines.push(`- **Contributing Deterministic Weights:**`);
    incident.scoringReasons.forEach((r) => lines.push(`  - ${r}`));
  }
  lines.push(``);

  // Section 3: Reconstructed Attack Timeline
  lines.push(`## 3. Reconstructed Attack Timeline`);
  lines.push(`| Step | Timestamp (UTC) | Event ID | Phase | Verified Activity |`);
  lines.push(`| :--- | :--- | :--- | :--- | :--- |`);
  intel.attackStory.forEach((s) => {
    lines.push(
      `| ${s.stepNumber} | ${s.timestamp} | \`${s.eventId}\` | ${s.phaseLabel} | ${s.verifiedFact.replace(/\|/g, '-')} |`
    );
  });
  lines.push(``);

  // Section 4: Supporting Evidence
  lines.push(`## 4. Supporting Evidence`);
  intel.supportingEvidence.forEach((item, idx) => {
    lines.push(`### 4.${idx + 1} ${item.title} (${item.category})`);
    lines.push(`- **Finding:** ${item.finding}`);
    lines.push(`- **Verifiable Fact:** ${item.verifiableFact}`);
    lines.push(`- **Corroborating Event IDs:** ${item.eventIds.map((id) => `\`${id}\``).join(', ')}`);
    if (item.ruleId) lines.push(`- **Detection Rule Triggered:** \`${item.ruleId}\``);
    lines.push(``);
  });

  // Section 5: Potential Benign Explanations (Hypotheses)
  lines.push(`## 5. Potential Benign Explanations (Hypotheses to Challenge)`);
  lines.push(`> *Important:* The following items are explicitly labeled as hypotheses to verify, not established evidence.`);
  lines.push(``);
  intel.potentialBenignExplanations.forEach((h, idx) => {
    lines.push(`${idx + 1}. **[HYPOTHESIS] ${h.hypothesis}**`);
    lines.push(`   - *Contextual Basis:* ${h.basis}`);
    lines.push(`   - *Verification Test:* ${h.verificationQuestion}`);
  });
  lines.push(``);

  // Section 6: Missing Evidence (Investigation Gaps)
  lines.push(`## 6. Missing Evidence & Investigation Gaps`);
  intel.missingEvidence.forEach((gap, idx) => {
    lines.push(`### 6.${idx + 1} [${gap.priority}] ${gap.gapTitle}`);
    lines.push(`- **Investigative Question:** ${gap.investigativeQuestion}`);
    lines.push(`- **Why It Matters:** ${gap.whyItMatters}`);
    lines.push(`- **Diagnostic Check:** \`${gap.diagnosticCheck}\``);
    lines.push(``);
  });

  // Section 7: Investigation Confidence Assessment
  lines.push(`## 7. Investigation Confidence Assessment`);
  lines.push(`- **Confidence Level:** **${conf.label}** (Score: ${conf.score}/100)`);
  lines.push(`- **Assessment Headline:** ${conf.headline}`);
  lines.push(`- **Explainable Rationale:** ${conf.rationale}`);
  lines.push(`- **Evaluation Criteria:**`);
  lines.push(`  - Distinct Evidence Categories: ${conf.criteria.distinctEvidenceCategories} / 4`);
  lines.push(`  - Chronological Coherence: ${conf.criteria.chronologicalCoherence ? 'VERIFIED' : 'PARTIAL'}`);
  lines.push(`  - Identity Continuity: ${conf.criteria.identityContinuity ? 'UNBROKEN' : 'MULTI_ENTITY'}`);
  lines.push(`  - Active Missing Context Gaps: ${conf.criteria.missingContextGapsCount}`);
  lines.push(``);

  // Section 8: Suspected MITRE ATT&CK Techniques
  lines.push(`## 8. Suspected MITRE ATT&CK Mapping`);
  lines.push(`| Technique ID | Tactic | Technique Name | Status |`);
  lines.push(`| :--- | :--- | :--- | :--- |`);
  report.suspected_mitre_attack_techniques.forEach((tech) => {
    lines.push(`| \`${tech.techniqueId}\` | ${tech.tactic} | ${tech.techniqueName} | Suspected |`);
  });
  lines.push(``);

  // Section 9: Next Best Investigation Steps
  lines.push(`## 9. Next Best Investigation Steps for SOC Analyst`);
  intel.nextBestActions.forEach((act) => {
    lines.push(`### Rank ${act.rank}: ${act.action}`);
    lines.push(`- **Target Entity:** \`${act.targetEntity}\``);
    lines.push(`- **Operational Rationale:** ${act.rationale}`);
    if (act.suggestedCommandOrQuery) {
      lines.push(`- **Recommended Forensic Query:** \`${act.suggestedCommandOrQuery}\``);
    }
    lines.push(``);
  });

  // Section 10: Analyst Decision & Feedback
  lines.push(`## 10. Analyst Determination & Containment Status`);
  if (incident.analystClassification) {
    lines.push(`- **Analyst Decision:** **${incident.analystClassification.decision.replace(/_/g, ' ')}**`);
    lines.push(`- **Investigator:** ${incident.analystClassification.analystId}`);
    lines.push(`- **Decided At:** ${incident.analystClassification.decidedAt}`);
    if (incident.analystClassification.reason) {
      lines.push(`- **Analyst Justification Notes:** ${incident.analystClassification.reason}`);
    }
  } else {
    lines.push(`- **Analyst Decision:** *Pending Review (Active Investigation)*`);
    lines.push(`- **Current Status:** \`${incident.status}\``);
  }
  lines.push(``);
  lines.push(`*Note: Analyst decisions are logged separately as administrative verdicts and do not mutate raw security logs.*`);

  return lines.join('\n');
}

/**
 * Downloads a string content as a client-side file
 */
export function downloadFile(filename: string, content: string, mimeType: string = 'text/plain'): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}
