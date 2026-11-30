export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';

export type EventCategory = 
  | 'AUTHENTICATION'
  | 'PROCESS_EXECUTION'
  | 'NETWORK_TRAFFIC'
  | 'FILE_INTEGRITY'
  | 'CLOUD_AUDIT'
  | 'PRIVILEGE_USE';

export type IncidentStatus = 
  | 'NEW'
  | 'INVESTIGATING'
  | 'ESCALATED'
  | 'RESOLVED'
  | 'FALSE_POSITIVE';

export type AnalystDecision = 
  | 'TRUE_POSITIVE'
  | 'FALSE_POSITIVE'
  | 'NEEDS_MORE_INVESTIGATION'
  | 'ESCALATE'
  | 'RESOLVE';

export type ConfidenceLevel = 'STRONG' | 'MODERATE' | 'LIMITED' | 'INSUFFICIENT';

export interface AnalystClassification {
  decision: AnalystDecision;
  reason?: string;
  decidedAt: string;
  analystId: string;
}

export interface MitreTechnique {
  techniqueId: string;
  techniqueName: string;
  tactic: string;
  description: string;
  supportingEventIds?: string[];
  confidenceStatus?: 'Suspected' | 'Confirmed';
}

/**
 * Standardized Security Event Interface
 * Supports both snake_case specification and camelCase frontend properties.
 */
export interface SecurityEvent {
  // Standardized engine properties
  event_id?: string;
  source?: string;
  event_code?: string | number;
  action?: string;
  status?: string;
  description?: string;
  source_ip?: string;

  // Frontend & Normalized properties
  id: string;
  timestamp: string;
  category: EventCategory;
  eventType: string;
  severity: SeverityLevel;
  username: string;
  sourceIp: string;
  destinationIp?: string;
  hostname: string;
  details: Record<string, any>;
  rawMessage?: string;
}

/**
 * Standardized Security Alert Interface
 */
export interface SecurityAlert {
  // Standardized engine properties
  alert_id?: string;
  rule_id?: string;
  title?: string;
  source_ip?: string;
  evidence_event_ids?: string[];

  // Frontend & Normalized properties
  id: string;
  ruleId: string;
  ruleName: string;
  severity: SeverityLevel;
  status: 'NEW' | 'INVESTIGATING' | 'RESOLVED' | 'FALSE_POSITIVE';
  username: string;
  sourceIp: string;
  hostname: string;
  timestamp: string;
  relatedEventIds: string[];
  explanation: string;
  mitre?: MitreTechnique;
}

/**
 * Evidence Intelligence Engine Data Types
 */
export interface AttackStoryStep {
  stepNumber: number;
  timestamp: string;
  eventId: string;
  eventType: string;
  ruleId?: string;
  ruleName?: string;
  phase: 'RECON_BRUTEFORCE' | 'INITIAL_ACCESS' | 'PRIVILEGE_ESCALATION' | 'RESOURCE_EXPLOIT' | 'ACTIVITY';
  phaseLabel: string;
  actor: string;
  target: string;
  description: string;
  whyItMatters: string;
  previousEventId?: string;
  nextEventId?: string;
  verifiedFact: string;
}

export interface SupportingEvidenceItem {
  id: string;
  title: string;
  category: string;
  finding: string;
  eventIds: string[];
  ruleId?: string;
  verifiableFact: string;
  severity: SeverityLevel;
}

export interface BenignHypothesis {
  id: string;
  hypothesis: string;
  basis: string;
  verificationQuestion: string;
  isHypothesis: true;
}

export interface MissingEvidenceItem {
  id: string;
  gapTitle: string;
  investigativeQuestion: string;
  whyItMatters: string;
  diagnosticCheck: string;
  priority: 'CRITICAL' | 'HIGH' | 'MEDIUM';
}

export interface ConfidenceAssessment {
  level: ConfidenceLevel;
  label: string;
  score: number; // 0 - 100
  badgeColor: string;
  headline: string;
  rationale: string;
  criteria: {
    distinctEvidenceCategories: number;
    chronologicalCoherence: boolean;
    identityContinuity: boolean;
    missingContextGapsCount: number;
    contradictoryEvidenceFound: boolean;
  };
}

export interface NextBestAction {
  rank: number;
  action: string;
  targetEntity: string;
  rationale: string;
  category: 'VERIFY_IDENTITY' | 'AUDIT_PRIVILEGE' | 'HOST_ISOLATION' | 'PRESERVE_LOGS' | 'ESCALATE';
  suggestedCommandOrQuery?: string;
}

export interface RelationshipNode {
  id: string;
  type: 'USER' | 'IP' | 'HOST' | 'ALERT' | 'EVENT' | 'RESOURCE' | 'INCIDENT';
  label: string;
  sublabel?: string;
  severity?: SeverityLevel;
  details?: Record<string, any>;
  x?: number;
  y?: number;
}

export interface RelationshipLink {
  source: string;
  target: string;
  label: string;
  type?: 'TRIGGERS' | 'TARGETS' | 'ORIGINATES_FROM' | 'ASSOCIATED_WITH' | 'ELEVATES_TO';
}

export interface RelationshipGraphData {
  nodes: RelationshipNode[];
  links: RelationshipLink[];
}

export interface EvidenceIntelligence {
  incidentId: string;
  attackStory: AttackStoryStep[];
  supportingEvidence: SupportingEvidenceItem[];
  potentialBenignExplanations: BenignHypothesis[];
  missingEvidence: MissingEvidenceItem[];
  confidenceAssessment: ConfidenceAssessment;
  nextBestActions: NextBestAction[];
  graphData: RelationshipGraphData;
}

/**
 * Standardized Security Incident Interface
 */
export interface SecurityIncident {
  // Standardized engine properties
  incident_id?: string;
  risk_score?: number;
  username?: string;
  source_ip?: string;
  hostname?: string;
  event_ids?: string[];
  attack_sequence?: Array<{ timestamp: string; step: string; event_id: string }>;
  mitre_techniques?: MitreTechnique[];
  recommended_actions?: string[];

  // Frontend & Normalized properties
  id: string;
  title: string;
  riskScore: number; // 0 - 100
  severity: SeverityLevel;
  status: IncidentStatus;
  createdAt: string;
  updatedAt: string;
  affectedUsername: string;
  sourceIp: string;
  targetHostname: string;
  alerts: SecurityAlert[];
  relatedEvents: SecurityEvent[];
  mitreTactics: MitreTechnique[];
  explanation: string;
  recommendedSteps: string[];
  analystNotes?: string;
  scoringReasons?: string[];

  // Evidence Intelligence & Analyst Decision extensions
  evidenceIntelligence?: EvidenceIntelligence;
  analystClassification?: AnalystClassification;
}

/**
 * Standardized Investigation Report Interface
 */
export interface InvestigationReport {
  // Core 10 Sections
  incident_overview: string;
  severity: SeverityLevel;
  risk_score: number;
  affected_identity: {
    username: string;
    source_ip: string;
    target_hostname: string;
  };
  timeline: Array<{
    timestamp: string;
    eventType: string;
    description: string;
    severity: SeverityLevel;
    eventId?: string;
  }>;
  triggered_detection_rules: Array<{
    rule_id: string;
    title: string;
    severity: SeverityLevel;
  }>;
  supporting_evidence_event_ids: string[];
  supporting_evidence_items?: SupportingEvidenceItem[];
  suspected_mitre_attack_techniques: MitreTechnique[];
  alternative_benign_explanations: string[];
  potential_benign_hypotheses?: BenignHypothesis[];
  missing_evidence_gaps?: MissingEvidenceItem[];
  investigation_confidence_assessment?: ConfidenceAssessment;
  recommended_investigation_steps: string[];
  next_best_investigation_actions?: NextBestAction[];
  recommended_containment_steps: string[];
  analyst_decision?: AnalystClassification;

  // Frontend compatibility properties
  incidentId: string;
  generatedAt: string;
  executiveSummary: string;
  scope: {
    users: string[];
    ips: string[];
    hosts: string[];
  };
  containmentChecklist: Array<{
    id: string;
    action: string;
    category: 'ISOLATION' | 'CREDENTIAL_REVOCATION' | 'FORENSIC' | 'COMMUNICATION';
    completed: boolean;
  }>;
  analystDecision?: AnalystDecision;
}

export interface EngineStatistics {
  totalEvents: number;
  suspiciousAlerts: number;
  criticalIncidents: number;
  resolvedIncidents: number;
  severityDistribution: Array<{ name: string; count: number; color: string }>;
  activityTimeline: Array<{ time: string; events: number; alerts: number }>;
}

export interface SecurityEngineResult {
  events: SecurityEvent[];
  alerts: SecurityAlert[];
  incidents: SecurityIncident[];
  statistics: EngineStatistics;
}
