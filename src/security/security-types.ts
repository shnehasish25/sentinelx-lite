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
  | 'ESCALATE'
  | 'RESOLVE';

export interface MitreTechnique {
  techniqueId: string;
  techniqueName: string;
  tactic: string;
  description: string;
}

export interface SecurityEvent {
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

export interface SecurityAlert {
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

export interface SecurityIncident {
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
}

export interface InvestigationReport {
  incidentId: string;
  generatedAt: string;
  executiveSummary: string;
  scope: {
    users: string[];
    ips: string[];
    hosts: string[];
  };
  timeline: Array<{
    timestamp: string;
    eventType: string;
    description: string;
    severity: SeverityLevel;
    eventId?: string;
  }>;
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
