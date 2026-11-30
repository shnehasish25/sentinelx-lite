import {
  SecurityEvent,
  SecurityAlert,
  SecurityIncident,
  InvestigationReport,
  SecurityEngineResult,
  SeverityLevel,
} from './security-types';
import { runAllDetectionRules } from './detection-rules';
import { correlateSecurityEvents } from './correlation-engine';
import {
  calculateIncidentRiskScore,
  RiskScoreResult,
} from './risk-scoring';
import {
  buildInvestigationReport,
  formatInvestigationReportAsMarkdown,
  downloadFile,
} from './investigation-report';
import { generateEvidenceIntelligence } from './evidence-intelligence';
import demoEventsData from './demo-events.json';

export {
  generateEvidenceIntelligence,
  buildInvestigationReport,
  formatInvestigationReportAsMarkdown,
  downloadFile,
};

/**
 * 1. detectThreats(events)
 * Evaluates the deterministic detection rules against validated security events.
 */
export function detectThreats(events: SecurityEvent[]): SecurityAlert[] {
  if (!events || events.length === 0) return [];
  const validated = validateAndNormalizeEvents(events);
  return runAllDetectionRules(validated);
}

/**
 * 2. correlateAlerts(alerts, events)
 * Correlates triggered alerts with raw event telemetry into multi-stage incidents.
 */
export function correlateAlerts(alerts: SecurityAlert[], events: SecurityEvent[]): SecurityIncident[] {
  if (!alerts || alerts.length === 0) return [];
  const validated = validateAndNormalizeEvents(events);
  return correlateSecurityEvents(alerts, validated);
}

/**
 * 3. calculateRiskScore(incident)
 * Computes deterministic risk score and severity for an incident.
 */
export function calculateRiskScore(incident: SecurityIncident): RiskScoreResult {
  return calculateIncidentRiskScore(incident.alerts || []);
}

/**
 * 4. generateInvestigationReport(incident, events)
 * Creates a comprehensive forensic investigation report for an incident.
 */
export function generateInvestigationReport(
  incident: SecurityIncident,
  events: SecurityEvent[] = []
): InvestigationReport {
  return buildInvestigationReport(incident, events);
}

/**
 * 5. getDemoDataset()
 * Returns the standardized demonstration dataset clearly marked as synthetic demo telemetry.
 */
export function getDemoDataset(): SecurityEvent[] {
  return (demoEventsData as any[]).map((e) => ({
    ...e,
    id: e.id || e.event_id,
    event_id: e.event_id || e.id,
    sourceIp: e.sourceIp || e.source_ip || '127.0.0.1',
    source_ip: e.source_ip || e.sourceIp || '127.0.0.1',
    eventType: e.eventType || e.action || e.type || 'DemoEvent',
    details: {
      ...e.details,
      isSyntheticDemo: true,
    },
  }));
}

/**
 * 6. analyzeLogs(events)
 * Primary pipeline: validates raw events, executes detection rules, correlates alerts into incidents,
 * and calculates aggregate SOC dashboard statistics.
 */
export function analyzeLogs(events: SecurityEvent[]): SecurityEngineResult {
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
        severityDistribution: [
          { name: 'Critical', count: 0, color: '#ef4444' },
          { name: 'High', count: 0, color: '#f97316' },
          { name: 'Medium', count: 0, color: '#f59e0b' },
          { name: 'Low', count: 0, color: '#a1a1aa' },
          { name: 'Info', count: 0, color: '#10b981' },
        ],
        activityTimeline: [{ time: '00:00', events: 0, alerts: 0 }],
      },
    };
  }

  // 1. Validation and deduplication
  const validatedEvents = validateAndNormalizeEvents(events);

  // 2. Detection
  const alerts = detectThreats(validatedEvents);

  // 3. Correlation
  const incidents = correlateAlerts(alerts, validatedEvents);

  // 4. Statistics
  const statistics = calculateStatistics(validatedEvents, alerts, incidents);

  return {
    events: validatedEvents,
    alerts,
    incidents,
    statistics,
  };
}

/**
 * Validates, deduplicates, and normalizes raw event streams
 * Handles: missing fields, invalid timestamps, unexpected event codes, duplicate event IDs.
 */
export function validateAndNormalizeEvents(events: SecurityEvent[]): SecurityEvent[] {
  const seenIds = new Set<string>();
  const validated: SecurityEvent[] = [];

  for (let idx = 0; idx < events.length; idx++) {
    const raw = events[idx];
    if (!raw || typeof raw !== 'object') continue;

    // Handle duplicate or missing event IDs
    let id = raw.id || raw.event_id || `EVT-${idx + 1000}`;
    if (seenIds.has(id)) {
      id = `${id}-dup-${idx}`;
    }
    seenIds.add(id);

    // Validate timestamp
    let timestamp = raw.timestamp;
    if (!timestamp || isNaN(new Date(timestamp).getTime())) {
      timestamp = new Date().toISOString();
    }

    const anyRaw = raw as any;
    const username = raw.username || anyRaw.user || anyRaw.principal || 'system';
    const sourceIp = raw.sourceIp || raw.source_ip || anyRaw.ip || '127.0.0.1';
    const hostname = raw.hostname || anyRaw.host || anyRaw.server || 'INTERNAL-HOST';
    const category = raw.category || 'AUTHENTICATION';
    const eventType = raw.eventType || anyRaw.event_type || anyRaw.action || anyRaw.type || 'SecurityEvent';
    const severity = raw.severity || 'LOW';

    validated.push({
      ...raw,
      id,
      event_id: id,
      timestamp,
      username,
      sourceIp,
      source_ip: sourceIp,
      hostname,
      category,
      eventType,
      severity,
      details: raw.details || {},
    });
  }

  return validated;
}

/**
 * Aggregates SOC metrics
 */
function calculateStatistics(
  events: SecurityEvent[],
  alerts: SecurityAlert[],
  incidents: SecurityIncident[]
) {
  const criticalCount = incidents.filter((i) => i.severity === 'CRITICAL' && i.status !== 'RESOLVED').length;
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
    { name: 'Low', count: severityCounts.LOW, color: '#a1a1aa' },
    { name: 'Info', count: severityCounts.INFORMATIONAL, color: '#10b981' },
  ];

  const bucketMap: Record<string, { events: number; alerts: number }> = {};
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
    suspiciousAlerts: alerts.filter((a) => a.status !== 'RESOLVED').length,
    criticalIncidents: criticalCount,
    resolvedIncidents: resolvedCount,
    severityDistribution,
    activityTimeline,
  };
}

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
