import {
  SecurityEvent,
  SecurityIncident,
  InvestigationReport,
  SecurityEngineResult,
  SeverityLevel,
} from './security-types';

import {
  analyzeLogs,
  generateInvestigationReport as adapterGenerateInvestigationReport,
  validateAndNormalizeEvents,
} from './security-adapter';

// Re-export core modules for direct consumer access
export * from './security-types';
export * from './mitre-mapping';
export * from './detection-rules';
export * from './correlation-engine';
export * from './risk-scoring';
export * from './investigation-report';
export * from './evidence-intelligence';
export * from './security-adapter';

/**
 * Main Deterministic Security Engine Analysis Entry Point.
 * Compatible with existing frontend consumers.
 */
export function analyzeSecurityEvents(events: SecurityEvent[]): SecurityEngineResult {
  return analyzeLogs(events);
}

/**
 * Generates an investigation report from an incident.
 * Compatible with existing frontend consumers.
 */
export function generateInvestigationReport(
  incident: SecurityIncident,
  allEvents: SecurityEvent[] = []
): InvestigationReport {
  return adapterGenerateInvestigationReport(incident, allEvents);
}

/**
 * Robust Log Parser supporting JSON arrays, NDJSON, and CSV formats.
 * Handles validation, missing fields, malformed entries, and returns parsed events.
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

  // 1. Attempt JSON parsing (JSON array or NDJSON)
  if (filename.endsWith('.json') || trimmed.startsWith('[') || trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed);
      const items = Array.isArray(parsed) ? parsed : [parsed];

      const rawEvents: SecurityEvent[] = [];
      items.forEach((item, index) => {
        if (!item || typeof item !== 'object') {
          errors.push(`Row ${index + 1}: Record is not a valid object.`);
          return;
        }

        const id = item.id || item.event_id || `EVT-UP-${index + 1000}`;
        const timestamp = item.timestamp || new Date().toISOString();
        const category = normalizeCategory(item.category || item.event_type || item.eventType);
        const eventType = item.eventType || item.event_type || item.action || item.type || 'GenericLogEvent';
        const severity = normalizeSeverity(item.severity);
        const username = item.username || item.user || item.principal || 'system';
        const sourceIp = item.sourceIp || item.source_ip || item.ip || item.src_ip || '127.0.0.1';
        const destinationIp = item.destinationIp || item.dest_ip || item.destination_ip;
        const hostname = item.hostname || item.host || item.server || 'UNKNOWN-HOST';

        rawEvents.push({
          id,
          event_id: id,
          timestamp,
          category,
          eventType,
          severity,
          username,
          sourceIp,
          source_ip: sourceIp,
          destinationIp,
          hostname,
          details: item.details || item.data || item,
          rawMessage: item.rawMessage || item.message || item.description || JSON.stringify(item),
        });
      });

      const validatedEvents = validateAndNormalizeEvents(rawEvents);
      return { events: validatedEvents, errors: errors.length > 0 ? errors.slice(0, 5) : undefined };
    } catch (e: any) {
      // If starts with { on multiple lines, try NDJSON / JSON Lines
      const lines = trimmed.split('\n').filter((l) => l.trim().length > 0);
      try {
        const ndjsonEvents: SecurityEvent[] = [];
        lines.forEach((line, index) => {
          const item = JSON.parse(line.trim());
          const id = item.id || item.event_id || `EVT-UP-${index + 1000}`;
          const timestamp = item.timestamp || new Date().toISOString();
          const category = normalizeCategory(item.category || item.event_type);
          const eventType = item.eventType || item.event_type || item.type || 'GenericLogEvent';
          const severity = normalizeSeverity(item.severity);
          const username = item.username || item.user || 'system';
          const sourceIp = item.sourceIp || item.source_ip || item.ip || '127.0.0.1';

          ndjsonEvents.push({
            id,
            event_id: id,
            timestamp,
            category,
            eventType,
            severity,
            username,
            sourceIp,
            source_ip: sourceIp,
            destinationIp: item.destinationIp || item.dest_ip,
            hostname: item.hostname || item.host || 'UNKNOWN-HOST',
            details: item.details || item,
            rawMessage: item.rawMessage || line,
          });
        });
        const validatedEvents = validateAndNormalizeEvents(ndjsonEvents);
        return { events: validatedEvents };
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
    const rawCsvEvents: SecurityEvent[] = [];

    for (let i = 1; i < lines.length; i++) {
      const values = splitCsvLine(lines[i]);
      if (values.length === 0 || (values.length === 1 && !values[0])) continue;

      const record: Record<string, string> = {};
      headers.forEach((h, idx) => {
        record[h] = values[idx] || '';
      });

      const id = record.id || record.eventid || `EVT-CSV-${i}`;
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

      rawCsvEvents.push({
        id,
        event_id: id,
        timestamp,
        category,
        eventType: evtType,
        severity,
        username,
        sourceIp,
        source_ip: sourceIp,
        destinationIp: destIp,
        hostname,
        details: record,
        rawMessage,
      });
    }

    if (rawCsvEvents.length === 0) {
      return { events: [], errors: ['No valid records could be extracted from the CSV file.'] };
    }

    const validatedEvents = validateAndNormalizeEvents(rawCsvEvents);
    return { events: validatedEvents };
  } catch (err: any) {
    return { events: [], errors: [`Failed to parse CSV file: ${err.message}`] };
  }
}

// Helpers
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
