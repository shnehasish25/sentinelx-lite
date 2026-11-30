import { SecurityEvent, SecurityAlert } from './security-types';
import { mapToMitre } from './mitre-mapping';

/**
 * Helper to parse timestamps reliably to epoch milliseconds
 */
export function getEventEpoch(timestamp: string): number {
  if (!timestamp) return 0;
  const d = new Date(timestamp);
  const time = d.getTime();
  return isNaN(time) ? 0 : time;
}

/**
 * Helper to determine if an event represents a failed authentication attempt
 */
export function isFailedLoginEvent(evt: SecurityEvent): boolean {
  if (evt.status?.toLowerCase() === 'failure' || evt.status?.toLowerCase() === 'failed') {
    return true;
  }
  if (evt.action?.toLowerCase().includes('fail') || evt.action?.toLowerCase() === 'logon_failed') {
    return true;
  }
  const typeLower = (evt.eventType || '').toLowerCase();
  const descLower = (evt.description || evt.rawMessage || '').toLowerCase();
  const reasonLower = (evt.details?.failureReason || '').toLowerCase();

  return (
    typeLower.includes('failedlogin') ||
    typeLower.includes('logon_failure') ||
    typeLower.includes('auth_failure') ||
    typeLower.includes('failed') ||
    reasonLower.includes('badpassword') ||
    reasonLower.includes('threshold') ||
    descLower.includes('authentication failed') ||
    descLower.includes('badpassword')
  );
}

/**
 * Helper to determine if an event represents a successful authentication
 */
export function isSuccessfulLoginEvent(evt: SecurityEvent): boolean {
  if (evt.status?.toLowerCase() === 'success') {
    return true;
  }
  const typeLower = (evt.eventType || '').toLowerCase();
  const descLower = (evt.description || evt.rawMessage || '').toLowerCase();

  return (
    typeLower.includes('successfullogin') ||
    typeLower.includes('logon_success') ||
    typeLower.includes('auth_success') ||
    (typeLower.includes('login') && !isFailedLoginEvent(evt)) ||
    descLower.includes('successful authentication')
  );
}

/**
 * DET-001: Brute Force Detection
 * Condition: >= 5 failed login attempts for the same username and source IP within 2 minutes (120 seconds).
 * Severity: MEDIUM
 */
export function evaluateDet001BruteForce(events: SecurityEvent[]): SecurityAlert[] {
  const alerts: SecurityAlert[] = [];
  const failedByUserAndIp: Record<string, SecurityEvent[]> = {};

  for (const evt of events) {
    if (isFailedLoginEvent(evt)) {
      const user = (evt.username || 'unknown').toLowerCase();
      const ip = evt.sourceIp || evt.source_ip || 'unknown';
      const key = `${user}::${ip}`;
      if (!failedByUserAndIp[key]) failedByUserAndIp[key] = [];
      failedByUserAndIp[key].push(evt);
    }
  }

  for (const [key, userEvents] of Object.entries(failedByUserAndIp)) {
    // Sort chronologically
    const sorted = [...userEvents].sort((a, b) => getEventEpoch(a.timestamp) - getEventEpoch(b.timestamp));

    // Sliding window of 120 seconds (2 minutes)
    for (let i = 0; i < sorted.length; i++) {
      const windowEvents: SecurityEvent[] = [sorted[i]];
      const startEpoch = getEventEpoch(sorted[i].timestamp);

      for (let j = i + 1; j < sorted.length; j++) {
        const currentEpoch = getEventEpoch(sorted[j].timestamp);
        if (currentEpoch - startEpoch <= 120 * 1000) {
          windowEvents.push(sorted[j]);
        } else {
          break;
        }
      }

      if (windowEvents.length >= 5) {
        const [username, sourceIp] = key.split('::');
        const lastEvt = windowEvents[windowEvents.length - 1];
        const evidenceIds = windowEvents.map((e) => e.id);

        alerts.push({
          alert_id: `ALT-DET001-${Math.abs(hash(key + startEpoch)) % 9000 + 1000}`,
          id: `ALT-DET001-${Math.abs(hash(key + startEpoch)) % 9000 + 1000}`,
          rule_id: 'DET-001',
          ruleId: 'DET-001',
          title: 'Brute Force Authentication Pattern',
          ruleName: 'Brute Force Authentication Pattern',
          severity: 'MEDIUM',
          status: 'NEW',
          username,
          source_ip: sourceIp,
          sourceIp,
          hostname: lastEvt.hostname,
          timestamp: lastEvt.timestamp,
          evidence_event_ids: evidenceIds,
          relatedEventIds: evidenceIds,
          explanation: `Observed ${windowEvents.length} consecutive failed login attempts for user '${username}' from IP '${sourceIp}' within 2 minutes. Matches brute-force threshold.`,
          mitre: mapToMitre('T1110', evidenceIds),
        });

        // Fast-forward index to prevent duplicate sliding alert on identical window
        i += windowEvents.length - 1;
      }
    }
  }

  return alerts;
}

/**
 * DET-002: Successful Login After Repeated Failures
 * Condition: At least 3 preceding failed attempts for the same username and source IP,
 * followed by a successful login within 10 minutes (600 seconds).
 * Severity: HIGH
 */
export function evaluateDet002SuccessAfterFailures(events: SecurityEvent[]): SecurityAlert[] {
  const alerts: SecurityAlert[] = [];
  const eventsByUserAndIp: Record<string, SecurityEvent[]> = {};

  for (const evt of events) {
    const user = (evt.username || 'unknown').toLowerCase();
    const ip = evt.sourceIp || evt.source_ip || 'unknown';
    const key = `${user}::${ip}`;
    if (!eventsByUserAndIp[key]) eventsByUserAndIp[key] = [];
    eventsByUserAndIp[key].push(evt);
  }

  for (const [key, userEvents] of Object.entries(eventsByUserAndIp)) {
    const sorted = [...userEvents].sort((a, b) => getEventEpoch(a.timestamp) - getEventEpoch(b.timestamp));

    for (let i = 0; i < sorted.length; i++) {
      const currentEvt = sorted[i];

      if (isSuccessfulLoginEvent(currentEvt)) {
        const successTime = getEventEpoch(currentEvt.timestamp);
        // Find preceding failed attempts within 10 minutes (600,000 ms)
        const precedingFailures = sorted.filter((e, idx) => {
          if (idx >= i) return false;
          if (!isFailedLoginEvent(e)) return false;
          const failTime = getEventEpoch(e.timestamp);
          return successTime - failTime > 0 && successTime - failTime <= 600 * 1000;
        });

        if (precedingFailures.length >= 3) {
          const [username, sourceIp] = key.split('::');
          const evidenceIds = [...precedingFailures.map((f) => f.id), currentEvt.id];

          alerts.push({
            alert_id: `ALT-DET002-${Math.abs(hash(currentEvt.id)) % 9000 + 1000}`,
            id: `ALT-DET002-${Math.abs(hash(currentEvt.id)) % 9000 + 1000}`,
            rule_id: 'DET-002',
            ruleId: 'DET-002',
            title: 'Successful Login After Repeated Failures',
            ruleName: 'Successful Login After Repeated Failures',
            severity: 'HIGH',
            status: 'NEW',
            username,
            source_ip: sourceIp,
            sourceIp,
            hostname: currentEvt.hostname,
            timestamp: currentEvt.timestamp,
            evidence_event_ids: evidenceIds,
            relatedEventIds: evidenceIds,
            explanation: `Account '${username}' authenticated successfully from '${sourceIp}' immediately following ${precedingFailures.length} failed login attempts within 10 minutes. Strongly indicative of credential compromise or successful brute-force.`,
            mitre: mapToMitre('T1078', evidenceIds),
          });
        }
      }
    }
  }

  return alerts;
}

export const CONFIGURED_PRIVILEGED_GROUPS = [
  'domain admins',
  'enterprise admins',
  'administrators',
  'schema admins',
  'account operators',
  'backup operators',
  'server operators',
  'root',
  'aws-administratoraccess',
];

/**
 * DET-003: Privilege Modification
 * Condition: Privileged group membership modification.
 * Matches Windows event IDs 4728 and 4732, or category PRIVILEGE_USE / action PrivilegeEscalation.
 * Verifies if group belongs to configured privileged-group list.
 * Identifies actor and affected account separately where available.
 * Severity: CRITICAL
 */
export function evaluateDet003PrivilegeEscalation(events: SecurityEvent[]): SecurityAlert[] {
  const alerts: SecurityAlert[] = [];

  for (const evt of events) {
    const code = String(evt.event_code || evt.details?.eventCode || evt.details?.eventId || '');
    const isWindowsPrivGroupCode = code === '4728' || code === '4732';
    const isPrivCategory =
      evt.category === 'PRIVILEGE_USE' ||
      evt.eventType === 'PrivilegeEscalation' ||
      evt.action === 'PrivilegeEscalation' ||
      evt.action === 'GroupMembershipModification';

    const targetGroup = (evt.details?.targetGroup || evt.details?.group || '').toLowerCase().trim();
    const isConfiguredPrivGroup =
      CONFIGURED_PRIVILEGED_GROUPS.some((g) => targetGroup.includes(g)) || targetGroup === '';

    if ((isWindowsPrivGroupCode || isPrivCategory) && isConfiguredPrivGroup) {
      const actor = evt.details?.caller || evt.details?.actor || evt.username || 'unknown';
      const targetUser = evt.details?.targetAccount || evt.details?.targetUser || evt.username;
      const groupName = evt.details?.targetGroup || 'Domain Admins / Administrators';

      alerts.push({
        alert_id: `ALT-DET003-${Math.abs(hash(evt.id)) % 9000 + 1000}`,
        id: `ALT-DET003-${Math.abs(hash(evt.id)) % 9000 + 1000}`,
        rule_id: 'DET-003',
        ruleId: 'DET-003',
        title: 'Privileged Group Modification',
        ruleName: 'Privileged Group Modification',
        severity: 'CRITICAL',
        status: 'NEW',
        username: targetUser,
        source_ip: evt.sourceIp || evt.source_ip || '127.0.0.1',
        sourceIp: evt.sourceIp || evt.source_ip || '127.0.0.1',
        hostname: evt.hostname,
        timestamp: evt.timestamp,
        evidence_event_ids: [evt.id],
        relatedEventIds: [evt.id],
        explanation: `Privileged group modification detected (Windows Event ID ${code || '4728/4732'}): Account '${targetUser}' was added to privileged group '${groupName}' by actor '${actor}'.`,
        mitre: mapToMitre('T1098.007', [evt.id]),
      });
    }
  }

  return alerts;
}

/**
 * DET-004: Suspicious Sensitive Resource Access
 * Condition: Sensitive resource access when authorized=false or unusual=true,
 * or accessing sensitive targets like LSASS memory, Volume Shadow Copies, or restricted shares.
 * Severity: HIGH
 */
export function evaluateDet004SensitiveResourceAccess(events: SecurityEvent[]): SecurityAlert[] {
  const alerts: SecurityAlert[] = [];
  const seenEventIds = new Set<string>();

  for (const evt of events) {
    if (seenEventIds.has(evt.id)) continue;

    const raw = (evt.rawMessage || evt.description || '').toLowerCase();
    const cmd = (evt.details?.commandLine || '').toLowerCase();
    const target = (evt.details?.targetProcess || evt.details?.resource || evt.details?.path || '').toLowerCase();
    const eventType = (evt.eventType || '').toLowerCase();

    const isExplicitlyUnauthorizedOrUnusual =
      evt.details?.authorized === false ||
      evt.details?.isAuthorized === false ||
      evt.details?.unusual === true ||
      evt.details?.isUnusual === true;

    const isLsassDump = target.includes('lsass') || cmd.includes('lsass') || eventType.includes('credentialaccess');
    const isShadowDeletion = cmd.includes('vssadmin') || cmd.includes('delete shadows') || eventType.includes('defenseevasion');
    const isMassFileAltered = eventType.includes('massfile') || evt.details?.filesAltered > 50 || raw.includes('ransom');
    const isC2Beacon = eventType.includes('c2beacon') || evt.details?.trafficProfile?.includes('Beacon') || evt.details?.destinationPort === 8443;
    const isSensitiveShare =
      target.includes('accounting') ||
      target.includes('confidential') ||
      target.includes('passwords') ||
      target.includes('backup') ||
      target.includes('sensitive');

    if (isExplicitlyUnauthorizedOrUnusual || isLsassDump || isShadowDeletion || isMassFileAltered || isC2Beacon || isSensitiveShare) {
      seenEventIds.add(evt.id);
      let resourceDesc = 'sensitive internal asset';
      let mitreKey = 'T1078';

      if (isLsassDump) {
        resourceDesc = 'Local Security Authority Subsystem Service (LSASS) memory';
        mitreKey = 'T1003';
      } else if (isShadowDeletion) {
        resourceDesc = 'Volume Shadow Copies (System Recovery Invalidation)';
        mitreKey = 'T1490';
      } else if (isMassFileAltered) {
        resourceDesc = `Mass file share storage (${evt.details?.filesAltered || 'multiple'} files encrypted/modified)`;
        mitreKey = 'T1486';
      } else if (isC2Beacon) {
        resourceDesc = `External Command and Control communication channel (${evt.destinationIp || 'remote'})`;
        mitreKey = 'T1071';
      } else if (isExplicitlyUnauthorizedOrUnusual) {
        resourceDesc = `Unauthorized resource (${evt.details?.resource || target || 'sensitive file/database'}) [authorized=false/unusual=true]`;
        mitreKey = 'T1078';
      } else {
        resourceDesc = `Restricted internal resource '${target || raw}'`;
        mitreKey = 'T1078';
      }

      alerts.push({
        alert_id: `ALT-DET004-${Math.abs(hash(evt.id)) % 9000 + 1000}`,
        id: `ALT-DET004-${Math.abs(hash(evt.id)) % 9000 + 1000}`,
        rule_id: 'DET-004',
        ruleId: 'DET-004',
        title: 'Suspicious Sensitive Resource Access',
        ruleName: 'Suspicious Sensitive Resource Access',
        severity: 'HIGH',
        status: 'NEW',
        username: evt.username,
        source_ip: evt.sourceIp || evt.source_ip || '127.0.0.1',
        sourceIp: evt.sourceIp || evt.source_ip || '127.0.0.1',
        hostname: evt.hostname,
        timestamp: evt.timestamp,
        evidence_event_ids: [evt.id],
        relatedEventIds: [evt.id],
        explanation: `Suspicious access to sensitive resource detected: User '${evt.username}' accessed ${resourceDesc} on host '${evt.hostname}'.`,
        mitre: mapToMitre(mitreKey, [evt.id]),
      });
    }
  }

  return alerts;
}

/**
 * Executes all detection rules against the normalized event stream
 */
export function runAllDetectionRules(events: SecurityEvent[]): SecurityAlert[] {
  const alerts: SecurityAlert[] = [];

  alerts.push(...evaluateDet001BruteForce(events));
  alerts.push(...evaluateDet002SuccessAfterFailures(events));
  alerts.push(...evaluateDet003PrivilegeEscalation(events));
  alerts.push(...evaluateDet004SensitiveResourceAccess(events));

  return alerts;
}

function hash(str: string): number {
  let h = 0;
  for (let i = 0; i < str.length; i++) {
    h = (h << 5) - h + str.charCodeAt(i);
    h |= 0;
  }
  return h;
}
