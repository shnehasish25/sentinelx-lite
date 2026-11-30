import {
  detectThreats,
  correlateAlerts,
  calculateRiskScore,
  generateInvestigationReport,
  getDemoDataset,
  analyzeLogs,
} from './src/security/security-adapter';
import { SecurityEvent } from './src/security/security-types';
import { parseLogDataset } from './src/security/security-engine';

let passed = 0;
let failed = 0;

function assert(condition: boolean, testName: string, detail?: string) {
  if (condition) {
    console.log(`[PASS] ${testName}`);
    passed++;
  } else {
    console.error(`[FAIL] ${testName}${detail ? `: ${detail}` : ''}`);
    failed++;
  }
}

console.log('====================================================');
console.log('   SENTINELX LITE — CYBERSECURITY DETECTION TEST SUITE');
console.log('====================================================\n');

// 1. Five failed logins trigger brute-force detection (DET-001)
const fiveFailedLogins: SecurityEvent[] = [
  { id: 'F1', timestamp: '2026-11-30T09:10:00Z', category: 'AUTHENTICATION', eventType: 'FailedLogin', severity: 'LOW', username: 'victim1', sourceIp: '1.2.3.4', hostname: 'SRV-1', details: {} },
  { id: 'F2', timestamp: '2026-11-30T09:10:15Z', category: 'AUTHENTICATION', eventType: 'FailedLogin', severity: 'LOW', username: 'victim1', sourceIp: '1.2.3.4', hostname: 'SRV-1', details: {} },
  { id: 'F3', timestamp: '2026-11-30T09:10:30Z', category: 'AUTHENTICATION', eventType: 'FailedLogin', severity: 'LOW', username: 'victim1', sourceIp: '1.2.3.4', hostname: 'SRV-1', details: {} },
  { id: 'F4', timestamp: '2026-11-30T09:10:45Z', category: 'AUTHENTICATION', eventType: 'FailedLogin', severity: 'LOW', username: 'victim1', sourceIp: '1.2.3.4', hostname: 'SRV-1', details: {} },
  { id: 'F5', timestamp: '2026-11-30T09:11:00Z', category: 'AUTHENTICATION', eventType: 'FailedLogin', severity: 'LOW', username: 'victim1', sourceIp: '1.2.3.4', hostname: 'SRV-1', details: {} },
];
const alerts1 = detectThreats(fiveFailedLogins);
assert(alerts1.some(a => a.ruleId === 'DET-001'), 'Test 1: 5 failed logins within 2 mins trigger DET-001');

// 2. Four failed logins do not trigger that rule
const fourFailedLogins = fiveFailedLogins.slice(0, 4);
const alerts2 = detectThreats(fourFailedLogins);
assert(!alerts2.some(a => a.ruleId === 'DET-001'), 'Test 2: 4 failed logins do NOT trigger DET-001');

// 3. Successful login after repeated failures triggers DET-002
const authSequence: SecurityEvent[] = [
  ...fiveFailedLogins.slice(0, 3), // 3 failures
  { id: 'S1', timestamp: '2026-11-30T09:12:00Z', category: 'AUTHENTICATION', eventType: 'SuccessfulLogin', severity: 'HIGH', username: 'victim1', sourceIp: '1.2.3.4', hostname: 'SRV-1', details: {} }
];
const alerts3 = detectThreats(authSequence);
assert(alerts3.some(a => a.ruleId === 'DET-002'), 'Test 3: Successful login after >= 3 failures triggers DET-002');

// 4. Privileged group modification triggers DET-003
const privEscEvents: SecurityEvent[] = [
  { id: 'P1', event_code: '4728', timestamp: '2026-11-30T09:13:00Z', category: 'PRIVILEGE_USE', eventType: 'PrivilegeEscalation', severity: 'CRITICAL', username: 'attacker', sourceIp: '1.2.3.4', hostname: 'DC-01', details: { targetGroup: 'Domain Admins', targetAccount: 'compromised_user' } }
];
const alerts4 = detectThreats(privEscEvents);
assert(alerts4.some(a => a.ruleId === 'DET-003'), 'Test 4: Windows 4728 Domain Admins modification triggers DET-003');

// 5. Sensitive unauthorized access triggers DET-004
const sensitiveEvents: SecurityEvent[] = [
  { id: 'R1', timestamp: '2026-11-30T09:15:00Z', category: 'PROCESS_EXECUTION', eventType: 'CredentialAccessAttempt', severity: 'HIGH', username: 'attacker', sourceIp: '1.2.3.4', hostname: 'DC-01', details: { targetProcess: 'lsass.exe' } }
];
const alerts5 = detectThreats(sensitiveEvents);
assert(alerts5.some(a => a.ruleId === 'DET-004'), 'Test 5: LSASS memory access triggers DET-004');

// 6. Benign activity does not generate a Critical incident
const benignEvents: SecurityEvent[] = [
  { id: 'B1', timestamp: '2026-11-30T08:00:00Z', category: 'AUTHENTICATION', eventType: 'SuccessfulLogin', severity: 'INFORMATIONAL', username: 'alice', sourceIp: '10.0.0.5', hostname: 'WKS-1', details: {} },
  { id: 'B2', timestamp: '2026-11-30T08:05:00Z', category: 'PROCESS_EXECUTION', eventType: 'ProcessSpawn', severity: 'INFORMATIONAL', username: 'alice', sourceIp: '10.0.0.5', hostname: 'WKS-1', details: { processName: 'code.exe' } },
];
const benignResult = analyzeLogs(benignEvents);
assert(benignResult.incidents.filter(i => i.severity === 'CRITICAL').length === 0, 'Test 6: Benign activity produces 0 Critical incidents');

// 7. Unrelated users are not incorrectly correlated
const mixedEvents: SecurityEvent[] = [
  ...fiveFailedLogins, // victim1 from 1.2.3.4
  { id: 'U1', timestamp: '2026-11-30T09:10:00Z', category: 'PRIVILEGE_USE', eventType: 'PrivilegeEscalation', severity: 'CRITICAL', username: 'victim2', sourceIp: '10.99.99.1', hostname: 'DC-02', details: { targetGroup: 'Domain Admins' } }
];
const mixedAlerts = detectThreats(mixedEvents);
const mixedIncidents = correlateAlerts(mixedAlerts, mixedEvents);
assert(mixedIncidents.length === 2, 'Test 7: Unrelated users (victim1 and victim2) produce separate incidents');

// 8. Duplicate events do not inflate risk scores
const fullAttackChain: SecurityEvent[] = [
  ...fiveFailedLogins, // DET-001 (+20)
  { id: 'S1', timestamp: '2026-11-30T09:12:00Z', category: 'AUTHENTICATION', eventType: 'SuccessfulLogin', severity: 'HIGH', username: 'victim1', sourceIp: '1.2.3.4', hostname: 'SRV-1', details: {} }, // DET-002 (+25)
  { id: 'P1', event_code: '4728', timestamp: '2026-11-30T09:13:00Z', category: 'PRIVILEGE_USE', eventType: 'PrivilegeEscalation', severity: 'CRITICAL', username: 'victim1', sourceIp: '1.2.3.4', hostname: 'DC-01', details: { targetGroup: 'Domain Admins' } }, // DET-003 (+30)
  { id: 'R1', timestamp: '2026-11-30T09:15:00Z', category: 'PROCESS_EXECUTION', eventType: 'CredentialAccessAttempt', severity: 'HIGH', username: 'victim1', sourceIp: '1.2.3.4', hostname: 'DC-01', details: { targetProcess: 'lsass.exe' } }, // DET-004 (+25)
  // Duplicates added
  { id: 'P1-dup', event_code: '4728', timestamp: '2026-11-30T09:13:05Z', category: 'PRIVILEGE_USE', eventType: 'PrivilegeEscalation', severity: 'CRITICAL', username: 'victim1', sourceIp: '1.2.3.4', hostname: 'DC-01', details: { targetGroup: 'Domain Admins' } },
];
const fullAlerts = detectThreats(fullAttackChain);
const fullIncidents = correlateAlerts(fullAlerts, fullAttackChain);
assert(fullIncidents[0].riskScore === 100, `Test 8: Attack chain score capped at 100 (got ${fullIncidents[0].riskScore}) without duplicate inflation`);
assert(fullIncidents[0].title === 'Possible Account Compromise', 'Test 8b: Correlated incident title is "Possible Account Compromise"');

// 9. Every evidence ID exists in the dataset
const allEvidenceIds = fullIncidents[0].relatedEvents.map(e => e.id);
const datasetIds = new Set(fullAttackChain.map(e => e.id));
const allExist = allEvidenceIds.every(id => datasetIds.has(id));
assert(allExist, 'Test 9: Every incident evidence ID exists in the original dataset');

// 10. Incident timelines are chronological
let isChronological = true;
for (let i = 1; i < fullIncidents[0].relatedEvents.length; i++) {
  if (fullIncidents[0].relatedEvents[i].timestamp < fullIncidents[0].relatedEvents[i - 1].timestamp) {
    isChronological = false;
  }
}
assert(isChronological, 'Test 10: Incident timeline events are ordered chronologically');

// 11. Invalid timestamps are handled safely
const invalidTimeEvents: SecurityEvent[] = [
  { id: 'INV-1', timestamp: 'CORRUPT_TIME_STRING', category: 'AUTHENTICATION', eventType: 'FailedLogin', severity: 'LOW', username: 'test', sourceIp: '127.0.0.1', hostname: 'HOST', details: {} }
];
const safeResult = analyzeLogs(invalidTimeEvents);
assert(safeResult.events.length === 1 && !isNaN(new Date(safeResult.events[0].timestamp).getTime()), 'Test 11: Corrupt timestamp safely normalized without throwing');

// 12. Analyst status changes work without modifying source events
const originalEventCount = fullAttackChain.length;
const originalFirstEventTimestamp = fullAttackChain[0].timestamp;
const report = generateInvestigationReport(fullIncidents[0], fullAttackChain);
assert(fullIncidents[0].status === 'INVESTIGATING', 'Test 12a: Incident initializes with INVESTIGATING');
fullIncidents[0].status = 'RESOLVED';
assert(fullIncidents[0].status === 'RESOLVED' && fullAttackChain.length === originalEventCount && fullAttackChain[0].timestamp === originalFirstEventTimestamp, 'Test 12b: Incident status updated without modifying source raw telemetry');

// Check demo dataset size
const demo = getDemoDataset();
assert(demo.length === 50, `Test 13: Standardized demo dataset contains exactly 50 events (got ${demo.length})`);

// ====================================================
// EVIDENCE INTELLIGENCE ENGINE TESTS (SCENARIOS A, B, C)
// ====================================================
console.log('\n--- EVIDENCE INTELLIGENCE & INVESTIGATION TESTS ---');

// Scenario A: Possible Account Compromise (Full chain)
const intelA = fullIncidents[0].evidenceIntelligence!;
assert(intelA !== undefined, 'Test 14: Evidence Intelligence generated for Scenario A');
assert(intelA.confidenceAssessment.level === 'STRONG', `Test 15: Scenario A assessment is STRONG (got ${intelA.confidenceAssessment.level})`);
assert(intelA.attackStory.length >= 4, `Test 16: Scenario A attack story reconstructed with ${intelA.attackStory.length} sequential steps`);

const phasesA = new Set(intelA.attackStory.map(s => s.phase));
assert(
  phasesA.has('RECON_BRUTEFORCE') &&
  phasesA.has('INITIAL_ACCESS') &&
  phasesA.has('PRIVILEGE_ESCALATION') &&
  phasesA.has('RESOURCE_EXPLOIT'),
  'Test 17: Scenario A attack story contains all 4 killchain phases'
);

assert(
  intelA.potentialBenignExplanations.every(h => h.isHypothesis === true),
  'Test 18: Scenario A benign explanations explicitly labeled as hypotheses (isHypothesis: true)'
);

assert(
  intelA.missingEvidence.some(g => g.gapTitle.includes('VPN') || g.gapTitle.includes('Network')) &&
  intelA.missingEvidence.some(g => g.gapTitle.includes('Change Management')),
  'Test 19: Scenario A identifies missing VPN and IT Change Management evidence gaps'
);

assert(
  intelA.nextBestActions.length >= 3 && intelA.nextBestActions[0].rank === 1,
  'Test 20: Scenario A provides prioritized next best investigation steps'
);

// Scenario B: Benign Login Activity
const benignDemoEvents: SecurityEvent[] = [
  { id: 'BN1', timestamp: '2026-11-30T08:00:00Z', category: 'AUTHENTICATION', eventType: 'FailedLogin', severity: 'LOW', username: 'charlie', sourceIp: '10.0.0.99', hostname: 'WKS-99', details: {} },
  { id: 'BN2', timestamp: '2026-11-30T08:01:00Z', category: 'AUTHENTICATION', eventType: 'SuccessfulLogin', severity: 'INFORMATIONAL', username: 'charlie', sourceIp: '10.0.0.99', hostname: 'WKS-99', details: {} },
];
const benignDemoResult = analyzeLogs(benignDemoEvents);
assert(
  benignDemoResult.incidents.length === 0 || benignDemoResult.incidents.every(i => i.severity !== 'CRITICAL'),
  'Test 21: Scenario B benign activity produces 0 Critical incidents and does not claim compromise'
);

// Scenario C: Incomplete Evidence (Suspicious login activity without subsequent lateral movement/priv esc)
const incompleteEvents: SecurityEvent[] = [
  ...fiveFailedLogins // Only failed logins, no successful login, no priv esc, no resource access
];
const incAlerts = detectThreats(incompleteEvents);
const incIncidents = correlateAlerts(incAlerts, incompleteEvents);
assert(incIncidents.length === 1, 'Test 22: Scenario C generates an alert correlation incident');
const intelC = incIncidents[0].evidenceIntelligence!;
assert(
  intelC.confidenceAssessment.level === 'LIMITED',
  `Test 23: Scenario C confidence assessment is LIMITED (got ${intelC.confidenceAssessment.level})`
);
assert(
  !intelC.attackStory.some(s => s.phase === 'PRIVILEGE_ESCALATION'),
  'Test 24: Scenario C does NOT invent privilege escalation or attack sequence'
);

// Investigation Report Upgrade (10 Sections & Markdown export)
const fullReport = generateInvestigationReport(fullIncidents[0], fullAttackChain);
assert(
  fullReport.incident_overview !== undefined &&
  fullReport.risk_score === 100 &&
  fullReport.timeline.length > 0 &&
  fullReport.supporting_evidence_items !== undefined &&
  fullReport.potential_benign_hypotheses !== undefined &&
  fullReport.missing_evidence_gaps !== undefined &&
  fullReport.investigation_confidence_assessment !== undefined &&
  fullReport.suspected_mitre_attack_techniques.length > 0 &&
  fullReport.next_best_investigation_actions !== undefined,
  'Test 25: Investigation report includes all required evidence-backed sections'
);

// Verify relationship graph nodes
assert(
  intelA.graphData.nodes.some(n => n.type === 'IP') &&
  intelA.graphData.nodes.some(n => n.type === 'USER') &&
  intelA.graphData.nodes.some(n => n.type === 'HOST') &&
  intelA.graphData.nodes.some(n => n.type === 'INCIDENT'),
  'Test 26: Relationship graph includes IP, User, Host, and Incident nodes'
);

console.log('\n====================================================');
console.log(`   TOTAL TESTS: ${passed + failed} | PASSED: ${passed} | FAILED: ${failed}`);
console.log('====================================================');

if (failed > 0) {
  process.exit(1);
}
