import { SecurityAlert, SeverityLevel } from './security-types';

export interface RiskScoreResult {
  score: number;
  severity: SeverityLevel;
  reasons: string[];
}

/**
 * Deterministic Risk Scoring Model
 * Strictly implements the prototype weights from Section 7:
 * - Repeated failed authentication: +20
 * - Successful login after repeated failures: +25
 * - Privilege modification: +30
 * - Sensitive resource access: +25
 * Maximum: 100
 * Severity:
 * 0–29: Low
 * 30–49: Medium
 * 50–74: High
 * 75–100: Critical
 */
export function calculateIncidentRiskScore(alerts: SecurityAlert[]): RiskScoreResult {
  let score = 0;
  const reasons: string[] = [];

  // Deduplicate rules to prevent duplicate evidence and overlapping alerts from inflating scores
  const ruleIds = new Set<string>();
  alerts.forEach((a) => {
    ruleIds.add(a.ruleId || a.rule_id || '');
  });

  if (ruleIds.has('DET-001') || ruleIds.has('RULE-AUTH-001')) {
    score += 20;
    reasons.push('Repeated failed authentication detected (+20)');
  }

  if (ruleIds.has('DET-002')) {
    score += 25;
    reasons.push('Successful login after repeated failures (+25)');
  }

  if (ruleIds.has('DET-003') || ruleIds.has('RULE-PRIV-004')) {
    score += 30;
    reasons.push('Privileged group modification / Escalation (+30)');
  }

  if (ruleIds.has('DET-004') || ruleIds.has('RULE-CRED-003') || ruleIds.has('RULE-RANSOM-006')) {
    score += 25;
    reasons.push('Sensitive resource access in unusual context (+25)');
  }

  // Ensure score is capped at 100
  score = Math.min(score, 100);

  // Map to severity thresholds
  let severity: SeverityLevel = 'LOW';
  if (score >= 75) {
    severity = 'CRITICAL';
  } else if (score >= 50) {
    severity = 'HIGH';
  } else if (score >= 30) {
    severity = 'MEDIUM';
  } else {
    severity = 'LOW';
  }

  return {
    score,
    severity,
    reasons,
  };
}
