import React, { useState, useEffect } from 'react';
import {
  ShieldAlert,
  CheckCircle2,
  XCircle,
  AlertOctagon,
  Lock,
  WifiOff,
  ShieldBan,
  HardDriveDownload,
  Check,
  History,
  Server,
  User,
  Globe,
  HelpCircle,
  MessageSquare,
} from 'lucide-react';
import { SeverityBadge, StatusBadge } from '../components/Badge';
import { SecurityIncident, AnalystDecision, IncidentStatus } from '../security/security-types';

interface ActionLogEntry {
  id: string;
  timestamp: string;
  incidentId: string;
  action: string;
  analyst: string;
  notes?: string;
}

interface ResponseCenterProps {
  incidents: SecurityIncident[];
  selectedIncidentId?: string | null;
  onUpdateIncidentStatus: (
    incidentId: string,
    status: IncidentStatus,
    decision: AnalystDecision,
    reason?: string
  ) => void;
  onSelectIncident?: (incidentId: string) => void;
}

export const ResponseCenter: React.FC<ResponseCenterProps> = ({
  incidents,
  selectedIncidentId,
  onUpdateIncidentStatus,
  onSelectIncident,
}) => {
  const [activeId, setActiveId] = useState<string>(
    selectedIncidentId || incidents[0]?.id || ''
  );
  const [feedbackMessage, setFeedbackMessage] = useState<string | null>(null);
  
  // Pending decision dialog state
  const [decisionModal, setDecisionModal] = useState<{
    decision: AnalystDecision;
    status: IncidentStatus;
    label: string;
  } | null>(null);
  const [analystReasonText, setAnalystReasonText] = useState<string>('');

  // Containment switches state
  const [containmentState, setContainmentState] = useState<Record<string, boolean>>({
    lock_user: false,
    isolate_host: false,
    block_ip: false,
    acquire_forensics: false,
  });

  // Local action audit history log
  const [actionLogs, setActionLogs] = useState<ActionLogEntry[]>([
    {
      id: 'LOG-01',
      timestamp: '2026-11-30 09:20:10 UTC',
      incidentId: 'INC-2026-8801',
      action: 'Initial automated triage completed by SentinelX engine',
      analyst: 'SYSTEM',
    },
  ]);

  useEffect(() => {
    if (selectedIncidentId) {
      setActiveId(selectedIncidentId);
    } else if (incidents.length > 0 && !activeId) {
      setActiveId(incidents[0].id);
    }
  }, [selectedIncidentId, incidents, activeId]);

  const activeIncident = incidents.find((i) => i.id === activeId) || incidents[0];

  const triggerDecisionFlow = (decision: AnalystDecision, targetStatus: IncidentStatus, label: string) => {
    // If False Positive or Needs More Investigation, require/suggest notes
    if (decision === 'FALSE_POSITIVE' || decision === 'NEEDS_MORE_INVESTIGATION') {
      setDecisionModal({ decision, status: targetStatus, label });
      setAnalystReasonText('');
    } else {
      executeDecision(decision, targetStatus, undefined);
    }
  };

  const executeDecision = (
    decision: AnalystDecision,
    targetStatus: IncidentStatus,
    reason?: string
  ) => {
    if (!activeIncident) return;

    onUpdateIncidentStatus(activeIncident.id, targetStatus, decision, reason);

    const logEntry: ActionLogEntry = {
      id: `LOG-${Date.now()}`,
      timestamp: new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC',
      incidentId: activeIncident.id,
      action: `Incident classified as ${decision.replace(/_/g, ' ')} (Status: ${targetStatus})${
        reason ? ` — Note: ${reason}` : ''
      }`,
      analyst: 'SEC_ANALYST_01',
      notes: reason,
    };

    setActionLogs((prev) => [logEntry, ...prev]);

    setFeedbackMessage(
      `Incident ${activeIncident.id} updated: Decision [${decision.replace(/_/g, ' ')}] recorded.`
    );

    setDecisionModal(null);
    setAnalystReasonText('');

    setTimeout(() => {
      setFeedbackMessage(null);
    }, 4500);
  };

  const toggleContainment = (key: string, label: string) => {
    const nextVal = !containmentState[key];
    setContainmentState((prev) => ({ ...prev, [key]: nextVal }));

    const logEntry: ActionLogEntry = {
      id: `LOG-${Date.now()}`,
      timestamp: new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC',
      incidentId: activeIncident?.id || 'GLOBAL',
      action: `${nextVal ? 'Executed' : 'Deactivated'} containment action: ${label}`,
      analyst: 'SEC_ANALYST_01',
    };
    setActionLogs((prev) => [logEntry, ...prev]);
  };

  if (!activeIncident) {
    return (
      <div className="p-12 text-center text-zinc-500 font-mono text-sm max-w-7xl mx-auto">
        <ShieldAlert className="w-12 h-12 text-zinc-700 mx-auto mb-3" />
        <h2 className="text-base font-semibold text-zinc-300">No Incidents to Respond To</h2>
      </div>
    );
  }

  return (
    <div className="p-4 sm:p-6 space-y-6 max-w-7xl mx-auto select-none">
      {/* Header */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between pb-2 border-b border-zinc-800 gap-4">
        <div>
          <h1 className="text-xl font-bold font-mono text-zinc-100 flex items-center gap-2">
            <ShieldAlert className="w-5 h-5 text-red-400" />
            INCIDENT RESPONSE & CONTAINMENT CENTER
          </h1>
          <p className="text-xs text-zinc-400 font-mono mt-0.5">
            Execute containment protocols, record analyst determinations, and enforce defensive posture
          </p>
        </div>

        {/* Incident Select */}
        <div className="flex items-center gap-2 text-xs font-mono w-full sm:w-auto">
          <span className="text-zinc-400 shrink-0">Target Incident:</span>
          <select
            value={activeIncident.id}
            onChange={(e) => {
              setActiveId(e.target.value);
              if (onSelectIncident) {
                onSelectIncident(e.target.value);
              }
            }}
            className="bg-black border border-zinc-700 rounded px-3 py-1.5 text-zinc-200 font-semibold w-full sm:w-auto"
          >
            {incidents.map((inc) => (
              <option key={inc.id} value={inc.id}>
                {inc.id} ({inc.status})
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Feedback banner */}
      {feedbackMessage && (
        <div className="p-3 rounded border border-emerald-500/40 bg-emerald-950/20 text-emerald-300 font-mono text-xs flex items-center gap-2 animate-fadeIn">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{feedbackMessage}</span>
        </div>
      )}

      {/* Active Incident Summary Banner */}
      <div className="rounded-md border border-zinc-800 bg-[#09090b] p-4 flex flex-col lg:flex-row items-start lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-3">
            <span className="font-mono font-bold text-sm text-zinc-100">{activeIncident.id}</span>
            <SeverityBadge severity={activeIncident.severity} />
            <StatusBadge status={activeIncident.status} />
          </div>
          <div className="text-sm font-semibold text-zinc-200">{activeIncident.title}</div>
          <div className="flex items-center gap-4 text-xs font-mono text-zinc-400 pt-1 flex-wrap">
            <span className="flex items-center gap-1">
              <User className="w-3.5 h-3.5 text-zinc-400" /> {activeIncident.affectedUsername}
            </span>
            <span>•</span>
            <span className="flex items-center gap-1">
              <Server className="w-3.5 h-3.5 text-zinc-400" /> {activeIncident.targetHostname}
            </span>
            <span>•</span>
            <span className="flex items-center gap-1">
              <Globe className="w-3.5 h-3.5 text-zinc-400" /> {activeIncident.sourceIp}
            </span>
          </div>
        </div>

        {/* Analyst Decision Buttons */}
        <div className="flex items-center gap-2 flex-wrap">
          <button
            onClick={() => triggerDecisionFlow('TRUE_POSITIVE', 'INVESTIGATING', 'True Positive')}
            className="flex items-center gap-1.5 px-3 py-2 rounded text-xs font-mono font-bold bg-amber-500/15 hover:bg-amber-500/25 text-amber-300 border border-amber-500/30 transition"
          >
            <CheckCircle2 className="w-4 h-4" />
            <span>Mark True Positive</span>
          </button>

          <button
            onClick={() => triggerDecisionFlow('NEEDS_MORE_INVESTIGATION', 'INVESTIGATING', 'Needs More Investigation')}
            className="flex items-center gap-1.5 px-3 py-2 rounded text-xs font-mono font-bold bg-blue-500/15 hover:bg-blue-500/25 text-blue-300 border border-blue-500/30 transition"
          >
            <HelpCircle className="w-4 h-4 text-blue-400" />
            <span>Needs More Investigation</span>
          </button>

          <button
            onClick={() => triggerDecisionFlow('FALSE_POSITIVE', 'FALSE_POSITIVE', 'False Positive')}
            className="flex items-center gap-1.5 px-3 py-2 rounded text-xs font-mono font-bold bg-zinc-900 hover:bg-zinc-850 text-zinc-300 border border-zinc-750 transition"
          >
            <XCircle className="w-4 h-4 text-zinc-400" />
            <span>Mark False Positive</span>
          </button>

          <button
            onClick={() => triggerDecisionFlow('ESCALATE', 'ESCALATED', 'Escalate Incident')}
            className="flex items-center gap-1.5 px-3 py-2 rounded text-xs font-mono font-bold bg-purple-500/15 hover:bg-purple-500/25 text-purple-300 border border-purple-500/30 transition"
          >
            <AlertOctagon className="w-4 h-4 text-purple-400" />
            <span>Escalate Incident</span>
          </button>

          <button
            onClick={() => triggerDecisionFlow('RESOLVE', 'RESOLVED', 'Resolve Incident')}
            className="flex items-center gap-1.5 px-3 py-2 rounded text-xs font-mono font-bold bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/30 transition"
          >
            <Check className="w-4 h-4 text-emerald-400" />
            <span>Mark Resolved</span>
          </button>
        </div>
      </div>

      {/* Active Analyst Classification Banner if set */}
      {activeIncident.analystClassification && (
        <div className="p-3.5 rounded border border-blue-900/40 bg-blue-950/20 text-xs font-mono flex flex-col sm:flex-row items-start sm:items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <MessageSquare className="w-4 h-4 text-blue-400 shrink-0" />
            <span className="text-zinc-300">
              Analyst Verdict:{' '}
              <strong className="text-blue-300 uppercase">
                {activeIncident.analystClassification.decision.replace(/_/g, ' ')}
              </strong>
              {activeIncident.analystClassification.reason && (
                <span className="text-zinc-400"> — "{activeIncident.analystClassification.reason}"</span>
              )}
            </span>
          </div>
          <span className="text-[10px] text-zinc-500 shrink-0">
            Recorded by {activeIncident.analystClassification.analystId} at{' '}
            {activeIncident.analystClassification.decidedAt.slice(11, 19)} UTC
          </span>
        </div>
      )}

      {/* Reason Dialog Modal */}
      {decisionModal && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-[#09090b] border border-zinc-700 rounded-lg max-w-lg w-full p-5 space-y-4 shadow-2xl font-mono">
            <div className="flex items-center justify-between pb-2 border-b border-zinc-800">
              <h3 className="text-sm font-bold text-zinc-100 flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-amber-400" />
                Record Determination: {decisionModal.label}
              </h3>
              <button
                onClick={() => setDecisionModal(null)}
                className="text-zinc-500 hover:text-zinc-300 text-xs"
              >
                ✕
              </button>
            </div>

            <div className="space-y-2">
              <label className="text-xs text-zinc-300 block">
                Analyst Justification / Context Notes:
              </label>
              <textarea
                value={analystReasonText}
                onChange={(e) => setAnalystReasonText(e.target.value)}
                placeholder="e.g., Confirmed with user that activity was an authorized test / Awaiting out-of-band verification from employee..."
                rows={3}
                className="w-full bg-black border border-zinc-700 rounded p-2 text-xs text-zinc-100 focus:outline-none focus:border-blue-500"
              />
              <p className="text-[10px] text-zinc-500">
                Analyst decisions and justification notes are logged separately as administrative verdicts and do not mutate raw security event logs.
              </p>
            </div>

            <div className="flex items-center justify-end gap-2 pt-2 border-t border-zinc-800">
              <button
                onClick={() => setDecisionModal(null)}
                className="px-3 py-1.5 rounded bg-zinc-900 hover:bg-zinc-800 text-xs text-zinc-300 border border-zinc-800"
              >
                Cancel
              </button>
              <button
                onClick={() =>
                  executeDecision(
                    decisionModal.decision,
                    decisionModal.status,
                    analystReasonText.trim() || undefined
                  )
                }
                className="px-4 py-1.5 rounded bg-blue-600 hover:bg-blue-500 text-xs font-bold text-white shadow"
              >
                Confirm & Record
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Containment Playbooks & Active Measures */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Containment Playbook Controls */}
        <div className="lg:col-span-7 rounded-md border border-zinc-800 bg-[#09090b] p-4 space-y-4">
          <div className="flex items-center justify-between pb-2 border-b border-zinc-800/80">
            <div className="flex items-center gap-2">
              <Lock className="w-4 h-4 text-zinc-300" />
              <h3 className="text-xs font-mono uppercase tracking-wider font-semibold text-zinc-200">
                Direct Containment Playbook Controls
              </h3>
            </div>
            <span className="text-[10px] font-mono text-zinc-400">SOC Enforcement</span>
          </div>

          <div className="space-y-3">
            {/* Action 1: Revoke User */}
            <div className="p-3 rounded bg-black border border-zinc-800 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 sm:gap-4">
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded bg-red-500/15 border border-red-500/30 flex items-center justify-center text-red-400 shrink-0">
                  <User className="w-4 h-4" />
                </div>
                <div>
                  <div className="text-xs font-mono font-bold text-zinc-200">
                    Revoke & Lock Account: {activeIncident.affectedUsername}
                  </div>
                  <div className="text-[11px] font-mono text-zinc-400">
                    Terminates all active Kerberos TGT and IdP SSO bearer tokens immediately
                  </div>
                </div>
              </div>
              <button
                onClick={() =>
                  toggleContainment('lock_user', `Lock account ${activeIncident.affectedUsername}`)
                }
                className={`px-3 py-1.5 rounded text-xs font-mono font-semibold transition shrink-0 self-end sm:self-center ${
                  containmentState.lock_user
                    ? 'bg-red-500 text-white'
                    : 'bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-zinc-700'
                }`}
              >
                {containmentState.lock_user ? 'Revoked (Active)' : 'Enforce Lock'}
              </button>
            </div>

            {/* Action 2: Isolate Host */}
            <div className="p-3 rounded bg-black border border-zinc-800 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 sm:gap-4">
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded bg-amber-500/15 border border-amber-500/30 flex items-center justify-center text-amber-400 shrink-0">
                  <WifiOff className="w-4 h-4" />
                </div>
                <div>
                  <div className="text-xs font-mono font-bold text-zinc-200">
                    Host Network Isolation: {activeIncident.targetHostname}
                  </div>
                  <div className="text-[11px] font-mono text-zinc-400">
                    Cuts host from internal LAN while retaining EDR telemetry channel
                  </div>
                </div>
              </div>
              <button
                onClick={() =>
                  toggleContainment('isolate_host', `Network isolate ${activeIncident.targetHostname}`)
                }
                className={`px-3 py-1.5 rounded text-xs font-mono font-semibold transition shrink-0 self-end sm:self-center ${
                  containmentState.isolate_host
                    ? 'bg-amber-500 text-black font-bold'
                    : 'bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-zinc-700'
                }`}
              >
                {containmentState.isolate_host ? 'Isolated' : 'Isolate Host'}
              </button>
            </div>

            {/* Action 3: Null-route Attacker IP */}
            <div className="p-3 rounded bg-black border border-zinc-800 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 sm:gap-4">
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded bg-purple-500/15 border border-purple-500/30 flex items-center justify-center text-purple-400 shrink-0">
                  <ShieldBan className="w-4 h-4" />
                </div>
                <div>
                  <div className="text-xs font-mono font-bold text-zinc-200">
                    Perimeter IP Null-Route: {activeIncident.sourceIp}
                  </div>
                  <div className="text-[11px] font-mono text-zinc-400">
                    Drops all ingress/egress packets at edge firewall & cloud WAF
                  </div>
                </div>
              </div>
              <button
                onClick={() =>
                  toggleContainment('block_ip', `Block source IP ${activeIncident.sourceIp}`)
                }
                className={`px-3 py-1.5 rounded text-xs font-mono font-semibold transition shrink-0 self-end sm:self-center ${
                  containmentState.block_ip
                    ? 'bg-purple-600 text-white font-bold'
                    : 'bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-zinc-700'
                }`}
              >
                {containmentState.block_ip ? 'Blocked' : 'Block IP'}
              </button>
            </div>

            {/* Action 4: Volatile Memory Dump */}
            <div className="p-3 rounded bg-black border border-zinc-800 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 sm:gap-4">
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded bg-zinc-800 border border-zinc-700 flex items-center justify-center text-zinc-200 shrink-0">
                  <HardDriveDownload className="w-4 h-4" />
                </div>
                <div>
                  <div className="text-xs font-mono font-bold text-zinc-200">
                    Acquire Volatile Forensics & RAM Dump
                  </div>
                  <div className="text-[11px] font-mono text-zinc-400">
                    Captures memory image and event logs for offline digital forensics
                  </div>
                </div>
              </div>
              <button
                onClick={() =>
                  toggleContainment('acquire_forensics', 'Live forensics snapshot initiated')
                }
                className={`px-3 py-1.5 rounded text-xs font-mono font-semibold transition shrink-0 self-end sm:self-center ${
                  containmentState.acquire_forensics
                    ? 'bg-white text-black font-bold'
                    : 'bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-zinc-700'
                }`}
              >
                {containmentState.acquire_forensics ? 'Queued (100%)' : 'Acquire Memory'}
              </button>
            </div>
          </div>
        </div>

        {/* Analyst Audit Log & Activity Trail */}
        <div className="lg:col-span-5 rounded-md border border-zinc-800 bg-[#09090b] p-4 flex flex-col">
          <div className="flex items-center justify-between pb-2 border-b border-zinc-800/80">
            <div className="flex items-center gap-2">
              <History className="w-4 h-4 text-emerald-400" />
              <h3 className="text-xs font-mono uppercase tracking-wider font-semibold text-zinc-200">
                Analyst Decision & Audit Log
              </h3>
            </div>
            <span className="text-[10px] font-mono text-zinc-400">Immutable Log</span>
          </div>

          <div className="mt-3 space-y-2 flex-1 overflow-y-auto max-h-[380px]">
            {actionLogs.map((log) => (
              <div
                key={log.id}
                className="p-2.5 rounded bg-black border border-zinc-800 text-xs font-mono space-y-1"
              >
                <div className="flex items-center justify-between text-[11px] text-zinc-400">
                  <span className="font-semibold text-zinc-100">{log.incidentId}</span>
                  <span>{log.timestamp}</span>
                </div>
                <div className="text-zinc-200 font-medium">{log.action}</div>
                <div className="text-[10px] text-zinc-500">Operator: {log.analyst}</div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
