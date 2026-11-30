import React, { useState, useEffect } from 'react';
import {
  Crosshair,
  ShieldAlert,
  User,
  Server,
  Globe,
  Clock,
  CheckSquare,
  Square,
  Layers,
  ArrowRight,
  Terminal,
  FileText,
  HelpCircle,
  CheckCircle2,
  Download,
  FileDown,
  Sparkles,
  Search,
  MessageSquare,
  Copy,
  Check,
} from 'lucide-react';
import { SeverityBadge, StatusBadge } from '../components/Badge';
import {
  SecurityIncident,
  SecurityEvent,
  AnalystDecision,
  IncidentStatus,
} from '../security/security-types';
import { NavigationTab } from '../components/Sidebar';
import { EvidenceRelationshipGraph } from '../components/investigation/EvidenceRelationshipGraph';
import { generateEvidenceIntelligence } from '../security/evidence-intelligence';
import {
  buildInvestigationReport,
  formatInvestigationReportAsMarkdown,
  downloadFile,
} from '../security/investigation-report';

interface InvestigationsProps {
  incidents: SecurityIncident[];
  selectedIncidentId?: string | null;
  onSelectIncident: (id: string) => void;
  onNavigate: (tab: NavigationTab) => void;
  onInspectEvent: (event: SecurityEvent) => void;
  onUpdateIncidentStatus?: (
    incidentId: string,
    status: IncidentStatus,
    decision: AnalystDecision,
    reason?: string
  ) => void;
  rawEvents?: SecurityEvent[];
}

export const Investigations: React.FC<InvestigationsProps> = ({
  incidents,
  selectedIncidentId,
  onSelectIncident,
  onNavigate,
  onInspectEvent,
  onUpdateIncidentStatus,
  rawEvents = [],
}) => {
  // Local active incident selection
  const [activeId, setActiveId] = useState<string>(
    selectedIncidentId || incidents[0]?.id || ''
  );

  // Completed checklist tracking stored in local state
  const [completedSteps, setCompletedSteps] = useState<Record<string, boolean>>({});

  // Active section tab within Evidence Intelligence
  const [intelTab, setIntelTab] = useState<'STORY' | 'EVIDENCE_VS_COUNTER' | 'GRAPH' | 'NEXT_STEPS'>(() => {
    const params = new URLSearchParams(window.location.search);
    const sub = params.get('subtab');
    if (sub === 'counter') return 'EVIDENCE_VS_COUNTER';
    if (sub === 'graph') return 'GRAPH';
    if (sub === 'steps') return 'NEXT_STEPS';
    return 'STORY';
  });

  // Analyst Verdict Dialog Modal State
  const [verdictModalOpen, setVerdictModalOpen] = useState<boolean>(false);
  const [selectedDecision, setSelectedDecision] = useState<AnalystDecision>('TRUE_POSITIVE');
  const [verdictReason, setVerdictReason] = useState<string>('');
  const [copiedQuery, setCopiedQuery] = useState<string | null>(null);

  useEffect(() => {
    if (selectedIncidentId) {
      setActiveId(selectedIncidentId);
    } else if (incidents.length > 0 && !activeId) {
      setActiveId(incidents[0].id);
    }
  }, [selectedIncidentId, incidents, activeId]);

  const activeIncident = incidents.find((i) => i.id === activeId) || incidents[0];

  const toggleStep = (stepText: string) => {
    setCompletedSteps((prev) => ({
      ...prev,
      [stepText]: !prev[stepText],
    }));
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedQuery(text);
    setTimeout(() => setCopiedQuery(null), 2500);
  };

  if (!activeIncident) {
    return (
      <div className="p-12 text-center text-zinc-500 font-mono text-sm max-w-7xl mx-auto">
        <ShieldAlert className="w-12 h-12 text-zinc-700 mx-auto mb-3" />
        <h2 className="text-base font-semibold text-zinc-300">No Incidents to Investigate</h2>
        <p className="text-xs text-zinc-500 mt-1">
          Upload logs in the Log Analyzer or load the demo dataset to populate SOC incidents.
        </p>
      </div>
    );
  }

  // Ensure Evidence Intelligence layer is computed
  const intel = activeIncident.evidenceIntelligence || generateEvidenceIntelligence(activeIncident);

  // Export handlers
  const handleExportMarkdown = () => {
    const report = buildInvestigationReport(activeIncident, rawEvents);
    const md = formatInvestigationReportAsMarkdown(report, activeIncident);
    downloadFile(`SENTINELX-REPORT-${activeIncident.id}.md`, md, 'text/markdown');
  };

  const handleExportJSON = () => {
    const report = buildInvestigationReport(activeIncident, rawEvents);
    const jsonStr = JSON.stringify(report, null, 2);
    downloadFile(`SENTINELX-REPORT-${activeIncident.id}.json`, jsonStr, 'application/json');
  };

  const handleSaveVerdict = () => {
    if (!onUpdateIncidentStatus) return;

    let targetStatus: IncidentStatus = 'INVESTIGATING';
    if (selectedDecision === 'FALSE_POSITIVE') targetStatus = 'FALSE_POSITIVE';
    else if (selectedDecision === 'RESOLVE') targetStatus = 'RESOLVED';
    else if (selectedDecision === 'ESCALATE') targetStatus = 'ESCALATED';
    else targetStatus = 'INVESTIGATING';

    onUpdateIncidentStatus(
      activeIncident.id,
      targetStatus,
      selectedDecision,
      verdictReason.trim() || undefined
    );

    setVerdictModalOpen(false);
  };

  return (
    <div className="p-4 sm:p-6 space-y-6 max-w-7xl mx-auto">
      {/* Incident Switcher & Export Bar */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between pb-3 border-b border-zinc-800 gap-3">
        <div>
          <h1 className="text-xl font-bold font-mono text-zinc-100 flex items-center gap-2">
            <Crosshair className="w-5 h-5 text-zinc-300" />
            INCIDENT INVESTIGATION WORKSPACE
          </h1>
          <p className="text-xs text-zinc-400 font-mono mt-0.5">
            Evidence-driven incident reconstruction, hypothesis evaluation & investigative guidance
          </p>
        </div>

        {/* Incident Dropdown & Export Controls */}
        <div className="flex items-center gap-2 w-full sm:w-auto flex-wrap">
          <select
            value={activeIncident.id}
            onChange={(e) => {
              setActiveId(e.target.value);
              onSelectIncident(e.target.value);
            }}
            className="bg-black border border-zinc-700 rounded px-3 py-1.5 text-xs font-mono font-semibold text-zinc-100 focus:outline-none focus:border-zinc-500 w-full sm:w-auto"
          >
            {incidents.map((inc) => (
              <option key={inc.id} value={inc.id}>
                {inc.id} — {inc.title.slice(0, 40)}... ({inc.severity})
              </option>
            ))}
          </select>

          {/* Export Report Actions */}
          <div className="flex items-center gap-1.5">
            <button
              onClick={handleExportMarkdown}
              title="Download full evidence report as Markdown"
              className="flex items-center gap-1 px-2.5 py-1.5 rounded bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-xs font-mono text-zinc-300 transition"
            >
              <FileDown className="w-3.5 h-3.5 text-zinc-400" />
              <span>Report (MD)</span>
            </button>
            <button
              onClick={handleExportJSON}
              title="Export report as structured JSON"
              className="flex items-center gap-1 px-2.5 py-1.5 rounded bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-xs font-mono text-zinc-300 transition"
            >
              <Download className="w-3.5 h-3.5 text-zinc-400" />
              <span>JSON</span>
            </button>
          </div>
        </div>
      </div>

      {/* Incident Header Card */}
      <div className="rounded-md border border-zinc-800 bg-[#09090b] p-5 space-y-4">
        <div className="flex flex-col lg:flex-row items-start lg:items-center justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex items-center gap-3 flex-wrap">
              <span className="text-lg font-bold font-mono text-zinc-100">{activeIncident.id}</span>
              <SeverityBadge severity={activeIncident.severity} size="md" />
              <StatusBadge status={activeIncident.status} />
              <span className="text-xs font-mono text-zinc-400">
                Created: {activeIncident.createdAt.replace('T', ' ').slice(0, 19)}
              </span>
            </div>
            <h2 className="text-base font-bold text-zinc-100">{activeIncident.title}</h2>
          </div>

          {/* Threat Score, Verdict and Response link */}
          <div className="flex items-center gap-3 flex-wrap">
            <div className="px-4 py-2 rounded bg-black border border-zinc-800 text-center font-mono">
              <div className="text-[10px] text-zinc-500 uppercase tracking-wider">THREAT SCORE</div>
              <div
                className={`text-2xl font-black ${
                  activeIncident.riskScore >= 80
                    ? 'text-red-400'
                    : activeIncident.riskScore >= 50
                    ? 'text-amber-400'
                    : 'text-zinc-200'
                }`}
              >
                {activeIncident.riskScore}
                <span className="text-xs text-zinc-500 font-normal">/100</span>
              </div>
            </div>

            {/* Verdict Button */}
            <button
              onClick={() => {
                setSelectedDecision(activeIncident.analystClassification?.decision || 'TRUE_POSITIVE');
                setVerdictReason(activeIncident.analystClassification?.reason || '');
                setVerdictModalOpen(true);
              }}
              className="flex items-center gap-1.5 px-3 py-3 rounded text-xs font-mono font-semibold bg-zinc-900 hover:bg-zinc-850 text-zinc-200 border border-zinc-700 transition"
            >
              <MessageSquare className="w-3.5 h-3.5 text-zinc-400" />
              <span>
                {activeIncident.analystClassification ? 'Update Verdict' : 'Record Verdict'}
              </span>
            </button>

            <button
              onClick={() => onNavigate('response')}
              className="flex items-center gap-2 px-4 py-3 rounded text-xs font-mono font-bold bg-red-600 hover:bg-red-500 text-white shadow-lg shadow-red-950/40 transition"
            >
              <ShieldAlert className="w-4 h-4" />
              <span>Response Center</span>
            </button>
          </div>
        </div>

        {/* Affected Entities Chips */}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-3 border-t border-zinc-800/80 text-xs font-mono">
          <div className="flex items-center gap-2 p-2 rounded bg-black border border-zinc-800">
            <User className="w-4 h-4 text-zinc-300 shrink-0" />
            <div className="truncate">
              <span className="text-zinc-500 text-[10px] block">AFFECTED USER</span>
              <span className="text-zinc-200 font-semibold">{activeIncident.affectedUsername}</span>
            </div>
          </div>

          <div className="flex items-center gap-2 p-2 rounded bg-black border border-zinc-800">
            <Globe className="w-4 h-4 text-amber-400 shrink-0" />
            <div className="truncate">
              <span className="text-zinc-500 text-[10px] block">PRIMARY SOURCE IP</span>
              <span className="text-zinc-200 font-semibold">{activeIncident.sourceIp}</span>
            </div>
          </div>

          <div className="flex items-center gap-2 p-2 rounded bg-black border border-zinc-800">
            <Server className="w-4 h-4 text-purple-400 shrink-0" />
            <div className="truncate">
              <span className="text-zinc-500 text-[10px] block">TARGET ASSET</span>
              <span className="text-zinc-200 font-semibold">{activeIncident.targetHostname}</span>
            </div>
          </div>
        </div>

        {/* Analyst Verdict Banner (if already recorded) */}
        {activeIncident.analystClassification && (
          <div className="p-3 rounded bg-black border border-zinc-700 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-2 text-xs font-mono">
            <div className="flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-blue-400 shrink-0" />
              <span className="text-zinc-300">
                Analyst Classification:{' '}
                <strong className="text-blue-300 uppercase">
                  {activeIncident.analystClassification.decision.replace(/_/g, ' ')}
                </strong>
                {activeIncident.analystClassification.reason && (
                  <span className="text-zinc-400"> — "{activeIncident.analystClassification.reason}"</span>
                )}
              </span>
            </div>
            <span className="text-[10px] text-zinc-500">
              Logged by {activeIncident.analystClassification.analystId} at{' '}
              {activeIncident.analystClassification.decidedAt.slice(11, 19)} UTC
            </span>
          </div>
        )}
      </div>

      {/* ========================================================================= */}
      {/* SIGNATURE FEATURE: EVIDENCE INTELLIGENCE ENGINE                          */}
      {/* ========================================================================= */}
      <div className="rounded-md border border-zinc-800 bg-[#09090b] p-5 space-y-5">
        {/* Section Header */}
        <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between pb-3 border-b border-zinc-800 gap-3">
          <div className="flex items-center gap-2.5">
            <Sparkles className="w-5 h-5 text-amber-400" />
            <div>
              <h2 className="text-sm font-bold font-mono uppercase tracking-wider text-zinc-100 flex items-center gap-2">
                EVIDENCE INTELLIGENCE ENGINE
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-amber-500/10 text-amber-300 border border-amber-500/30">
                  EXPLAINABLE FORENSICS
                </span>
              </h2>
              <p className="text-[11px] text-zinc-400 font-mono mt-0.5">
                Attack reconstruction, evidence vs. counter-evidence, investigation gaps & next best actions
              </p>
            </div>
          </div>

          {/* Navigation Sub-Tabs */}
          <div className="flex items-center gap-1.5 flex-wrap">
            <button
              onClick={() => setIntelTab('STORY')}
              className={`px-3 py-1.5 rounded text-xs font-mono font-semibold transition ${
                intelTab === 'STORY'
                  ? 'bg-zinc-800 text-zinc-100 border border-zinc-600'
                  : 'bg-black text-zinc-400 hover:text-zinc-200 border border-zinc-800'
              }`}
            >
              Attack Story
            </button>
            <button
              onClick={() => setIntelTab('EVIDENCE_VS_COUNTER')}
              className={`px-3 py-1.5 rounded text-xs font-mono font-semibold transition ${
                intelTab === 'EVIDENCE_VS_COUNTER'
                  ? 'bg-zinc-800 text-zinc-100 border border-zinc-600'
                  : 'bg-black text-zinc-400 hover:text-zinc-200 border border-zinc-800'
              }`}
            >
              Evidence vs. Counter-Evidence
            </button>
            <button
              onClick={() => setIntelTab('GRAPH')}
              className={`px-3 py-1.5 rounded text-xs font-mono font-semibold transition ${
                intelTab === 'GRAPH'
                  ? 'bg-zinc-800 text-zinc-100 border border-zinc-600'
                  : 'bg-black text-zinc-400 hover:text-zinc-200 border border-zinc-800'
              }`}
            >
              Relationship Graph
            </button>
            <button
              onClick={() => setIntelTab('NEXT_STEPS')}
              className={`px-3 py-1.5 rounded text-xs font-mono font-semibold transition ${
                intelTab === 'NEXT_STEPS'
                  ? 'bg-zinc-800 text-zinc-100 border border-zinc-600'
                  : 'bg-black text-zinc-400 hover:text-zinc-200 border border-zinc-800'
              }`}
            >
              Next Best Actions ({intel.nextBestActions.length})
            </button>
          </div>
        </div>

        {/* Investigation Confidence Assessment Card */}
        <div className="p-4 rounded bg-black border border-zinc-800 space-y-3 font-mono">
          <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <span className="text-xs text-zinc-400 uppercase tracking-wider">
                Investigation Confidence Assessment:
              </span>
              <span
                className={`px-2.5 py-1 rounded text-xs font-bold border ${intel.confidenceAssessment.badgeColor}`}
              >
                {intel.confidenceAssessment.label} ({intel.confidenceAssessment.score}%)
              </span>
            </div>

            {/* Criteria Badges */}
            <div className="flex items-center gap-2 flex-wrap text-[10px]">
              <span className="px-2 py-0.5 rounded bg-zinc-900 border border-zinc-800 text-zinc-300">
                Categories: {intel.confidenceAssessment.criteria.distinctEvidenceCategories}/4
              </span>
              <span className="px-2 py-0.5 rounded bg-zinc-900 border border-zinc-800 text-zinc-300">
                Timeline Coherence:{' '}
                {intel.confidenceAssessment.criteria.chronologicalCoherence ? (
                  <strong className="text-emerald-400">VERIFIED</strong>
                ) : (
                  <strong className="text-zinc-400">PARTIAL</strong>
                )}
              </span>
              <span className="px-2 py-0.5 rounded bg-zinc-900 border border-zinc-800 text-zinc-300">
                Identity Continuity:{' '}
                {intel.confidenceAssessment.criteria.identityContinuity ? (
                  <strong className="text-emerald-400">UNBROKEN</strong>
                ) : (
                  <strong className="text-amber-400">SPLIT</strong>
                )}
              </span>
              <span className="px-2 py-0.5 rounded bg-zinc-900 border border-zinc-800 text-zinc-300">
                Investigation Gaps: {intel.confidenceAssessment.criteria.missingContextGapsCount} Identified
              </span>
            </div>
          </div>

          <p className="text-xs text-zinc-300 leading-relaxed pt-2 border-t border-zinc-850">
            <strong className="text-zinc-100">{intel.confidenceAssessment.headline}:</strong>{' '}
            {intel.confidenceAssessment.rationale}
          </p>
        </div>

        {/* Tab 1: Attack Story Reconstruction */}
        {intelTab === 'STORY' && (
          <div className="space-y-4">
            <div className="flex items-center justify-between text-xs font-mono text-zinc-400 pb-1">
              <span>CHRONOLOGICAL ATTACK CHAIN RECONSTRUCTION ({intel.attackStory.length} STEPS)</span>
              <span className="text-[11px] text-zinc-500">
                Verified from telemetry; connections bounded by user & source IP continuity
              </span>
            </div>

            <div className="space-y-3">
              {intel.attackStory.map((step) => {
                let phaseBadgeClass = 'bg-zinc-900 text-zinc-300 border-zinc-700';
                if (step.phase === 'RECON_BRUTEFORCE') {
                  phaseBadgeClass = 'bg-amber-950/40 text-amber-300 border-amber-800/50';
                } else if (step.phase === 'INITIAL_ACCESS') {
                  phaseBadgeClass = 'bg-orange-950/40 text-orange-300 border-orange-800/50';
                } else if (step.phase === 'PRIVILEGE_ESCALATION') {
                  phaseBadgeClass = 'bg-red-950/50 text-red-300 border-red-800/50';
                } else if (step.phase === 'RESOURCE_EXPLOIT') {
                  phaseBadgeClass = 'bg-purple-950/50 text-purple-300 border-purple-800/50';
                }

                return (
                  <div
                    key={step.stepNumber}
                    className="p-4 rounded bg-black border border-zinc-800 hover:border-zinc-700 transition space-y-2.5 font-mono"
                  >
                    <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-2">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="w-6 h-6 rounded-full bg-zinc-800 border border-zinc-700 flex items-center justify-center text-xs font-bold text-zinc-200">
                          {step.stepNumber}
                        </span>
                        <span className={`px-2 py-0.5 rounded text-[11px] font-bold border ${phaseBadgeClass}`}>
                          {step.phaseLabel}
                        </span>
                        <span className="text-xs font-bold text-zinc-200">{step.eventId}</span>
                        {step.ruleId && (
                          <span className="px-1.5 py-0.5 rounded bg-red-950/40 text-red-400 text-[10px] border border-red-800/40">
                            {step.ruleId}
                          </span>
                        )}
                      </div>

                      <div className="flex items-center gap-2 text-xs text-zinc-400">
                        <Clock className="w-3.5 h-3.5 text-zinc-500" />
                        <span>{step.timestamp.slice(11, 19)} UTC</span>
                      </div>
                    </div>

                    <div className="text-xs text-zinc-200 font-semibold">{step.description}</div>

                    {/* Why it matters & Verified fact */}
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-2 border-t border-zinc-850 text-xs">
                      <div className="p-2.5 rounded bg-zinc-950 border border-zinc-850 space-y-1">
                        <span className="text-[10px] text-amber-400 uppercase tracking-wider block">
                          WHY IT MATTERS:
                        </span>
                        <p className="text-zinc-300 text-[11px] leading-relaxed">{step.whyItMatters}</p>
                      </div>

                      <div className="p-2.5 rounded bg-zinc-950 border border-zinc-850 space-y-1">
                        <span className="text-[10px] text-emerald-400 uppercase tracking-wider block">
                          VERIFIED FACTUAL EVIDENCE:
                        </span>
                        <p className="text-zinc-300 text-[11px] leading-relaxed">{step.verifiedFact}</p>
                      </div>
                    </div>

                    {/* Footer with previous/next link references & Log inspect */}
                    <div className="flex items-center justify-between pt-2 border-t border-zinc-850 text-[11px] text-zinc-500">
                      <div className="flex items-center gap-3">
                        {step.previousEventId && (
                          <span>
                            Prev: <strong className="text-zinc-400">{step.previousEventId}</strong>
                          </span>
                        )}
                        {step.nextEventId && (
                          <span>
                            Next: <strong className="text-zinc-400">{step.nextEventId}</strong>
                          </span>
                        )}
                      </div>

                      <button
                        onClick={() => {
                          const evt = rawEvents.find((e) => e.id === step.eventId);
                          if (evt) onInspectEvent(evt);
                        }}
                        className="text-xs text-zinc-300 hover:text-white flex items-center gap-1"
                      >
                        <span>Inspect Raw Record</span>
                        <ArrowRight className="w-3 h-3" />
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* Tab 2: Evidence vs. Counter-Evidence */}
        {intelTab === 'EVIDENCE_VS_COUNTER' && (
          <div className="space-y-4">
            <div className="text-xs font-mono text-zinc-400 pb-1 flex items-center justify-between">
              <span>EVIDENCE VS. COUNTER-EVIDENCE MATRIX</span>
              <span className="text-[11px] text-zinc-500">
                Separating verified facts from hypotheses to challenge
              </span>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 font-mono">
              {/* Column 1: Supporting Evidence */}
              <div className="rounded border border-zinc-800 bg-black p-4 space-y-3">
                <div className="flex items-center justify-between pb-2 border-b border-zinc-800">
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                    <h3 className="text-xs uppercase font-bold text-zinc-100">1. Supporting Evidence</h3>
                  </div>
                  <span className="text-[10px] text-zinc-500">
                    {intel.supportingEvidence.length} Findings
                  </span>
                </div>

                <div className="space-y-3">
                  {intel.supportingEvidence.map((item) => (
                    <div
                      key={item.id}
                      className="p-3 rounded bg-[#09090b] border border-zinc-850 space-y-2 text-xs"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-bold text-zinc-200">{item.title}</span>
                        <SeverityBadge severity={item.severity} />
                      </div>
                      <p className="text-zinc-400 text-[11px]">{item.finding}</p>
                      <div className="pt-2 border-t border-zinc-800 text-[10px] text-zinc-500 space-y-1">
                        <div>
                          Fact: <span className="text-zinc-300">{item.verifiableFact}</span>
                        </div>
                        <div>
                          Events: {item.eventIds.map((id) => (
                            <span
                              key={id}
                              onClick={() => {
                                const evt = rawEvents.find((e) => e.id === id);
                                if (evt) onInspectEvent(evt);
                              }}
                              className="inline-block px-1 py-0.5 rounded bg-zinc-900 text-zinc-300 mr-1 cursor-pointer hover:text-white"
                            >
                              {id}
                            </span>
                          ))}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Column 2: Potential Benign Explanations (Hypotheses) */}
              <div className="rounded border border-zinc-800 bg-black p-4 space-y-3">
                <div className="flex items-center justify-between pb-2 border-b border-zinc-800">
                  <div className="flex items-center gap-2">
                    <HelpCircle className="w-4 h-4 text-amber-400" />
                    <h3 className="text-xs uppercase font-bold text-zinc-100">2. Benign Hypotheses</h3>
                  </div>
                  <span className="text-[10px] text-zinc-500">
                    {intel.potentialBenignExplanations.length} Hypotheses
                  </span>
                </div>

                <div className="space-y-3">
                  {intel.potentialBenignExplanations.map((hyp) => (
                    <div
                      key={hyp.id}
                      className="p-3 rounded bg-[#09090b] border border-amber-900/40 space-y-2 text-xs"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-bold text-amber-300">{hyp.hypothesis}</span>
                        <span className="px-1.5 py-0.5 rounded bg-amber-950/60 text-amber-400 text-[9px] border border-amber-800/40 uppercase">
                          Hypothesis to Verify
                        </span>
                      </div>
                      <p className="text-zinc-400 text-[11px] leading-relaxed">{hyp.basis}</p>
                      <div className="pt-2 border-t border-zinc-800 text-[10px] text-zinc-500">
                        <strong className="text-zinc-300">Verification Test: </strong>
                        {hyp.verificationQuestion}
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Column 3: Missing Evidence (Investigation Gaps) */}
              <div className="rounded border border-zinc-800 bg-black p-4 space-y-3">
                <div className="flex items-center justify-between pb-2 border-b border-zinc-800">
                  <div className="flex items-center gap-2">
                    <Search className="w-4 h-4 text-purple-400" />
                    <h3 className="text-xs uppercase font-bold text-zinc-100">3. Missing Evidence</h3>
                  </div>
                  <span className="text-[10px] text-zinc-500">{intel.missingEvidence.length} Gaps</span>
                </div>

                <div className="space-y-3">
                  {intel.missingEvidence.map((gap) => (
                    <div
                      key={gap.id}
                      className="p-3 rounded bg-[#09090b] border border-purple-900/40 space-y-2 text-xs"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-bold text-purple-300">{gap.gapTitle}</span>
                        <span
                          className={`px-1.5 py-0.5 rounded text-[9px] uppercase border ${
                            gap.priority === 'CRITICAL'
                              ? 'bg-red-950/60 text-red-400 border-red-800/40'
                              : 'bg-purple-950/60 text-purple-400 border-purple-800/40'
                          }`}
                        >
                          {gap.priority}
                        </span>
                      </div>
                      <p className="text-zinc-300 text-[11px] font-semibold">
                        {gap.investigativeQuestion}
                      </p>
                      <p className="text-zinc-400 text-[11px] leading-relaxed">{gap.whyItMatters}</p>
                      <div className="pt-2 border-t border-zinc-800 text-[10px] text-zinc-400">
                        <span className="text-zinc-500 block">Diagnostic Query:</span>
                        <code className="text-zinc-300 bg-black p-1 rounded block mt-0.5 break-all">
                          {gap.diagnosticCheck}
                        </code>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Tab 3: Interactive Relationship Graph */}
        {intelTab === 'GRAPH' && (
          <EvidenceRelationshipGraph
            graphData={intel.graphData}
            onInspectEvent={onInspectEvent}
            rawEvents={rawEvents}
          />
        )}

        {/* Tab 4: Next Best Investigation Steps */}
        {intelTab === 'NEXT_STEPS' && (
          <div className="space-y-4 font-mono">
            <div className="flex items-center justify-between text-xs text-zinc-400 pb-1">
              <span>PRIORITIZED SOC INVESTIGATION ACTIONS ({intel.nextBestActions.length} STEPS)</span>
              <span className="text-[11px] text-zinc-500">
                Actionable steps derived deterministically from missing context & corroborated evidence
              </span>
            </div>

            <div className="space-y-3">
              {intel.nextBestActions.map((act) => (
                <div
                  key={act.rank}
                  className="p-4 rounded bg-black border border-zinc-800 hover:border-zinc-700 transition space-y-2 text-xs"
                >
                  <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-2">
                    <div className="flex items-center gap-2.5">
                      <span className="w-6 h-6 rounded bg-zinc-800 border border-zinc-700 text-zinc-200 font-bold flex items-center justify-center text-xs">
                        #{act.rank}
                      </span>
                      <span className="font-bold text-zinc-100">{act.action}</span>
                    </div>

                    <div className="flex items-center gap-2">
                      <span className="px-2 py-0.5 rounded bg-zinc-900 border border-zinc-800 text-[10px] text-zinc-400">
                        Target: <strong className="text-zinc-200">{act.targetEntity}</strong>
                      </span>
                      <span className="px-2 py-0.5 rounded bg-blue-950/40 border border-blue-800/40 text-[10px] text-blue-300 uppercase">
                        {act.category.replace(/_/g, ' ')}
                      </span>
                    </div>
                  </div>

                  <p className="text-zinc-400 text-[11px] leading-relaxed pl-8">
                    {act.rationale}
                  </p>

                  {act.suggestedCommandOrQuery && (
                    <div className="ml-8 mt-2 p-2.5 rounded bg-[#09090b] border border-zinc-850 flex items-center justify-between gap-2">
                      <code className="text-[11px] text-zinc-300 truncate">
                        {act.suggestedCommandOrQuery}
                      </code>
                      <button
                        onClick={() => copyToClipboard(act.suggestedCommandOrQuery!)}
                        className="px-2 py-1 rounded bg-zinc-900 hover:bg-zinc-800 text-[10px] text-zinc-300 flex items-center gap-1 border border-zinc-700 shrink-0"
                      >
                        {copiedQuery === act.suggestedCommandOrQuery ? (
                          <>
                            <Check className="w-3 h-3 text-emerald-400" /> Copied
                          </>
                        ) : (
                          <>
                            <Copy className="w-3 h-3" /> Copy Command
                          </>
                        )}
                      </button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* MITRE ATT&CK Matrix Mapping */}
      <div className="rounded-md border border-zinc-800 bg-[#09090b] p-4 space-y-3">
        <div className="flex items-center justify-between pb-2 border-b border-zinc-800/80">
          <div className="flex items-center gap-2">
            <Layers className="w-4 h-4 text-purple-400" />
            <h3 className="text-xs font-mono uppercase tracking-wider font-semibold text-zinc-200">
              MITRE ATT&CK Killchain Mapping
            </h3>
          </div>
          <span className="text-[10px] font-mono text-zinc-400">
            {activeIncident.mitreTactics.length} Techniques Detected (Suspected)
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          {activeIncident.mitreTactics.map((tech) => (
            <div
              key={tech.techniqueId}
              className="p-3 rounded bg-black border border-purple-900/40 hover:border-purple-700/60 transition space-y-1.5"
            >
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-purple-950/50 text-purple-300 font-bold border border-purple-800/40">
                  {tech.techniqueId}
                </span>
                <span className="text-[10px] font-mono text-zinc-400">{tech.tactic}</span>
              </div>
              <div className="text-xs font-semibold text-zinc-200">{tech.techniqueName}</div>
              <p className="text-[11px] text-zinc-400 leading-tight">{tech.description}</p>
            </div>
          ))}
        </div>
      </div>

      {/* Recommended Playbook & Investigation Assessment */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Narrative / Explanation */}
        <div className="lg:col-span-7 rounded-md border border-zinc-800 bg-[#09090b] p-4 flex flex-col justify-between">
          <div>
            <div className="flex items-center gap-2 pb-2 border-b border-zinc-800/80">
              <FileText className="w-4 h-4 text-zinc-300" />
              <h3 className="text-xs font-mono uppercase tracking-wider font-semibold text-zinc-200">
                Investigation Assessment & Correlated Explanation
              </h3>
            </div>
            <div className="mt-3 p-3 rounded bg-black border border-zinc-800 text-xs font-mono text-zinc-300 leading-relaxed space-y-2">
              <p>{activeIncident.explanation}</p>
              <div className="pt-2 border-t border-zinc-800 text-[11px] text-zinc-400">
                <span className="text-zinc-200 font-bold">Correlated Artifacts: </span>
                {activeIncident.alerts.length} distinct rules triggered across {activeIncident.relatedEvents.length} raw security event logs.
              </div>
            </div>
          </div>

          <div className="mt-4 flex items-center justify-between text-xs font-mono text-zinc-400 pt-2 border-t border-zinc-800/60">
            <span>
              Evidence Confidence:{' '}
              <strong className="text-emerald-400">{intel.confidenceAssessment.label}</strong>
            </span>
            <span>
              Analyst Scope: <strong className="text-zinc-200">{activeIncident.affectedUsername}</strong>
            </span>
          </div>
        </div>

        {/* Recommended Response Steps Checklist */}
        <div className="lg:col-span-5 rounded-md border border-zinc-800 bg-[#09090b] p-4 flex flex-col">
          <div className="flex items-center justify-between pb-2 border-b border-zinc-800/80">
            <div className="flex items-center gap-2">
              <CheckSquare className="w-4 h-4 text-emerald-400" />
              <h3 className="text-xs font-mono uppercase tracking-wider font-semibold text-zinc-200">
                Recommended Response Playbook
              </h3>
            </div>
            <span className="text-[10px] font-mono text-zinc-400">Checklist</span>
          </div>

          <div className="mt-3 space-y-2 flex-1 overflow-y-auto">
            {activeIncident.recommendedSteps.map((step, idx) => {
              const isChecked = !!completedSteps[step];
              return (
                <div
                  key={idx}
                  onClick={() => toggleStep(step)}
                  className={`p-2.5 rounded border transition cursor-pointer flex items-start gap-2.5 text-xs font-mono ${
                    isChecked
                      ? 'bg-emerald-950/20 border-emerald-500/30 text-emerald-300'
                      : 'bg-black border-zinc-800 text-zinc-300 hover:border-zinc-700'
                  }`}
                >
                  <button className="mt-0.5 shrink-0 text-zinc-400 hover:text-zinc-200">
                    {isChecked ? (
                      <CheckSquare className="w-4 h-4 text-emerald-400" />
                    ) : (
                      <Square className="w-4 h-4 text-zinc-500" />
                    )}
                  </button>
                  <span className={isChecked ? 'line-through text-zinc-500' : ''}>{step}</span>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Forensic Evidence Cards */}
      <div className="rounded-md border border-zinc-800 bg-[#09090b] p-4 space-y-3">
        <div className="flex items-center justify-between pb-2 border-b border-zinc-800/80">
          <div className="flex items-center gap-2">
            <Terminal className="w-4 h-4 text-amber-400" />
            <h3 className="text-xs font-mono uppercase tracking-wider font-semibold text-zinc-200">
              Corroborating Evidence Cards
            </h3>
          </div>
          <span className="text-[10px] font-mono text-zinc-400">
            {activeIncident.relatedEvents.length} Verified Evidence Points
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
          {activeIncident.relatedEvents.map((evt, idx) => (
            <div
              key={`${evt.id}-card-${idx}`}
              onClick={() => onInspectEvent(evt)}
              className="p-3 rounded bg-black border border-zinc-800 hover:border-zinc-600 cursor-pointer transition space-y-2 group"
            >
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs font-bold text-zinc-100">{evt.id}</span>
                <SeverityBadge severity={evt.severity} />
              </div>

              <div className="text-xs font-semibold text-zinc-200 font-mono truncate">
                {evt.eventType}
              </div>

              <p className="text-[11px] font-mono text-zinc-400 line-clamp-2 bg-zinc-950 p-1.5 rounded border border-zinc-850">
                {evt.rawMessage || JSON.stringify(evt.details)}
              </p>

              <div className="flex items-center justify-between pt-1 border-t border-zinc-800/60 text-[10px] font-mono text-zinc-400">
                <span>{evt.timestamp.slice(11, 19)} UTC</span>
                <span className="group-hover:text-zinc-100 flex items-center gap-0.5">
                  Inspect <ArrowRight className="w-2.5 h-2.5" />
                </span>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Chronological Event Timeline */}
      <div className="rounded-md border border-zinc-800 bg-[#09090b] p-4 space-y-4">
        <div className="flex items-center justify-between pb-2 border-b border-zinc-800/80">
          <div className="flex items-center gap-2">
            <Clock className="w-4 h-4 text-zinc-300" />
            <h3 className="text-xs font-mono uppercase tracking-wider font-semibold text-zinc-200">
              Attack Progression Timeline
            </h3>
          </div>
          <span className="text-[10px] font-mono text-zinc-400">Chronological Event Sequence</span>
        </div>

        <div className="relative pl-6 space-y-6 before:absolute before:left-2 before:top-2 before:bottom-2 before:w-0.5 before:bg-zinc-800">
          {activeIncident.relatedEvents
            .sort((a, b) => a.timestamp.localeCompare(b.timestamp))
            .map((evt, evtIdx) => (
              <div key={`${evt.id}-${evtIdx}`} className="relative group">
                <div
                  className={`absolute -left-6 top-1 w-3 h-3 rounded-full border-2 border-[#09090b] ${
                    evt.severity === 'CRITICAL'
                      ? 'bg-red-500 ring-2 ring-red-500/20'
                      : evt.severity === 'HIGH'
                      ? 'bg-orange-500'
                      : 'bg-zinc-400'
                  }`}
                />

                <div className="p-3 rounded bg-black border border-zinc-800 hover:border-zinc-700 transition flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs font-bold text-zinc-100">{evt.id}</span>
                      <span className="text-xs font-mono text-zinc-400">
                        {evt.timestamp.replace('T', ' ').slice(0, 19)} UTC
                      </span>
                      <SeverityBadge severity={evt.severity} />
                    </div>
                    <div className="text-xs font-mono text-zinc-200 font-semibold">
                      {evt.eventType} — <span className="text-zinc-400 font-normal">{evt.rawMessage}</span>
                    </div>
                  </div>

                  <button
                    onClick={() => onInspectEvent(evt)}
                    className="px-2.5 py-1 rounded bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-xs font-mono text-zinc-200 shrink-0 self-end sm:self-center"
                  >
                    View Log
                  </button>
                </div>
              </div>
            ))}
        </div>
      </div>

      {/* Record Analyst Verdict Modal */}
      {verdictModalOpen && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-[#09090b] border border-zinc-700 rounded-lg max-w-lg w-full p-5 space-y-4 shadow-2xl font-mono">
            <div className="flex items-center justify-between pb-2 border-b border-zinc-800">
              <h3 className="text-sm font-bold text-zinc-100 flex items-center gap-2">
                <MessageSquare className="w-4 h-4 text-amber-400" />
                Record Analyst Determination
              </h3>
              <button
                onClick={() => setVerdictModalOpen(false)}
                className="text-zinc-500 hover:text-zinc-300 text-xs"
              >
                ✕
              </button>
            </div>

            <div className="space-y-3 text-xs">
              <div>
                <label className="text-zinc-300 block mb-1.5 font-semibold">Classification Verdict:</label>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  {(
                    [
                      { id: 'TRUE_POSITIVE', label: 'True Positive', color: 'text-amber-400' },
                      { id: 'FALSE_POSITIVE', label: 'False Positive', color: 'text-zinc-400' },
                      { id: 'NEEDS_MORE_INVESTIGATION', label: 'Needs More Investigation', color: 'text-blue-400' },
                      { id: 'ESCALATE', label: 'Escalate Incident', color: 'text-purple-400' },
                      { id: 'RESOLVE', label: 'Resolve Incident', color: 'text-emerald-400' },
                    ] as const
                  ).map((opt) => (
                    <button
                      key={opt.id}
                      onClick={() => setSelectedDecision(opt.id)}
                      className={`p-2 rounded text-left border transition flex items-center justify-between ${
                        selectedDecision === opt.id
                          ? 'bg-zinc-800 border-zinc-500 font-bold text-white'
                          : 'bg-black border-zinc-800 text-zinc-400 hover:border-zinc-700'
                      }`}
                    >
                      <span className={opt.color}>{opt.label}</span>
                      {selectedDecision === opt.id && <Check className="w-3.5 h-3.5 text-zinc-200" />}
                    </button>
                  ))}
                </div>
              </div>

              <div className="space-y-1.5">
                <label className="text-zinc-300 block font-semibold">
                  Analyst Justification / Context Notes:
                </label>
                <textarea
                  value={verdictReason}
                  onChange={(e) => setVerdictReason(e.target.value)}
                  placeholder="State the investigative rationale for this verdict (e.g., Confirmed with user out-of-band / Corroborated with ITSM ticket)..."
                  rows={3}
                  className="w-full bg-black border border-zinc-700 rounded p-2 text-xs text-zinc-100 focus:outline-none focus:border-blue-500"
                />
                <p className="text-[10px] text-zinc-500">
                  Analyst decisions and notes are recorded as administrative determinations and do not alter underlying telemetry evidence.
                </p>
              </div>
            </div>

            <div className="flex items-center justify-end gap-2 pt-2 border-t border-zinc-800">
              <button
                onClick={() => setVerdictModalOpen(false)}
                className="px-3 py-1.5 rounded bg-zinc-900 hover:bg-zinc-800 text-xs text-zinc-300 border border-zinc-800"
              >
                Cancel
              </button>
              <button
                onClick={handleSaveVerdict}
                className="px-4 py-1.5 rounded bg-blue-600 hover:bg-blue-500 text-xs font-bold text-white shadow"
              >
                Save Determination
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
