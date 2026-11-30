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
} from 'lucide-react';
import { SeverityBadge, StatusBadge } from '../components/Badge';
import { SecurityIncident, SecurityEvent } from '../security/security-types';
import { NavigationTab } from '../components/Sidebar';

interface InvestigationsProps {
  incidents: SecurityIncident[];
  selectedIncidentId?: string | null;
  onSelectIncident: (id: string) => void;
  onNavigate: (tab: NavigationTab) => void;
  onInspectEvent: (event: SecurityEvent) => void;
}

export const Investigations: React.FC<InvestigationsProps> = ({
  incidents,
  selectedIncidentId,
  onSelectIncident,
  onNavigate,
  onInspectEvent,
}) => {
  // Local active incident selection
  const [activeId, setActiveId] = useState<string>(
    selectedIncidentId || incidents[0]?.id || ''
  );

  // Completed checklist tracking stored in local state
  const [completedSteps, setCompletedSteps] = useState<Record<string, boolean>>({});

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

  return (
    <div className="p-4 sm:p-6 space-y-6 max-w-7xl mx-auto">
      {/* Incident Switcher Bar */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between pb-3 border-b border-zinc-800 gap-3">
        <div>
          <h1 className="text-xl font-bold font-mono text-zinc-100 flex items-center gap-2">
            <Crosshair className="w-5 h-5 text-zinc-300" />
            INCIDENT INVESTIGATION WORKSPACE
          </h1>
          <p className="text-xs text-zinc-400 font-mono mt-0.5">
            Deep-dive forensic evidence, MITRE ATT&CK killchain analysis & response workflows
          </p>
        </div>

        {/* Incident Dropdown */}
        <div className="flex items-center gap-2 w-full sm:w-auto">
          <span className="text-xs font-mono text-zinc-400 shrink-0">Incident:</span>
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
                {inc.id} — {inc.title.slice(0, 45)}... ({inc.severity})
              </option>
            ))}
          </select>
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

          {/* Risk Score Pill & Response link */}
          <div className="flex items-center gap-4">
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

            <button
              onClick={() => onNavigate('response')}
              className="flex items-center gap-2 px-4 py-3 rounded text-xs font-mono font-bold bg-red-600 hover:bg-red-500 text-white shadow-lg shadow-red-950/40 transition"
            >
              <ShieldAlert className="w-4 h-4" />
              <span>Response Actions</span>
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
            {activeIncident.mitreTactics.length} Techniques Detected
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

      {/* Investigation Narrative & Response Steps */}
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
            <span>Detection Confidence: <strong className="text-emerald-400">High (98%)</strong></span>
            <span>Analyst Scope: <strong className="text-zinc-200">{activeIncident.affectedUsername}</strong></span>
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
    </div>
  );
};
