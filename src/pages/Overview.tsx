import React from 'react';
import {
  FileText,
  AlertTriangle,
  Flame,
  CheckCircle2,
  ArrowRight,
  ShieldAlert,
  Server,
  User,
  ExternalLink,
} from 'lucide-react';
import { StatCard } from '../components/StatCard';
import { SeverityBadge, StatusBadge } from '../components/Badge';
import { SeverityChart } from '../charts/SeverityChart';
import { ActivityTimelineChart } from '../charts/ActivityTimelineChart';
import {
  SecurityEngineResult,
  SecurityIncident,
  SecurityEvent,
} from '../security/security-types';
import { NavigationTab } from '../components/Sidebar';

interface OverviewProps {
  engineResult: SecurityEngineResult;
  onNavigate: (tab: NavigationTab) => void;
  onSelectIncident: (incidentId: string) => void;
  onSelectEvent: (event: SecurityEvent) => void;
}

export const Overview: React.FC<OverviewProps> = ({
  engineResult,
  onNavigate,
  onSelectIncident,
  onSelectEvent,
}) => {
  const { statistics, incidents, events } = engineResult;
  const recentEvents = [...events].slice(-8).reverse();
  const recentIncidents = [...incidents].slice(0, 5);

  return (
    <div className="p-4 sm:p-6 space-y-6 max-w-7xl mx-auto">
      {/* Top Banner / System Summary */}
      <div className="flex flex-col md:flex-row items-start md:items-center justify-between pb-2 border-b border-zinc-800 gap-4">
        <div>
          <h1 className="text-xl font-bold font-mono text-zinc-100 flex items-center gap-2">
            <ShieldAlert className="w-5 h-5 text-zinc-300" />
            SECURITY OPERATIONS COMMAND
          </h1>
          <p className="text-xs text-zinc-400 font-mono mt-0.5">
            SENTINELX LITE — From Raw Security Logs to Evidence-Driven Incident Investigation
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button
            onClick={() => onNavigate('logs')}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-mono font-medium text-zinc-300 bg-zinc-900 hover:bg-zinc-800 border border-zinc-700 transition"
          >
            <span>View All Logs</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
          <button
            onClick={() => onNavigate('investigations')}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-mono font-medium text-white bg-zinc-800 hover:bg-zinc-700 border border-zinc-600 transition shadow-sm"
          >
            <span>Incident Workspace</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* Primary KPI Stat Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          label="Total Events Analyzed"
          value={statistics.totalEvents}
          icon={FileText}
          subtext="Telemetry records"
          variant="default"
        />
        <StatCard
          label="Suspicious Alerts"
          value={statistics.suspiciousAlerts}
          icon={AlertTriangle}
          subtext="Rule matches"
          variant={statistics.suspiciousAlerts > 0 ? 'warning' : 'default'}
        />
        <StatCard
          label="Critical Incidents"
          value={statistics.criticalIncidents}
          icon={Flame}
          subtext="High risk threat chains"
          variant={statistics.criticalIncidents > 0 ? 'critical' : 'default'}
        />
        <StatCard
          label="Resolved Incidents"
          value={statistics.resolvedIncidents}
          icon={CheckCircle2}
          subtext="Contained threats"
          variant="safe"
        />
      </div>

      {/* Mid Section: Severity Distribution + Activity Timeline */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Severity Distribution */}
        <div className="lg:col-span-5 rounded-md border border-zinc-800 bg-[#09090b] p-4">
          <div className="flex items-center justify-between pb-3 border-b border-zinc-800/80">
            <div>
              <h2 className="text-xs font-mono uppercase tracking-wider font-semibold text-zinc-200">
                Severity Distribution
              </h2>
              <p className="text-[11px] font-mono text-zinc-400">Classification of ingested events</p>
            </div>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-zinc-900 text-zinc-300 border border-zinc-700">
              {statistics.totalEvents} Total
            </span>
          </div>
          <div className="mt-3">
            <SeverityChart data={statistics.severityDistribution} />
          </div>
        </div>

        {/* Detection Activity Timeline */}
        <div className="lg:col-span-7 rounded-md border border-zinc-800 bg-[#09090b] p-4">
          <div className="flex items-center justify-between pb-3 border-b border-zinc-800/80">
            <div>
              <h2 className="text-xs font-mono uppercase tracking-wider font-semibold text-zinc-200">
                Detection Activity Timeline
              </h2>
              <p className="text-[11px] font-mono text-zinc-400">Events ingest volume vs alert triggers</p>
            </div>
            <div className="flex items-center gap-3 text-[11px] font-mono">
              <span className="flex items-center gap-1.5 text-zinc-300">
                <span className="w-2 h-2 rounded-full bg-zinc-300" /> Events
              </span>
              <span className="flex items-center gap-1.5 text-red-400">
                <span className="w-2 h-2 rounded-full bg-red-400" /> Alerts
              </span>
            </div>
          </div>
          <div className="mt-3">
            <ActivityTimelineChart data={statistics.activityTimeline} />
          </div>
        </div>
      </div>

      {/* Bottom Section: Recent Incidents & Recent Telemetry Events */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Recent Security Incidents */}
        <div className="lg:col-span-7 rounded-md border border-zinc-800 bg-[#09090b] p-4 flex flex-col">
          <div className="flex items-center justify-between pb-3 border-b border-zinc-800/80">
            <div className="flex items-center gap-2">
              <Flame className="w-4 h-4 text-red-400" />
              <h2 className="text-xs font-mono uppercase tracking-wider font-semibold text-zinc-200">
                Recent Security Incidents
              </h2>
            </div>
            <button
              onClick={() => onNavigate('investigations')}
              className="text-xs font-mono text-zinc-400 hover:text-white flex items-center gap-1"
            >
              <span>View all ({incidents.length})</span>
              <ExternalLink className="w-3 h-3" />
            </button>
          </div>

          <div className="mt-3 divide-y divide-zinc-850 divide-zinc-800/60 overflow-y-auto max-h-[360px]">
            {recentIncidents.length === 0 ? (
              <div className="py-8 text-center text-xs font-mono text-zinc-500">
                No active security incidents detected.
              </div>
            ) : (
              recentIncidents.map((inc: SecurityIncident) => (
                <div
                  key={inc.id}
                  className="py-3 px-2 rounded hover:bg-zinc-900/60 transition flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3"
                >
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-mono font-bold text-zinc-100">{inc.id}</span>
                      <SeverityBadge severity={inc.severity} />
                      <StatusBadge status={inc.status} />
                    </div>
                    <div className="text-xs font-medium text-zinc-200 line-clamp-1">{inc.title}</div>
                    <div className="flex items-center gap-3 text-[11px] font-mono text-zinc-400">
                      <span className="flex items-center gap-1">
                        <User className="w-3 h-3 text-zinc-400" />
                        {inc.affectedUsername}
                      </span>
                      <span>•</span>
                      <span className="flex items-center gap-1">
                        <Server className="w-3 h-3 text-zinc-400" />
                        {inc.targetHostname}
                      </span>
                      <span>•</span>
                      <span>IP: {inc.sourceIp}</span>
                    </div>
                  </div>

                  <div className="flex items-center gap-3 shrink-0 self-end sm:self-center">
                    <div className="text-right font-mono">
                      <div className="text-[10px] text-zinc-500">RISK SCORE</div>
                      <div
                        className={`text-sm font-bold ${
                          inc.riskScore >= 80
                            ? 'text-red-400'
                            : inc.riskScore >= 50
                            ? 'text-amber-400'
                            : 'text-zinc-200'
                        }`}
                      >
                        {inc.riskScore}/100
                      </div>
                    </div>
                    <button
                      onClick={() => onSelectIncident(inc.id)}
                      className="px-2.5 py-1.5 rounded text-xs font-mono bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-zinc-700 transition"
                    >
                      Investigate
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Recent Telemetry Stream */}
        <div className="lg:col-span-5 rounded-md border border-zinc-800 bg-[#09090b] p-4 flex flex-col">
          <div className="flex items-center justify-between pb-3 border-b border-zinc-800/80">
            <div className="flex items-center gap-2">
              <FileText className="w-4 h-4 text-zinc-300" />
              <h2 className="text-xs font-mono uppercase tracking-wider font-semibold text-zinc-200">
                Recent Security Events
              </h2>
            </div>
            <button
              onClick={() => onNavigate('logs')}
              className="text-xs font-mono text-zinc-400 hover:text-white flex items-center gap-1"
            >
              <span>Inspect Logs</span>
              <ExternalLink className="w-3 h-3" />
            </button>
          </div>

          <div className="mt-3 divide-y divide-zinc-850 divide-zinc-800/60 overflow-y-auto max-h-[360px]">
            {recentEvents.length === 0 ? (
              <div className="py-8 text-center text-xs font-mono text-zinc-500">
                No telemetry events loaded.
              </div>
            ) : (
              recentEvents.map((evt: SecurityEvent, idx: number) => (
                <div
                  key={`${evt.id}-${idx}`}
                  onClick={() => onSelectEvent(evt)}
                  className="py-2.5 px-2 rounded hover:bg-zinc-900/60 cursor-pointer transition flex items-center justify-between gap-3 text-xs"
                >
                  <div className="space-y-0.5 truncate">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-zinc-400 text-[11px]">{evt.id}</span>
                      <SeverityBadge severity={evt.severity} />
                      <span className="font-mono text-[10px] text-zinc-500">
                        {evt.timestamp.slice(11, 19)}
                      </span>
                    </div>
                    <div className="font-mono text-zinc-200 truncate">{evt.eventType}</div>
                    <div className="text-[11px] font-mono text-zinc-400 truncate">
                      {evt.username} @ {evt.hostname} ({evt.sourceIp})
                    </div>
                  </div>
                  <ArrowRight className="w-3.5 h-3.5 text-zinc-500 shrink-0" />
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
