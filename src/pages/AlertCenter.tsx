import React, { useState, useMemo } from 'react';
import {
  BellRing,
  Search,
  Filter,
  ArrowRight,
  Clock,
  User,
  Server,
  Layers,
} from 'lucide-react';
import { SeverityBadge, StatusBadge } from '../components/Badge';
import { SecurityAlert, SecurityIncident } from '../security/security-types';

interface AlertCenterProps {
  alerts: SecurityAlert[];
  incidents: SecurityIncident[];
  onInvestigateIncident: (incidentId: string) => void;
  onUpdateAlertStatus?: (alertId: string, status: 'NEW' | 'INVESTIGATING' | 'RESOLVED' | 'FALSE_POSITIVE') => void;
}

export const AlertCenter: React.FC<AlertCenterProps> = ({
  alerts,
  incidents,
  onInvestigateIncident,
}) => {
  const [searchTerm, setSearchTerm] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [statusFilter, setStatusFilter] = useState<string>('ALL');

  // Map each alert to its correlated incident (if any)
  const alertToIncidentMap = useMemo(() => {
    const map: Record<string, SecurityIncident> = {};
    for (const inc of incidents) {
      for (const alt of inc.alerts) {
        map[alt.id] = inc;
      }
    }
    return map;
  }, [incidents]);

  const filteredAlerts = useMemo(() => {
    return alerts.filter((alert) => {
      if (severityFilter !== 'ALL' && alert.severity !== severityFilter) {
        return false;
      }
      if (statusFilter !== 'ALL' && alert.status !== statusFilter) {
        return false;
      }
      if (searchTerm.trim()) {
        const q = searchTerm.toLowerCase();
        const matchesId = (alert.id || '').toLowerCase().includes(q);
        const matchesRule = (alert.ruleName || '').toLowerCase().includes(q);
        const matchesUser = (alert.username || '').toLowerCase().includes(q);
        const matchesIp = (alert.sourceIp || '').includes(q);
        const matchesExp = (alert.explanation || '').toLowerCase().includes(q);
        return matchesId || matchesRule || matchesUser || matchesIp || matchesExp;
      }
      return true;
    });
  }, [alerts, searchTerm, severityFilter, statusFilter]);

  return (
    <div className="p-4 sm:p-6 space-y-6 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-col md:flex-row items-start md:items-center justify-between pb-2 border-b border-zinc-800 gap-4">
        <div>
          <h1 className="text-xl font-bold font-mono text-zinc-100 flex items-center gap-2">
            <BellRing className="w-5 h-5 text-amber-400" />
            SOC ALERT CENTER
          </h1>
          <p className="text-xs text-zinc-400 font-mono mt-0.5">
            Rule detection triggers, MITRE ATT&CK technique tags, and event correlations
          </p>
        </div>
        <div className="flex items-center gap-2 text-xs font-mono text-zinc-400">
          <span className="px-2.5 py-1 rounded bg-black border border-zinc-800">
            Total Alerts: <span className="text-zinc-100 font-bold">{alerts.length}</span>
          </span>
          <span className="px-2.5 py-1 rounded bg-red-950/40 text-red-400 border border-red-900/50">
            Critical: <span className="font-bold">{alerts.filter((a) => a.severity === 'CRITICAL').length}</span>
          </span>
        </div>
      </div>

      {/* Toolbar / Filters */}
      <div className="rounded-md border border-zinc-800 bg-[#09090b] p-4 flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3">
        <div className="relative flex-1">
          <Search className="w-4 h-4 absolute left-3 top-2.5 text-zinc-400" />
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            placeholder="Search alerts by rule, username, IP or explanation..."
            className="w-full bg-black border border-zinc-800 rounded pl-9 pr-3 py-1.5 text-xs font-mono text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-zinc-500"
          />
        </div>

        <div className="flex items-center gap-3 flex-wrap">
          <div className="flex items-center gap-1.5 text-xs font-mono text-zinc-400">
            <Filter className="w-3.5 h-3.5" />
            <span>Severity:</span>
          </div>
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="bg-black border border-zinc-800 rounded px-2.5 py-1.5 text-xs font-mono text-zinc-200 focus:outline-none focus:border-zinc-500"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>

          <div className="flex items-center gap-1.5 text-xs font-mono text-zinc-400">
            <span>Status:</span>
          </div>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="bg-black border border-zinc-800 rounded px-2.5 py-1.5 text-xs font-mono text-zinc-200 focus:outline-none focus:border-zinc-500"
          >
            <option value="ALL">All Statuses</option>
            <option value="NEW">New</option>
            <option value="INVESTIGATING">Investigating</option>
            <option value="RESOLVED">Resolved</option>
            <option value="FALSE_POSITIVE">False Positive</option>
          </select>
        </div>
      </div>

      {/* Alerts Grid / List */}
      <div className="space-y-3">
        {filteredAlerts.length === 0 ? (
          <div className="p-12 text-center rounded-md border border-zinc-800 bg-[#09090b] text-xs font-mono text-zinc-500">
            No alerts found matching current filters.
          </div>
        ) : (
          filteredAlerts.map((alert, idx) => {
            const correlatedIncident = alertToIncidentMap[alert.id];
            return (
              <div
                key={`${alert.id}-${idx}`}
                className="rounded-md border border-zinc-800 bg-[#09090b] hover:border-zinc-700 transition p-4 space-y-3"
              >
                {/* Header row */}
                <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-2 border-b border-zinc-800/80 pb-3">
                  <div className="flex items-center gap-3 flex-wrap">
                    <span className="font-mono font-bold text-xs text-zinc-100">{alert.id}</span>
                    <SeverityBadge severity={alert.severity} />
                    <StatusBadge status={alert.status} />
                    <span className="text-xs font-mono text-zinc-400">
                      Rule: <span className="text-zinc-200 font-semibold">{alert.ruleName}</span>
                    </span>
                  </div>

                  <div className="flex items-center gap-3 text-xs font-mono text-zinc-400">
                    <span className="flex items-center gap-1">
                      <Clock className="w-3.5 h-3.5 text-zinc-400" />
                      {alert.timestamp.replace('T', ' ').slice(0, 19)}
                    </span>
                  </div>
                </div>

                {/* Explanation */}
                <p className="text-xs text-zinc-200 font-mono leading-relaxed bg-black p-2.5 rounded border border-zinc-800">
                  {alert.explanation}
                </p>

                {/* Metadata & MITRE Details */}
                <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-3 text-xs font-mono pt-1">
                  <div className="flex items-center gap-4 flex-wrap text-zinc-400">
                    <span className="flex items-center gap-1.5">
                      <User className="w-3.5 h-3.5 text-zinc-400" />
                      User: <span className="text-zinc-200 font-semibold">{alert.username}</span>
                    </span>
                    <span className="flex items-center gap-1.5">
                      <Server className="w-3.5 h-3.5 text-zinc-400" />
                      Host: <span className="text-zinc-200">{alert.hostname}</span>
                    </span>
                    <span>Source IP: <span className="text-zinc-200">{alert.sourceIp}</span></span>
                    <span className="flex items-center gap-1 text-zinc-400">
                      <Layers className="w-3.5 h-3.5 text-zinc-400" />
                      {alert.relatedEventIds.length} telemetry event{alert.relatedEventIds.length > 1 ? 's' : ''} (
                      <span className="text-zinc-300">{alert.relatedEventIds.join(', ')}</span>)
                    </span>
                  </div>

                  {/* Actions / Drilldown */}
                  <div className="flex items-center gap-2 self-end md:self-auto shrink-0">
                    {alert.mitre && (
                      <span className="text-[10px] px-2 py-0.5 rounded bg-purple-950/40 text-purple-300 border border-purple-800/40">
                        {alert.mitre.techniqueId}: {alert.mitre.tactic}
                      </span>
                    )}

                    {correlatedIncident ? (
                      <button
                        onClick={() => onInvestigateIncident(correlatedIncident.id)}
                        className="flex items-center gap-1.5 px-3 py-1 rounded text-xs font-mono bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-zinc-700 transition"
                      >
                        <span>Investigate {correlatedIncident.id}</span>
                        <ArrowRight className="w-3 h-3" />
                      </button>
                    ) : (
                      <span className="text-[11px] text-zinc-500 italic">No correlated incident</span>
                    )}
                  </div>
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
};
