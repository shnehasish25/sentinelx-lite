import React from 'react';
import { SeverityLevel, IncidentStatus } from '../security/security-types';

interface SeverityBadgeProps {
  severity: SeverityLevel;
  size?: 'sm' | 'md';
}

export const SeverityBadge: React.FC<SeverityBadgeProps> = ({ severity, size = 'sm' }) => {
  const styles: Record<SeverityLevel, string> = {
    CRITICAL: 'bg-red-500/10 text-red-400 border-red-500/30',
    HIGH: 'bg-orange-500/10 text-orange-400 border-orange-500/30',
    MEDIUM: 'bg-amber-500/10 text-amber-400 border-amber-500/30',
    LOW: 'bg-zinc-800/80 text-zinc-300 border-zinc-700',
    INFORMATIONAL: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30',
  };

  const dotColors: Record<SeverityLevel, string> = {
    CRITICAL: 'bg-red-500 animate-pulse',
    HIGH: 'bg-orange-500',
    MEDIUM: 'bg-amber-400',
    LOW: 'bg-zinc-400',
    INFORMATIONAL: 'bg-emerald-400',
  };

  const sizeClass = size === 'sm' ? 'px-2 py-0.5 text-xs' : 'px-2.5 py-1 text-xs font-semibold';

  return (
    <span
      className={`inline-flex items-center gap-1.5 font-mono font-medium rounded border ${styles[severity] || styles.LOW} ${sizeClass}`}
    >
      <span className={`w-1.5 h-1.5 rounded-full ${dotColors[severity] || 'bg-zinc-400'}`} />
      {severity}
    </span>
  );
};

interface StatusBadgeProps {
  status: IncidentStatus | 'NEW' | 'ANALYZED' | 'DISMISSED';
}

export const StatusBadge: React.FC<StatusBadgeProps> = ({ status }) => {
  const styles: Record<string, string> = {
    NEW: 'bg-zinc-800 text-zinc-200 border-zinc-700',
    INVESTIGATING: 'bg-amber-500/10 text-amber-300 border-amber-500/30',
    ESCALATED: 'bg-purple-500/10 text-purple-300 border-purple-500/30',
    RESOLVED: 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30',
    FALSE_POSITIVE: 'bg-zinc-900 text-zinc-400 border-zinc-800',
  };

  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 text-xs font-mono font-medium rounded border ${styles[status] || 'bg-zinc-900 text-zinc-300 border-zinc-800'}`}
    >
      {status.replace('_', ' ')}
    </span>
  );
};
