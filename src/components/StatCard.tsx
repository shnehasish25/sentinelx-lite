import React from 'react';
import { LucideIcon } from 'lucide-react';

interface StatCardProps {
  label: string;
  value: number | string;
  icon: LucideIcon;
  subtext?: string;
  variant?: 'default' | 'critical' | 'warning' | 'safe' | 'accent';
  trend?: {
    value: string;
    positive: boolean;
  };
}

export const StatCard: React.FC<StatCardProps> = ({
  label,
  value,
  icon: Icon,
  subtext,
  variant = 'default',
}) => {
  const variantStyles = {
    default: {
      border: 'border-zinc-800 hover:border-zinc-700',
      iconBox: 'bg-zinc-850 text-zinc-300 bg-zinc-900 border border-zinc-800',
      valueColor: 'text-zinc-100',
    },
    critical: {
      border: 'border-red-900/50 hover:border-red-700/70 bg-red-950/15',
      iconBox: 'bg-red-500/15 text-red-400 border border-red-500/30',
      valueColor: 'text-red-400',
    },
    warning: {
      border: 'border-amber-900/50 hover:border-amber-700/70 bg-amber-950/15',
      iconBox: 'bg-amber-500/15 text-amber-400 border border-amber-500/30',
      valueColor: 'text-amber-400',
    },
    safe: {
      border: 'border-emerald-900/50 hover:border-emerald-700/70 bg-emerald-950/15',
      iconBox: 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30',
      valueColor: 'text-emerald-400',
    },
    accent: {
      border: 'border-zinc-700 hover:border-zinc-600 bg-zinc-900/60',
      iconBox: 'bg-zinc-800 text-white border border-zinc-700',
      valueColor: 'text-zinc-100',
    },
  };

  const currentVariant = variantStyles[variant];

  return (
    <div
      className={`relative rounded-md border bg-[#0c0c0e] p-4 transition-all duration-150 ${currentVariant.border}`}
    >
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium uppercase tracking-wider text-zinc-400 font-mono">
          {label}
        </span>
        <div className={`flex h-8 w-8 items-center justify-center rounded ${currentVariant.iconBox}`}>
          <Icon className="h-4 w-4" />
        </div>
      </div>
      <div className="mt-2 flex items-baseline gap-2">
        <span className={`text-2xl font-bold font-mono tracking-tight ${currentVariant.valueColor}`}>
          {value}
        </span>
        {subtext && <span className="text-xs text-zinc-400 truncate">{subtext}</span>}
      </div>
    </div>
  );
};
