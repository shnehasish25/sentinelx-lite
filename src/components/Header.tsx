import React from 'react';
import { Database, RefreshCw, AlertTriangle, ShieldCheck, FileUp, Menu } from 'lucide-react';

interface HeaderProps {
  datasetName: string;
  isDemoData: boolean;
  eventCount: number;
  criticalIncidentCount: number;
  onLoadDemo: () => void;
  onOpenUpload: () => void;
  onToggleMobileMenu?: () => void;
}

export const Header: React.FC<HeaderProps> = ({
  datasetName,
  isDemoData,
  eventCount,
  criticalIncidentCount,
  onLoadDemo,
  onOpenUpload,
  onToggleMobileMenu,
}) => {
  return (
    <header className="h-16 border-b border-zinc-800/90 bg-[#09090b]/95 backdrop-blur px-4 sm:px-6 flex items-center justify-between shrink-0 select-none gap-2">
      {/* Left: Mobile hamburger + Active Dataset Status */}
      <div className="flex items-center gap-2 sm:gap-3 min-w-0">
        {onToggleMobileMenu && (
          <button
            onClick={onToggleMobileMenu}
            className="p-1.5 rounded bg-black border border-zinc-800 text-zinc-400 hover:text-zinc-200 md:hidden shrink-0"
            aria-label="Open navigation menu"
          >
            <Menu className="w-5 h-5" />
          </button>
        )}

        <div className="flex items-center gap-1.5 sm:gap-2 px-2 sm:px-3 py-1 rounded border border-zinc-800 bg-black min-w-0">
          <Database className="w-3.5 h-3.5 text-zinc-300 shrink-0" />
          <span className="hidden sm:inline text-xs font-mono text-zinc-400">DATASET:</span>
          <span className="text-xs font-mono font-semibold text-zinc-100 truncate max-w-[100px] xs:max-w-[140px] sm:max-w-[200px] md:max-w-[280px]">
            {datasetName}
          </span>
          <span
            className={`text-[9px] sm:text-[10px] font-mono px-1 sm:px-1.5 py-0.5 rounded border shrink-0 ${
              isDemoData
                ? 'bg-amber-500/10 text-amber-300 border-amber-500/30'
                : 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30'
            }`}
          >
            {isDemoData ? 'DEMO' : 'CUSTOM'}
          </span>
          <span className="hidden xs:inline text-xs font-mono text-zinc-400 shrink-0">
            ({eventCount})
          </span>
        </div>

        {criticalIncidentCount > 0 ? (
          <div className="hidden lg:flex items-center gap-1.5 px-2.5 py-1 rounded bg-red-950/40 border border-red-500/30 text-xs font-mono text-red-400 animate-pulse shrink-0">
            <AlertTriangle className="w-3.5 h-3.5" />
            <span>{criticalIncidentCount} CRITICAL THREAT{criticalIncidentCount > 1 ? 'S' : ''} DETECTED</span>
          </div>
        ) : (
          <div className="hidden lg:flex items-center gap-1.5 px-2.5 py-1 rounded bg-emerald-950/30 border border-emerald-500/30 text-xs font-mono text-emerald-400 shrink-0">
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>NO ACTIVE BREACH</span>
          </div>
        )}
      </div>

      {/* Right: Quick actions */}
      <div className="flex items-center gap-1.5 sm:gap-2.5 shrink-0">
        <button
          onClick={onOpenUpload}
          className="flex items-center gap-1 sm:gap-1.5 px-2.5 sm:px-3 py-1.5 rounded text-xs font-mono font-medium text-zinc-200 bg-zinc-900 hover:bg-zinc-800 border border-zinc-700 transition"
        >
          <FileUp className="w-3.5 h-3.5 text-zinc-300" />
          <span className="hidden xs:inline">Ingest Logs</span>
        </button>

        {(!isDemoData || eventCount === 0) && (
          <button
            onClick={onLoadDemo}
            className="flex items-center gap-1 sm:gap-1.5 px-2.5 sm:px-3 py-1.5 rounded text-xs font-mono font-medium text-amber-300 bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/30 transition"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span className="hidden xs:inline">Load Demo Attack</span>
          </button>
        )}
      </div>
    </header>
  );
};
