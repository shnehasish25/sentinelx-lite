import React from 'react';
import {
  LayoutDashboard,
  FileCode,
  BellRing,
  Crosshair,
  Share2,
  ShieldAlert,
  Shield,
  Activity,
  Terminal,
  X,
} from 'lucide-react';

export type NavigationTab = 
  | 'overview'
  | 'logs'
  | 'alerts'
  | 'investigations'
  | 'threat-map'
  | 'response';

interface SidebarProps {
  activeTab: NavigationTab;
  onTabChange: (tab: NavigationTab) => void;
  alertCount: number;
  incidentCount: number;
  isOpenMobile?: boolean;
  onCloseMobile?: () => void;
}

export const Sidebar: React.FC<SidebarProps> = ({
  activeTab,
  onTabChange,
  alertCount,
  incidentCount,
  isOpenMobile = false,
  onCloseMobile,
}) => {
  const navItems = [
    {
      id: 'overview' as NavigationTab,
      label: 'Overview',
      icon: LayoutDashboard,
      badge: null,
    },
    {
      id: 'logs' as NavigationTab,
      label: 'Log Analyzer',
      icon: FileCode,
      badge: null,
    },
    {
      id: 'alerts' as NavigationTab,
      label: 'Alert Center',
      icon: BellRing,
      badge: alertCount > 0 ? alertCount : null,
      badgeColor: 'bg-amber-500/20 text-amber-300 border-amber-500/30',
    },
    {
      id: 'investigations' as NavigationTab,
      label: 'Investigations',
      icon: Crosshair,
      badge: incidentCount > 0 ? incidentCount : null,
      badgeColor: 'bg-red-500/20 text-red-300 border-red-500/30',
    },
    {
      id: 'threat-map' as NavigationTab,
      label: 'Threat Map',
      icon: Share2,
      badge: null,
    },
    {
      id: 'response' as NavigationTab,
      label: 'Response Center',
      icon: ShieldAlert,
      badge: null,
    },
  ];

  const handleSelectTab = (tab: NavigationTab) => {
    onTabChange(tab);
    if (onCloseMobile) {
      onCloseMobile();
    }
  };

  return (
    <>
      {/* Mobile Backdrop */}
      {isOpenMobile && (
        <div
          onClick={onCloseMobile}
          className="fixed inset-0 z-40 bg-black/80 backdrop-blur-xs md:hidden"
        />
      )}

      {/* Sidebar Container */}
      <aside
        className={`fixed inset-y-0 left-0 z-50 w-64 bg-[#09090b] border-r border-zinc-800/90 flex flex-col shrink-0 select-none transition-transform duration-200 ease-in-out md:static md:translate-x-0 ${
          isOpenMobile ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        {/* Brand & Identity */}
        <div className="h-16 border-b border-zinc-800/90 flex items-center justify-between px-5">
          <div className="flex items-center gap-3">
            <div className="relative flex items-center justify-center w-9 h-9 rounded bg-zinc-900 border border-zinc-700/80 shadow-[0_0_12px_rgba(255,255,255,0.05)]">
              <Shield className="w-5 h-5 text-zinc-100" />
              <span className="absolute -top-0.5 -right-0.5 w-2 h-2 rounded-full bg-emerald-500 animate-pulse" />
            </div>
            <div>
              <div className="flex items-center gap-1.5">
                <span className="font-bold tracking-wider font-mono text-zinc-100 text-sm">
                  SENTINEL<span className="text-zinc-400">X</span>
                </span>
                <span className="text-[10px] font-mono px-1 py-0.2 rounded bg-zinc-800 text-zinc-300 border border-zinc-700">
                  LITE
                </span>
              </div>
              <p className="text-[10px] font-mono text-zinc-400 tracking-tight">
                SOC Investigation Platform
              </p>
            </div>
          </div>

          {/* Mobile Close Button */}
          {onCloseMobile && (
            <button
              onClick={onCloseMobile}
              className="p-1 rounded text-zinc-400 hover:text-zinc-200 md:hidden"
              aria-label="Close menu"
            >
              <X className="w-5 h-5" />
            </button>
          )}
        </div>

        {/* SOC Status Pill */}
        <div className="px-4 py-3 border-b border-zinc-800/70">
          <div className="flex items-center justify-between px-3 py-1.5 rounded bg-black border border-zinc-800 text-[11px] font-mono">
            <div className="flex items-center gap-2">
              <Activity className="w-3.5 h-3.5 text-emerald-400 animate-pulse" />
              <span className="text-zinc-300">ENGINE STATUS</span>
            </div>
            <span className="text-emerald-400 font-semibold tracking-wide">ACTIVE</span>
          </div>
        </div>

        {/* Navigation List */}
        <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
          <div className="px-3 pb-2 text-[10px] font-mono uppercase tracking-wider text-zinc-400">
            Analyst Console
          </div>
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => handleSelectTab(item.id)}
                className={`w-full flex items-center justify-between px-3 py-2 rounded text-xs font-medium transition-colors ${
                  isActive
                    ? 'bg-zinc-800/90 text-white border border-zinc-700 shadow-sm'
                    : 'text-zinc-400 hover:text-zinc-200 hover:bg-zinc-900/60 border border-transparent'
                }`}
              >
                <div className="flex items-center gap-3">
                  <Icon className={`w-4 h-4 ${isActive ? 'text-zinc-100' : 'text-zinc-400'}`} />
                  <span className="font-sans tracking-wide">{item.label}</span>
                </div>
                {item.badge !== null && (
                  <span
                    className={`px-1.5 py-0.5 text-[10px] font-mono font-bold rounded border ${
                      item.badgeColor || 'bg-zinc-800 text-zinc-300 border-zinc-700'
                    }`}
                  >
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* SOC Analyst Footprint / Version */}
        <div className="p-3 border-t border-zinc-800/80 bg-black/80">
          <div className="flex items-center gap-2 px-2 py-1.5 text-[10px] font-mono text-zinc-400">
            <Terminal className="w-3.5 h-3.5 text-zinc-400" />
            <span>v1.0.4-black-edition</span>
          </div>
        </div>
      </aside>
    </>
  );
};
