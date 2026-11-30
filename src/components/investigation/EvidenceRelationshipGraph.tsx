import React, { useState, useMemo } from 'react';
import {
  Globe,
  User,
  Server,
  ShieldAlert,
  Terminal,
  Layers,
  Database,
  Crosshair,
  Info,
  Maximize2,
  RefreshCw,
} from 'lucide-react';
import {
  RelationshipGraphData,
  RelationshipNode,
  SecurityEvent,
  SeverityLevel,
} from '../../security/security-types';
import { SeverityBadge } from '../Badge';

interface EvidenceRelationshipGraphProps {
  graphData: RelationshipGraphData;
  onInspectEvent?: (event: SecurityEvent) => void;
  rawEvents?: SecurityEvent[];
}

export const EvidenceRelationshipGraph: React.FC<EvidenceRelationshipGraphProps> = ({
  graphData,
  onInspectEvent,
  rawEvents = [],
}) => {
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null);
  const [filterType, setFilterType] = useState<string>('ALL');

  // Group nodes into horizontal layout tiers
  const layout = useMemo(() => {
    const width = 880;
    const height = 480;

    // Filter nodes if filter active
    const visibleNodes = graphData.nodes.filter((node) => {
      if (filterType === 'ALL') return true;
      if (filterType === 'ENTITIES') return ['IP', 'USER', 'HOST'].includes(node.type);
      if (filterType === 'TELEMETRY') return node.type === 'EVENT';
      if (filterType === 'DETECTIONS') return ['ALERT', 'INCIDENT', 'RESOURCE'].includes(node.type);
      return true;
    });

    const visibleNodeIds = new Set(visibleNodes.map((n) => n.id));

    // Visible links
    const visibleLinks = graphData.links.filter(
      (l) => visibleNodeIds.has(l.source) && visibleNodeIds.has(l.target)
    );

    // Tier assignments
    const tierMap: Record<string, RelationshipNode[]> = {
      tier0: [], // IP
      tier1: [], // USER
      tier2: [], // EVENTS
      tier3: [], // ALERTS & RESOURCES
      tier4: [], // INCIDENT & HOST
    };

    visibleNodes.forEach((node) => {
      if (node.type === 'IP') tierMap.tier0.push(node);
      else if (node.type === 'USER') tierMap.tier1.push(node);
      else if (node.type === 'EVENT') tierMap.tier2.push(node);
      else if (node.type === 'ALERT' || node.type === 'RESOURCE') tierMap.tier3.push(node);
      else tierMap.tier4.push(node);
    });

    const nodePositions = new Map<string, { x: number; y: number }>();
    const tiers = [
      { key: 'tier0', x: 80 },
      { key: 'tier1', x: 230 },
      { key: 'tier2', x: 420 },
      { key: 'tier3', x: 620 },
      { key: 'tier4', x: 790 },
    ];

    tiers.forEach(({ key, x }) => {
      const tierNodes = tierMap[key];
      const count = tierNodes.length;
      if (count === 0) return;

      const spacing = height / (count + 1);
      tierNodes.forEach((node, idx) => {
        const y = Math.round(spacing * (idx + 1));
        nodePositions.set(node.id, { x, y });
      });
    });

    return {
      width,
      height,
      visibleNodes,
      visibleLinks,
      nodePositions,
    };
  }, [graphData, filterType]);

  const activeNode = useMemo(() => {
    const id = selectedNodeId || hoveredNodeId;
    if (!id) return null;
    return graphData.nodes.find((n) => n.id === id) || null;
  }, [selectedNodeId, hoveredNodeId, graphData.nodes]);

  // Connected links for the active node
  const connectedNodeIds = useMemo(() => {
    if (!activeNode) return new Set<string>();
    const ids = new Set<string>([activeNode.id]);
    graphData.links.forEach((l) => {
      if (l.source === activeNode.id) ids.add(l.target);
      if (l.target === activeNode.id) ids.add(l.source);
    });
    return ids;
  }, [activeNode, graphData.links]);

  const getNodeColor = (type: RelationshipNode['type'], severity?: SeverityLevel) => {
    switch (type) {
      case 'IP':
        return { bg: '#082f49', border: '#0284c7', text: '#38bdf8' }; // Sky
      case 'USER':
        return { bg: '#1e1b4b', border: '#4f46e5', text: '#818cf8' }; // Indigo
      case 'HOST':
        return { bg: '#142a1a', border: '#16a34a', text: '#4ade80' }; // Emerald
      case 'EVENT':
        return { bg: '#27272a', border: '#71717a', text: '#d4d4d8' }; // Zinc
      case 'ALERT':
        return severity === 'CRITICAL'
          ? { bg: '#450a0a', border: '#dc2626', text: '#f87171' }
          : { bg: '#3b1803', border: '#ea580c', text: '#fb923c' };
      case 'RESOURCE':
        return { bg: '#3b0764', border: '#9333ea', text: '#c084fc' }; // Purple
      case 'INCIDENT':
        return { bg: '#4c0519', border: '#e11d48', text: '#fb7185' }; // Rose
      default:
        return { bg: '#18181b', border: '#3f3f46', text: '#a1a1aa' };
    }
  };

  const getNodeIcon = (type: RelationshipNode['type']) => {
    switch (type) {
      case 'IP':
        return <Globe className="w-3.5 h-3.5" />;
      case 'USER':
        return <User className="w-3.5 h-3.5" />;
      case 'HOST':
        return <Server className="w-3.5 h-3.5" />;
      case 'EVENT':
        return <Terminal className="w-3.5 h-3.5" />;
      case 'ALERT':
        return <ShieldAlert className="w-3.5 h-3.5" />;
      case 'RESOURCE':
        return <Database className="w-3.5 h-3.5" />;
      case 'INCIDENT':
        return <Crosshair className="w-3.5 h-3.5" />;
    }
  };

  return (
    <div className="rounded-md border border-zinc-800 bg-black p-4 space-y-4">
      {/* Graph Toolbar */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between pb-3 border-b border-zinc-850 gap-3">
        <div className="flex items-center gap-2">
          <Layers className="w-4 h-4 text-purple-400" />
          <h3 className="text-xs font-mono uppercase tracking-wider font-semibold text-zinc-100">
            Interactive Evidence Relationship Graph
          </h3>
          <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-zinc-900 text-zinc-400 border border-zinc-800">
            {layout.visibleNodes.length} Nodes // {layout.visibleLinks.length} Connections
          </span>
        </div>

        {/* Filter Pills */}
        <div className="flex items-center gap-1.5 flex-wrap">
          <span className="text-[10px] font-mono text-zinc-400 mr-1">Filter:</span>
          {(['ALL', 'ENTITIES', 'TELEMETRY', 'DETECTIONS'] as const).map((mode) => (
            <button
              key={mode}
              onClick={() => setFilterType(mode)}
              className={`px-2 py-1 rounded text-[10px] font-mono transition ${
                filterType === mode
                  ? 'bg-zinc-800 text-zinc-100 border border-zinc-600 font-bold'
                  : 'bg-zinc-950 text-zinc-400 hover:text-zinc-200 border border-zinc-850'
              }`}
            >
              {mode}
            </button>
          ))}
          {selectedNodeId && (
            <button
              onClick={() => setSelectedNodeId(null)}
              className="ml-2 px-2 py-1 rounded text-[10px] font-mono bg-zinc-900 text-zinc-400 hover:text-zinc-100 border border-zinc-800 flex items-center gap-1"
            >
              <RefreshCw className="w-2.5 h-2.5" /> Reset Selection
            </button>
          )}
        </div>
      </div>

      {/* Main Graph Canvas and Inspector Area */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
        {/* SVG Canvas Container */}
        <div className="lg:col-span-8 bg-[#09090b] rounded border border-zinc-850 p-2 overflow-x-auto relative min-h-[380px]">
          <svg
            viewBox={`0 0 ${layout.width} ${layout.height}`}
            className="w-full h-auto max-h-[460px] select-none"
          >
            <defs>
              <marker
                id="arrow"
                viewBox="0 0 10 10"
                refX="18"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#52525b" />
              </marker>
              <marker
                id="arrow-active"
                viewBox="0 0 10 10"
                refX="18"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#f43f5e" />
              </marker>
            </defs>

            {/* Links */}
            {layout.visibleLinks.map((link, idx) => {
              const src = layout.nodePositions.get(link.source);
              const tgt = layout.nodePositions.get(link.target);
              if (!src || !tgt) return null;

              const isLinkActive =
                activeNode &&
                (link.source === activeNode.id || link.target === activeNode.id);

              return (
                <g key={`link-${idx}`}>
                  <line
                    x1={src.x}
                    y1={src.y}
                    x2={tgt.x}
                    y2={tgt.y}
                    stroke={isLinkActive ? '#f43f5e' : '#27272a'}
                    strokeWidth={isLinkActive ? 2 : 1.2}
                    strokeDasharray={link.type === 'ELEVATES_TO' ? '4 2' : undefined}
                    markerEnd={isLinkActive ? 'url(#arrow-active)' : 'url(#arrow)'}
                    className="transition-colors duration-200"
                  />
                  {/* Midpoint link label */}
                  {isLinkActive && (
                    <text
                      x={(src.x + tgt.x) / 2}
                      y={(src.y + tgt.y) / 2 - 4}
                      fill="#a1a1aa"
                      fontSize="9"
                      fontFamily="monospace"
                      textAnchor="middle"
                      className="bg-black px-1"
                    >
                      {link.label}
                    </text>
                  )}
                </g>
              );
            })}

            {/* Nodes */}
            {layout.visibleNodes.map((node) => {
              const pos = layout.nodePositions.get(node.id);
              if (!pos) return null;

              const isSelected = selectedNodeId === node.id;
              const isHovered = hoveredNodeId === node.id;
              const isConnected = connectedNodeIds.has(node.id);
              const isDimmed = activeNode && !isConnected;

              const style = getNodeColor(node.type, node.severity);

              return (
                <g
                  key={node.id}
                  transform={`translate(${pos.x}, ${pos.y})`}
                  onClick={() => setSelectedNodeId(isSelected ? null : node.id)}
                  onMouseEnter={() => setHoveredNodeId(node.id)}
                  onMouseLeave={() => setHoveredNodeId(null)}
                  className="cursor-pointer transition-all duration-150"
                  opacity={isDimmed ? 0.25 : 1}
                >
                  {/* Outer glow ring when selected or active */}
                  {(isSelected || isHovered) && (
                    <circle
                      r="26"
                      fill="none"
                      stroke={style.border}
                      strokeWidth="2"
                      opacity="0.6"
                      className="animate-pulse"
                    />
                  )}

                  {/* Main node circle */}
                  <circle
                    r="18"
                    fill={style.bg}
                    stroke={isSelected ? '#ffffff' : style.border}
                    strokeWidth={isSelected ? 2.5 : 1.5}
                  />

                  {/* Node icon label */}
                  <text
                    y="4"
                    fill={style.text}
                    fontSize="11"
                    fontFamily="monospace"
                    fontWeight="bold"
                    textAnchor="middle"
                  >
                    {node.type === 'IP'
                      ? 'IP'
                      : node.type === 'USER'
                      ? 'USR'
                      : node.type === 'HOST'
                      ? 'SRV'
                      : node.type === 'ALERT'
                      ? 'ALT'
                      : node.type === 'EVENT'
                      ? 'EVT'
                      : node.type === 'RESOURCE'
                      ? 'RES'
                      : 'INC'}
                  </text>

                  {/* Node Text Label */}
                  <text
                    y="32"
                    fill={isSelected ? '#ffffff' : '#d4d4d8'}
                    fontSize="10"
                    fontFamily="monospace"
                    fontWeight={isSelected ? 'bold' : 'normal'}
                    textAnchor="middle"
                  >
                    {node.label.length > 16 ? node.label.slice(0, 14) + '..' : node.label}
                  </text>

                  {node.sublabel && (
                    <text
                      y="43"
                      fill="#71717a"
                      fontSize="8"
                      fontFamily="monospace"
                      textAnchor="middle"
                    >
                      {node.sublabel.length > 18 ? node.sublabel.slice(0, 16) + '..' : node.sublabel}
                    </text>
                  )}
                </g>
              );
            })}
          </svg>
        </div>

        {/* Node Inspector Panel */}
        <div className="lg:col-span-4 rounded border border-zinc-800 bg-[#09090b] p-3 space-y-3 font-mono text-xs">
          <div className="flex items-center justify-between pb-2 border-b border-zinc-800">
            <div className="flex items-center gap-1.5 text-zinc-300 font-semibold">
              <Info className="w-3.5 h-3.5 text-zinc-400" />
              <span>EVIDENCE INSPECTOR</span>
            </div>
            {activeNode && (
              <span className="text-[10px] text-zinc-400 uppercase">{activeNode.type}</span>
            )}
          </div>

          {activeNode ? (
            <div className="space-y-3">
              <div>
                <div className="flex items-center justify-between">
                  <span className="text-zinc-400 text-[10px] flex items-center gap-1">
                    {getNodeIcon(activeNode.type)}
                    <span>SELECTED ENTITY</span>
                  </span>
                  {activeNode.severity && <SeverityBadge severity={activeNode.severity} />}
                </div>
                <div className="text-sm font-bold text-zinc-100 break-all mt-0.5">
                  {activeNode.label}
                </div>
                {activeNode.sublabel && (
                  <div className="text-[11px] text-zinc-400">{activeNode.sublabel}</div>
                )}
              </div>

              {/* Node Details Attributes */}
              {activeNode.details && (
                <div className="p-2.5 rounded bg-black border border-zinc-850 space-y-1.5 text-[11px]">
                  {Object.entries(activeNode.details).map(([key, val]) => (
                    <div key={key} className="flex items-start justify-between gap-2">
                      <span className="text-zinc-500 capitalize shrink-0">
                        {key.replace(/([A-Z])/g, ' $1')}:
                      </span>
                      <span className="text-zinc-200 text-right truncate">
                        {typeof val === 'object' ? JSON.stringify(val) : String(val)}
                      </span>
                    </div>
                  ))}
                </div>
              )}

              {/* Action if Event */}
              {activeNode.type === 'EVENT' && onInspectEvent && (
                <button
                  onClick={() => {
                    const evt = rawEvents.find(
                      (e) => e.id === activeNode.details?.eventId || e.id === activeNode.label
                    );
                    if (evt) onInspectEvent(evt);
                  }}
                  className="w-full py-1.5 px-3 rounded bg-zinc-900 hover:bg-zinc-800 border border-zinc-700 text-zinc-200 text-xs font-semibold flex items-center justify-center gap-1.5 transition"
                >
                  <Maximize2 className="w-3.5 h-3.5" />
                  <span>Inspect Full Telemetry Record</span>
                </button>
              )}
            </div>
          ) : (
            <div className="py-12 text-center text-zinc-500 text-xs">
              <p>Click or hover any node in the graph to inspect forensic relationships and properties.</p>
            </div>
          )}
        </div>
      </div>

      {/* Legend */}
      <div className="flex items-center gap-4 flex-wrap pt-2 border-t border-zinc-850 text-[10px] font-mono text-zinc-400">
        <span className="text-zinc-500">Node Types:</span>
        <span className="flex items-center gap-1">
          <span className="w-2 h-2 rounded-full bg-sky-500 inline-block" /> Ingress IP
        </span>
        <span className="flex items-center gap-1">
          <span className="w-2 h-2 rounded-full bg-indigo-500 inline-block" /> User Account
        </span>
        <span className="flex items-center gap-1">
          <span className="w-2 h-2 rounded-full bg-zinc-400 inline-block" /> Security Event
        </span>
        <span className="flex items-center gap-1">
          <span className="w-2 h-2 rounded-full bg-orange-500 inline-block" /> Detection Alert
        </span>
        <span className="flex items-center gap-1">
          <span className="w-2 h-2 rounded-full bg-purple-500 inline-block" /> Sensitive Asset
        </span>
        <span className="flex items-center gap-1">
          <span className="w-2 h-2 rounded-full bg-emerald-500 inline-block" /> Host Server
        </span>
        <span className="flex items-center gap-1">
          <span className="w-2 h-2 rounded-full bg-rose-500 inline-block" /> Incident Root
        </span>
      </div>
    </div>
  );
};
