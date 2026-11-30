import React, { useState, useMemo } from 'react';
import {
  Share2,
  ZoomIn,
  ZoomOut,
  RotateCcw,
  Info,
  X,
} from 'lucide-react';
import { SecurityIncident, SecurityEvent } from '../security/security-types';

interface ThreatMapProps {
  incidents: SecurityIncident[];
  events: SecurityEvent[];
  onSelectIncident: (id: string) => void;
  onInspectEvent: (event: SecurityEvent) => void;
}

type NodeType = 'incident' | 'user' | 'ip' | 'host' | 'event';

interface GraphNode {
  id: string;
  label: string;
  type: NodeType;
  sublabel?: string;
  severity?: string;
  x: number;
  y: number;
  data?: any;
}

interface GraphEdge {
  id: string;
  source: string;
  target: string;
  label?: string;
  isThreat?: boolean;
}

export const ThreatMap: React.FC<ThreatMapProps> = ({
  incidents,
  events: _events,
  onSelectIncident,
  onInspectEvent,
}) => {
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [filterType, setFilterType] = useState<string>('ALL');
  const [zoomLevel, setZoomLevel] = useState<number>(1);
  const [panOffset, setPanOffset] = useState<{ x: number; y: number }>({ x: 0, y: 0 });

  // Generate deterministic graph nodes & edges from current incidents & events
  const { nodes, edges } = useMemo(() => {
    const nodeMap = new Map<string, GraphNode>();
    const edgeList: GraphEdge[] = [];

    const centerX = 500;
    const centerY = 350;

    // 1. Core Incidents in center
    incidents.forEach((inc, idx) => {
      const angle = (idx / Math.max(incidents.length, 1)) * 2 * Math.PI;
      const radius = 120;
      const x = centerX + Math.cos(angle) * radius;
      const y = centerY + Math.sin(angle) * radius;

      const incNode: GraphNode = {
        id: inc.id,
        label: inc.id,
        sublabel: inc.title.slice(0, 24) + '...',
        type: 'incident',
        severity: inc.severity,
        x,
        y,
        data: inc,
      };
      nodeMap.set(inc.id, incNode);

      // Connect User
      const userNodeId = `user:${inc.affectedUsername}`;
      if (!nodeMap.has(userNodeId)) {
        nodeMap.set(userNodeId, {
          id: userNodeId,
          label: inc.affectedUsername,
          sublabel: 'User Account',
          type: 'user',
          x: x + (Math.cos(angle + 0.5) * 160),
          y: y + (Math.sin(angle + 0.5) * 160),
          data: { username: inc.affectedUsername },
        });
      }
      edgeList.push({
        id: `e-${inc.id}-${userNodeId}`,
        source: inc.id,
        target: userNodeId,
        label: 'compromised_user',
        isThreat: true,
      });

      // Connect Source IP
      const ipNodeId = `ip:${inc.sourceIp}`;
      if (!nodeMap.has(ipNodeId)) {
        nodeMap.set(ipNodeId, {
          id: ipNodeId,
          label: inc.sourceIp,
          sublabel: 'Attacker / Inbound IP',
          type: 'ip',
          x: x + (Math.cos(angle - 0.5) * 180),
          y: y + (Math.sin(angle - 0.5) * 180),
          data: { ip: inc.sourceIp },
        });
      }
      edgeList.push({
        id: `e-${inc.id}-${ipNodeId}`,
        source: inc.id,
        target: ipNodeId,
        label: 'origin_ip',
        isThreat: true,
      });

      // Connect Target Host
      const hostNodeId = `host:${inc.targetHostname}`;
      if (!nodeMap.has(hostNodeId)) {
        nodeMap.set(hostNodeId, {
          id: hostNodeId,
          label: inc.targetHostname,
          sublabel: 'Target Host Asset',
          type: 'host',
          x: x + (Math.cos(angle + 1.2) * 200),
          y: y + (Math.sin(angle + 1.2) * 200),
          data: { hostname: inc.targetHostname },
        });
      }
      edgeList.push({
        id: `e-${inc.id}-${hostNodeId}`,
        source: inc.id,
        target: hostNodeId,
        label: 'target_host',
        isThreat: true,
      });

      // Connect critical related events
      inc.relatedEvents.slice(0, 4).forEach((evt, evtIdx) => {
        const evtNodeId = `evt:${evt.id}`;
        if (!nodeMap.has(evtNodeId)) {
          const evtAngle = angle + (evtIdx - 1.5) * 0.4;
          nodeMap.set(evtNodeId, {
            id: evtNodeId,
            label: evt.id,
            sublabel: evt.eventType,
            type: 'event',
            severity: evt.severity,
            x: x + Math.cos(evtAngle) * 260,
            y: y + Math.sin(evtAngle) * 260,
            data: evt,
          });
        }
        edgeList.push({
          id: `e-${inc.id}-${evtNodeId}`,
          source: inc.id,
          target: evtNodeId,
          label: 'evidence',
          isThreat: evt.severity === 'CRITICAL',
        });
      });
    });

    return {
      nodes: Array.from(nodeMap.values()),
      edges: edgeList,
    };
  }, [incidents]);

  const filteredNodes = useMemo(() => {
    if (filterType === 'ALL') return nodes;
    return nodes.filter((n) => n.type === filterType);
  }, [nodes, filterType]);

  const activeNodeIds = useMemo(() => new Set(filteredNodes.map((n) => n.id)), [filteredNodes]);

  const visibleEdges = useMemo(() => {
    return edges.filter((e) => activeNodeIds.has(e.source) && activeNodeIds.has(e.target));
  }, [edges, activeNodeIds]);

  const getNodeColor = (type: NodeType, severity?: string) => {
    if (type === 'incident') return '#ef4444'; // Red
    if (type === 'user') return '#e4e4e7'; // White/Zinc
    if (type === 'ip') return '#f97316'; // Orange
    if (type === 'host') return '#a855f7'; // Purple
    if (type === 'event') {
      return severity === 'CRITICAL' ? '#ef4444' : '#71717a';
    }
    return '#a1a1aa';
  };

  const handleResetZoom = () => {
    setZoomLevel(1);
    setPanOffset({ x: 0, y: 0 });
  };

  return (
    <div className="p-4 sm:p-6 space-y-6 max-w-7xl mx-auto select-none">
      {/* Header */}
      <div className="flex flex-col md:flex-row items-start md:items-center justify-between pb-2 border-b border-zinc-800 gap-4">
        <div>
          <h1 className="text-xl font-bold font-mono text-zinc-100 flex items-center gap-2">
            <Share2 className="w-5 h-5 text-zinc-300" />
            THREAT ENTITY RELATIONSHIP GRAPH
          </h1>
          <p className="text-xs text-zinc-400 font-mono mt-0.5">
            Interactive correlation topology mapping Users, External IPs, Hosts & Killchain Evidence
          </p>
        </div>

        {/* Legend */}
        <div className="flex items-center gap-3 text-xs font-mono text-zinc-400 flex-wrap">
          <div className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-red-500" />
            <span>Incidents</span>
          </div>
          <div className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-zinc-200" />
            <span>Users</span>
          </div>
          <div className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-orange-400" />
            <span>IPs</span>
          </div>
          <div className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-purple-400" />
            <span>Hosts</span>
          </div>
          <div className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-zinc-500" />
            <span>Events</span>
          </div>
        </div>
      </div>

      {/* Control Toolbar */}
      <div className="rounded-md border border-zinc-800 bg-[#09090b] p-3 flex flex-col sm:flex-row items-center justify-between gap-3 text-xs font-mono">
        <div className="flex items-center gap-2">
          <span className="text-zinc-400">Filter Topology:</span>
          <select
            value={filterType}
            onChange={(e) => setFilterType(e.target.value)}
            className="bg-black border border-zinc-700 rounded px-2.5 py-1 text-zinc-200"
          >
            <option value="ALL">All Entities ({nodes.length})</option>
            <option value="incident">Incidents Only</option>
            <option value="user">Users Only</option>
            <option value="ip">IP Addresses Only</option>
            <option value="host">Hosts Only</option>
            <option value="event">Security Events Only</option>
          </select>
        </div>

        <div className="flex items-center gap-2">
          <span className="text-zinc-400">Zoom: {(zoomLevel * 100).toFixed(0)}%</span>
          <button
            onClick={() => setZoomLevel((z) => Math.min(2, z + 0.15))}
            className="p-1 rounded bg-zinc-900 hover:bg-zinc-800 text-zinc-300 border border-zinc-800"
            title="Zoom In"
          >
            <ZoomIn className="w-4 h-4" />
          </button>
          <button
            onClick={() => setZoomLevel((z) => Math.max(0.5, z - 0.15))}
            className="p-1 rounded bg-zinc-900 hover:bg-zinc-800 text-zinc-300 border border-zinc-800"
            title="Zoom Out"
          >
            <ZoomOut className="w-4 h-4" />
          </button>
          <button
            onClick={handleResetZoom}
            className="p-1 rounded bg-zinc-900 hover:bg-zinc-800 text-zinc-300 border border-zinc-800"
            title="Reset View"
          >
            <RotateCcw className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Main Canvas & Inspector Layout */}
      <div className="relative rounded-md border border-zinc-800 bg-black overflow-hidden min-h-[480px] sm:min-h-[580px] flex">
        {/* SVG Graph Canvas */}
        <div className="flex-1 overflow-hidden relative">
          <svg
            className="w-full h-full cursor-crosshair min-h-[480px] sm:min-h-[580px]"
            viewBox="0 0 1000 700"
            style={{
              transform: `scale(${zoomLevel}) translate(${panOffset.x}px, ${panOffset.y}px)`,
              transformOrigin: 'center center',
              transition: 'transform 0.15s ease-out',
            }}
          >
            {/* Background Grid Pattern */}
            <defs>
              <pattern id="socGrid" width="30" height="30" patternUnits="userSpaceOnUse">
                <path d="M 30 0 L 0 0 0 30" fill="none" stroke="#18181b" strokeWidth="0.8" />
              </pattern>
            </defs>
            <rect width="1000" height="700" fill="url(#socGrid)" />

            {/* Edges */}
            {visibleEdges.map((edge) => {
              const src = nodes.find((n) => n.id === edge.source);
              const tgt = nodes.find((n) => n.id === edge.target);
              if (!src || !tgt) return null;

              const isHighlighted =
                selectedNode && (selectedNode.id === src.id || selectedNode.id === tgt.id);

              return (
                <g key={edge.id}>
                  <line
                    x1={src.x}
                    y1={src.y}
                    x2={tgt.x}
                    y2={tgt.y}
                    stroke={
                      isHighlighted
                        ? '#ffffff'
                        : edge.isThreat
                        ? '#ef4444'
                        : '#27272a'
                    }
                    strokeWidth={isHighlighted ? 2.5 : edge.isThreat ? 1.5 : 1}
                    strokeDasharray={edge.isThreat ? '4,4' : undefined}
                    strokeOpacity={isHighlighted ? 1 : 0.6}
                  />
                </g>
              );
            })}

            {/* Nodes */}
            {filteredNodes.map((node) => {
              const isSelected = selectedNode?.id === node.id;
              const color = getNodeColor(node.type, node.severity);

              return (
                <g
                  key={node.id}
                  transform={`translate(${node.x}, ${node.y})`}
                  onClick={() => setSelectedNode(node)}
                  className="cursor-pointer group"
                >
                  {/* Glow circle if selected */}
                  {isSelected && (
                    <circle r={28} fill={color} fillOpacity={0.2} stroke={color} strokeWidth={1.5} />
                  )}

                  {/* Node Circle */}
                  <circle
                    r={node.type === 'incident' ? 20 : 15}
                    fill="#09090b"
                    stroke={color}
                    strokeWidth={node.type === 'incident' ? 2.5 : 1.5}
                    className="transition-all duration-150 group-hover:stroke-white"
                  />

                  {/* Node Type Indicator */}
                  <circle r={4} fill={color} />

                  {/* Label */}
                  <text
                    y={node.type === 'incident' ? 32 : 26}
                    textAnchor="middle"
                    fill="#e4e4e7"
                    fontSize={11}
                    fontFamily="monospace"
                    fontWeight={node.type === 'incident' ? 'bold' : 'normal'}
                  >
                    {node.label}
                  </text>

                  {node.sublabel && (
                    <text
                      y={node.type === 'incident' ? 44 : 37}
                      textAnchor="middle"
                      fill="#71717a"
                      fontSize={9}
                      fontFamily="monospace"
                    >
                      {node.sublabel}
                    </text>
                  )}
                </g>
              );
            })}
          </svg>
        </div>

        {/* Selected Entity Inspector Panel (Slide-over) */}
        {selectedNode && (
          <div className="absolute sm:relative right-0 top-0 bottom-0 z-20 w-full sm:w-80 border-l border-zinc-800 bg-[#09090b]/98 backdrop-blur-md p-4 flex flex-col justify-between shrink-0 shadow-2xl overflow-y-auto">
            <div className="space-y-4 font-mono text-xs">
              <div className="flex items-center justify-between pb-2 border-b border-zinc-800">
                <div className="flex items-center gap-2">
                  <Info className="w-4 h-4 text-zinc-300" />
                  <span className="font-bold text-zinc-100 uppercase">{selectedNode.type} Details</span>
                </div>
                <button
                  onClick={() => setSelectedNode(null)}
                  className="text-zinc-400 hover:text-zinc-200"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div>
                <span className="text-[10px] text-zinc-500 uppercase">IDENTIFIER</span>
                <div className="text-sm font-bold text-zinc-100">{selectedNode.label}</div>
                {selectedNode.sublabel && (
                  <div className="text-zinc-400 text-[11px]">{selectedNode.sublabel}</div>
                )}
              </div>

              {selectedNode.type === 'incident' && (
                <div className="space-y-3 pt-2 border-t border-zinc-800/80">
                  <div>
                    <span className="text-[10px] text-zinc-500 uppercase">RISK SCORE</span>
                    <div className="text-lg font-bold text-red-400">
                      {selectedNode.data?.riskScore}/100 ({selectedNode.data?.severity})
                    </div>
                  </div>
                  <div>
                    <span className="text-[10px] text-zinc-500 uppercase">INCIDENT TITLE</span>
                    <div className="text-zinc-200">{selectedNode.data?.title}</div>
                  </div>
                  <button
                    onClick={() => onSelectIncident(selectedNode.id)}
                    className="w-full py-2 rounded bg-zinc-800 hover:bg-zinc-700 text-white border border-zinc-700 text-center font-bold"
                  >
                    Open in Investigations
                  </button>
                </div>
              )}

              {selectedNode.type === 'event' && (
                <div className="space-y-3 pt-2 border-t border-zinc-800/80">
                  <div>
                    <span className="text-[10px] text-zinc-500 uppercase">EVENT TYPE</span>
                    <div className="text-zinc-200 font-semibold">{selectedNode.data?.eventType}</div>
                  </div>
                  <div>
                    <span className="text-[10px] text-zinc-500 uppercase">TIMESTAMP</span>
                    <div className="text-zinc-300">{selectedNode.data?.timestamp}</div>
                  </div>
                  <button
                    onClick={() => onInspectEvent(selectedNode.data)}
                    className="w-full py-2 rounded bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-zinc-800 text-center"
                  >
                    Inspect Full Log Payload
                  </button>
                </div>
              )}

              {selectedNode.type === 'user' && (
                <div className="space-y-2 pt-2 border-t border-zinc-800/80">
                  <span className="text-[10px] text-zinc-500 uppercase">SECURITY CONTEXT</span>
                  <p className="text-[11px] text-zinc-300 leading-tight">
                    Target account flagged in brute-force spray and subsequent privilege group modification.
                  </p>
                </div>
              )}

              {selectedNode.type === 'ip' && (
                <div className="space-y-2 pt-2 border-t border-zinc-800/80">
                  <span className="text-[10px] text-zinc-500 uppercase">THREAT INTEL REPUTATION</span>
                  <div className="p-2 rounded bg-red-950/20 border border-red-500/30 text-red-300 text-[11px]">
                    Known External Tor Exit Node / C2 Staging IP
                  </div>
                </div>
              )}
            </div>

            <div className="pt-3 border-t border-zinc-800 text-[10px] font-mono text-zinc-500">
              Click node to trace attack path
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
