import React from 'react';
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  CartesianGrid,
} from 'recharts';

interface TimelineData {
  time: string;
  events: number;
  alerts: number;
}

interface ActivityTimelineChartProps {
  data: TimelineData[];
}

export const ActivityTimelineChart: React.FC<ActivityTimelineChartProps> = ({ data }) => {
  if (!data || data.length === 0) {
    return (
      <div className="flex h-52 items-center justify-center text-xs text-zinc-500 font-mono">
        NO ACTIVITY DATA
      </div>
    );
  }

  return (
    <div className="h-52 w-full min-h-[200px]">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
          <defs>
            <linearGradient id="eventGradient" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#d4d4d8" stopOpacity={0.35} />
              <stop offset="95%" stopColor="#d4d4d8" stopOpacity={0.0} />
            </linearGradient>
            <linearGradient id="alertGradient" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#ef4444" stopOpacity={0.5} />
              <stop offset="95%" stopColor="#ef4444" stopOpacity={0.0} />
            </linearGradient>
          </defs>
          <CartesianGrid strokeDasharray="3 3" stroke="#27272a" vertical={false} />
          <XAxis
            dataKey="time"
            stroke="#71717a"
            fontSize={10}
            fontFamily="monospace"
            tickLine={false}
          />
          <YAxis
            stroke="#71717a"
            fontSize={10}
            fontFamily="monospace"
            tickLine={false}
            allowDecimals={false}
          />
          <Tooltip
            content={({ active, payload, label }) => {
              if (active && payload && payload.length) {
                return (
                  <div className="rounded border border-zinc-800 bg-black/95 p-2 font-mono text-xs shadow-2xl backdrop-blur-sm">
                    <div className="text-zinc-400 mb-1 border-b border-zinc-800 pb-1">
                      Timestamp: <span className="text-zinc-100 font-bold">{label}</span>
                    </div>
                    {payload.map((entry, idx) => (
                      <div key={idx} className="flex items-center justify-between gap-4 py-0.5">
                        <span className="flex items-center gap-1.5" style={{ color: entry.color }}>
                          <span className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: entry.color }} />
                          {entry.name === 'events' ? 'Raw Telemetry Events' : 'Security Alerts'}
                        </span>
                        <span className="font-bold text-zinc-100">{entry.value}</span>
                      </div>
                    ))}
                  </div>
                );
              }
              return null;
            }}
          />
          <Area
            type="monotone"
            dataKey="events"
            name="events"
            stroke="#d4d4d8"
            strokeWidth={1.5}
            fillOpacity={1}
            fill="url(#eventGradient)"
          />
          <Area
            type="monotone"
            dataKey="alerts"
            name="alerts"
            stroke="#ef4444"
            strokeWidth={2}
            fillOpacity={1}
            fill="url(#alertGradient)"
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
};
