import React from 'react';
import { PieChart, Pie, Cell, Tooltip, ResponsiveContainer } from 'recharts';

interface SeverityItem {
  name: string;
  count: number;
  color: string;
}

interface SeverityChartProps {
  data: SeverityItem[];
}

export const SeverityChart: React.FC<SeverityChartProps> = ({ data }) => {
  const filteredData = data.filter((d) => d.count > 0);
  const total = filteredData.reduce((acc, curr) => acc + curr.count, 0);

  if (total === 0) {
    return (
      <div className="flex h-48 items-center justify-center text-xs text-zinc-500 font-mono">
        NO SEVERITY DATA AVAILABLE
      </div>
    );
  }

  return (
    <div className="flex flex-col sm:flex-row items-center gap-4 min-h-[210px] sm:h-52">
      <div className="w-full sm:w-1/2 h-44 sm:h-full min-h-[175px]">
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie
              data={filteredData}
              innerRadius={45}
              outerRadius={70}
              paddingAngle={3}
              dataKey="count"
              stroke="#09090b"
              strokeWidth={2}
            >
              {filteredData.map((entry, index) => (
                <Cell key={`cell-${index}`} fill={entry.color} />
              ))}
            </Pie>
            <Tooltip
              content={({ active, payload }) => {
                if (active && payload && payload.length) {
                  const item = payload[0].payload as SeverityItem;
                  const pct = ((item.count / total) * 100).toFixed(1);
                  return (
                    <div className="rounded border border-zinc-800 bg-black/95 p-2 font-mono text-xs shadow-2xl backdrop-blur-sm">
                      <div className="flex items-center gap-2">
                        <span className="h-2 w-2 rounded-full" style={{ backgroundColor: item.color }} />
                        <span className="font-semibold text-zinc-100">{item.name}</span>
                      </div>
                      <div className="mt-1 text-zinc-400">
                        Count: <span className="text-zinc-100 font-bold">{item.count}</span> ({pct}%)
                      </div>
                    </div>
                  );
                }
                return null;
              }}
            />
          </PieChart>
        </ResponsiveContainer>
      </div>

      <div className="w-full sm:w-1/2 space-y-1.5 text-xs font-mono">
        {filteredData.map((item) => {
          const pct = ((item.count / total) * 100).toFixed(0);
          return (
            <div key={item.name} className="flex items-center justify-between py-0.5 border-b border-zinc-850 border-zinc-800/80">
              <div className="flex items-center gap-2">
                <span className="h-2 w-2 rounded-full" style={{ backgroundColor: item.color }} />
                <span className="text-zinc-300">{item.name}</span>
              </div>
              <div className="flex items-center gap-3">
                <span className="text-zinc-100 font-semibold">{item.count}</span>
                <span className="text-zinc-500 text-[10px] w-8 text-right">{pct}%</span>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
