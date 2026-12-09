import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { Summary, TechCount, TrendPoint } from "../lib/types";
import { shortDate } from "../lib/format";

const tooltipStyle = {
  background: "#141416",
  border: "1px solid #2c2c31",
  borderRadius: 10,
  boxShadow: "0 16px 50px rgba(0,0,0,.45)",
  color: "#f5f5f5",
  fontSize: 12,
  padding: "8px 12px",
};

export function TrendChart({ series, height = 286 }: { series: TrendPoint[]; height?: number }) {
  return (
    <div className="chart-wrap" style={{ height }}>
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={series} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
          <defs>
            <linearGradient id="trendDetected" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#ef4444" stopOpacity={0.38} />
              <stop offset="100%" stopColor="#ef4444" stopOpacity={0} />
            </linearGradient>
            <linearGradient id="trendResolved" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#22c55e" stopOpacity={0.2} />
              <stop offset="100%" stopColor="#22c55e" stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid stroke="#232327" strokeDasharray="3 5" vertical={false} />
          <XAxis
            dataKey="date"
            tick={{ fill: "#6f6f78", fontSize: 10 }}
            tickLine={false}
            axisLine={false}
            tickFormatter={(value) => shortDate(String(value))}
            minTickGap={28}
          />
          <YAxis
            tick={{ fill: "#6f6f78", fontSize: 10 }}
            tickLine={false}
            axisLine={false}
            allowDecimals={false}
            width={38}
          />
          <Tooltip
            contentStyle={tooltipStyle}
            labelStyle={{ color: "#a1a1aa", marginBottom: 6 }}
            itemStyle={{ color: "#f5f5f5", fontSize: 12 }}
            cursor={{ stroke: "#3a3a40", strokeDasharray: "4 4" }}
            labelFormatter={(value) => shortDate(String(value))}
          />
          <Area
            type="monotone"
            dataKey="detected"
            name="Detected"
            stroke="#ef4444"
            strokeWidth={2}
            fill="url(#trendDetected)"
            animationDuration={900}
            dot={false}
            activeDot={{ r: 4, fill: "#ff4d4d", stroke: "#090909", strokeWidth: 2 }}
          />
          <Area
            type="monotone"
            dataKey="resolved"
            name="Resolved"
            stroke="#22c55e"
            strokeWidth={1.6}
            fill="url(#trendResolved)"
            animationDuration={1100}
            dot={false}
            activeDot={{ r: 3.5, fill: "#22c55e", stroke: "#090909", strokeWidth: 2 }}
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

const severityOrder = ["critical", "high", "medium", "low", "info"] as const;
const severityColors: Record<string, string> = {
  critical: "#dc2626",
  high: "#f97316",
  medium: "#eab308",
  low: "#38bdf8",
  info: "#71717a",
};

export function SeverityDonut({ summary }: { summary: Summary }) {
  const data = severityOrder
    .map((severity) => ({
      name: severity,
      value: summary.severity_distribution[severity] ?? 0,
      color: severityColors[severity],
    }))
    .filter((item) => item.value > 0);
  const total = data.reduce((sum, item) => sum + item.value, 0);

  return (
    <div className="donut-layout">
      <div className="donut-chart">
        {total === 0 ? (
          <div className="donut-empty">
            <span>0</span>
            <small>open findings</small>
          </div>
        ) : (
          <>
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={data}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius="68%"
                  outerRadius="92%"
                  paddingAngle={3}
                  stroke="none"
                  animationDuration={850}
                >
                  {data.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip contentStyle={tooltipStyle} itemStyle={{ color: "#f5f5f5" }} />
              </PieChart>
            </ResponsiveContainer>
            <div className="donut-center">
              <strong>{total}</strong>
              <span>open</span>
            </div>
          </>
        )}
      </div>
      <div className="donut-legend">
        {severityOrder.map((severity) => (
          <div key={severity} className="legend-row">
            <span className="legend-dot" style={{ background: severityColors[severity] }} />
            <span className="legend-label">{severity}</span>
            <strong>{summary.severity_distribution[severity] ?? 0}</strong>
          </div>
        ))}
        <div className="legend-divider" />
        <div className="legend-row">
          <span className="legend-dot legend-dot--kev" />
          <span className="legend-label">CISA KEV</span>
          <strong>{summary.kev_vulnerabilities}</strong>
        </div>
      </div>
    </div>
  );
}

const priorityColors: Record<string, string> = {
  P0: "#dc2626",
  P1: "#f97316",
  P2: "#eab308",
  P3: "#38bdf8",
  P4: "#71717a",
};

export function RiskDistribution({ priorities }: { priorities: Record<string, number> }) {
  const values = ["P0", "P1", "P2", "P3", "P4"].map((priority) => ({
    priority,
    count: priorities[priority] ?? 0,
  }));
  const total = values.reduce((sum, item) => sum + item.count, 0) || 1;
  return (
    <div className="risk-distribution">
      {values.map((item) => (
        <div key={item.priority} className="risk-dist-row">
          <span className="risk-dist-label" style={{ color: priorityColors[item.priority] }}>
            {item.priority}
          </span>
          <div className="risk-dist-track">
            <span
              style={{
                width: `${(item.count / total) * 100}%`,
                background: priorityColors[item.priority],
              }}
            />
          </div>
          <strong>{item.count}</strong>
        </div>
      ))}
    </div>
  );
}

export function TechnologyBars({ technologies }: { technologies: TechCount[] }) {
  const max = Math.max(...technologies.map((item) => item.count), 1);
  return (
    <div className="tech-bars">
      {technologies.map((technology, index) => (
        <div className="tech-row" key={technology.name}>
          <span className="tech-rank">{String(index + 1).padStart(2, "0")}</span>
          <span className="tech-name">{technology.name}</span>
          <div className="tech-track">
            <span style={{ width: `${(technology.count / max) * 100}%` }} />
          </div>
          <strong>{technology.count}</strong>
        </div>
      ))}
    </div>
  );
}

export function ExposureBars({ distribution }: { distribution: Record<string, number> }) {
  const rows = [
    { key: "internet", label: "Internet-facing", color: "#ef4444" },
    { key: "internal", label: "Internal", color: "#38bdf8" },
    { key: "unknown", label: "Unknown", color: "#71717a" },
  ];
  const total = Object.values(distribution).reduce((sum, value) => sum + value, 0) || 1;
  return (
    <div className="exposure-bars">
      <div className="exposure-track">
        {rows.map((row) => {
          const value = distribution[row.key] ?? 0;
          if (value === 0) return null;
          return (
            <span
              key={row.key}
              style={{ width: `${(value / total) * 100}%`, background: row.color }}
              title={`${row.label}: ${value}`}
            />
          );
        })}
      </div>
      <div className="exposure-legend">
        {rows.map((row) => (
          <span key={row.key}>
            <i style={{ background: row.color }} />
            {row.label}
            <strong>{distribution[row.key] ?? 0}</strong>
          </span>
        ))}
      </div>
    </div>
  );
}
