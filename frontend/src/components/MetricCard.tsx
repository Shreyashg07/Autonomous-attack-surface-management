import type { CSSProperties } from "react";
import type { LucideIcon } from "lucide-react";
import { ArrowDownRight, ArrowUpRight, Minus } from "lucide-react";
import { formatNumber } from "../lib/format";
import { useAnimatedNumber } from "../lib/hooks";

function Sparkline({ points, color }: { points: number[]; color: string }) {
  if (points.length < 2) return null;
  const width = 118;
  const height = 38;
  const min = Math.min(...points);
  const max = Math.max(...points);
  const range = max - min || 1;
  const coordinates = points.map((point, index) => {
    const x = (index / (points.length - 1)) * width;
    const y = height - ((point - min) / range) * (height - 6) - 3;
    return [x, y] as const;
  });
  const line = coordinates.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  const area = `0,${height} ${line} ${width},${height}`;
  return (
    <svg className="sparkline" viewBox={`0 0 ${width} ${height}`} aria-hidden="true">
      <polygon points={area} fill={`color-mix(in srgb, ${color} 11%, transparent)`} />
      <polyline
        points={line}
        fill="none"
        stroke={color}
        strokeWidth="1.6"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle
        cx={coordinates[coordinates.length - 1][0]}
        cy={coordinates[coordinates.length - 1][1]}
        r="2.3"
        fill={color}
      />
    </svg>
  );
}

export function MetricCard({
  label,
  value,
  sublabel,
  icon: Icon,
  sparkline,
  color = "var(--accent)",
  trend,
  delay = 0,
  onClick,
}: {
  label: string;
  value: number;
  sublabel: string;
  icon: LucideIcon;
  sparkline?: number[];
  color?: string;
  trend?: { value: number; label: string };
  delay?: number;
  onClick?: () => void;
}) {
  const animated = useAnimatedNumber(value);
  const TrendIcon =
    trend === undefined
      ? Minus
      : trend.value > 0
        ? ArrowUpRight
        : trend.value < 0
          ? ArrowDownRight
          : Minus;
  const trendTone =
    trend === undefined ? "neutral" : trend.value > 0 ? "up" : trend.value < 0 ? "down" : "neutral";

  return (
    <button
      type="button"
      className="metric-card reveal"
      style={
        {
          animationDelay: `${delay}ms`,
          "--metric-color": color,
        } as CSSProperties
      }
      onClick={onClick}
      aria-label={`${label}: ${formatNumber(value)}`}
    >
      <span className="metric-glow" />
      <span className="metric-top">
        <span className="metric-icon">
          <Icon size={17} />
        </span>
        {trend && (
          <span className={`metric-trend metric-trend--${trendTone}`}>
            <TrendIcon size={13} />
            {trend.value > 0 ? "+" : ""}
            {trend.value}%
          </span>
        )}
      </span>
      <span className="metric-value">{formatNumber(animated)}</span>
      <span className="metric-label">{label}</span>
      <span className="metric-bottom">
        <span className="metric-sublabel">{sublabel}</span>
        {sparkline && <Sparkline points={sparkline} color={color} />}
      </span>
      {trend && <span className="metric-trend-label">{trend.label}</span>}
    </button>
  );
}
