import { useId, useMemo, useState } from "react";
import type { AttackEdge, AttackNode, AttackSurface } from "../lib/types";
import { riskColor } from "../lib/format";

interface PositionedNode extends AttackNode {
  x: number;
  y: number;
  radius: number;
}

const WIDTH = 1000;

const hashJitter = (index: number, salt: number) => {
  const value = Math.sin(index * 12.9898 + salt * 78.233) * 43758.5453;
  return value - Math.floor(value);
};

function buildLayout(surface: AttackSurface, height: number, compact: boolean): PositionedNode[] {
  const domainNodes = surface.nodes.filter((node) => node.type === "domain");
  const assetNodes = surface.nodes.filter((node) => node.type === "asset");
  const leafNodes = surface.nodes.filter((node) => node.type === "ip" || node.type === "service");
  const nodeById = new Map(surface.nodes.map((node) => [node.id, node]));
  const parentOf = new Map<string, string>();
  for (const edge of surface.edges) parentOf.set(edge.target, edge.source);

  const positions = new Map<string, { x: number; y: number; vx: number; vy: number }>();
  const center = { x: WIDTH / 2, y: height / 2 };
  const domainCenters = new Map<string, { x: number; y: number }>();

  domainNodes.forEach((domain, index) => {
    const angle = (index / Math.max(1, domainNodes.length)) * Math.PI * 2 - Math.PI / 2;
    const spread = domainNodes.length === 1 ? 0 : Math.min(WIDTH, height) * 0.19;
    const position = {
      x: center.x + Math.cos(angle) * spread,
      y: center.y + Math.sin(angle) * spread,
    };
    domainCenters.set(domain.id, position);
    positions.set(domain.id, { ...position, vx: 0, vy: 0 });
  });

  const assetsByDomain = new Map<string, AttackNode[]>();
  for (const asset of assetNodes) {
    const parent = parentOf.get(asset.id);
    const key = parent && domainCenters.has(parent) ? parent : domainNodes[0]?.id ?? "root";
    assetsByDomain.set(key, [...(assetsByDomain.get(key) ?? []), asset]);
  }

  for (const [domainId, domainAssets] of assetsByDomain) {
    const domainCenter = domainCenters.get(domainId) ?? center;
    const ringRadius = compact ? 95 : Math.min(210, 100 + domainAssets.length * 12);
    domainAssets.forEach((asset, index) => {
      const angle = (index / Math.max(1, domainAssets.length)) * Math.PI * 2 + hashJitter(index, 1);
      positions.set(asset.id, {
        x: domainCenter.x + Math.cos(angle) * ringRadius,
        y: domainCenter.y + Math.sin(angle) * (ringRadius * 0.78),
        vx: 0,
        vy: 0,
      });
    });
  }

  const leavesByAsset = new Map<string, AttackNode[]>();
  for (const leaf of leafNodes) {
    const parent = parentOf.get(leaf.id);
    if (parent && nodeById.has(parent)) {
      leavesByAsset.set(parent, [...(leavesByAsset.get(parent) ?? []), leaf]);
    }
  }
  for (const [assetId, leaves] of leavesByAsset) {
    const parent = positions.get(assetId) ?? center;
    const radius = compact ? 34 : 48;
    leaves.forEach((leaf, index) => {
      const angle = (index / Math.max(1, leaves.length)) * Math.PI * 2 + hashJitter(index, 3);
      positions.set(leaf.id, {
        x: parent.x + Math.cos(angle) * radius,
        y: parent.y + Math.sin(angle) * radius,
        vx: 0,
        vy: 0,
      });
    });
  }

  for (const node of surface.nodes) {
    if (!positions.has(node.id)) {
      const index = positions.size;
      positions.set(node.id, {
        x: center.x + Math.cos(index) * 140,
        y: center.y + Math.sin(index) * 120,
        vx: 0,
        vy: 0,
      });
    }
  }

  const edges = surface.edges;
  for (let iteration = 0; iteration < 150; iteration += 1) {
    const entries = [...positions.entries()];
    const cooling = 1 - iteration / 190;
    for (let i = 0; i < entries.length; i += 1) {
      for (let j = i + 1; j < entries.length; j += 1) {
        const [idA, a] = entries[i];
        const [idB, b] = entries[j];
        let dx = a.x - b.x;
        let dy = a.y - b.y;
        let distanceSquared = dx * dx + dy * dy;
        if (distanceSquared < 0.01) {
          dx = hashJitter(i, j) - 0.5;
          dy = hashJitter(j, i) - 0.5;
          distanceSquared = 1;
        }
        const distance = Math.sqrt(distanceSquared);
        const typeA = nodeById.get(idA)?.type;
        const typeB = nodeById.get(idB)?.type;
        const leafFactor = typeA !== "domain" && typeB !== "domain" ? 0.62 : 1;
        const force = Math.min(2.6, (compact ? 3200 : 5400) / distanceSquared) * cooling * leafFactor;
        const fx = (dx / distance) * force;
        const fy = (dy / distance) * force;
        a.vx += fx;
        a.vy += fy;
        b.vx -= fx;
        b.vy -= fy;
      }
    }

    for (const edge of edges) {
      const source = positions.get(edge.source);
      const target = positions.get(edge.target);
      if (!source || !target) continue;
      const dx = target.x - source.x;
      const dy = target.y - source.y;
      const distance = Math.sqrt(dx * dx + dy * dy) || 1;
      const ideal = edge.type === "domain_asset" ? 128 : edge.type === "asset_ip" ? 56 : 48;
      const strength = edge.type === "domain_asset" ? 0.022 : 0.035;
      const force = (distance - ideal) * strength * cooling;
      const fx = (dx / distance) * force;
      const fy = (dy / distance) * force;
      source.vx += fx;
      source.vy += fy;
      target.vx -= fx;
      target.vy -= fy;
    }

    for (const node of surface.nodes) {
      const position = positions.get(node.id)!;
      const pull = node.type === "domain" ? 0.0035 : node.type === "asset" ? 0.0018 : 0.001;
      position.vx += (center.x - position.x) * pull;
      position.vy += (center.y - position.y) * pull;
      position.vx *= 0.72;
      position.vy *= 0.72;
      position.x += position.vx;
      position.y += position.vy;
      position.x = Math.max(40, Math.min(WIDTH - 40, position.x));
      position.y = Math.max(40, Math.min(height - 40, position.y));
    }
  }

  const values = [...positions.values()];
  const minX = Math.min(...values.map((value) => value.x));
  const maxX = Math.max(...values.map((value) => value.x));
  const minY = Math.min(...values.map((value) => value.y));
  const maxY = Math.max(...values.map((value) => value.y));
  const padding = compact ? 52 : 74;
  const spanX = Math.max(1, maxX - minX);
  const spanY = Math.max(1, maxY - minY);
  const scale = Math.min((WIDTH - padding * 2) / spanX, (height - padding * 2) / spanY, 1.35);
  const offsetX = (WIDTH - spanX * scale) / 2 - minX * scale;
  const offsetY = (height - spanY * scale) / 2 - minY * scale;

  return surface.nodes.map((node) => {
    const position = positions.get(node.id)!;
    const baseRadius =
      node.type === "domain" ? (compact ? 22 : 27) : node.type === "asset" ? 8 + Math.min(8, (node.risk_score ?? 0) / 14) : node.type === "ip" ? 4 : 3.2;
    return {
      ...node,
      x: position.x * scale + offsetX,
      y: position.y * scale + offsetY,
      radius: compact ? baseRadius * 0.82 : baseRadius,
    };
  });
}

function edgePath(source: PositionedNode, target: PositionedNode) {
  const mx = (source.x + target.x) / 2;
  const my = (source.y + target.y) / 2;
  const dx = target.x - source.x;
  const dy = target.y - source.y;
  const distance = Math.sqrt(dx * dx + dy * dy) || 1;
  const bend = Math.min(34, distance * 0.12);
  const cx = mx - (dy / distance) * bend;
  const cy = my + (dx / distance) * bend;
  return `M ${source.x} ${source.y} Q ${cx} ${cy} ${target.x} ${target.y}`;
}

export function AttackGraph({
  surface,
  height = 560,
  compact = false,
  selectedId,
  onSelect,
  className = "",
}: {
  surface: AttackSurface;
  height?: number;
  compact?: boolean;
  selectedId?: string | null;
  onSelect?: (node: AttackNode | null) => void;
  className?: string;
}) {
  const reactId = useId().replace(/[^a-zA-Z0-9_-]/g, "");
  const [hovered, setHovered] = useState<string | null>(null);
  const layout = useMemo(() => buildLayout(surface, height, compact), [surface, height, compact]);
  const positioned = useMemo(() => new Map(layout.map((node) => [node.id, node])), [layout]);
  const adjacency = useMemo(() => {
    const map = new Map<string, Set<string>>();
    for (const edge of surface.edges) {
      if (!map.has(edge.source)) map.set(edge.source, new Set());
      if (!map.has(edge.target)) map.set(edge.target, new Set());
      map.get(edge.source)!.add(edge.target);
      map.get(edge.target)!.add(edge.source);
    }
    return map;
  }, [surface.edges]);
  const activeId = hovered ?? selectedId ?? null;
  const activeSet = useMemo(() => {
    if (!activeId) return null;
    const set = new Set<string>([activeId]);
    for (const neighbor of adjacency.get(activeId) ?? []) set.add(neighbor);
    return set;
  }, [activeId, adjacency]);

  const isDimmed = (id: string) => Boolean(activeSet && !activeSet.has(id));
  const isEdgeActive = (edge: AttackEdge) =>
    Boolean(activeSet && (edge.source === activeId || edge.target === activeId));

  return (
    <div className={`attack-graph ${compact ? "attack-graph--compact" : ""} ${className}`}>
      <svg
        viewBox={`0 0 ${WIDTH} ${height}`}
        preserveAspectRatio="xMidYMid meet"
        className="graph-svg"
        role="img"
        aria-label="Attack surface relationship graph"
        onClick={() => onSelect?.(null)}
      >
        <defs>
          <pattern id={`grid-${reactId}`} width="34" height="34" patternUnits="userSpaceOnUse">
            <path d="M 34 0 L 0 0 0 34" fill="none" stroke="#ffffff" strokeOpacity=".035" strokeWidth="1" />
          </pattern>
          <radialGradient id={`vignette-${reactId}`} cx="50%" cy="50%" r="65%">
            <stop offset="0%" stopColor="#dc2626" stopOpacity=".07" />
            <stop offset="100%" stopColor="#090909" stopOpacity="0" />
          </radialGradient>
          <filter id={`glow-${reactId}`} x="-80%" y="-80%" width="260%" height="260%">
            <feGaussianBlur stdDeviation="4.5" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
          <marker
            id={`arrow-${reactId}`}
            viewBox="0 0 8 8"
            refX="6"
            refY="4"
            markerWidth="5"
            markerHeight="5"
            orient="auto-start-reverse"
          >
            <path d="M 0 0 L 8 4 L 0 8 z" fill="#52525b" />
          </marker>
          <marker
            id={`arrow-active-${reactId}`}
            viewBox="0 0 8 8"
            refX="6"
            refY="4"
            markerWidth="5"
            markerHeight="5"
            orient="auto-start-reverse"
          >
            <path d="M 0 0 L 8 4 L 0 8 z" fill="#ef4444" />
          </marker>
        </defs>
        <rect width={WIDTH} height={height} fill={`url(#grid-${reactId})`} />
        <rect width={WIDTH} height={height} fill={`url(#vignette-${reactId})`} />

        <g className="graph-edges">
          {surface.edges.map((edge, index) => {
            const source = positioned.get(edge.source);
            const target = positioned.get(edge.target);
            if (!source || !target) return null;
            const active = isEdgeActive(edge);
            return (
              <path
                key={`${edge.source}-${edge.target}-${index}`}
                d={edgePath(source, target)}
                className={`graph-edge graph-edge--${edge.type} ${active ? "is-active" : ""} ${
                  activeSet && !active ? "is-dimmed" : ""
                }`}
                markerEnd={`url(#${active ? "arrow-active" : "arrow"}-${reactId})`}
                style={{ animationDelay: `${(index % 7) * 0.35}s` }}
              />
            );
          })}
        </g>

        <g className="graph-nodes">
          {layout.map((node) => {
            const active = node.id === activeId;
            const connected = activeSet?.has(node.id) ?? false;
            const dimmed = isDimmed(node.id);
            const color =
              node.type === "domain"
                ? "#dc2626"
                : node.type === "asset"
                  ? riskColor(node.risk_priority)
                  : node.type === "ip"
                    ? "#a1a1aa"
                    : "#71717a";
            const showLabel =
              node.type === "domain" ||
              active ||
              (!compact && node.type === "asset" && (node.risk_score ?? 0) >= 60);
            return (
              <g
                key={node.id}
                className={`graph-node graph-node--${node.type} ${active ? "is-active" : ""} ${
                  dimmed ? "is-dimmed" : ""
                } ${node.is_new ? "is-new" : ""} ${node.status === "missing" ? "is-missing" : ""}`}
                transform={`translate(${node.x} ${node.y})`}
                onClick={(event) => {
                  event.stopPropagation();
                  onSelect?.(node);
                }}
                onMouseEnter={() => setHovered(node.id)}
                onMouseLeave={() => setHovered(null)}
                tabIndex={0}
                role="button"
                aria-label={`${node.type}: ${node.label}`}
                onKeyDown={(event) => {
                  if (event.key === "Enter" || event.key === " ") onSelect?.(node);
                }}
              >
                {node.type === "domain" && (
                  <>
                    <circle className="domain-halo" r={node.radius + 16} />
                    <circle
                      className="domain-ring"
                      r={node.radius + 5}
                      fill="none"
                      stroke={color}
                      strokeWidth="1"
                      strokeDasharray="2 5"
                    />
                    <circle r={node.radius} fill="#180b0b" stroke={color} strokeWidth="1.5" />
                    <path
                      d="M0 -9.5 8 -6v6.2c0 4.6-3 8.1-8 10.1-5-2-8-5.5-8-10.1V-6L0-9.5Z"
                      fill="none"
                      stroke={color}
                      strokeWidth="1.2"
                    />
                    <circle r="1.8" fill={color} filter={`url(#glow-${reactId})`} />
                  </>
                )}
                {node.type === "asset" && (
                  <>
                    {node.is_new && <circle className="new-pulse" r={node.radius + 7} />}
                    <circle
                      r={node.radius}
                      fill={color}
                      fillOpacity={node.status === "missing" ? 0.12 : 0.85}
                      stroke={node.status === "missing" ? color : "#090909"}
                      strokeWidth={node.status === "missing" ? 1.4 : 2}
                      strokeDasharray={node.status === "missing" ? "3 2" : undefined}
                      filter={connected ? `url(#glow-${reactId})` : undefined}
                    />
                    {node.is_new && (
                      <circle r={node.radius + 3} fill="none" stroke="#ff4d4d" strokeWidth="1" />
                    )}
                  </>
                )}
                {node.type === "ip" && (
                  <rect
                    x={-node.radius}
                    y={-node.radius}
                    width={node.radius * 2}
                    height={node.radius * 2}
                    rx="1"
                    transform="rotate(45)"
                    fill={node.is_public ? "#d4d4d8" : "#52525b"}
                  />
                )}
                {node.type === "service" && (
                  <circle
                    r={node.radius}
                    fill={active ? "#ef4444" : "#3f3f46"}
                    stroke={active ? "#ff6b6b" : "#18181b"}
                    strokeWidth="1.5"
                  />
                )}
                {showLabel && (
                  <text
                    className={`graph-label graph-label--${node.type}`}
                    y={node.type === "domain" ? node.radius + 22 : node.radius + 15}
                    textAnchor="middle"
                  >
                    {node.label}
                  </text>
                )}
                {active && node.type !== "domain" && (
                  <g className="graph-node-tip" transform={`translate(0 ${-node.radius - 15})`}>
                    <rect x="-44" y="-18" width="88" height="20" rx="5" />
                    <text textAnchor="middle" y="-4">
                      {node.label}
                    </text>
                  </g>
                )}
              </g>
            );
          })}
        </g>
      </svg>
    </div>
  );
}
