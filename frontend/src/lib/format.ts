import type { RiskPriority, Severity } from "./types";

export const formatNumber = (value: number | null | undefined) =>
  new Intl.NumberFormat("en-US").format(Math.round(value ?? 0));

export const compactNumber = (value: number | null | undefined) =>
  new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 }).format(
    value ?? 0,
  );

const parseTimestamp = (value: string): Date => {
  const zoned = /(?:[zZ]|[+-]\d{2}:?\d{2})$/.test(value);
  return new Date(zoned ? value : `${value}Z`);
};

export const relativeTime = (value: string | null | undefined): string => {
  if (!value) return "never";
  const timestamp = parseTimestamp(value).getTime();
  const delta = Date.now() - timestamp;
  const minutes = Math.round(delta / 60_000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.round(hours / 24);
  if (days < 30) return `${days}d ago`;
  const months = Math.round(days / 30);
  return `${months}mo ago`;
};

export const shortDate = (value: string | null | undefined): string => {
  if (!value) return "—";
  return parseTimestamp(value).toLocaleDateString("en-US", {
    month: "short",
    day: "2-digit",
  });
};

export const longDate = (value: string | null | undefined): string => {
  if (!value) return "—";
  return parseTimestamp(value).toLocaleString("en-US", {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
};

export const timeOnly = (value: string | null | undefined): string => {
  if (!value) return "—";
  return parseTimestamp(value).toLocaleTimeString("en-US", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
};

export const titleCase = (value: string): string =>
  value
    .replace(/[_-]/g, " ")
    .replace(/\b\w/g, (letter) => letter.toUpperCase());

export const severityRank: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
  unknown: 0,
};

export const riskRank: Record<RiskPriority, number> = {
  P0: 5,
  P1: 4,
  P2: 3,
  P3: 2,
  P4: 1,
};

export const riskColor = (priority: string | null | undefined): string => {
  switch (priority) {
    case "P0":
      return "var(--critical)";
    case "P1":
      return "var(--high)";
    case "P2":
      return "var(--medium)";
    case "P3":
      return "var(--low)";
    default:
      return "var(--dim)";
  }
};

export const severityColor = (severity: string | null | undefined): string => {
  switch (severity) {
    case "critical":
      return "var(--critical)";
    case "high":
      return "var(--high)";
    case "medium":
      return "var(--medium)";
    case "low":
      return "var(--low)";
    default:
      return "var(--info)";
  }
};

export const exposureLabel = (exposure: string | null | undefined): string => {
  switch (exposure) {
    case "internet":
      return "Internet-facing";
    case "internal":
      return "Internal";
    default:
      return "Unknown";
  }
};

export const plural = (count: number, singular: string, pluralForm?: string) =>
  `${count} ${count === 1 ? singular : (pluralForm ?? `${singular}s`)}`;
