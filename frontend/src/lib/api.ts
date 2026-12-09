import { demoLogin, demoRequest } from "./demo";
import type { Domain, LoginResponse, User } from "./types";

const API_BASE = import.meta.env.VITE_API_URL ?? "/api/v1";
const TOKEN_KEY = "aegisasm.access_token";
const REFRESH_KEY = "aegisasm.refresh_token";
const DEMO_KEY = "aegisasm.demo";
export const AUTH_EVENT = "aegisasm:auth";

export class ApiError extends Error {
  status: number;
  detail: string;

  constructor(status: number, detail: string) {
    super(detail);
    this.status = status;
    this.detail = detail;
  }
}

export const isDemoMode = () => localStorage.getItem(DEMO_KEY) === "1";
export const setDemoMode = (enabled: boolean) => {
  if (enabled) localStorage.setItem(DEMO_KEY, "1");
  else localStorage.removeItem(DEMO_KEY);
};

export const getToken = () => localStorage.getItem(TOKEN_KEY);
export const getRefreshToken = () => localStorage.getItem(REFRESH_KEY);

export const storeSession = (session: LoginResponse) => {
  localStorage.setItem(TOKEN_KEY, session.access_token);
  localStorage.setItem(REFRESH_KEY, session.refresh_token);
};

export const clearSession = () => {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(REFRESH_KEY);
  localStorage.removeItem(DEMO_KEY);
};

const notifyAuthChange = () => window.dispatchEvent(new Event(AUTH_EVENT));

const parseError = async (response: Response): Promise<string> => {
  try {
    const payload = (await response.json()) as { detail?: string; title?: string };
    return payload.detail ?? payload.title ?? `Request failed with HTTP ${response.status}`;
  } catch {
    return `Request failed with HTTP ${response.status}`;
  }
};

let refreshPromise: Promise<boolean> | null = null;

const refreshAccessToken = async (): Promise<boolean> => {
  const refreshToken = getRefreshToken();
  if (!refreshToken || isDemoMode()) return false;
  if (!refreshPromise) {
    refreshPromise = (async () => {
      try {
        const response = await fetch(`${API_BASE}/auth/refresh`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ refresh_token: refreshToken }),
        });
        if (!response.ok) return false;
        const payload = (await response.json()) as LoginResponse;
        storeSession(payload);
        return true;
      } catch {
        return false;
      } finally {
        refreshPromise = null;
      }
    })();
  }
  return refreshPromise;
};

export interface RequestOptions {
  method?: "GET" | "POST" | "PATCH" | "PUT" | "DELETE";
  body?: unknown;
  retry?: boolean;
}

export async function apiRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { method = "GET", body, retry = true } = options;
  if (isDemoMode()) {
    return demoRequest<T>(path, method, body);
  }
  const headers: Record<string, string> = {};
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(`${API_BASE}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (response.status === 401 && retry && path !== "/auth/login") {
    const refreshed = await refreshAccessToken();
    if (refreshed) return apiRequest<T>(path, { ...options, retry: false });
    clearSession();
    notifyAuthChange();
  }
  if (!response.ok) {
    throw new ApiError(response.status, await parseError(response));
  }
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

export const api = {
  login: async (email: string, password: string): Promise<LoginResponse> => {
    const response = await fetch(`${API_BASE}/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
    });
    if (!response.ok) throw new ApiError(response.status, await parseError(response));
    const session = (await response.json()) as LoginResponse;
    storeSession(session);
    setDemoMode(false);
    return session;
  },
  demoLogin: (): LoginResponse => {
    setDemoMode(true);
    return demoLogin();
  },
  me: () => apiRequest<User>("/auth/me"),
  health: async (): Promise<{ status: string; database?: string }> => {
    if (isDemoMode()) return { status: "demo" };
    const response = await fetch("/health/ready");
    if (!response.ok) throw new Error("Backend unavailable");
    return (await response.json()) as { status: string; database?: string };
  },
  createDomain: (payload: {
    name: string;
    display_name?: string;
    criticality?: string;
    authorization_reference?: string;
    tags?: string[];
  }) =>
    apiRequest<Domain>("/domains", {
      method: "POST",
      body: payload,
    }),
  launchScan: (domainId: string, payload: Record<string, unknown> = {}) =>
    apiRequest<{ id: string; status: string; progress: number }>(`/domains/${domainId}/scan`, {
      method: "POST",
      body: payload,
    }),
  cancelScanJob: (jobId: string) =>
    apiRequest(`/scans/jobs/${jobId}/cancel`, { method: "POST" }),
  acknowledgeAlert: (alertId: string, note?: string) =>
    apiRequest(`/alerts/${alertId}/acknowledge`, { method: "POST", body: { note } }),
  resolveAlert: (alertId: string, note?: string) =>
    apiRequest(`/alerts/${alertId}/resolve`, { method: "POST", body: { note } }),
  updateVulnerability: (vulnerabilityId: string, payload: Record<string, unknown>) =>
    apiRequest(`/vulnerabilities/${vulnerabilityId}`, { method: "PATCH", body: payload }),
};
