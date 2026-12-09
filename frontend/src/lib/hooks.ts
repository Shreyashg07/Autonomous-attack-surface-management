import { useCallback, useEffect, useRef, useState } from "react";
import { apiRequest } from "./api";

interface UseApiOptions {
  pollMs?: number;
  enabled?: boolean;
}

export function useApi<T>(path: string | null, options: UseApiOptions = {}) {
  const { pollMs = 0, enabled = true } = options;
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(Boolean(path && enabled));
  const [error, setError] = useState<string | null>(null);
  const [nonce, setNonce] = useState(0);

  useEffect(() => {
    setData(null);
    setError(null);
  }, [path]);

  useEffect(() => {
    if (!path || !enabled) {
      setLoading(false);
      return;
    }
    let active = true;
    let timer: number | undefined;

    const load = async (silent: boolean) => {
      if (!silent) setLoading(true);
      try {
        const result = await apiRequest<T>(path);
        if (active) {
          setData(result);
          setError(null);
        }
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : "Unable to load data");
      } finally {
        if (active && !silent) setLoading(false);
      }
    };

    void load(false);
    if (pollMs > 0) {
      timer = window.setInterval(() => void load(true), pollMs);
    }
    return () => {
      active = false;
      if (timer) window.clearInterval(timer);
    };
  }, [path, pollMs, enabled, nonce]);

  const reload = useCallback(() => setNonce((value) => value + 1), []);

  return { data, loading, error, reload, setData };
}

export function useAnimatedNumber(value: number, duration = 850) {
  const [display, setDisplay] = useState(0);
  const previous = useRef(0);

  useEffect(() => {
    const from = previous.current;
    const target = Number.isFinite(value) ? value : 0;
    const started = performance.now();
    let frame = 0;
    const tick = (now: number) => {
      const progress = Math.min(1, (now - started) / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      const next = from + (target - from) * eased;
      setDisplay(next);
      if (progress < 1) {
        frame = requestAnimationFrame(tick);
      } else {
        previous.current = target;
      }
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [value, duration]);

  return display;
}

export function useInterval(callback: () => void, delay: number | null) {
  const saved = useRef(callback);
  useEffect(() => {
    saved.current = callback;
  }, [callback]);
  useEffect(() => {
    if (delay === null) return;
    const timer = window.setInterval(() => saved.current(), delay);
    return () => window.clearInterval(timer);
  }, [delay]);
}

export function useMediaQuery(query: string) {
  const [matches, setMatches] = useState(() => window.matchMedia(query).matches);
  useEffect(() => {
    const media = window.matchMedia(query);
    const listener = () => setMatches(media.matches);
    media.addEventListener("change", listener);
    return () => media.removeEventListener("change", listener);
  }, [query]);
  return matches;
}
