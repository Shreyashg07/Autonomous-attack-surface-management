import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import {
  api,
  AUTH_EVENT,
  clearSession,
  getToken,
  isDemoMode,
  setDemoMode,
  storeSession,
} from "./api";
import { DEMO_USER } from "./demo";
import type { LoginResponse, User } from "./types";

interface AuthContextValue {
  user: User | null;
  demo: boolean;
  ready: boolean;
  login: (email: string, password: string) => Promise<void>;
  enterDemo: () => void;
  logout: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [demo, setDemo] = useState(isDemoMode());
  const [ready, setReady] = useState(false);

  useEffect(() => {
    let active = true;
    const boot = async () => {
      if (isDemoMode()) {
        setUser(DEMO_USER);
        setDemo(true);
        setReady(true);
        return;
      }
      if (!getToken()) {
        setReady(true);
        return;
      }
      try {
        const currentUser = await api.me();
        if (active) setUser(currentUser);
      } catch {
        if (active) {
          clearSession();
          setUser(null);
        }
      } finally {
        if (active) setReady(true);
      }
    };
    void boot();
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    const onAuth = () => {
      if (!isDemoMode()) {
        setUser(null);
        setDemo(false);
      }
    };
    window.addEventListener(AUTH_EVENT, onAuth);
    return () => window.removeEventListener(AUTH_EVENT, onAuth);
  }, []);

  const login = useCallback(async (email: string, password: string) => {
    const session = await api.login(email, password);
    storeSession(session);
    setDemo(false);
    setUser(session.user);
  }, []);

  const enterDemo = useCallback(() => {
    const session: LoginResponse = api.demoLogin();
    setDemo(true);
    setUser(session.user);
  }, []);

  const logout = useCallback(() => {
    clearSession();
    setDemoMode(false);
    setUser(null);
    setDemo(false);
  }, []);

  const value = useMemo(
    () => ({ user, demo, ready, login, enterDemo, logout }),
    [user, demo, ready, login, enterDemo, logout],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) throw new Error("useAuth must be used inside AuthProvider");
  return context;
}
