import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { api, setCsrfToken, UNAUTHORIZED_EVENT } from '../api/client';
import type { MeResponse, User } from '../types';
import { hasPerm } from '../lib/format';

interface AuthState {
  loading: boolean;
  user: User | null;
  permissions: string[];
  authType: string;
}

interface AuthContextValue extends AuthState {
  refresh: () => Promise<MeResponse | null>;
  applyMe: (me: MeResponse) => void;
  logout: () => Promise<void>;
  can: (perm: string) => boolean;
  readOnly: boolean;
}

const AuthContext = createContext<AuthContextValue | null>(null);

const EMPTY: AuthState = { loading: true, user: null, permissions: [], authType: '' };

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<AuthState>(EMPTY);
  const mounted = useRef(true);

  const applyMe = useCallback((me: MeResponse) => {
    setCsrfToken(me.csrf_token);
    setState({ loading: false, user: me.user, permissions: me.permissions ?? [], authType: me.auth_type });
  }, []);

  const clear = useCallback(() => {
    setCsrfToken('');
    setState({ loading: false, user: null, permissions: [], authType: '' });
  }, []);

  const refresh = useCallback(async (): Promise<MeResponse | null> => {
    try {
      const me = await api.get<MeResponse>('/me', { silent401: true });
      if (mounted.current) applyMe(me);
      return me;
    } catch {
      if (mounted.current) clear();
      return null;
    }
  }, [applyMe, clear]);

  useEffect(() => {
    mounted.current = true;
    void refresh();
    const onUnauthorized = () => {
      if (mounted.current) clear();
    };
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
    return () => {
      mounted.current = false;
      window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
    };
  }, [refresh, clear]);

  const logout = useCallback(async () => {
    try {
      await api.post('/auth/logout');
    } catch {
      // Even if the session already expired, clear local auth state.
    }
    clear();
  }, [clear]);

  const value = useMemo<AuthContextValue>(() => ({
    ...state,
    refresh,
    applyMe,
    logout,
    can: (perm: string) => hasPerm(state.permissions, perm),
    readOnly: state.user?.role === 'viewer',
  }), [state, refresh, applyMe, logout]);

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
