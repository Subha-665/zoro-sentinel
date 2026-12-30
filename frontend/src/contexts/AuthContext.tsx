import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import {
  clearInMemoryCsrf,
  fetchCurrentUser,
  loginAccount,
  logoutAccount,
  registerAccount,
  setSessionExpiredHandler,
  verifyMfaLoginChallenge,
} from '../services/api';
import type { LoginPayload, RegisterPayload, RegisterResponse, User } from '../types/auth';

export interface LoginResult {
  user: User | null;
  mfaRequired: boolean;
}

interface AuthContextValue {
  user: User | null;
  isAuthenticated: boolean;
  isAdmin: boolean;
  isLoading: boolean;
  login: (payload: LoginPayload) => Promise<LoginResult>;
  verifyMfaLogin: (code: string) => Promise<User>;
  register: (payload: RegisterPayload) => Promise<RegisterResponse>;
  logout: () => Promise<void>;
  refreshUser: () => Promise<User | null>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);

  const clearAuthState = useCallback(() => {
    setUser(null);
    clearInMemoryCsrf();
  }, []);

  useEffect(() => {
    setSessionExpiredHandler(clearAuthState);
    return () => setSessionExpiredHandler(null);
  }, [clearAuthState]);

  const refreshUser = useCallback(async (signal?: AbortSignal): Promise<User | null> => {
    try {
      const current = await fetchCurrentUser(signal);
      setUser(current);
      return current;
    } catch {
      if (!signal?.aborted) {
        setUser(null);
      }
      return null;
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void (async () => {
      try {
        await refreshUser(controller.signal);
      } finally {
        if (!controller.signal.aborted) {
          setIsLoading(false);
        }
      }
    })();
    return () => controller.abort();
  }, [refreshUser]);

  const login = useCallback(async (payload: LoginPayload): Promise<LoginResult> => {
    const result = await loginAccount(payload);
    if (result.mfa_required || !result.user) {
      return { user: null, mfaRequired: true };
    }
    setUser(result.user);
    return { user: result.user, mfaRequired: false };
  }, []);

  const verifyMfaLogin = useCallback(async (code: string): Promise<User> => {
    const result = await verifyMfaLoginChallenge(code);
    if (!result.user) {
      throw new Error('Verification succeeded without returning a user profile.');
    }
    setUser(result.user);
    return result.user;
  }, []);

  const register = useCallback(async (payload: RegisterPayload): Promise<RegisterResponse> => {
    return registerAccount(payload);
  }, []);

  const logout = useCallback(async (): Promise<void> => {
    try {
      await logoutAccount();
    } finally {
      clearAuthState();
    }
  }, [clearAuthState]);

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      isAuthenticated: Boolean(user),
      isAdmin: user?.role === 'admin',
      isLoading,
      login,
      verifyMfaLogin,
      register,
      logout,
      refreshUser: () => refreshUser(),
    }),
    [user, isLoading, login, verifyMfaLogin, register, logout, refreshUser],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used within an AuthProvider.');
  }
  return ctx;
}
