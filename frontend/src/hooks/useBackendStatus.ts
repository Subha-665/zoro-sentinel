import { useCallback, useEffect, useState } from 'react';
import { extractApiErrorMessage, getApiStatus, getHealthStatus } from '../services/api';
import type { ApiStatusResponse, HealthResponse } from '../types/api';

interface BackendStatusState {
  loading: boolean;
  connected: boolean;
  health: HealthResponse | null;
  status: ApiStatusResponse | null;
  error: string | null;
  lastChecked: string | null;
  refresh: () => Promise<void>;
}

export function useBackendStatus(autoFetch = true): BackendStatusState {
  const [loading, setLoading] = useState<boolean>(autoFetch);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [status, setStatus] = useState<ApiStatusResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [lastChecked, setLastChecked] = useState<string | null>(null);

  const fetchStatus = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      const [healthData, statusData] = await Promise.all([
        getHealthStatus(signal),
        getApiStatus(signal),
      ]);
      setHealth(healthData);
      setStatus(statusData);
      setLastChecked(new Date().toLocaleTimeString());
    } catch (err) {
      if (signal?.aborted) return;
      setHealth(null);
      setStatus(null);
      setError(extractApiErrorMessage(err));
      setLastChecked(new Date().toLocaleTimeString());
    } finally {
      if (!signal?.aborted) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    if (!autoFetch) return;
    const controller = new AbortController();
    void fetchStatus(controller.signal);
    return () => controller.abort();
  }, [autoFetch, fetchStatus]);

  return {
    loading,
    connected: Boolean(health && status && health.status === 'ok'),
    health,
    status,
    error,
    lastChecked,
    refresh: () => fetchStatus(),
  };
}
