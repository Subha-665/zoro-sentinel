export const APP_CONFIG = {
  name: import.meta.env.VITE_APP_NAME || 'ZORO SENTINEL',
  tagline: import.meta.env.VITE_APP_TAGLINE || 'DETECT • DEFEND • PROTECT',
  phase: import.meta.env.VITE_APP_PHASE || 'Phase 8',
  // Empty string uses Vite same-origin dev proxy so HttpOnly & CSRF cookies match host.
  apiBaseUrl: (import.meta.env.VITE_API_BASE_URL ?? '').replace(/\/+$/, ''),
  // Optional explicit WebSocket origin (e.g. wss://api.yourdomain.com) for split frontend/backend hosts.
  wsBaseUrl: (import.meta.env.VITE_WS_BASE_URL ?? '').replace(/\/+$/, ''),
} as const;

export interface RoadmapPhase {
  phase: string;
  title: string;
  description: string;
  status: 'complete' | 'next' | 'planned';
}

export const ROADMAP_PHASES: RoadmapPhase[] = [
  {
    phase: 'Phase 1',
    title: 'Project Foundation',
    description: 'Modular architecture, Titanium & Platinum design system, FastAPI core, and database config.',
    status: 'complete',
  },
  {
    phase: 'Phase 2',
    title: 'Authentication System',
    description: 'JWT tokens, Argon2id password hashing, HttpOnly cookie sessions, CSRF, and RBAC.',
    status: 'complete',
  },
  {
    phase: 'Phase 3',
    title: 'Login Activity Monitoring',
    description: 'Session telemetry capture, IP/device recognition, and leak-free ML feature extraction.',
    status: 'complete',
  },
  {
    phase: 'Phase 4',
    title: 'AI/ML Anomaly Detection',
    description: 'Isolation Forest behavioral profiling, hybrid risk scoring, and deterministic explanations.',
    status: 'complete',
  },
  {
    phase: 'Phase 5',
    title: 'Premium Security Dashboard',
    description: 'Live threat analytics, risk distributions, geo-anomaly visuals, and drill-down tables.',
    status: 'complete',
  },
  {
    phase: 'Phase 6',
    title: 'Real-Time Security System',
    description: 'WebSocket alert streaming, severity triage queues, TOTP MFA, and instant incident notifications.',
    status: 'complete',
  },
  {
    phase: 'Phase 7',
    title: 'Advanced Features',
    description: 'Optional Gemini AI Analyst, Leaflet threat map, PDF report center, simulator, and analytics.',
    status: 'complete',
  },
  {
    phase: 'Phase 8',
    title: 'Testing, Optimization & Deployment',
    description: 'Security hardening, Redis pub/sub, Docker/Compose/Nginx, CI pipeline, and portfolio readiness.',
    status: 'complete',
  },
];
