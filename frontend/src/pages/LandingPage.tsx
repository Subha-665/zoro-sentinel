import { motion } from 'framer-motion';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  ArrowRight,
  BarChart3,
  Cpu,
  Laptop,
  Lock,
  ShieldCheck,
} from 'lucide-react';
import { Button, Card, StatusIndicator, ZoroLogo } from '../components';
import { useBackendStatus } from '../hooks/useBackendStatus';

const capabilities = [
  {
    icon: Lock,
    title: 'Hardened Authentication',
    description:
      'Argon2id password hashing, rotating HttpOnly cookie sessions, CSRF double-submit verification, login rate limiting, and backend-enforced RBAC.',
  },
  {
    icon: Activity,
    title: 'Login Activity Monitoring',
    description:
      'Captures successful, failed, unknown-account, inactive, and rate-limited login attempts with trusted-proxy IP handling and User-Agent parsing.',
  },
  {
    icon: Cpu,
    title: 'Behavioral Anomaly Detection',
    description:
      'Combines an unsupervised Isolation Forest model (60%) with deterministic security rules (40%) to generate advisory 0–100 risk scores.',
  },
  {
    icon: Laptop,
    title: 'Privacy-Conscious Device Recognition',
    description:
      'Uses random first-party HttpOnly cookies hashed server-side with HMAC-SHA256—no hardware fingerprinting or external IP tracking APIs.',
  },
  {
    icon: BarChart3,
    title: 'Security Analytics Console',
    description:
      'Explore interactive time-series charts, login hour histograms, device and browser distributions, risk trends, and filterable audit logs.',
  },
  {
    icon: ShieldCheck,
    title: 'Explainable Risk Signals',
    description:
      'Surfaces clear reason codes, observed evidence, cold-start safeguards, and transparent limitations—never treating scores as proof of an attack.',
  },
];

export function LandingPage() {
  const navigate = useNavigate();
  const { loading, connected } = useBackendStatus(true);

  const apiBadge = loading
    ? { tone: 'checking' as const, label: 'Checking API Status…' }
    : connected
      ? { tone: 'success' as const, label: 'Platform API Online' }
      : { tone: 'warning' as const, label: 'Backend Offline' };

  return (
    <div className="relative overflow-hidden">
      {/* Hero Section */}
      <section id="overview" className="relative border-b border-[#39414D]/60">
        <div className="enterprise-grid pointer-events-none absolute inset-0 opacity-70" />
        <div className="pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-[#D6DFE8]/25 to-transparent" />

        <div className="relative mx-auto max-w-7xl px-4 pb-20 pt-16 sm:px-6 sm:pb-28 sm:pt-24 lg:px-8">
          <div className="grid items-center gap-12 lg:grid-cols-12">
            <motion.div
              initial={{ opacity: 0, y: 18 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.45, ease: [0.16, 1, 0.3, 1] }}
              className="lg:col-span-7"
            >
              <div className="mb-6 flex flex-wrap items-center gap-3">
                <StatusIndicator tone={apiBadge.tone} label={apiBadge.label} pulse={connected} />
              </div>

              <h1 className="font-display text-4xl font-bold tracking-tight text-[#D6DFE8] sm:text-5xl lg:text-[3.85rem] lg:leading-[1.06]">
                ZORO SENTINEL
              </h1>
              <p className="mt-2.5 font-display text-lg font-medium tracking-wide text-[#8995A5] sm:text-2xl">
                Unauthorized Access &amp; Login Anomaly Detector
              </p>
              <p className="mt-2.5 text-xs font-semibold uppercase tracking-[0.26em] text-[#94A3B8]">
                DETECT &bull; DEFEND &bull; PROTECT
              </p>

              <p className="mt-6 max-w-2xl text-base leading-relaxed text-[#94A3B8] sm:text-lg">
                Monitor authentication activity, recognize advisory devices privately, score login
                behavior with Isolation Forest analytics, and investigate security events through a
                focused enterprise console.
              </p>

              <div className="mt-9 flex flex-wrap items-center gap-3.5">
                <Button
                  size="lg"
                  rightIcon={<ArrowRight className="h-4 w-4" />}
                  onClick={() => navigate('/register')}
                >
                  Get Started
                </Button>
                <Button variant="secondary" size="lg" onClick={() => navigate('/login')}>
                  Login
                </Button>
              </div>
            </motion.div>

            {/* Emblem Showcase Card */}
            <motion.div
              initial={{ opacity: 0, scale: 0.96 }}
              animate={{ opacity: 1, scale: 1 }}
              transition={{ duration: 0.55, delay: 0.08, ease: [0.16, 1, 0.3, 1] }}
              className="lg:col-span-5"
            >
              <div className="surface-glass relative mx-auto max-w-md rounded-3xl p-8 shadow-[0_24px_64px_rgba(0,0,0,0.48)]">
                <div className="pointer-events-none absolute -right-12 -top-12 h-40 w-40 rounded-full bg-[#D6DFE8]/[0.05] blur-2xl" />

                <div className="flex flex-col items-center text-center">
                  <motion.div
                    animate={{ y: [0, -4, 0] }}
                    transition={{ duration: 6, repeat: Infinity, ease: 'easeInOut' }}
                    className="mb-6 rounded-2xl border border-[#39414D]/80 bg-[#121519]/90 p-5 shadow-[inset_0_1px_0_rgba(214,223,232,0.12)]"
                  >
                    <ZoroLogo size="lg" showWordmark={false} className="scale-125" />
                  </motion.div>

                  <p className="font-display text-lg font-bold tracking-[0.14em] text-[#D6DFE8]">
                    ZORO SENTINEL
                  </p>
                  <p className="mt-1 text-xs font-medium text-[#8995A5]">
                    Unauthorized Access &amp; Login Anomaly Detector
                  </p>
                </div>

                <div className="mt-6 space-y-2.5 text-xs">
                  {[
                    { label: 'Password Protection', value: 'Argon2id · 12+ chars' },
                    { label: 'Session Security', value: 'HttpOnly Rotating JWT + CSRF' },
                    { label: 'Behavioral Engine', value: 'Isolation Forest + Rules (60/40)' },
                    { label: 'Privacy Posture', value: 'Offline GeoIP · Zero External Telemetry' },
                  ].map((row) => (
                    <div
                      key={row.label}
                      className="flex items-center justify-between gap-3 rounded-xl border border-[#39414D]/70 bg-[#121519]/75 px-3.5 py-2.5"
                    >
                      <span className="text-[#8995A5]">{row.label}</span>
                      <span className="text-right font-medium text-[#D6DFE8]">{row.value}</span>
                    </div>
                  ))}
                </div>
              </div>
            </motion.div>
          </div>
        </div>
      </section>

      {/* Capabilities Section */}
      <section id="capabilities" className="mx-auto max-w-7xl px-4 py-20 sm:px-6 lg:px-8">
        <div className="max-w-2xl">
          <p className="text-xs font-semibold uppercase tracking-[0.22em] text-[#8995A5]">
            Platform Capabilities
          </p>
          <h2 className="mt-2.5 font-display text-3xl font-semibold tracking-tight text-[#F5F7FA] sm:text-4xl">
            Built for disciplined authentication defense
          </h2>
          <p className="mt-3 text-sm leading-relaxed text-[#94A3B8] sm:text-base">
            Every workflow emphasizes verifiable telemetry, explainable advisory scoring, and strict
            access control without transmitting user activity to external services.
          </p>
        </div>

        <div className="mt-12 grid gap-5 sm:grid-cols-2 lg:grid-cols-3">
          {capabilities.map((cap, index) => {
            const Icon = cap.icon;
            return (
              <motion.div
                key={cap.title}
                initial={{ opacity: 0, y: 14 }}
                whileInView={{ opacity: 1, y: 0 }}
                viewport={{ once: true, amount: 0.2 }}
                transition={{ duration: 0.3, delay: index * 0.04 }}
              >
                <Card interactive className="h-full">
                  <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-[#39414D] bg-[#121519]/90 text-[#D6DFE8]">
                    <Icon className="h-5 w-5" />
                  </div>
                  <h3 className="mt-5 font-display text-lg font-semibold text-[#F5F7FA]">
                    {cap.title}
                  </h3>
                  <p className="mt-2 text-sm leading-relaxed text-[#94A3B8]">
                    {cap.description}
                  </p>
                </Card>
              </motion.div>
            );
          })}
        </div>
      </section>

      {/* Bottom CTA Strip */}
      <section className="border-t border-[#39414D]/60 bg-[#1A1E24]/50">
        <div className="mx-auto flex max-w-7xl flex-col items-start justify-between gap-6 px-4 py-14 sm:px-6 md:flex-row md:items-center lg:px-8">
          <div>
            <h2 className="font-display text-2xl font-semibold text-[#F5F7FA]">
              Ready to monitor authentication behavior?
            </h2>
            <p className="mt-1.5 text-sm text-[#94A3B8]">
              Create an operator account or sign in to explore the Security Overview console.
            </p>
          </div>
          <div className="flex flex-wrap gap-3">
            <Button size="md" onClick={() => navigate('/register')}>
              Get Started
            </Button>
            <Button variant="secondary" size="md" onClick={() => navigate('/login')}>
              Login
            </Button>
          </div>
        </div>
      </section>
    </div>
  );
}
