import { Link, Outlet } from 'react-router-dom';
import { ArrowLeft, Shield, Lock, Activity } from 'lucide-react';
import { ZoroLogo } from '../components';

export function AuthLayout() {
  return (
    <div className="relative flex min-h-screen flex-col lg:flex-row">
      {/* Left Brand / Architecture Panel */}
      <div className="relative hidden w-[46%] flex-col justify-between overflow-hidden border-r border-[#39414D]/70 bg-[#1A1E24] p-12 lg:flex">
        <div className="enterprise-grid pointer-events-none absolute inset-0 opacity-60" />
        <div className="relative z-10 flex items-center justify-between">
          <Link to="/" className="focus-visible:rounded-lg">
            <ZoroLogo size="md" showWordmark showSubtitle showTagline />
          </Link>
        </div>

        <div className="relative z-10 my-auto max-w-md space-y-6">
          <p className="text-xs font-semibold uppercase tracking-[0.22em] text-[#8995A5]">
            Access Control Architecture
          </p>
          <h1 className="font-display text-3xl font-semibold leading-tight text-[#F5F7FA]">
            Precision identity defense starts with hardened foundations.
          </h1>
          <p className="text-sm leading-relaxed text-[#94A3B8]">
            Protected by Argon2id password hashing, rotating HttpOnly cookie sessions, CSRF
            verification, and backend-enforced role-based access control.
          </p>

          <div className="space-y-3 pt-4">
            {[
              { icon: Lock, label: 'Argon2id hashing & rotating JWT sessions (Active)' },
              { icon: Activity, label: 'Real-time login telemetry ingestion (Phase 3)' },
              { icon: Shield, label: 'Isolation Forest risk scoring (Phase 4)' },
            ].map((item) => {
              const Icon = item.icon;
              return (
                <div
                  key={item.label}
                  className="flex items-center gap-3 rounded-xl border border-[#39414D]/75 bg-[#121519]/65 px-4 py-3 text-xs text-[#D6DFE8]"
                >
                  <Icon className="h-4 w-4 shrink-0 text-[#8995A5]" />
                  <span>{item.label}</span>
                </div>
              );
            })}
          </div>
        </div>

        <div className="relative z-10 text-xs text-[#8995A5]">
          ZORO SENTINEL &middot; DETECT &bull; DEFEND &bull; PROTECT
        </div>
      </div>

      {/* Right Auth Form Container */}
      <div className="flex flex-1 flex-col bg-[#121519]">
        <header className="flex items-center justify-between border-b border-[#39414D]/50 px-6 py-4 lg:border-none">
          <Link to="/" className="lg:hidden">
            <ZoroLogo size="sm" showWordmark />
          </Link>
          <Link
            to="/"
            className="inline-flex items-center gap-2 text-xs font-medium text-[#94A3B8] transition-colors hover:text-[#F5F7FA] lg:ml-auto"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            <span>Back to Home</span>
          </Link>
        </header>

        <main className="flex flex-1 items-center justify-center px-4 py-10 sm:px-6">
          <div className="w-full max-w-md">
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  );
}
