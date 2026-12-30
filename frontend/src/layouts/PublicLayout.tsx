import { Link, Outlet } from 'react-router-dom';
import { Navbar, ZoroLogo } from '../components';

export function PublicLayout() {
  return (
    <div className="flex min-h-screen flex-col">
      <Navbar />
      <main className="flex-1">
        <Outlet />
      </main>
      <footer className="border-t border-[#39414D]/70 bg-[#121519]">
        <div className="mx-auto max-w-7xl px-4 py-12 sm:px-6 lg:px-8">
          <div className="grid gap-10 md:grid-cols-4">
            <div className="md:col-span-2">
              <ZoroLogo size="md" showWordmark showSubtitle showTagline />
              <p className="mt-4 max-w-md text-sm leading-relaxed text-[#94A3B8]">
                Engineered for high-assurance enterprise authentication monitoring, behavioral
                analysis, and explainable anomaly risk scoring.
              </p>
            </div>

            <div>
              <h3 className="text-xs font-semibold uppercase tracking-[0.18em] text-[#D6DFE8]">
                Platform
              </h3>
              <ul className="mt-4 space-y-2.5 text-sm text-[#94A3B8]">
                <li>
                  <a href="/#overview" className="transition-colors hover:text-[#F5F7FA]">
                    Overview
                  </a>
                </li>
                <li>
                  <a href="/#capabilities" className="transition-colors hover:text-[#F5F7FA]">
                    Security Capabilities
                  </a>
                </li>
                <li>
                  <Link to="/dashboard" className="transition-colors hover:text-[#F5F7FA]">
                    Security Overview
                  </Link>
                </li>
              </ul>
            </div>

            <div>
              <h3 className="text-xs font-semibold uppercase tracking-[0.18em] text-[#D6DFE8]">
                Access
              </h3>
              <ul className="mt-4 space-y-2.5 text-sm text-[#94A3B8]">
                <li>
                  <Link to="/login" className="transition-colors hover:text-[#F5F7FA]">
                    Sign In
                  </Link>
                </li>
                <li>
                  <Link to="/register" className="transition-colors hover:text-[#F5F7FA]">
                    Create Account
                  </Link>
                </li>
                <li>
                  <a
                    href="http://127.0.0.1:8000/docs"
                    target="_blank"
                    rel="noreferrer"
                    className="transition-colors hover:text-[#F5F7FA]"
                  >
                    OpenAPI / Swagger Docs
                  </a>
                </li>
              </ul>
            </div>
          </div>

          <div className="hairline-divider my-8" />

          <div className="flex flex-col items-start justify-between gap-3 text-xs text-[#8995A5] sm:flex-row sm:items-center">
            <p>&copy; {new Date().getFullYear()} ZORO SENTINEL. Unauthorized Access &amp; Login Anomaly Detector.</p>
            <p className="tracking-[0.18em] uppercase">DETECT &bull; DEFEND &bull; PROTECT</p>
          </div>
        </div>
      </footer>
    </div>
  );
}
