import { useState } from 'react';
import { Link, NavLink, useNavigate } from 'react-router-dom';
import { AnimatePresence, motion } from 'framer-motion';
import { Menu, X } from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';
import { ZoroLogo } from './ZoroLogo';
import { Button } from './Button';
import { UserMenu } from './UserMenu';
import { cn } from '../utils/cn';

const navLinks = [
  { label: 'Overview', to: '/#overview' },
  { label: 'Capabilities', to: '/#capabilities' },
  { label: 'Dashboard', to: '/dashboard', isRoute: true },
];

export function Navbar() {
  const [mobileOpen, setMobileOpen] = useState(false);
  const navigate = useNavigate();
  const { isAuthenticated, isLoading } = useAuth();

  return (
    <header className="sticky top-0 z-40 border-b border-[#39414D]/60 bg-[#121519]/80 backdrop-blur-xl">
      <nav
        aria-label="Primary navigation"
        className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6 lg:px-8"
      >
        <Link to="/" className="flex items-center focus-visible:rounded-lg">
          <ZoroLogo size="md" showWordmark />
        </Link>

        <div className="hidden items-center gap-1 md:flex">
          {navLinks.map((item) =>
            item.isRoute ? (
              <NavLink
                key={item.label}
                to={item.to}
                className={({ isActive }) =>
                  cn(
                    'rounded-lg px-3.5 py-2 text-sm font-medium transition-colors',
                    isActive
                      ? 'bg-[#242A31] text-[#F5F7FA]'
                      : 'text-[#94A3B8] hover:bg-[#1A1E24] hover:text-[#F5F7FA]',
                  )
                }
              >
                {item.label}
              </NavLink>
            ) : (
              <a
                key={item.label}
                href={item.to}
                className="rounded-lg px-3.5 py-2 text-sm font-medium text-[#94A3B8] transition-colors hover:bg-[#1A1E24] hover:text-[#F5F7FA]"
              >
                {item.label}
              </a>
            ),
          )}
        </div>

        <div className="hidden items-center gap-2.5 md:flex">
          {!isLoading && isAuthenticated ? (
            <UserMenu />
          ) : (
            <>
              <Button variant="ghost" size="sm" onClick={() => navigate('/login')}>
                Login
              </Button>
              <Button variant="primary" size="sm" onClick={() => navigate('/register')}>
                Get Started
              </Button>
            </>
          )}
        </div>

        <button
          type="button"
          onClick={() => setMobileOpen((prev) => !prev)}
          aria-expanded={mobileOpen}
          aria-label={mobileOpen ? 'Close navigation menu' : 'Open navigation menu'}
          className="inline-flex h-10 w-10 items-center justify-center rounded-lg border border-[#39414D] bg-[#1A1E24] text-[#D6DFE8] md:hidden"
        >
          {mobileOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
        </button>
      </nav>

      <AnimatePresence>
        {mobileOpen && (
          <motion.div
            initial={{ opacity: 0, height: 0 }}
            animate={{ opacity: 1, height: 'auto' }}
            exit={{ opacity: 0, height: 0 }}
            transition={{ duration: 0.18 }}
            className="overflow-hidden border-t border-[#39414D]/60 bg-[#1A1E24]/95 backdrop-blur-xl md:hidden"
          >
            <div className="flex flex-col gap-1 px-4 py-4">
              {navLinks.map((item) =>
                item.isRoute ? (
                  <NavLink
                    key={item.label}
                    to={item.to}
                    onClick={() => setMobileOpen(false)}
                    className={({ isActive }) =>
                      cn(
                        'rounded-lg px-3.5 py-2.5 text-sm font-medium',
                        isActive
                          ? 'bg-[#242A31] text-[#F5F7FA]'
                          : 'text-[#94A3B8] hover:bg-[#242A31]/60 hover:text-[#F5F7FA]',
                      )
                    }
                  >
                    {item.label}
                  </NavLink>
                ) : (
                  <a
                    key={item.label}
                    href={item.to}
                    onClick={() => setMobileOpen(false)}
                    className="rounded-lg px-3.5 py-2.5 text-sm font-medium text-[#94A3B8] hover:bg-[#242A31]/60 hover:text-[#F5F7FA]"
                  >
                    {item.label}
                  </a>
                ),
              )}
              <div className="mt-3 grid grid-cols-2 gap-2.5 border-t border-[#39414D]/70 pt-3">
                {!isLoading && isAuthenticated ? (
                  <>
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => {
                        setMobileOpen(false);
                        navigate('/settings');
                      }}
                    >
                      Settings
                    </Button>
                    <Button
                      variant="primary"
                      size="sm"
                      onClick={() => {
                        setMobileOpen(false);
                        navigate('/dashboard');
                      }}
                    >
                      Dashboard
                    </Button>
                  </>
                ) : (
                  <>
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => {
                        setMobileOpen(false);
                        navigate('/login');
                      }}
                    >
                      Login
                    </Button>
                    <Button
                      variant="primary"
                      size="sm"
                      onClick={() => {
                        setMobileOpen(false);
                        navigate('/register');
                      }}
                    >
                      Get Started
                    </Button>
                  </>
                )}
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </header>
  );
}
