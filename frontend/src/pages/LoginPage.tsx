import { useState, type FormEvent } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { AlertCircle, ArrowLeft, KeyRound, Lock, Mail, ShieldCheck } from 'lucide-react';
import { Button, Card, Input, useToast } from '../components';
import { useAuth } from '../contexts/AuthContext';
import { extractApiErrorMessage } from '../services/api';

interface LocationState {
  from?: string;
}

export function LoginPage() {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [mfaRequired, setMfaRequired] = useState(false);
  const [mfaCode, setMfaCode] = useState('');
  const [errors, setErrors] = useState<{
    email?: string;
    password?: string;
    mfa?: string;
    form?: string;
  }>({});
  const [submitting, setSubmitting] = useState(false);

  const { login, verifyMfaLogin } = useAuth();
  const { showToast } = useToast();
  const navigate = useNavigate();
  const location = useLocation();

  const destination = (location.state as LocationState | null)?.from || '/dashboard';

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const nextErrors: { email?: string; password?: string } = {};

    if (!email.trim() || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      nextErrors.email = 'Enter a valid work email address.';
    }
    if (!password) {
      nextErrors.password = 'Enter your password.';
    }

    setErrors(nextErrors);
    if (Object.keys(nextErrors).length > 0) return;

    setSubmitting(true);
    try {
      const result = await login({ email: email.trim().toLowerCase(), password });
      if (result.mfaRequired) {
        setMfaRequired(true);
        setErrors({});
        showToast({
          variant: 'info',
          title: 'Two-Factor Verification Required',
          description: 'Enter your 6-digit authenticator code or an unused recovery code.',
        });
        return;
      }
      if (result.user) {
        showToast({
          variant: 'success',
          title: `Welcome back, ${result.user.full_name}`,
          description: 'Authenticated with HttpOnly session cookies and CSRF protection.',
        });
        navigate(destination, { replace: true });
      }
    } catch (err) {
      const message = extractApiErrorMessage(err);
      setErrors({ form: message });
      showToast({
        variant: 'critical',
        title: 'Authentication Failed',
        description: message,
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleMfaSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmed = mfaCode.trim();
    if (trimmed.length < 6) {
      setErrors({ mfa: 'Enter a 6-digit TOTP code or a valid recovery code.' });
      return;
    }

    setSubmitting(true);
    setErrors({});
    try {
      const user = await verifyMfaLogin(trimmed);
      showToast({
        variant: 'success',
        title: `Verified — Welcome, ${user.full_name}`,
        description: 'Multi-factor authentication succeeded and session cookies were issued.',
      });
      navigate(destination, { replace: true });
    } catch (err) {
      const message = extractApiErrorMessage(err);
      setErrors({ mfa: message, form: message });
      showToast({
        variant: 'critical',
        title: 'Verification Failed',
        description: message,
      });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Card variant="default" padding="lg">
      <div className="mb-6">
        <div className="mb-4">
          <h1 className="font-display text-2xl font-bold tracking-[0.1em] text-[#D6DFE8]">
            ZORO SENTINEL
          </h1>
          <p className="mt-0.5 text-xs font-medium text-[#8995A5]">
            Unauthorized Access &amp; Login Anomaly Detector
          </p>
          <p className="mt-1 text-[10px] font-medium uppercase tracking-[0.2em] text-[#94A3B8]">
            DETECT &bull; DEFEND &bull; PROTECT
          </p>
        </div>
        <div className="mb-3 inline-flex items-center gap-2 rounded-full border border-[#22C55E]/35 bg-[#22C55E]/10 px-3 py-1 text-[10px] font-semibold uppercase tracking-[0.18em] text-[#86EFAC]">
          <ShieldCheck className="h-3.5 w-3.5" />
          {mfaRequired ? 'MFA Challenge Active' : 'Argon2id · HttpOnly Session'}
        </div>
        <h2 className="font-display text-xl font-semibold text-[#F5F7FA]">
          {mfaRequired ? 'Two-Factor Verification' : 'Sign in to your workspace'}
        </h2>
        <p className="mt-1 text-sm text-[#94A3B8]">
          {mfaRequired
            ? 'Complete verification using your authenticator app or a single-use recovery code.'
            : 'Authenticate to access your protected security workspace and active sessions.'}
        </p>
      </div>

      {errors.form && (
        <div
          role="alert"
          className="mb-5 flex items-start gap-2.5 rounded-xl border border-[#EF4444]/40 bg-[#EF4444]/10 p-3.5 text-xs leading-relaxed text-[#FCA5A5]"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{errors.form}</span>
        </div>
      )}

      {mfaRequired ? (
        <form onSubmit={(e) => void handleMfaSubmit(e)} noValidate className="space-y-4">
          <Input
            label="Authenticator or Recovery Code"
            type="text"
            name="mfaCode"
            autoComplete="one-time-code"
            placeholder="123456 or XXXX-XXXX-XXXX"
            leftIcon={<KeyRound className="h-4 w-4" />}
            value={mfaCode}
            onChange={(e) => {
              setMfaCode(e.target.value);
              if (errors.mfa || errors.form) setErrors({});
            }}
            error={errors.mfa}
          />
          <Button type="submit" fullWidth size="lg" loading={submitting}>
            {submitting ? 'Verifying…' : 'Verify & Sign In'}
          </Button>
          <Button
            type="button"
            variant="ghost"
            fullWidth
            size="sm"
            leftIcon={<ArrowLeft className="h-3.5 w-3.5" />}
            onClick={() => {
              setMfaRequired(false);
              setMfaCode('');
              setPassword('');
              setErrors({});
            }}
          >
            Back to Sign In
          </Button>
        </form>
      ) : (
        <form onSubmit={(e) => void handleSubmit(e)} noValidate className="space-y-4">
          <Input
            label="Work Email"
            type="email"
            name="email"
            autoComplete="email"
            placeholder="analyst@company.com"
            leftIcon={<Mail className="h-4 w-4" />}
            value={email}
            onChange={(e) => {
              setEmail(e.target.value);
              if (errors.email || errors.form)
                setErrors((prev) => ({ ...prev, email: undefined, form: undefined }));
            }}
            error={errors.email}
          />

          <Input
            label="Password"
            type="password"
            name="password"
            autoComplete="current-password"
            placeholder="Enter your password"
            leftIcon={<Lock className="h-4 w-4" />}
            allowPasswordToggle
            value={password}
            onChange={(e) => {
              setPassword(e.target.value);
              if (errors.password || errors.form)
                setErrors((prev) => ({ ...prev, password: undefined, form: undefined }));
            }}
            error={errors.password}
          />

          <Button type="submit" fullWidth size="lg" loading={submitting} className="mt-2">
            {submitting ? 'Signing In…' : 'Sign In'}
          </Button>
        </form>
      )}

      <div className="mt-6 space-y-2 text-center text-xs text-[#94A3B8]">
        <p>
          Need an operator account?{' '}
          <Link to="/register" className="font-medium text-[#D6DFE8] hover:text-[#F5F7FA]">
            Create account
          </Link>
        </p>
        <p className="text-[11px] text-[#8995A5]">
          Tokens are issued strictly in HttpOnly cookies — never stored in browser storage.
        </p>
      </div>
    </Card>
  );
}
