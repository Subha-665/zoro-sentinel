import { useState, type FormEvent } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { AlertCircle, Lock, Mail, ShieldCheck, User } from 'lucide-react';
import { Button, Card, Input, PasswordStrengthMeter, useToast } from '../components';
import { useAuth } from '../contexts/AuthContext';
import { extractApiErrorMessage } from '../services/api';

interface FormErrors {
  fullName?: string;
  email?: string;
  password?: string;
  confirmPassword?: string;
  form?: string;
}

export function RegisterPage() {
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [errors, setErrors] = useState<FormErrors>({});
  const [submitting, setSubmitting] = useState(false);

  const { register } = useAuth();
  const { showToast } = useToast();
  const navigate = useNavigate();

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const nextErrors: FormErrors = {};

    if (fullName.trim().length < 2) {
      nextErrors.fullName = 'Enter your full name (at least 2 characters).';
    }
    if (!email.trim() || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      nextErrors.email = 'Enter a valid work email address.';
    }
    if (password.length < 12) {
      nextErrors.password = 'Password must be at least 12 characters long.';
    } else if (!password.trim()) {
      nextErrors.password = 'Password cannot consist solely of whitespace.';
    }
    if (confirmPassword !== password) {
      nextErrors.confirmPassword = 'Passwords do not match.';
    }

    setErrors(nextErrors);
    if (Object.keys(nextErrors).length > 0) return;

    setSubmitting(true);
    try {
      await register({
        full_name: fullName.trim(),
        email: email.trim().toLowerCase(),
        password,
        confirm_password: confirmPassword,
      });
      showToast({
        variant: 'success',
        title: 'Account Created',
        description: 'Your standard operator account is ready. Please sign in to continue.',
      });
      navigate('/login', { replace: true });
    } catch (err) {
      const message = extractApiErrorMessage(err);
      setErrors({ form: message });
      showToast({
        variant: 'critical',
        title: 'Registration Could Not Be Completed',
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
          Protected Registration
        </div>
        <h2 className="font-display text-xl font-semibold text-[#F5F7FA]">
          Create Operator Account
        </h2>
        <p className="mt-1 text-sm text-[#94A3B8]">
          Public accounts receive the standard <strong className="text-[#D6DFE8]">user</strong> role
          with Argon2id password protection.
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

      <form onSubmit={(e) => void handleSubmit(e)} noValidate className="space-y-4">
        <Input
          label="Full Name"
          type="text"
          name="fullName"
          autoComplete="name"
          placeholder="Alex Rivera"
          leftIcon={<User className="h-4 w-4" />}
          value={fullName}
          onChange={(e) => {
            setFullName(e.target.value);
            if (errors.fullName || errors.form) setErrors((p) => ({ ...p, fullName: undefined, form: undefined }));
          }}
          error={errors.fullName}
        />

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
            if (errors.email || errors.form) setErrors((p) => ({ ...p, email: undefined, form: undefined }));
          }}
          error={errors.email}
        />

        <div>
          <Input
            label="Password"
            type="password"
            name="password"
            autoComplete="new-password"
            placeholder="Minimum 12 characters (passphrases welcome)"
            leftIcon={<Lock className="h-4 w-4" />}
            allowPasswordToggle
            value={password}
            onChange={(e) => {
              setPassword(e.target.value);
              if (errors.password || errors.form) setErrors((p) => ({ ...p, password: undefined, form: undefined }));
            }}
            error={errors.password}
          />
          <PasswordStrengthMeter password={password} />
        </div>

        <Input
          label="Confirm Password"
          type="password"
          name="confirmPassword"
          autoComplete="new-password"
          placeholder="Re-enter password"
          leftIcon={<Lock className="h-4 w-4" />}
          allowPasswordToggle
          value={confirmPassword}
          onChange={(e) => {
            setConfirmPassword(e.target.value);
            if (errors.confirmPassword || errors.form) {
              setErrors((p) => ({ ...p, confirmPassword: undefined, form: undefined }));
            }
          }}
          error={errors.confirmPassword}
        />

        <Button
          type="submit"
          fullWidth
          size="lg"
          loading={submitting}
          className="mt-2"
        >
          {submitting ? 'Creating Account…' : 'Create Account'}
        </Button>
      </form>

      <p className="mt-6 text-center text-xs text-[#94A3B8]">
        Already registered?{' '}
        <Link to="/login" className="font-medium text-[#D6DFE8] hover:text-[#F5F7FA]">
          Sign in
        </Link>
      </p>
    </Card>
  );
}
