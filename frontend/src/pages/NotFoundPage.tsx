import { useNavigate } from 'react-router-dom';
import { ArrowLeft, LayoutDashboard, ShieldOff } from 'lucide-react';
import { Button, Card } from '../components';

export function NotFoundPage() {
  const navigate = useNavigate();

  return (
    <div className="flex min-h-[75vh] items-center justify-center px-4 py-16">
      <Card variant="default" padding="lg" className="w-full max-w-lg text-center">
        <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-2xl border border-[#39414D] bg-[#121519] text-[#D6DFE8]">
          <ShieldOff className="h-7 w-7" />
        </div>
        <p className="mt-6 text-xs font-semibold uppercase tracking-[0.26em] text-[#8995A5]">
          Error 404
        </p>
        <h1 className="mt-2 font-display text-3xl font-semibold text-[#F5F7FA]">
          Route Not Found
        </h1>
        <p className="mt-3 text-sm leading-relaxed text-[#94A3B8]">
          The requested endpoint or page does not exist in this ZORO SENTINEL workspace. Verify the
          URL or return to a known route.
        </p>
        <div className="mt-7 flex flex-wrap items-center justify-center gap-3">
          <Button
            variant="primary"
            size="md"
            leftIcon={<ArrowLeft className="h-4 w-4" />}
            onClick={() => navigate('/')}
          >
            Back to Home
          </Button>
          <Button
            variant="secondary"
            size="md"
            leftIcon={<LayoutDashboard className="h-4 w-4" />}
            onClick={() => navigate('/dashboard')}
          >
            Dashboard Shell
          </Button>
        </div>
      </Card>
    </div>
  );
}
