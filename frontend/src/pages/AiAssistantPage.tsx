import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import {
  Bot,
  Copy,
  Send,
  ShieldAlert,
  Sparkles,
  Trash2,
} from 'lucide-react';
import { Button, Card, LoadingSpinner, SafeMarkdown, useToast } from '../components';
import {
  clearAiHistory,
  extractApiErrorMessage,
  fetchAiHistory,
  fetchAiStatus,
  sendAiChatMessage,
} from '../services/api';
import type { AiChatMessagePublic, AiStatusResponse } from '../types/phase7';
import { cn } from '../utils/cn';

const SUGGESTED_QUESTIONS = [
  'Why was my last login flagged?',
  'How many failed login attempts occurred recently?',
  'Which devices have accessed my account?',
  'How can I improve my account security?',
  'What is Isolation Forest?',
  'Why is MFA important?',
];

export function AiAssistantPage() {
  const { showToast } = useToast();
  const [status, setStatus] = useState<AiStatusResponse | null>(null);
  const [messages, setMessages] = useState<AiChatMessagePublic[]>([]);
  const [input, setInput] = useState('');
  const [useExternal, setUseExternal] = useState(false);
  const [consent, setConsent] = useState(false);
  const [loading, setLoading] = useState(true);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadInitial = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      const [st, hist] = await Promise.all([fetchAiStatus(signal), fetchAiHistory(signal)]);
      setStatus(st);
      setMessages(hist.messages);
    } catch (err) {
      if (signal?.aborted) return;
      setError(extractApiErrorMessage(err));
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void loadInitial(controller.signal);
    return () => controller.abort();
  }, [loadInitial]);

  const sendMessage = async (text: string) => {
    const trimmed = text.trim();
    if (trimmed.length < 2 || sending) return;
    setSending(true);
    setError(null);
    setInput('');
    try {
      const res = await sendAiChatMessage({
        message: trimmed,
        use_external_ai: useExternal,
        consent_acknowledged: useExternal ? consent : false,
      });
      setMessages((prev) => [...prev, res.user_message, res.assistant_message]);
    } catch (err) {
      const msg = extractApiErrorMessage(err);
      setError(msg);
      showToast({ variant: 'critical', title: 'Assistant Error', description: msg });
    } finally {
      setSending(false);
    }
  };

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    void sendMessage(input);
  };

  const handleClear = async () => {
    try {
      await clearAiHistory();
      setMessages([]);
      showToast({ variant: 'success', title: 'Cleared', description: 'Conversation history cleared.' });
    } catch (err) {
      showToast({
        variant: 'critical',
        title: 'Clear Failed',
        description: extractApiErrorMessage(err),
      });
    }
  };

  const copyText = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      showToast({ variant: 'success', title: 'Copied', description: 'Response copied to clipboard.' });
    } catch {
      showToast({ variant: 'warning', title: 'Copy Failed', description: 'Select text manually.' });
    }
  };

  return (
    <div className="space-y-6">
      <Card variant="glass" padding="md">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div>
            <p className="text-[11px] font-semibold uppercase tracking-[0.2em] text-[#8995A5]">
              Defensive Security Assistant &middot; Verified Database Facts
            </p>
            <h1 className="mt-1 flex items-center gap-2 font-display text-2xl font-semibold text-[#F5F7FA]">
              <Bot className="h-6 w-6 text-[#D6DFE8]" />
              ZORO AI Analyst
            </h1>
            <p className="mt-1 text-xs text-[#94A3B8]">
              Numerical statistics are queried directly from the database. Explanations never
              independently block accounts, revoke sessions, or confirm attacks.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {status && (
              <span
                className={cn(
                  'inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-[11px] font-medium',
                  status.active_mode === 'gemini'
                    ? 'border-[#22C55E]/40 bg-[#22C55E]/10 text-[#86EFAC]'
                    : 'border-[#39414D] bg-[#1A1E24] text-[#D6DFE8]',
                )}
              >
                <Sparkles className="h-3.5 w-3.5" />
                {status.active_mode === 'gemini'
                  ? `Gemini Ready (${status.model_name})`
                  : 'Local Fallback Mode'}
              </span>
            )}
            <Button
              variant="secondary"
              size="sm"
              leftIcon={<Trash2 className="h-3.5 w-3.5" />}
              disabled={messages.length === 0}
              onClick={() => void handleClear()}
            >
              Clear Chat
            </Button>
          </div>
        </div>
      </Card>

      {status && (
        <Card padding="sm">
          <div className="flex flex-col gap-2 text-[11px] text-[#94A3B8] sm:flex-row sm:items-center sm:justify-between">
            <span>{status.privacy_disclosure}</span>
            {status.active_mode === 'gemini' && (
              <div className="flex shrink-0 flex-wrap items-center gap-3 text-[#D6DFE8]">
                <label className="inline-flex items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={useExternal}
                    onChange={(e) => {
                      setUseExternal(e.target.checked);
                      if (!e.target.checked) setConsent(false);
                    }}
                  />
                  Use Gemini API
                </label>
                {useExternal && (
                  <label className="inline-flex items-center gap-1.5 text-[#FCD34D]">
                    <input
                      type="checkbox"
                      checked={consent}
                      onChange={(e) => setConsent(e.target.checked)}
                    />
                    Consent
                  </label>
                )}
              </div>
            )}
          </div>
        </Card>
      )}

      <div className="grid gap-6 lg:grid-cols-[1fr_280px]">
        <Card padding="none" className="flex min-h-[520px] flex-col">
          <div className="flex-1 space-y-4 overflow-y-auto p-5 max-h-[58vh]">
            {loading ? (
              <div className="flex items-center justify-center gap-2 py-12 text-sm text-[#94A3B8]">
                <LoadingSpinner size="sm" label="Loading assistant" />
                <span>Loading conversation history…</span>
              </div>
            ) : messages.length === 0 ? (
              <div className="py-12 text-center">
                <ShieldAlert className="mx-auto mb-3 h-8 w-8 text-[#8995A5]" />
                <p className="font-display text-base font-medium text-[#F5F7FA]">
                  Ask ZORO AI Analyst
                </p>
                <p className="mt-1 text-xs text-[#94A3B8]">
                  Choose a suggested question on the right or type your own security question below.
                </p>
              </div>
            ) : (
              messages.map((msg) => (
                <div
                  key={msg.id}
                  className={cn(
                    'flex',
                    msg.role === 'user' ? 'justify-end' : 'justify-start',
                  )}
                >
                  <div
                    className={cn(
                      'max-w-[88%] rounded-2xl border p-4',
                      msg.role === 'user'
                        ? 'border-[#39414D] bg-[#242A31] text-[#F5F7FA]'
                        : 'border-[#39414D]/70 bg-[#121519]/90 text-[#CBD5E1]',
                    )}
                  >
                    <div className="mb-1.5 flex items-center justify-between gap-4 text-[10px] uppercase tracking-wider text-[#8995A5]">
                      <span>
                        {msg.role === 'user'
                          ? 'You'
                          : msg.provider === 'gemini'
                            ? 'ZORO AI Analyst · Gemini'
                            : 'ZORO AI Analyst · Local Verified'}
                      </span>
                      {msg.role === 'assistant' && (
                        <button
                          type="button"
                          onClick={() => void copyText(msg.content)}
                          className="inline-flex items-center gap-1 hover:text-[#F5F7FA]"
                        >
                          <Copy className="h-3 w-3" />
                          Copy
                        </button>
                      )}
                    </div>
                    {msg.role === 'user' ? (
                      <p className="text-xs leading-relaxed">{msg.content}</p>
                    ) : (
                      <SafeMarkdown content={msg.content} />
                    )}
                    {msg.evidence_refs && msg.evidence_refs.length > 0 && (
                      <div className="mt-3 flex flex-wrap gap-1.5 border-t border-[#39414D]/60 pt-2.5">
                        {msg.evidence_refs.map((ref) => (
                          <Link
                            key={`${ref.kind}-${ref.id}`}
                            to={ref.link}
                            className="rounded border border-[#39414D] bg-[#1A1E24] px-2 py-0.5 text-[10px] text-[#D6DFE8] hover:border-[#8995A5]"
                          >
                            {ref.label} →
                          </Link>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              ))
            )}
            {sending && (
              <div className="flex items-center gap-2 text-xs text-[#94A3B8]">
                <LoadingSpinner size="sm" label="Thinking" />
                <span>Analyzing verified database facts…</span>
              </div>
            )}
          </div>

          {error && (
            <div className="border-t border-[#EF4444]/40 bg-[#EF4444]/10 px-4 py-2 text-xs text-[#FCA5A5]">
              {error}
            </div>
          )}

          <form
            onSubmit={handleSubmit}
            className="flex items-center gap-2 border-t border-[#39414D]/70 bg-[#1A1E24]/80 p-3"
          >
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Ask about your recent logins, risk scores, MFA, or alerts…"
              maxLength={1000}
              className="flex-1 rounded-xl border border-[#39414D] bg-[#121519] px-3.5 py-2.5 text-xs text-[#F5F7FA] placeholder-[#8995A5] focus:border-[#D6DFE8] focus:outline-none"
            />
            <Button
              type="submit"
              variant="primary"
              size="md"
              loading={sending}
              disabled={input.trim().length < 2 || (useExternal && !consent)}
              leftIcon={<Send className="h-3.5 w-3.5" />}
            >
              Send
            </Button>
          </form>
        </Card>

        <Card padding="md" className="h-fit space-y-3">
          <h2 className="font-display text-sm font-semibold text-[#F5F7FA]">Suggested Questions</h2>
          <div className="space-y-2">
            {SUGGESTED_QUESTIONS.map((q) => (
              <button
                key={q}
                type="button"
                disabled={sending}
                onClick={() => void sendMessage(q)}
                className="w-full rounded-xl border border-[#39414D]/75 bg-[#121519]/75 px-3 py-2.5 text-left text-xs text-[#D6DFE8] transition-colors hover:border-[#8995A5] hover:bg-[#242A31]"
              >
                {q}
              </button>
            ))}
          </div>
          {status && (
            <p className="pt-2 text-[10px] leading-relaxed text-[#8995A5]">{status.cost_notice}</p>
          )}
        </Card>
      </div>
    </div>
  );
}
