import { useState, type FormEvent } from 'react';
import { AlertTriangle, Loader2, Search, ShieldAlert } from 'lucide-react';
import type { ModelMetadata, ScanRecord } from '../types.ts';

interface ScannerViewProps {
  modelMetadata: ModelMetadata | null;
  onScanComplete: (record: ScanRecord) => void;
}

function preValidateClientUrl(raw: string): { valid: boolean; normalized: string; error?: string } {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { valid: false, normalized: '', error: 'Please enter a URL to analyze.' };
  }
  if (/[\s\x00-\x1f\x7f]/.test(trimmed)) {
    return {
      valid: false,
      normalized: '',
      error: 'URLs must not contain spaces or control characters.',
    };
  }
  if (trimmed.startsWith('//')) {
    return {
      valid: false,
      normalized: '',
      error: 'Missing protocol scheme. Please enter a valid HTTP or HTTPS URL (e.g., https://example.com).',
    };
  }

  let candidate = trimmed;
  if (!trimmed.includes('://')) {
    const hasSchemePrefix = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed);
    const looksLikeHostPort = /^[a-zA-Z0-9.-]+:\d+(?:[/?#]|$)/.test(trimmed);
    if (hasSchemePrefix && !looksLikeHostPort) {
      return {
        valid: false,
        normalized: '',
        error: 'Unsupported URL scheme. Only HTTP and HTTPS web URLs are supported.',
      };
    }
    candidate = `https://${trimmed}`;
  } else {
    const scheme = trimmed.split('://', 1)[0].toLowerCase();
    if (scheme !== 'http' && scheme !== 'https') {
      return {
        valid: false,
        normalized: '',
        error: `Unsupported URL scheme '${scheme}'. Only http:// and https:// URLs are supported.`,
      };
    }
  }

  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return {
        valid: false,
        normalized: '',
        error: 'Only http:// and https:// URLs are supported.',
      };
    }
    if (!parsed.hostname || !parsed.hostname.includes('.')) {
      // Allow raw IPv4/IPv6 hosts as well
      const isIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(parsed.hostname) || parsed.hostname.startsWith('[');
      if (!isIp) {
        return {
          valid: false,
          normalized: '',
          error: 'Please enter a valid domain name or URL (for example, https://example.com or example.com).',
        };
      }
    }
    return { valid: true, normalized: candidate };
  } catch {
    return {
      valid: false,
      normalized: '',
      error: 'Malformed URL format. Please check the web address and try again.',
    };
  }
}

export function ScannerView({ modelMetadata, onScanComplete }: ScannerViewProps) {
  const [urlInput, setUrlInput] = useState('');
  const [errorState, setErrorState] = useState<{ label: string; message: string } | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const activeEngineLabel = modelMetadata
    ? `${modelMetadata.model_name} (Trained Model)`
    : 'Local Heuristic Structural Engine (Heuristic Analysis Fallback)';

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (isSubmitting) return;

    const check = preValidateClientUrl(urlInput);
    if (!check.valid) {
      setErrorState({ label: 'Invalid URL', message: check.error || 'Malformed URL.' });
      return;
    }

    setErrorState(null);
    setIsSubmitting(true);

    let completedScan: ScanRecord | null = null;
    try {
      const res = await fetch('/api/scan', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'XMLHttpRequest',
        },
        body: JSON.stringify({ url: urlInput.trim() }),
      });

      const rawText = await res.text();
      let data: { ok?: boolean; prediction?: string; error?: string; scan?: ScanRecord } = {};
      try {
        data = rawText ? (JSON.parse(rawText) as typeof data) : {};
      } catch {
        setErrorState({
          label: 'Analysis Error',
          message: `Analysis endpoint returned an unexpected response (HTTP ${res.status}).`,
        });
        return;
      }

      if (!res.ok || !data.ok || !data.scan) {
        const isValidation = res.status === 400 || data.prediction === 'Invalid URL';
        setErrorState({
          label: isValidation ? 'Invalid URL' : 'Analysis Error',
          message: data.error || `Request failed with status HTTP ${res.status}.`,
        });
        return;
      }

      completedScan = data.scan;
    } catch (err) {
      const detail = err instanceof Error && err.message ? err.message : 'Network connection failed';
      setErrorState({
        label: 'Analysis Error',
        message: `Unable to reach analysis endpoint (/api/scan): ${detail}.`,
      });
      return;
    } finally {
      setIsSubmitting(false);
    }

    if (completedScan) {
      onScanComplete(completedScan);
    }
  }

  function handleClear() {
    if (isSubmitting) return;
    setUrlInput('');
    setErrorState(null);
  }

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
      <div className="lg:col-span-2 bg-gradient-to-b from-zinc-900/55 to-black border border-white/10 rounded-xl p-6">
        <h2 className="font-display text-lg font-semibold text-white mb-2">
          Submit a URL for Static Threat Analysis
        </h2>
        <p className="text-sm text-zinc-400 mb-6">
          Enter any HTTP/HTTPS website address or domain name (for example,{' '}
          <code className="font-mono-tabular text-zinc-200 bg-white/5 border border-white/10 px-1.5 py-0.5 rounded">
            https://example.com
          </code>{' '}
          or{' '}
          <code className="font-mono-tabular text-zinc-200 bg-white/5 border border-white/10 px-1.5 py-0.5 rounded">
            example.com
          </code>
          ). The system normalizes missing schemes to HTTPS and inspects 20 lexical URL features locally without visiting or downloading the target webpage.
        </p>

        {errorState && (
          <div
            role="alert"
            className="mb-5 rounded-lg border border-[#ef233c]/40 bg-[#ef233c]/10 px-4 py-3 text-sm text-[#ff7586] flex items-start gap-2.5"
          >
            <AlertTriangle className="w-4 h-4 mt-0.5 shrink-0 text-[#ef233c]" />
            <div>
              <span className="font-semibold text-white">{errorState.label}:</span> {errorState.message}
            </div>
          </div>
        )}

        <form onSubmit={handleSubmit} noValidate className="space-y-4">
          <div>
            <label
              htmlFor="scanner-url-input"
              className="block text-sm font-medium text-zinc-300 mb-1.5"
            >
              Website URL
            </label>
            <input
              id="scanner-url-input"
              type="text"
              inputMode="url"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="https://example.com/login"
              maxLength={2048}
              autoComplete="off"
              className="w-full rounded-lg border border-white/15 bg-black px-4 py-3 text-sm font-mono-tabular text-white placeholder:text-zinc-500 focus:outline-none focus:ring-2 focus:ring-[#ef233c] focus:border-[#ef233c]"
            />
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="submit"
              disabled={isSubmitting}
              className="shiny-cta-noir inline-flex items-center gap-2 rounded-full px-6 py-2.5 text-sm font-semibold text-white hover:opacity-95 disabled:opacity-60 disabled:cursor-not-allowed transition-all cursor-pointer"
            >
              {isSubmitting ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin text-[#ef233c]" />
                  Analyzing...
                </>
              ) : (
                <>
                  <Search className="w-4 h-4 text-[#ef233c]" />
                  Analyze URL
                </>
              )}
            </button>

            <button
              type="button"
              onClick={handleClear}
              disabled={isSubmitting}
              className="inline-flex items-center rounded-full border border-white/15 bg-zinc-900 px-5 py-2.5 text-sm font-medium text-zinc-300 hover:text-white hover:bg-zinc-800 disabled:opacity-50 cursor-pointer"
            >
              Clear
            </button>
          </div>

          {isSubmitting && (
            <div className="mt-4 rounded-lg border border-white/10 bg-zinc-950 p-4 flex items-center gap-3 text-sm text-zinc-300">
              <Loader2 className="w-4 h-4 text-[#ef233c] animate-spin shrink-0" />
              <span>Extracting 20 URL features and saving analysis to SQLite...</span>
            </div>
          )}
        </form>
      </div>

      <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-6 flex flex-col justify-between space-y-5">
        <div>
          <div className="flex items-center gap-2 text-white font-display font-semibold text-base mb-3">
            <ShieldAlert className="w-4 h-4 text-[#ef233c]" />
            Active Classifier & Disclaimer
          </div>
          <div className="text-xs text-zinc-400">Classifier Engine</div>
          <div className="text-sm font-medium text-zinc-100 mt-1">{activeEngineLabel}</div>
        </div>

        <div className="border-t border-white/10 pt-4 text-sm text-zinc-400 space-y-2">
          <div className="font-semibold text-white">Important Security Disclaimer</div>
          <ul className="list-disc pl-4 space-y-1.5 text-xs leading-relaxed">
            <li>This system never guarantees that any URL is safe.</li>
            <li>
              A <strong className="text-zinc-200">Lower Risk</strong> result indicates fewer suspicious lexical features according to the classifier.
            </li>
            <li>HTTPS presence alone never proves website legitimacy.</li>
            <li>Submitted URLs are analyzed strictly as text and are never visited or fetched.</li>
          </ul>
        </div>
      </div>
    </div>
  );
}
