import { AlertTriangle, ArrowLeft, CheckCircle2, Printer, ShieldAlert } from 'lucide-react';
import type { ScanRecord } from '../types.ts';

interface ResultViewProps {
  scan: ScanRecord;
  onBackToDashboard: () => void;
}

export function ResultView({ scan, onBackToDashboard }: ResultViewProps) {
  const isPhishing = scan.prediction === 'Potentially Phishing';

  function scrollToFeatures() {
    const el = document.getElementById('full-feature-analysis');
    if (el) el.scrollIntoView({ behavior: 'smooth' });
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3 no-print">
        <div className="text-sm text-zinc-400">
          Scan ID <span className="font-mono-tabular font-semibold text-white">#{scan.id}</span>
          <span className="mx-2" aria-hidden="true">·</span>
          <span className="font-mono-tabular">{scan.scan_date}</span>
          <span className="mx-2" aria-hidden="true">·</span>
          <span className="font-mono-tabular">{scan.scan_time}</span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={scrollToFeatures}
            className="rounded-lg border border-white/15 bg-zinc-950 px-3.5 py-2 text-xs font-medium text-zinc-200 hover:bg-white/10 cursor-pointer"
          >
            View Full Analysis
          </button>
          <button
            type="button"
            onClick={onBackToDashboard}
            className="inline-flex items-center gap-1.5 rounded-lg border border-white/15 bg-zinc-950 px-3.5 py-2 text-xs font-medium text-zinc-200 hover:bg-white/10 cursor-pointer"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            Back to Dashboard
          </button>
          <button
            type="button"
            onClick={() => window.print()}
            className="shiny-cta-noir inline-flex items-center gap-1.5 rounded-full px-4 py-2 text-xs font-semibold text-white cursor-pointer"
          >
            <Printer className="w-3.5 h-3.5 text-[#ef233c]" />
            Print Analysis
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="lg:col-span-7 bg-zinc-950/90 border border-white/10 rounded-xl p-6">
          <h2 className="font-display text-base font-semibold text-white mb-4">
            Basic Information
          </h2>
          <dl className="grid grid-cols-1 sm:grid-cols-3 gap-y-3 gap-x-4 text-sm">
            <dt className="text-zinc-400">Unique Scan ID</dt>
            <dd className="sm:col-span-2 font-mono-tabular font-semibold text-white">#{scan.id}</dd>

            <dt className="text-zinc-400">Submitted URL</dt>
            <dd className="sm:col-span-2 font-mono-tabular text-zinc-100 break-all">{scan.submitted_url}</dd>

            <dt className="text-zinc-400">Domain Name</dt>
            <dd className="sm:col-span-2 font-mono-tabular text-zinc-300">{scan.domain || '—'}</dd>

            <dt className="text-zinc-400">Hostname</dt>
            <dd className="sm:col-span-2 font-mono-tabular text-zinc-300">{scan.hostname || '—'}</dd>

            <dt className="text-zinc-400">URL Protocol</dt>
            <dd className="sm:col-span-2 font-mono-tabular text-zinc-300">{scan.protocol || 'HTTP/HTTPS'}</dd>

            <dt className="text-zinc-400">Scan Date & Time</dt>
            <dd className="sm:col-span-2 font-mono-tabular text-zinc-300">
              {scan.scan_date} · {scan.scan_time}
            </dd>
          </dl>
        </div>

        <div className="lg:col-span-5 bg-zinc-950/90 border border-white/10 rounded-xl p-6">
          <h2 className="font-display text-base font-semibold text-white mb-4">
            Prediction Information
          </h2>

          <div className="mb-4">
            {isPhishing ? (
              <span className="inline-flex items-center gap-2 rounded-lg bg-[#ef233c]/15 border border-[#ef233c]/40 px-3 py-1.5 text-sm font-semibold text-[#ff5c70]">
                <ShieldAlert className="w-4 h-4 text-[#ef233c]" />
                Potentially Phishing
              </span>
            ) : (
              <span className="inline-flex items-center gap-2 rounded-lg bg-emerald-500/10 border border-emerald-500/30 px-3 py-1.5 text-sm font-semibold text-emerald-400">
                <CheckCircle2 className="w-4 h-4" />
                Lower Risk
              </span>
            )}
          </div>

          <dl className="grid grid-cols-2 gap-y-2.5 text-sm">
            <dt className="text-zinc-400">UI Risk Indicator</dt>
            <dd className="font-mono-tabular font-semibold text-white">
              {Number(scan.risk_score ?? 0).toFixed(1)} / 100
            </dd>

            <dt className="text-zinc-400">Model Confidence</dt>
            <dd className="font-mono-tabular text-zinc-200">
              {scan.model_probability !== null && scan.model_probability !== undefined
                ? `${(scan.model_probability * 100).toFixed(1)}% (Predicted Probability)`
                : 'Not available'}
            </dd>

            <dt className="text-zinc-400">Analysis Method</dt>
            <dd className="text-zinc-200">
              {scan.analysis_method ||
                (scan.model_name.toLowerCase().includes('random forest')
                  ? 'Random Forest'
                  : 'Heuristic Analysis')}
            </dd>

            <dt className="text-zinc-400">Model Name</dt>
            <dd className="text-zinc-200">{scan.model_name}</dd>

            <dt className="text-zinc-400">Model Version</dt>
            <dd className="font-mono-tabular text-zinc-200">v{scan.model_version || '1.0.0'}</dd>
          </dl>

          <p className="mt-4 text-xs text-zinc-400 leading-relaxed">
            Risk score method: weighted structural URL indicator score combined with Random Forest predicted probability when a trained model is loaded. Uncalibrated confidence is never a verified real-world threat percentage.
          </p>
        </div>
      </div>

      <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-6">
        <h2 className="font-display text-base font-semibold text-white mb-3">
          Security Recommendations
        </h2>
        {isPhishing ? (
          <ul className="list-disc pl-5 space-y-1.5 text-sm text-zinc-300">
            <li>Avoid entering passwords, banking credentials, or personal information on this URL.</li>
            <li>Do not download or run unknown files from this address.</li>
            <li>Verify the authentic domain through a trusted bookmark or official source.</li>
            <li>Do not rely only on HTTPS, as phishing sites also acquire valid TLS certificates.</li>
          </ul>
        ) : (
          <ul className="list-disc pl-5 space-y-1.5 text-sm text-zinc-300">
            <li>The model found fewer suspicious URL characteristics, which does not guarantee safety.</li>
            <li>Continue using normal security precautions before submitting credentials.</li>
            <li>Verify the website identity independently through trusted sources.</li>
          </ul>
        )}
      </div>

      <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-6">
        <h2 className="font-display text-base font-semibold text-white mb-4">
          Security Indicator Analysis
        </h2>
        {scan.suspicious_indicators.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="border-b border-white/10 text-xs font-semibold text-zinc-400">
                  <th className="py-2.5 pr-4">Indicator Name</th>
                  <th className="py-2.5 pr-4">Detected Value</th>
                  <th className="py-2.5 pr-4">Status</th>
                  <th className="py-2.5 pr-4">Explanation</th>
                  <th className="py-2.5">Potential Security Relevance</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/5">
                {scan.suspicious_indicators.map((ind, idx) => (
                  <tr key={`${ind.indicator_name}-${idx}`}>
                    <td className="py-3 pr-4 font-medium text-white">{ind.indicator_name}</td>
                    <td className="py-3 pr-4 font-mono-tabular text-zinc-200">{ind.detected_value}</td>
                    <td className="py-3 pr-4 whitespace-nowrap">
                      <span className="inline-flex items-center gap-1.5 rounded-md bg-amber-500/10 border border-amber-500/30 px-2 py-1 text-xs font-semibold text-amber-300">
                        <AlertTriangle className="w-3.5 h-3.5" />
                        {ind.status}
                      </span>
                    </td>
                    <td className="py-3 pr-4 text-xs text-zinc-400">{ind.explanation}</td>
                    <td className="py-3 text-xs text-zinc-400">{ind.security_relevance}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="rounded-lg border border-white/10 bg-black/60 p-4 text-sm text-zinc-400">
            No elevated structural suspicious indicators were triggered by lexical thresholds. Always verify destination authenticity independently.
          </div>
        )}
      </div>

      <div id="full-feature-analysis" className="bg-zinc-950/90 border border-white/10 rounded-xl p-6">
        <h2 className="font-display text-base font-semibold text-white mb-4">
          URL Feature Analysis (20 Extracted Features)
        </h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-white/10 text-xs font-semibold text-zinc-400">
                <th className="py-2.5 pr-3">#</th>
                <th className="py-2.5 pr-4">Feature Name</th>
                <th className="py-2.5 pr-4">Extracted Value</th>
                <th className="py-2.5 pr-4">Status</th>
                <th className="py-2.5">Explanation</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/5">
              {scan.extracted_features.map((feat, idx) => (
                <tr key={feat.key || idx}>
                  <td className="py-3 pr-3 font-mono-tabular text-zinc-500">{idx + 1}</td>
                  <td className="py-3 pr-4 font-medium text-white whitespace-nowrap">{feat.name}</td>
                  <td className="py-3 pr-4 font-mono-tabular text-zinc-200">{String(feat.value)}</td>
                  <td className="py-3 pr-4 whitespace-nowrap">
                    {feat.status === 'Suspicious Indicator Detected' ? (
                      <span className="inline-flex items-center rounded-md bg-amber-500/10 border border-amber-500/30 px-2 py-1 text-xs font-semibold text-amber-300">
                        Suspicious Indicator Detected
                      </span>
                    ) : (
                      <span className="inline-flex items-center rounded-md bg-emerald-500/10 border border-emerald-500/30 px-2 py-1 text-xs font-semibold text-emerald-400">
                        {feat.status}
                      </span>
                    )}
                  </td>
                  <td className="py-3 text-xs text-zinc-400">{feat.explanation}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
