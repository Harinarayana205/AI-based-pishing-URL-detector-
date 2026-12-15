import { AlertTriangle } from 'lucide-react';
import type { ModelMetadata } from '../types.ts';

interface ModelInfoViewProps {
  metadata: ModelMetadata | null;
}

export function ModelInfoView({ metadata }: ModelInfoViewProps) {
  if (!metadata) {
    return (
      <div className="bg-gradient-to-b from-zinc-900/55 to-black border border-white/10 rounded-xl p-10 text-center">
        <h2 className="font-display text-lg font-semibold text-white mb-2">
          Model not trained. Please prepare the dataset and run train_model.py.
        </h2>
        <p className="text-sm text-zinc-400 max-w-xl mx-auto">
          Save a verified labelled CSV dataset to{' '}
          <code className="font-mono-tabular bg-white/5 border border-white/10 text-zinc-200 px-1.5 py-0.5 rounded">
            AI_Phishing_Detector/dataset/phishing_urls.csv
          </code>{' '}
          and execute{' '}
          <code className="font-mono-tabular bg-white/5 border border-white/10 text-zinc-200 px-1.5 py-0.5 rounded">
            python train_model.py
          </code>{' '}
          (or{' '}
          <code className="font-mono-tabular bg-white/5 border border-white/10 text-zinc-200 px-1.5 py-0.5 rounded">
            python train_model.py --demo
          </code>{' '}
          for experimental Demonstration Mode).
        </p>
      </div>
    );
  }

  const metrics = metadata.metrics;

  return (
    <div className="space-y-5">
      {metadata.demonstration_mode && (
        <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 p-4 text-sm text-amber-200 flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 shrink-0 mt-0.5 text-amber-300" />
          <div>
            <strong className="text-white">Demonstration Mode Active:</strong> Predictions are experimental. Validated real-world accuracy metrics are intentionally omitted because the classifier was trained on demonstration URL patterns rather than a full external benchmark dataset.
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-6">
          <h2 className="font-display text-base font-semibold text-white mb-4">
            Model Metadata
          </h2>
          <dl className="grid grid-cols-2 gap-y-3 text-sm">
            <dt className="text-zinc-400">Model Name</dt>
            <dd className="font-medium text-white">{metadata.model_name}</dd>

            <dt className="text-zinc-400">Algorithm</dt>
            <dd className="text-zinc-200">{metadata.algorithm}</dd>

            <dt className="text-zinc-400">Dataset Source</dt>
            <dd className="text-zinc-200">{metadata.dataset_source}</dd>

            <dt className="text-zinc-400">Dataset Size</dt>
            <dd className="font-mono-tabular text-zinc-200">{metadata.dataset_size} URLs</dd>

            <dt className="text-zinc-400">Number of Features</dt>
            <dd className="font-mono-tabular text-zinc-200">{metadata.num_features}</dd>

            <dt className="text-zinc-400">Training Date</dt>
            <dd className="font-mono-tabular text-zinc-200">{metadata.training_date}</dd>

            <dt className="text-zinc-400">Train / Test Split</dt>
            <dd className="text-zinc-200">
              {metadata.split_ratio} ({metadata.train_samples} / {metadata.test_samples})
            </dd>
          </dl>
        </div>

        <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-6">
          <h2 className="font-display text-base font-semibold text-white mb-4">
            Evaluation Metrics
          </h2>
          {metrics && metrics.metrics_available ? (
            <div className="space-y-5">
              <div className="grid grid-cols-2 gap-3">
                {[
                  ['Accuracy', metrics.accuracy],
                  ['Precision', metrics.precision],
                  ['Recall', metrics.recall],
                  ['F1-Score', metrics.f1_score],
                ].map(([label, val]) => (
                  <div key={String(label)} className="rounded-lg border border-white/10 bg-black/70 p-3.5">
                    <div className="text-xs text-zinc-400">{label}</div>
                    <div className="text-xl font-bold font-mono-tabular text-white mt-1">
                      {val !== null && val !== undefined ? `${(Number(val) * 100).toFixed(2)}%` : 'N/A'}
                    </div>
                  </div>
                ))}
              </div>

              {metrics.confusion_matrix && (
                <div>
                  <h3 className="text-sm font-semibold text-white mb-2">
                    Confusion Matrix (Test Split)
                  </h3>
                  <table className="w-full text-sm border-collapse text-left">
                    <thead>
                      <tr className="border-b border-white/10 text-xs text-zinc-400">
                        <th className="py-2">Actual \ Predicted</th>
                        <th className="py-2">Lower Risk (0)</th>
                        <th className="py-2">Potentially Phishing (1)</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/5 font-mono-tabular text-zinc-200">
                      <tr>
                        <td className="py-2 font-sans font-medium text-white">Lower Risk (0)</td>
                        <td className="py-2">{metrics.confusion_matrix.tn} (TN)</td>
                        <td className="py-2">{metrics.confusion_matrix.fp} (FP)</td>
                      </tr>
                      <tr>
                        <td className="py-2 font-sans font-medium text-white">Potentially Phishing (1)</td>
                        <td className="py-2">{metrics.confusion_matrix.fn} (FN)</td>
                        <td className="py-2">{metrics.confusion_matrix.tp} (TP)</td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          ) : (
            <div className="rounded-lg border border-white/10 bg-black/60 p-4 text-sm text-zinc-400">
              {metrics?.disclaimer || 'Evaluation metrics are unavailable.'}
            </div>
          )}
        </div>
      </div>

      <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-6">
        <h2 className="font-display text-base font-semibold text-white mb-3">
          Model Limitations
        </h2>
        <ul className="list-disc pl-5 space-y-1.5 text-sm text-zinc-400">
          {metadata.limitations.map((item, idx) => (
            <li key={idx}>{item}</li>
          ))}
        </ul>
      </div>
    </div>
  );
}
