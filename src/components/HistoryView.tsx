import { useMemo, useState } from 'react';
import { Eye, Search, Trash2 } from 'lucide-react';
import type { ScanRecord } from '../types.ts';

interface HistoryViewProps {
  scans: ScanRecord[];
  onViewDetails: (scanId: number) => void;
  onDeleteScan: (scanId: number) => Promise<void>;
  onOpenScanner: () => void;
}

export function HistoryView({
  scans,
  onViewDetails,
  onDeleteScan,
  onOpenScanner,
}: HistoryViewProps) {
  const [search, setSearch] = useState('');
  const [predictionFilter, setPredictionFilter] = useState('all');
  const [sortOrder, setSortOrder] = useState<'desc' | 'asc'>('desc');
  const [page, setPage] = useState(1);
  const [confirmDeleteId, setConfirmDeleteId] = useState<number | null>(null);
  const [deletingId, setDeletingId] = useState<number | null>(null);
  const perPage = 15;

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = scans.filter((s) => {
      const matchesQuery =
        !q ||
        s.submitted_url.toLowerCase().includes(q) ||
        (s.domain || '').toLowerCase().includes(q) ||
        (s.hostname || '').toLowerCase().includes(q);
      const matchesPrediction =
        predictionFilter === 'all' || s.prediction === predictionFilter;
      return matchesQuery && matchesPrediction;
    });

    list.sort((a, b) => {
      const cmp = a.scan_timestamp.localeCompare(b.scan_timestamp) || a.id - b.id;
      return sortOrder === 'asc' ? cmp : -cmp;
    });
    return list;
  }, [scans, search, predictionFilter, sortOrder]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / perPage));
  const safePage = Math.min(page, totalPages);
  const paginated = filtered.slice((safePage - 1) * perPage, safePage * perPage);

  async function handleConfirmDelete(id: number) {
    setDeletingId(id);
    try {
      await onDeleteScan(id);
    } finally {
      setDeletingId(null);
      setConfirmDeleteId(null);
    }
  }

  return (
    <div className="space-y-5">
      <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-5">
        <div className="grid grid-cols-1 md:grid-cols-12 gap-4 items-end">
          <div className="md:col-span-6">
            <label htmlFor="history-search" className="block text-xs font-semibold text-zinc-400 mb-1.5">
              Search URL or Domain
            </label>
            <div className="relative">
              <Search className="w-4 h-4 text-zinc-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                id="history-search"
                type="text"
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                  setPage(1);
                }}
                placeholder="Search submitted URL, domain, or hostname..."
                className="w-full rounded-lg border border-white/15 bg-black pl-9 pr-3 py-2 text-sm text-white placeholder:text-zinc-500 focus:outline-none focus:ring-2 focus:ring-[#ef233c]"
              />
            </div>
          </div>

          <div className="md:col-span-3">
            <label htmlFor="history-filter" className="block text-xs font-semibold text-zinc-400 mb-1.5">
              Prediction
            </label>
            <select
              id="history-filter"
              value={predictionFilter}
              onChange={(e) => {
                setPredictionFilter(e.target.value);
                setPage(1);
              }}
              className="w-full rounded-lg border border-white/15 bg-black px-3 py-2 text-sm text-white focus:outline-none focus:ring-2 focus:ring-[#ef233c]"
            >
              <option value="all">All Predictions</option>
              <option value="Potentially Phishing">Potentially Phishing</option>
              <option value="Lower Risk">Lower Risk</option>
            </select>
          </div>

          <div className="md:col-span-3">
            <label htmlFor="history-sort" className="block text-xs font-semibold text-zinc-400 mb-1.5">
              Sort by Date
            </label>
            <select
              id="history-sort"
              value={sortOrder}
              onChange={(e) => setSortOrder(e.target.value === 'asc' ? 'asc' : 'desc')}
              className="w-full rounded-lg border border-white/15 bg-black px-3 py-2 text-sm text-white focus:outline-none focus:ring-2 focus:ring-[#ef233c]"
            >
              <option value="desc">Newest First</option>
              <option value="asc">Oldest First</option>
            </select>
          </div>
        </div>
      </div>

      <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-6">
        <div className="flex items-center justify-between mb-4">
          <h2 className="font-display text-base font-semibold text-white">
            Recorded User Scans ({filtered.length})
          </h2>
          <button
            type="button"
            onClick={onOpenScanner}
            className="rounded-lg border border-white/15 bg-black px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-white/10 cursor-pointer"
          >
            New URL Scan
          </button>
        </div>

        {paginated.length === 0 ? (
          <div className="rounded-lg border border-white/10 bg-black/60 py-12 px-4 text-center">
            <p className="text-sm text-zinc-400 mb-4">
              {scans.length === 0
                ? 'No URLs scanned yet. Enter a URL to start your first security analysis.'
                : 'No scan records match your search or filter criteria.'}
            </p>
            {scans.length === 0 && (
              <button
                type="button"
                onClick={onOpenScanner}
                className="shiny-cta-noir rounded-full px-5 py-2 text-xs font-semibold text-white cursor-pointer"
              >
                Open URL Scanner
              </button>
            )}
          </div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-sm">
                <thead>
                  <tr className="border-b border-white/10 text-xs font-semibold text-zinc-400">
                    <th className="py-2.5 pr-3">Scan ID</th>
                    <th className="py-2.5 pr-4">Submitted URL</th>
                    <th className="py-2.5 pr-4">Domain</th>
                    <th className="py-2.5 pr-4">Prediction</th>
                    <th className="py-2.5 pr-4">Risk Score</th>
                    <th className="py-2.5 pr-4">Scan Date</th>
                    <th className="py-2.5 pr-4">Scan Time</th>
                    <th className="py-2.5">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/5">
                  {paginated.map((scan) => (
                    <tr key={scan.id} className="hover:bg-white/[0.03]">
                      <td className="py-3 pr-3 font-mono-tabular text-zinc-300">#{scan.id}</td>
                      <td className="py-3 pr-4">
                        <span
                          className="font-mono-tabular text-zinc-100 block max-w-[260px] truncate"
                          title={scan.submitted_url}
                        >
                          {scan.submitted_url}
                        </span>
                      </td>
                      <td className="py-3 pr-4 font-mono-tabular text-zinc-300">{scan.domain}</td>
                      <td className="py-3 pr-4 whitespace-nowrap">
                        {scan.prediction === 'Potentially Phishing' ? (
                          <span className="inline-flex rounded-md bg-[#ef233c]/15 border border-[#ef233c]/35 px-2 py-1 text-xs font-semibold text-[#ff5c70]">
                            Potentially Phishing
                          </span>
                        ) : (
                          <span className="inline-flex rounded-md bg-emerald-500/10 border border-emerald-500/30 px-2 py-1 text-xs font-semibold text-emerald-400">
                            Lower Risk
                          </span>
                        )}
                      </td>
                      <td className="py-3 pr-4 font-mono-tabular text-zinc-200">
                        {Number(scan.risk_score ?? 0).toFixed(1)}
                      </td>
                      <td className="py-3 pr-4 font-mono-tabular text-zinc-400">{scan.scan_date}</td>
                      <td className="py-3 pr-4 font-mono-tabular text-zinc-400">{scan.scan_time}</td>
                      <td className="py-3 whitespace-nowrap">
                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => onViewDetails(scan.id)}
                            className="inline-flex items-center gap-1 rounded-md border border-white/15 bg-black px-2.5 py-1 text-xs font-medium text-zinc-200 hover:bg-white/10 cursor-pointer"
                          >
                            <Eye className="w-3.5 h-3.5" />
                            View Details
                          </button>

                          {confirmDeleteId === scan.id ? (
                            <div className="flex items-center gap-1">
                              <button
                                type="button"
                                disabled={deletingId === scan.id}
                                onClick={() => handleConfirmDelete(scan.id)}
                                className="rounded-md bg-[#ef233c] px-2.5 py-1 text-xs font-semibold text-white hover:bg-red-700 disabled:opacity-50 cursor-pointer"
                              >
                                {deletingId === scan.id ? 'Deleting...' : 'Confirm'}
                              </button>
                              <button
                                type="button"
                                onClick={() => setConfirmDeleteId(null)}
                                className="rounded-md border border-white/15 bg-black px-2 py-1 text-xs text-zinc-300 hover:bg-white/10 cursor-pointer"
                              >
                                Cancel
                              </button>
                            </div>
                          ) : (
                            <button
                              type="button"
                              onClick={() => setConfirmDeleteId(scan.id)}
                              className="inline-flex items-center gap-1 rounded-md border border-[#ef233c]/35 bg-black px-2.5 py-1 text-xs font-medium text-[#ff5c70] hover:bg-[#ef233c]/15 cursor-pointer"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                              Delete Scan
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {totalPages > 1 && (
              <div className="flex items-center justify-between pt-4 mt-4 border-t border-white/10 text-xs text-zinc-400">
                <div>
                  Page <span className="font-mono-tabular font-semibold text-white">{safePage}</span> of{' '}
                  <span className="font-mono-tabular font-semibold text-white">{totalPages}</span>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={safePage <= 1}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                    className="rounded-md border border-white/15 bg-black px-3 py-1.5 font-medium text-zinc-200 disabled:opacity-40 cursor-pointer"
                  >
                    Previous
                  </button>
                  <button
                    type="button"
                    disabled={safePage >= totalPages}
                    onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                    className="rounded-md border border-white/15 bg-black px-3 py-1.5 font-medium text-zinc-200 disabled:opacity-40 cursor-pointer"
                  >
                    Next
                  </button>
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
