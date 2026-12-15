import { useCallback, useEffect, useState } from 'react';
import {
  ArrowRight,
  BarChart3,
  History,
  LayoutDashboard,
  Menu,
  ScanSearch,
  X,
} from 'lucide-react';
import { AboutView } from './components/AboutView.tsx';
import { ChartsPanel } from './components/ChartsPanel.tsx';
import { HistoryView } from './components/HistoryView.tsx';
import { ModelInfoView } from './components/ModelInfoView.tsx';
import { ResultView } from './components/ResultView.tsx';
import { ScannerView } from './components/ScannerView.tsx';
import type {
  AnalyticsData,
  DashboardStats,
  ModelMetadata,
  PageKey,
  ScanRecord,
} from './types.ts';

const EMPTY_STATS: DashboardStats = {
  total_scans: 0,
  phishing_count: 0,
  lower_risk_count: 0,
  today_scans: 0,
  date: '',
};

const EMPTY_ANALYTICS: AnalyticsData = {
  ...EMPTY_STATS,
  average_risk_score: 0,
  prediction_distribution: {
    'Potentially Phishing': 0,
    'Lower Risk': 0,
  },
  daily_activity: [],
  cumulative_scans: [],
};

const NAV_ITEMS: { key: PageKey; label: string; icon: typeof LayoutDashboard }[] = [
  { key: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { key: 'scanner', label: 'URL Scanner', icon: ScanSearch },
  { key: 'history', label: 'Scan History', icon: History },
  { key: 'analytics', label: 'Analytics', icon: BarChart3 },
];

const PAGE_TITLES: Record<PageKey, string> = {
  dashboard: 'Security Dashboard',
  scanner: 'URL Scanner',
  history: 'Scan History',
  analytics: 'Security Analytics',
  'model-info': 'Model Information',
  about: 'About Project',
  result: 'Scan Analysis Result',
};

export default function App() {
  const [activePage, setActivePage] = useState<PageKey>('dashboard');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [stats, setStats] = useState<DashboardStats>(EMPTY_STATS);
  const [analytics, setAnalytics] = useState<AnalyticsData>(EMPTY_ANALYTICS);
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [selectedScan, setSelectedScan] = useState<ScanRecord | null>(null);
  const [modelMetadata, setModelMetadata] = useState<ModelMetadata | null>(null);
  const [isLoading, setIsLoading] = useState(true);

  const todayFormatted = new Intl.DateTimeFormat('en-US', {
    month: 'long',
    day: 'numeric',
    year: 'numeric',
  }).format(new Date());

  const refreshAllData = useCallback(async () => {
    try {
      const [statsRes, analyticsRes, historyRes, modelRes] = await Promise.all([
        fetch('/api/dashboard-stats'),
        fetch('/api/analytics'),
        fetch('/api/history'),
        fetch('/api/model-info'),
      ]);

      if (statsRes.ok) {
        setStats((await statsRes.json()) as DashboardStats);
      }
      if (analyticsRes.ok) {
        setAnalytics((await analyticsRes.json()) as AnalyticsData);
      }
      if (historyRes.ok) {
        const histData = await historyRes.json();
        setScans(Array.isArray(histData.scans) ? (histData.scans as ScanRecord[]) : []);
      }
      if (modelRes.ok) {
        const mData = await modelRes.json();
        setModelMetadata((mData.metadata as ModelMetadata | null) ?? null);
      }
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshAllData();
  }, [refreshAllData]);

  function navigateTo(page: PageKey) {
    setActivePage(page);
    setMobileMenuOpen(false);
  }

  async function handleViewDetails(scanId: number) {
    const res = await fetch(`/api/scan/${scanId}`);
    if (!res.ok) return;
    const data = await res.json();
    if (data.ok && data.scan) {
      setSelectedScan(data.scan as ScanRecord);
      setActivePage('result');
    }
  }

  async function handleScanComplete(record: ScanRecord) {
    setSelectedScan(record);
    setActivePage('result');
    await refreshAllData();
  }

  async function handleDeleteScan(scanId: number) {
    const res = await fetch(`/api/delete/${scanId}`, {
      method: 'POST',
      headers: {
        'X-Requested-With': 'XMLHttpRequest',
      },
    });
    if (res.ok) {
      if (selectedScan?.id === scanId) {
        setSelectedScan(null);
      }
      await refreshAllData();
    }
  }

  const recentScans = scans.slice(0, 8);

  return (
    <div className="min-h-screen flex bg-black text-white relative overflow-x-hidden">
      {/* Red Noir Atmospheric Backdrop */}
      <div className="fixed inset-0 z-0 pointer-events-none">
        <div className="absolute inset-0 bg-gradient-to-b from-[#1a0505] via-black to-black" />
        <div className="absolute top-1/3 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[780px] h-[780px] bg-[#ef233c]/5 rounded-full blur-[130px]" />
        <div className="absolute inset-0 noir-grid-bg [mask-image:radial-gradient(circle_at_center,black_35%,transparent_85%)]" />
      </div>

      {mobileMenuOpen && (
        <div
          className="fixed inset-0 bg-black/75 backdrop-blur-xs z-30 md:hidden"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      <aside
        aria-label="Primary Navigation"
        className={`fixed md:static inset-y-0 left-0 z-40 w-64 bg-black/90 backdrop-blur-xl border-r border-white/10 text-zinc-300 flex flex-col shrink-0 transition-transform duration-200 no-print ${
          mobileMenuOpen ? 'translate-x-0' : '-translate-x-full md:translate-x-0'
        }`}
      >
        <div className="flex items-center justify-between px-5 py-5 border-b border-white/10">
          <button
            type="button"
            onClick={() => navigateTo('dashboard')}
            className="flex items-center gap-3 text-left cursor-pointer"
          >
            <div className="w-5 h-5 bg-[#ef233c] rounded-sm rotate-45 shrink-0 shadow-[0_0_16px_rgba(239,35,60,0.45)]" />
            <div>
              <div className="font-display text-base font-bold tracking-tight text-white leading-tight">
                PhishGuard
              </div>
              <div className="text-xs text-zinc-400">URL Threat Intelligence</div>
            </div>
          </button>

          <button
            type="button"
            aria-label="Close navigation menu"
            onClick={() => setMobileMenuOpen(false)}
            className="md:hidden text-zinc-400 hover:text-white p-1"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <nav className="flex-1 px-3 py-5 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive =
              activePage === item.key || (activePage === 'result' && item.key === 'scanner');
            return (
              <button
                key={item.key}
                type="button"
                onClick={() => navigateTo(item.key)}
                className={`w-full flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-sm font-medium transition-all whitespace-nowrap cursor-pointer ${
                  isActive
                    ? 'bg-[#ef233c]/15 text-white border border-[#ef233c]/40 shadow-[0_0_20px_rgba(239,35,60,0.12)]'
                    : 'text-zinc-400 hover:bg-white/5 hover:text-white border border-transparent'
                }`}
              >
                <Icon className={`w-4 h-4 shrink-0 ${isActive ? 'text-[#ef233c]' : ''}`} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="px-5 py-4 border-t border-white/10 text-xs text-zinc-400 space-y-1">
          <div>Static URL analysis only.</div>
          <div>Never opens or fetches URLs.</div>
        </div>
      </aside>

      <div className="flex-1 min-w-0 flex flex-col relative z-10">
        <header className="bg-black/60 backdrop-blur-xl border-b border-white/10 px-4 sm:px-7 py-4 flex items-center justify-between gap-4 no-print">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              aria-label="Open navigation menu"
              onClick={() => setMobileMenuOpen(true)}
              className="md:hidden rounded-lg border border-white/15 bg-zinc-950 p-2 text-zinc-200 hover:bg-white/10"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="min-w-0">
              <div className="text-xs text-zinc-400 truncate">
                AI-Based Phishing URL Detection System · {todayFormatted}
              </div>
              <h1 className="font-display text-xl font-bold tracking-tight text-white truncate">
                {activePage === 'result' && selectedScan
                  ? `Scan Result #${selectedScan.id}`
                  : PAGE_TITLES[activePage]}
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-4 shrink-0">
            <span className="hidden lg:inline text-sm text-zinc-400">
              Welcome. Submit a URL to inspect lexical phishing indicators.
            </span>
            <button
              type="button"
              onClick={() => navigateTo('scanner')}
              className="shiny-cta-noir group rounded-full px-5 py-2 text-xs font-semibold text-white whitespace-nowrap inline-flex items-center gap-2 cursor-pointer transition-transform active:scale-95"
            >
              <span>Quick Scan</span>
              <ArrowRight className="w-3.5 h-3.5 text-[#ef233c] group-hover:translate-x-0.5 transition-transform" />
            </button>
          </div>
        </header>

        <main className="p-4 sm:p-7 max-w-[1320px] w-full mx-auto flex-1">
          {isLoading ? (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              {[0, 1, 2, 3].map((idx) => (
                <div
                  key={idx}
                  className="bg-zinc-950/90 border border-white/10 rounded-xl p-5 h-28 animate-pulse"
                />
              ))}
            </div>
          ) : activePage === 'dashboard' ? (
            <div className="space-y-6">
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-5 hover:border-white/20 transition-colors">
                  <div className="text-xs font-medium text-zinc-400">Total URLs Scanned</div>
                  <div className="text-3xl font-bold font-mono-tabular text-white mt-2">
                    {stats.total_scans}
                  </div>
                </div>
                <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-5 hover:border-[#ef233c]/40 transition-colors">
                  <div className="text-xs font-medium text-zinc-400">Potentially Phishing URLs</div>
                  <div className="text-3xl font-bold font-mono-tabular text-[#ef233c] mt-2">
                    {stats.phishing_count}
                  </div>
                </div>
                <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-5 hover:border-emerald-500/40 transition-colors">
                  <div className="text-xs font-medium text-zinc-400">Lower-Risk URLs</div>
                  <div className="text-3xl font-bold font-mono-tabular text-emerald-400 mt-2">
                    {stats.lower_risk_count}
                  </div>
                </div>
                <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-5 hover:border-white/20 transition-colors">
                  <div className="text-xs font-medium text-zinc-400">Today&apos;s Scans</div>
                  <div className="text-3xl font-bold font-mono-tabular text-zinc-100 mt-2">
                    {stats.today_scans}
                  </div>
                </div>
              </div>

              {stats.total_scans === 0 ? (
                <>
                  <div className="bg-gradient-to-b from-zinc-900/50 to-black border border-white/10 rounded-xl py-12 px-6 text-center">
                    <h2 className="font-display text-lg font-semibold text-white mb-2">
                      No URLs scanned yet. Enter a URL to start your first security analysis.
                    </h2>
                    <p className="text-sm text-zinc-400 max-w-xl mx-auto mb-6">
                      Statistics, recent scan activity, and security charts populate exclusively from URLs you manually submit through the URL Scanner.
                    </p>
                    <button
                      type="button"
                      onClick={() => navigateTo('scanner')}
                      className="shiny-cta-noir inline-flex items-center gap-2 rounded-full px-6 py-2.5 text-sm font-semibold text-white cursor-pointer"
                    >
                      <span>Open URL Scanner</span>
                      <ArrowRight className="w-4 h-4 text-[#ef233c]" />
                    </button>
                  </div>
                  <ChartsPanel analytics={analytics} layout="dashboard" />
                </>
              ) : (
                <>
                  <ChartsPanel analytics={analytics} layout="dashboard" />

                  <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-6">
                    <div className="flex items-center justify-between mb-4">
                      <h2 className="font-display text-base font-semibold text-white">
                        Recent Scan Activity
                      </h2>
                      <button
                        type="button"
                        onClick={() => navigateTo('history')}
                        className="rounded-lg border border-white/15 bg-black px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-white/10 cursor-pointer"
                      >
                        View All History
                      </button>
                    </div>
                    <div className="overflow-x-auto">
                      <table className="w-full text-left border-collapse text-sm">
                        <thead>
                          <tr className="border-b border-white/10 text-xs font-semibold text-zinc-400">
                            <th className="py-2.5 pr-4">URL</th>
                            <th className="py-2.5 pr-4">Domain</th>
                            <th className="py-2.5 pr-4">Prediction</th>
                            <th className="py-2.5 pr-4">Risk Score</th>
                            <th className="py-2.5 pr-4">Scan Date</th>
                            <th className="py-2.5">Action</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-white/5">
                          {recentScans.map((scan) => (
                            <tr key={scan.id} className="hover:bg-white/[0.03]">
                              <td className="py-3 pr-4">
                                <span
                                  className="font-mono-tabular text-zinc-100 block max-w-[280px] truncate"
                                  title={scan.submitted_url}
                                >
                                  {scan.submitted_url}
                                </span>
                              </td>
                              <td className="py-3 pr-4 font-mono-tabular text-zinc-300">
                                {scan.domain}
                              </td>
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
                                {Number(scan.risk_score ?? 0).toFixed(1)} / 100
                              </td>
                              <td className="py-3 pr-4 font-mono-tabular text-zinc-400">
                                {scan.scan_date}
                              </td>
                              <td className="py-3 whitespace-nowrap">
                                <button
                                  type="button"
                                  onClick={() => void handleViewDetails(scan.id)}
                                  className="rounded-md border border-white/15 bg-black px-2.5 py-1 text-xs font-medium text-zinc-200 hover:bg-white/10 cursor-pointer"
                                >
                                  View Details
                                </button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </>
              )}
            </div>
          ) : activePage === 'scanner' ? (
            <ScannerView
              modelMetadata={modelMetadata}
              onScanComplete={handleScanComplete}
            />
          ) : activePage === 'result' && selectedScan ? (
            <ResultView
              scan={selectedScan}
              onBackToDashboard={() => navigateTo('dashboard')}
            />
          ) : activePage === 'history' ? (
            <HistoryView
              scans={scans}
              onViewDetails={(id) => void handleViewDetails(id)}
              onDeleteScan={handleDeleteScan}
              onOpenScanner={() => navigateTo('scanner')}
            />
          ) : activePage === 'analytics' ? (
            <div className="space-y-6">
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-5">
                  <div className="text-xs font-medium text-zinc-400">Total Scans</div>
                  <div className="text-3xl font-bold font-mono-tabular text-white mt-2">
                    {analytics.total_scans}
                  </div>
                </div>
                <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-5">
                  <div className="text-xs font-medium text-zinc-400">Potentially Phishing</div>
                  <div className="text-3xl font-bold font-mono-tabular text-[#ef233c] mt-2">
                    {analytics.phishing_count}
                  </div>
                </div>
                <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-5">
                  <div className="text-xs font-medium text-zinc-400">Lower-Risk Scans</div>
                  <div className="text-3xl font-bold font-mono-tabular text-emerald-400 mt-2">
                    {analytics.lower_risk_count}
                  </div>
                </div>
                <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-5">
                  <div className="text-xs font-medium text-zinc-400">Today&apos;s Scans</div>
                  <div className="text-3xl font-bold font-mono-tabular text-zinc-100 mt-2">
                    {analytics.today_scans}
                  </div>
                </div>
              </div>

              {analytics.total_scans === 0 ? (
                <div className="bg-gradient-to-b from-zinc-900/50 to-black border border-white/10 rounded-xl py-12 px-6 text-center">
                  <h2 className="font-display text-lg font-semibold text-white mb-2">
                    No URLs scanned yet. Enter a URL to start your first security analysis.
                  </h2>
                  <p className="text-sm text-zinc-400 max-w-lg mx-auto mb-6">
                    Analytics charts are calculated strictly from SQLite records and automatically update after every scan or deletion.
                  </p>
                  <button
                    type="button"
                    onClick={() => navigateTo('scanner')}
                    className="shiny-cta-noir inline-flex items-center gap-2 rounded-full px-6 py-2.5 text-sm font-semibold text-white cursor-pointer"
                  >
                    <span>Open URL Scanner</span>
                    <ArrowRight className="w-4 h-4 text-[#ef233c]" />
                  </button>
                </div>
              ) : (
                <ChartsPanel analytics={analytics} layout="analytics" />
              )}
            </div>
          ) : activePage === 'model-info' ? (
            <ModelInfoView metadata={modelMetadata} />
          ) : (
            <AboutView />
          )}
        </main>
      </div>
    </div>
  );
}
