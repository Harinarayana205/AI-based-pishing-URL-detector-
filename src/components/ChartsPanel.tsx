import { useEffect, useRef } from 'react';
import {
  ArcElement,
  BarController,
  BarElement,
  CategoryScale,
  Chart,
  DoughnutController,
  Filler,
  Legend,
  LinearScale,
  LineController,
  LineElement,
  PointElement,
  Tooltip,
} from 'chart.js';
import type { AnalyticsData } from '../types.ts';

Chart.register(
  ArcElement,
  BarController,
  BarElement,
  CategoryScale,
  DoughnutController,
  Filler,
  Legend,
  LinearScale,
  LineController,
  LineElement,
  PointElement,
  Tooltip
);

interface ChartsPanelProps {
  analytics: AnalyticsData;
  layout?: 'dashboard' | 'analytics';
}

export function ChartsPanel({ analytics, layout = 'dashboard' }: ChartsPanelProps) {
  const distRef = useRef<HTMLCanvasElement | null>(null);
  const dailyRef = useRef<HTMLCanvasElement | null>(null);
  const trendRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    if (analytics.total_scans === 0) return;

    const charts: Chart[] = [];
    const labels = analytics.daily_activity.map((d) => d.date);
    const phishingData = analytics.daily_activity.map((d) => d.phishing);
    const lowerRiskData = analytics.daily_activity.map((d) => d.lower_risk);
    const cumulativeData = analytics.cumulative_scans.map((d) => d.cumulative_total);

    const gridColor = 'rgba(255, 255, 255, 0.07)';
    const tickColor = '#a1a1aa';

    if (distRef.current) {
      charts.push(
        new Chart(distRef.current, {
          type: 'doughnut',
          data: {
            labels: ['Potentially Phishing', 'Lower Risk'],
            datasets: [
              {
                data: [analytics.phishing_count, analytics.lower_risk_count],
                backgroundColor: ['#ef233c', '#10b981'],
                borderColor: '#09090b',
                borderWidth: 2,
              },
            ],
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
              legend: {
                position: 'bottom',
                labels: { color: '#d4d4d8', boxWidth: 12, padding: 16 },
              },
            },
          },
        })
      );
    }

    if (dailyRef.current) {
      charts.push(
        new Chart(dailyRef.current, {
          type: 'bar',
          data: {
            labels,
            datasets: [
              {
                label: 'Potentially Phishing',
                data: phishingData,
                backgroundColor: '#ef233c',
                borderRadius: 4,
              },
              {
                label: 'Lower Risk',
                data: lowerRiskData,
                backgroundColor: '#10b981',
                borderRadius: 4,
              },
            ],
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
              x: {
                grid: { color: gridColor },
                ticks: { color: tickColor },
              },
              y: {
                beginAtZero: true,
                grid: { color: gridColor },
                ticks: { color: tickColor, precision: 0 },
              },
            },
            plugins: {
              legend: {
                position: 'bottom',
                labels: { color: '#d4d4d8', boxWidth: 12, padding: 16 },
              },
            },
          },
        })
      );
    }

    if (trendRef.current) {
      charts.push(
        new Chart(trendRef.current, {
          type: 'line',
          data: {
            labels,
            datasets: [
              {
                label: 'Total Scans Over Time',
                data: cumulativeData,
                borderColor: '#ef233c',
                backgroundColor: 'rgba(239, 35, 60, 0.16)',
                pointBackgroundColor: '#ef233c',
                pointBorderColor: '#000000',
                fill: true,
                tension: 0.25,
              },
            ],
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
              x: {
                grid: { color: gridColor },
                ticks: { color: tickColor },
              },
              y: {
                beginAtZero: true,
                grid: { color: gridColor },
                ticks: { color: tickColor, precision: 0 },
              },
            },
            plugins: {
              legend: {
                position: 'bottom',
                labels: { color: '#d4d4d8', boxWidth: 12, padding: 16 },
              },
            },
          },
        })
      );
    }

    return () => {
      charts.forEach((c) => c.destroy());
    };
  }, [analytics, layout]);

  if (analytics.total_scans === 0) {
    return (
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {[
          'Phishing vs Lower-Risk Distribution',
          'Daily Scanning Activity',
          'Total Scans Over Time',
        ].map((title) => (
          <div
            key={title}
            className="bg-zinc-950/90 border border-white/10 rounded-xl p-5"
          >
            <h3 className="font-display text-sm font-semibold text-white mb-3">{title}</h3>
            <div className="bg-black/60 border border-white/5 rounded-lg py-12 px-4 text-center text-sm text-zinc-400">
              Chart awaiting first user scan record.
            </div>
          </div>
        ))}
      </div>
    );
  }

  if (layout === 'analytics') {
    return (
      <div className="space-y-4">
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-5">
            <h3 className="font-display text-sm font-semibold text-white mb-4">
              Prediction Distribution
            </h3>
            <div className="h-64 relative">
              <canvas ref={distRef} />
            </div>
          </div>
          <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-5 lg:col-span-2">
            <h3 className="font-display text-sm font-semibold text-white mb-4">
              Daily Scan Activity
            </h3>
            <div className="h-64 relative">
              <canvas ref={dailyRef} />
            </div>
          </div>
        </div>
        <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-5">
          <h3 className="font-display text-sm font-semibold text-white mb-4">
            Historical Scan Trends (Cumulative Scans)
          </h3>
          <div className="h-64 relative">
            <canvas ref={trendRef} />
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
      <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-5 hover:border-white/20 transition-colors">
        <h3 className="font-display text-sm font-semibold text-white mb-4">
          Phishing vs Lower-Risk Distribution
        </h3>
        <div className="h-56 relative">
          <canvas ref={distRef} />
        </div>
      </div>
      <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-5 hover:border-white/20 transition-colors">
        <h3 className="font-display text-sm font-semibold text-white mb-4">
          Daily Scanning Activity
        </h3>
        <div className="h-56 relative">
          <canvas ref={dailyRef} />
        </div>
      </div>
      <div className="bg-zinc-950/90 border border-white/10 rounded-xl p-5 hover:border-white/20 transition-colors">
        <h3 className="font-display text-sm font-semibold text-white mb-4">
          Total Scans Over Time
        </h3>
        <div className="h-56 relative">
          <canvas ref={trendRef} />
        </div>
      </div>
    </div>
  );
}
