/**
 * Analytics page Chart.js visualizations computed strictly from /api/analytics (SQLite).
 * Styled in Red Noir dark palette.
 */

document.addEventListener("DOMContentLoaded", async function () {
  const analyticsRoot = document.getElementById("analyticsChartsContainer");
  if (!analyticsRoot || typeof Chart === "undefined") {
    return;
  }

  try {
    const response = await fetch("/api/analytics", { headers: { Accept: "application/json" } });
    if (!response.ok) return;
    const data = await response.json();

    if (!data || data.total_scans === 0) {
      return;
    }

    const labels = (data.daily_activity || []).map((d) => d.date);
    const phishingSeries = (data.daily_activity || []).map((d) => d.phishing);
    const lowerRiskSeries = (data.daily_activity || []).map((d) => d.lower_risk);
    const totalSeries = (data.cumulative_scans || []).map((d) => d.cumulative_total);
    const gridColor = "rgba(255, 255, 255, 0.07)";
    const tickColor = "#a1a1aa";

    const distCtx = document.getElementById("analyticsDistributionChart");
    const dailyCtx = document.getElementById("analyticsDailyActivityChart");
    const trendCtx = document.getElementById("analyticsHistoricalTrendChart");

    if (distCtx) {
      new Chart(distCtx, {
        type: "doughnut",
        data: {
          labels: ["Potentially Phishing", "Lower Risk"],
          datasets: [
            {
              data: [data.phishing_count, data.lower_risk_count],
              backgroundColor: ["#ef233c", "#10b981"],
              borderColor: "#09090b",
              borderWidth: 2,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { position: "bottom", labels: { color: "#d4d4d8" } } },
        },
      });
    }

    if (dailyCtx) {
      new Chart(dailyCtx, {
        type: "bar",
        data: {
          labels: labels,
          datasets: [
            {
              label: "Potentially Phishing",
              data: phishingSeries,
              backgroundColor: "#ef233c",
              borderRadius: 4,
            },
            {
              label: "Lower Risk",
              data: lowerRiskSeries,
              backgroundColor: "#10b981",
              borderRadius: 4,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          scales: {
            x: { grid: { color: gridColor }, ticks: { color: tickColor } },
            y: { beginAtZero: true, grid: { color: gridColor }, ticks: { color: tickColor, precision: 0 } },
          },
          plugins: { legend: { position: "bottom", labels: { color: "#d4d4d8" } } },
        },
      });
    }

    if (trendCtx) {
      new Chart(trendCtx, {
        type: "line",
        data: {
          labels: labels,
          datasets: [
            {
              label: "Cumulative Scans",
              data: totalSeries,
              borderColor: "#ef233c",
              backgroundColor: "rgba(239, 35, 60, 0.16)",
              pointBackgroundColor: "#ef233c",
              fill: true,
              tension: 0.25,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          scales: {
            x: { grid: { color: gridColor }, ticks: { color: tickColor } },
            y: { beginAtZero: true, grid: { color: gridColor }, ticks: { color: tickColor, precision: 0 } },
          },
          plugins: { legend: { position: "bottom", labels: { color: "#d4d4d8" } } },
        },
      });
    }
  } catch (err) {
    console.error("Failed to load analytics charts:", err);
  }
});
