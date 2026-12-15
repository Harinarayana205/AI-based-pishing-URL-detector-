/**
 * Dashboard charts powered strictly by real SQLite records via /api/analytics.
 * Styled in Red Noir dark palette (#ef233c / #10b981 / muted gridlines).
 */

document.addEventListener("DOMContentLoaded", async function () {
  const chartsSection = document.getElementById("dashboardChartsSection");
  if (!chartsSection || typeof Chart === "undefined") {
    return;
  }

  try {
    const response = await fetch("/api/analytics", { headers: { Accept: "application/json" } });
    if (!response.ok) return;
    const data = await response.json();

    if (!data || data.total_scans === 0) {
      return;
    }

    const distCanvas = document.getElementById("dashboardDistributionChart");
    const dailyCanvas = document.getElementById("dashboardDailyChart");
    const trendCanvas = document.getElementById("dashboardTrendChart");
    const gridColor = "rgba(255, 255, 255, 0.07)";
    const tickColor = "#a1a1aa";

    if (distCanvas) {
      new Chart(distCanvas, {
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
          plugins: {
            legend: { position: "bottom", labels: { color: "#d4d4d8" } },
          },
        },
      });
    }

    const labels = (data.daily_activity || []).map((d) => d.date);
    const phishingSeries = (data.daily_activity || []).map((d) => d.phishing);
    const lowerRiskSeries = (data.daily_activity || []).map((d) => d.lower_risk);
    const cumulativeSeries = (data.cumulative_scans || []).map((d) => d.cumulative_total);

    if (dailyCanvas) {
      new Chart(dailyCanvas, {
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

    if (trendCanvas) {
      new Chart(trendCanvas, {
        type: "line",
        data: {
          labels: labels,
          datasets: [
            {
              label: "Total Scans Over Time",
              data: cumulativeSeries,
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
    console.error("Failed to load dashboard charts:", err);
  }
});
