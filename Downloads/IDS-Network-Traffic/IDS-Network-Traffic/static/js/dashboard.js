/* ============================================================
   IDS Dashboard – JavaScript
   ============================================================ */

// ---------------------------------------------------------------------------
// Utility helpers
// ---------------------------------------------------------------------------
const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => document.querySelectorAll(sel);

function formatNumber(n) {
    return n.toLocaleString();
}

function severityClass(severity) {
    const map = { safe: "badge-safe", medium: "badge-medium", high: "badge-high", critical: "badge-critical" };
    return map[severity] || "badge-safe";
}

function statusClass(status) {
    const map = { new: "badge-new", investigating: "badge-investigating", resolved: "badge-resolved" };
    return map[status] || "badge-new";
}

// Chart.js global defaults
if (typeof Chart !== "undefined") {
    Chart.defaults.color = "#94a3b8";
    Chart.defaults.borderColor = "rgba(42, 53, 80, 0.5)";
    Chart.defaults.font.family = "'Inter', sans-serif";
}

// ---------------------------------------------------------------------------
// Dashboard Page
// ---------------------------------------------------------------------------
async function loadDashboardStats() {
    try {
        const res = await fetch("/api/stats");
        const data = await res.json();

        // Update stat cards
        const totalEl = document.getElementById("stat-total");
        const maliciousEl = document.getElementById("stat-malicious");
        const detectionEl = document.getElementById("stat-detection");
        const alertsEl = document.getElementById("stat-alerts");

        if (totalEl) totalEl.textContent = formatNumber(data.total_packets);
        if (maliciousEl) maliciousEl.textContent = formatNumber(data.malicious_count);
        if (detectionEl) detectionEl.textContent = data.detection_rate + "%";
        if (alertsEl) alertsEl.textContent = data.active_alerts;

        // Hourly traffic chart
        renderTrafficChart(data.hourly_traffic, data.hourly_attacks);

        // Attack distribution chart
        renderAttackPieChart(data.attack_distribution);
    } catch (e) {
        console.error("Failed to load stats:", e);
    }
}

let trafficChart = null;
function renderTrafficChart(traffic, attacks) {
    const ctx = document.getElementById("trafficChart");
    if (!ctx) return;
    if (trafficChart) trafficChart.destroy();

    const labels = Array.from({ length: 24 }, (_, i) => `${String(i).padStart(2, "0")}:00`);

    trafficChart = new Chart(ctx, {
        type: "line",
        data: {
            labels,
            datasets: [
                {
                    label: "Total Traffic",
                    data: traffic,
                    borderColor: "#3b82f6",
                    backgroundColor: "rgba(59, 130, 246, 0.08)",
                    fill: true,
                    tension: 0.4,
                    pointRadius: 0,
                    borderWidth: 2,
                },
                {
                    label: "Attacks Detected",
                    data: attacks,
                    borderColor: "#ef4444",
                    backgroundColor: "rgba(239, 68, 68, 0.08)",
                    fill: true,
                    tension: 0.4,
                    pointRadius: 0,
                    borderWidth: 2,
                },
            ],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            interaction: { intersect: false, mode: "index" },
            plugins: {
                legend: { position: "top", labels: { boxWidth: 12, padding: 20 } },
            },
            scales: {
                x: { grid: { display: false } },
                y: { beginAtZero: true },
            },
        },
    });
}

let pieChart = null;
function renderAttackPieChart(dist) {
    const ctx = document.getElementById("attackPieChart");
    if (!ctx) return;
    if (pieChart) pieChart.destroy();

    pieChart = new Chart(ctx, {
        type: "doughnut",
        data: {
            labels: Object.keys(dist),
            datasets: [
                {
                    data: Object.values(dist),
                    backgroundColor: ["#ef4444", "#f59e0b", "#8b5cf6", "#06b6d4"],
                    borderWidth: 0,
                    hoverOffset: 8,
                },
            ],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: "65%",
            plugins: {
                legend: { position: "bottom", labels: { padding: 16, boxWidth: 12 } },
            },
        },
    });
}

// ---------------------------------------------------------------------------
// Traffic Monitor Page
// ---------------------------------------------------------------------------
async function loadTrafficTable() {
    try {
        const res = await fetch("/api/traffic");
        const records = await res.json();
        const tbody = document.getElementById("traffic-tbody");
        if (!tbody) return;

        tbody.innerHTML = records
            .map(
                (r) => `
            <tr class="fade-in">
                <td>${r.timestamp.split(" ")[1]}</td>
                <td>${r.src_ip}</td>
                <td>${r.dst_ip}</td>
                <td>${r.src_port}</td>
                <td>${r.dst_port}</td>
                <td>${r.protocol}</td>
                <td>${r.service}</td>
                <td>${formatNumber(r.bytes_sent)}</td>
                <td><span class="badge ${severityClass(r.severity)}">${r.classification}</span></td>
                <td>${(r.confidence * 100).toFixed(0)}%</td>
            </tr>`
            )
            .join("");
    } catch (e) {
        console.error("Failed to load traffic:", e);
    }
}

// ---------------------------------------------------------------------------
// Alerts Page
// ---------------------------------------------------------------------------
async function loadAlerts() {
    try {
        const res = await fetch("/api/alerts");
        const alerts = await res.json();
        const container = document.getElementById("alerts-container");
        if (!container) return;

        container.innerHTML = alerts
            .map(
                (a) => `
            <div class="alert-card fade-in">
                <div class="alert-icon icon-${a.severity}">
                    <i class="fas ${a.severity === "critical" ? "fa-skull-crossbones" : a.severity === "high" ? "fa-exclamation-triangle" : "fa-search"}"></i>
                </div>
                <div class="alert-body">
                    <div class="alert-title">${a.type} Attack — ${a.message}</div>
                    <div class="alert-meta">${a.src_ip} → ${a.dst_ip} &nbsp;|&nbsp; ${a.timestamp}</div>
                </div>
                <div class="alert-badges">
                    <span class="badge ${severityClass(a.severity)}">${a.severity}</span>
                    <span class="badge ${statusClass(a.status)}">${a.status}</span>
                </div>
            </div>`
            )
            .join("");
    } catch (e) {
        console.error("Failed to load alerts:", e);
    }
}

// ---------------------------------------------------------------------------
// Models Page
// ---------------------------------------------------------------------------
let radarChart = null;
async function loadModelCharts() {
    try {
        const res = await fetch("/api/models");
        const models = await res.json();

        // Radar chart
        const ctx = document.getElementById("modelRadarChart");
        if (!ctx) return;
        if (radarChart) radarChart.destroy();

        const labels = Object.keys(models);
        const metrics = ["accuracy", "precision", "recall", "f1_score"];
        const colors = ["#3b82f6", "#10b981", "#f59e0b", "#ef4444"];

        radarChart = new Chart(ctx, {
            type: "radar",
            data: {
                labels: labels,
                datasets: metrics.map((m, i) => ({
                    label: m.replace("_", " ").replace(/\b\w/g, (c) => c.toUpperCase()),
                    data: labels.map((l) => models[l][m] * 100),
                    borderColor: colors[i],
                    backgroundColor: colors[i] + "18",
                    borderWidth: 2,
                    pointRadius: 3,
                })),
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    r: {
                        beginAtZero: false,
                        min: 80,
                        max: 100,
                        ticks: { stepSize: 5 },
                    },
                },
                plugins: {
                    legend: { position: "bottom", labels: { padding: 16, boxWidth: 12 } },
                },
            },
        });

        // Bar chart comparison
        renderModelBarChart(models);
    } catch (e) {
        console.error("Failed to load model data:", e);
    }
}

let barChart = null;
function renderModelBarChart(models) {
    const ctx = document.getElementById("modelBarChart");
    if (!ctx) return;
    if (barChart) barChart.destroy();

    const labels = Object.keys(models);
    barChart = new Chart(ctx, {
        type: "bar",
        data: {
            labels,
            datasets: [
                {
                    label: "Accuracy",
                    data: labels.map((l) => (models[l].accuracy * 100).toFixed(1)),
                    backgroundColor: "#3b82f6",
                    borderRadius: 6,
                    barPercentage: 0.6,
                },
                {
                    label: "F1-Score",
                    data: labels.map((l) => (models[l].f1_score * 100).toFixed(1)),
                    backgroundColor: "#10b981",
                    borderRadius: 6,
                    barPercentage: 0.6,
                },
            ],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { position: "top", labels: { boxWidth: 12, padding: 20 } },
            },
            scales: {
                x: { grid: { display: false } },
                y: { beginAtZero: false, min: 80, max: 100 },
            },
        },
    });
}

// Confusion matrix rendering
async function loadConfusionMatrix() {
    try {
        const res = await fetch("/api/confusion-matrix");
        const data = await res.json();
        const container = document.getElementById("confusion-matrix");
        if (!container) return;

        const { labels, matrix } = data;
        const size = labels.length;
        const maxVal = Math.max(...matrix.flat());

        container.style.gridTemplateColumns = `80px repeat(${size}, 1fr)`;

        let html = `<div class="cm-cell cm-header"></div>`;
        labels.forEach((l) => (html += `<div class="cm-cell cm-header">${l}</div>`));

        matrix.forEach((row, i) => {
            html += `<div class="cm-cell cm-header">${labels[i]}</div>`;
            row.forEach((val, j) => {
                const intensity = val / maxVal;
                const bg =
                    i === j
                        ? `rgba(16, 185, 129, ${0.15 + intensity * 0.45})`
                        : `rgba(239, 68, 68, ${intensity * 0.35})`;
                html += `<div class="cm-cell" style="background:${bg}">${val}</div>`;
            });
        });

        container.innerHTML = html;
    } catch (e) {
        console.error("Failed to load confusion matrix:", e);
    }
}

// ---------------------------------------------------------------------------
// Analyze Page
// ---------------------------------------------------------------------------
async function analyzeTraffic() {
    const form = document.getElementById("analyze-form");
    if (!form) return;

    const formData = new FormData(form);
    const payload = Object.fromEntries(formData.entries());

    try {
        const res = await fetch("/api/predict", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
        });
        const result = await res.json();
        const box = document.getElementById("result-box");
        if (!box) return;

        document.getElementById("result-class").textContent = result.classification;
        document.getElementById("result-class").className =
            "result-classification " +
            (result.severity === "safe" ? "change-up" : "change-down");
        document.getElementById("result-severity").textContent = result.severity.toUpperCase();
        document.getElementById("result-confidence").textContent =
            (result.confidence * 100).toFixed(0) + "%";
        document.getElementById("result-model").textContent = result.model_used;

        box.classList.add("visible");
    } catch (e) {
        console.error("Prediction failed:", e);
    }
}

// ---------------------------------------------------------------------------
// Sidebar / Mobile toggle
// ---------------------------------------------------------------------------
function toggleSidebar() {
    const sidebar = $(".sidebar");
    if (sidebar) sidebar.classList.toggle("open");
}

// ---------------------------------------------------------------------------
// Auto-refresh
// ---------------------------------------------------------------------------
let refreshInterval = null;

function startAutoRefresh(fn, ms = 5000) {
    fn();
    refreshInterval = setInterval(fn, ms);
}

function stopAutoRefresh() {
    if (refreshInterval) clearInterval(refreshInterval);
}

// ---------------------------------------------------------------------------
// Page initialization
// ---------------------------------------------------------------------------
document.addEventListener("DOMContentLoaded", () => {
    const page = document.body.dataset.page;

    switch (page) {
        case "dashboard":
            startAutoRefresh(loadDashboardStats, 8000);
            break;
        case "monitor":
            startAutoRefresh(loadTrafficTable, 4000);
            break;
        case "alerts":
            startAutoRefresh(loadAlerts, 6000);
            break;
        case "models":
            loadModelCharts();
            loadConfusionMatrix();
            break;
        case "analyze":
            // form submit handled by button onclick
            break;
    }

    // Mobile hamburger
    const hamburger = $(".hamburger");
    if (hamburger) hamburger.addEventListener("click", toggleSidebar);

    // Refresh button
    const refreshBtn = $(".btn-refresh");
    if (refreshBtn) {
        refreshBtn.addEventListener("click", () => {
            switch (page) {
                case "dashboard":  loadDashboardStats(); break;
                case "monitor":    loadTrafficTable();   break;
                case "alerts":     loadAlerts();         break;
                case "models":     loadModelCharts(); loadConfusionMatrix(); break;
            }
        });
    }
});
