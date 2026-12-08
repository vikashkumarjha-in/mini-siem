let riskChart = null;
let ipChart = null;

let selectedLogFile = null;
let currentSection = "dashboard";

// ============================================================
// API HELPER
// ============================================================

const API_BASE = (window.location.origin.includes("8000") || window.location.origin.includes("8001"))
    ? window.location.origin
    : "http://localhost:8001";  // fallback

async function apiRequest(endpoint, options = {}) {
    const response = await fetch(API_BASE + endpoint, options);
    if (!response.ok) {
        let message = `API request failed: ${response.status}`;
        try {
            const errorData = await response.json();
            if (errorData.detail) message = errorData.detail;
        } catch (error) { /* keep default */ }
        throw new Error(message);
    }
    return await response.json();
}

// ============================================================
// SECTION SWITCH (Dashboard <-> Live Server)
// ============================================================

function showSection(section) {
    currentSection = section;

    const dash = document.getElementById("section-dashboard");
    const live = document.getElementById("section-liveserver");
    const navDash = document.getElementById("nav-dashboard");
    const navLive = document.getElementById("nav-liveserver");
    const uploadBtn = document.querySelector(".upload-btn");

    if (section === "dashboard") {
        dash.style.display = "";
        live.style.display = "none";
        navDash.classList.add("active");
        navLive.classList.remove("active");
        if (uploadBtn) uploadBtn.style.display = "inline-block";
        loadDashboard();
    } else {
        dash.style.display = "none";
        live.style.display = "";
        navDash.classList.remove("active");
        navLive.classList.add("active");
        if (uploadBtn) uploadBtn.style.display = "none";
        loadLiveServer();
    }
}

// ============================================================
// REFRESH / FRESH START
// ============================================================

// Each section refreshes independently — dashboard refresh does not touch live server and vice versa.

async function resetAndReload() {
    try {
        await apiRequest("/api/reset", { method: "POST" });
    } catch (e) {
        console.error("Reset error:", e);
    }
    loadDashboard();
}

async function reloadLiveServer() {
    try {
        await apiRequest("/api/reset", { method: "POST" });
    } catch (e) {
        console.error("Reset error:", e);
    }
    loadLiveServer();
}

// ============================================================
// STATISTICS
// ============================================================

async function loadStats() {
    try {
        const data = await apiRequest("/api/stats");
        document.getElementById("total-events").textContent = data.total_events;
        document.getElementById("total-alerts").textContent = data.total_alerts;
        document.getElementById("critical-alerts").textContent = data.critical_alerts;
        document.getElementById("average-risk").textContent = Number(data.average_risk_score || 0).toFixed(1);
    } catch (error) { console.error("Stats error:", error); }
}

// ============================================================
// RISK CHART (circle / doughnut)
// ============================================================

async function loadRiskChart() {
    try {
        const data = await apiRequest("/api/risk-distribution");
        const canvas = document.getElementById("riskChart");
        if (!canvas) return;
        if (riskChart) riskChart.destroy();
        riskChart = new Chart(canvas.getContext("2d"), {
            type: "doughnut",
            data: {
                labels: data.distribution.map(i => i.risk_level || "Unknown"),
                datasets: [{
                    data: data.distribution.map(i => i.count),
                    backgroundColor: ["#f87171", "#fb923c", "#facc15", "#4ade80", "#94a3b8"]
                }]
            },
            options: {
                responsive: true, maintainAspectRatio: false,
                plugins: { legend: { position: "bottom", labels: { color: "#94a3b8" } } }
            }
        });
    } catch (error) { console.error("Risk chart error:", error); }
}

// ============================================================
// TOP SOURCE IPs CHART (bar / common)
// ============================================================

async function loadIPChart() {
    try {
        const data = await apiRequest("/api/top-ips?limit=10");
        const canvas = document.getElementById("ipChart");
        if (!canvas) return;
        if (ipChart) ipChart.destroy();
        ipChart = new Chart(canvas.getContext("2d"), {
            type: "bar",
            data: {
                labels: data.sources.map(i => i.source_ip),
                datasets: [{
                    label: "Requests",
                    data: data.sources.map(i => i.event_count),
                    backgroundColor: "#ef4444"
                }]
            },
            options: {
                responsive: true, maintainAspectRatio: false,
                scales: {
                    x: { ticks: { color: "#94a3b8" } },
                    y: { beginAtZero: true, ticks: { color: "#94a3b8" } }
                },
                plugins: { legend: { display: false } }
            }
        });
    } catch (error) { console.error("IP chart error:", error); }
}

// ============================================================
// ALL EVENTS TABLE (below graphs) — with risk level
// ============================================================

function eventRiskLevel(event) {
    const result = String(event.result || "").toLowerCase();
    const action = String(event.action || "").toLowerCase();
    if (result === "failure" || action.includes("failed") || action.includes("brute")) return "Critical";
    if (result === "warning" || action.includes("warning")) return "High";
    if (result === "success") return "Low";
    return "Low";
}

function riskBadgeClass(level) {
    const l = String(level || "").toLowerCase();
    if (l === "critical") return "risk-critical";
    if (l === "high") return "risk-high";
    if (l === "medium") return "risk-medium";
    return "risk-low";
}

async function loadEvents() {
    try {
        const data = await apiRequest("/api/events?limit=100");
        const events = data.events || [];
        const tbody = document.getElementById("events-table");
        if (!events.length) {
            tbody.innerHTML = `<tr><td colspan="10" class="loading">No events logged yet. Upload a log or let the Live Server collect DVWA traffic.</td></tr>`;
            return;
        }
        tbody.innerHTML = events.map((e, idx) => {
            const level = eventRiskLevel(e);
            const cls = riskBadgeClass(level);
            return `
                <tr>
                    <td>${idx + 1}</td>
                    <td class="mono">${escapeHtml(e.timestamp || "-")}</td>
                    <td class="mono ip-danger">${escapeHtml(e.source_ip || "-")}</td>
                    <td class="mono">${escapeHtml(e.host || "-")}</td>
                    <td class="mono">${escapeHtml(e.username || "-")}</td>
                    <td class="mono">${escapeHtml(e.event_type || "-")}</td>
                    <td class="mono">${escapeHtml(e.action || "-")}</td>
                    <td class="mono">${escapeHtml(e.result || "-")}</td>
                    <td class="${cls}">${escapeHtml(level)}</td>
                    <td class="mono" style="max-width:260px;overflow:hidden;text-overflow:ellipsis;">${escapeHtml(e.raw_log || "-")}</td>
                </tr>
            `;
        }).join("");
    } catch (error) {
        console.error("Events error:", error);
        document.getElementById("events-table").innerHTML = `<tr><td colspan="10" class="loading">Unable to load events.</td></tr>`;
    }
}

// ============================================================
// DASHBOARD LOADER
// ============================================================

async function loadDashboard() {
    await Promise.all([loadStats(), loadRiskChart(), loadIPChart(), loadEvents()]);
}

// ============================================================
// LIVE SERVER — visitors + alerts
// ============================================================

function classifyAttack(ruleName) {
    const name = String(ruleName || "").toLowerCase();
    if (name.includes("brute") || name.includes("failed login") || name.includes("multiple account")) return "Brute Force";
    if (name.includes("404") || name.includes("web")) return "Web Scan";
    if (name.includes("ssrf")) return "SSRF";
    if (name.includes("port") || name.includes("scan")) return "Port Scan";
    return "Other";
}

function mitreAttack(ruleName) {
    const name = String(ruleName || "").toLowerCase();
    if (name.includes("brute") || name.includes("failed login") || name.includes("multiple account")) return "T1110.001 — Brute Force: Password Guessing";
    if (name.includes("404") || name.includes("web")) return "T1046 — Network Service Scanning (Web Directory Scan)";
    if (name.includes("ssrf")) return "T1190 — Exploit Public-Facing Application";
    return "—";
}

async function loadLiveServer() {
    try {
        const [stats, alerts] = await Promise.all([apiRequest("/api/stats"), apiRequest("/api/alerts?limit=100")]);
        const allAlerts = alerts.alerts || [];

        // Visitor IPs = distinct source IPs from web events (Apache/DVWA logs) only
        const eventsResp = await apiRequest("/api/events?limit=200");
        const events = eventsResp.events || [];
        const ipMap = {};
        let webRequests = 0;
        events.forEach(e => {
            // Only count web/Apache (DVWA) traffic in Live Server
            if (e.source && e.source !== "web_access") return;
            webRequests++;
            const ip = e.source_ip;
            if (!ip) return;
            if (!ipMap[ip]) ipMap[ip] = { ip, count: 0, last: e.timestamp || "-" };
            ipMap[ip].count++;
            ipMap[ip].last = e.timestamp || "-";
        });
        const visitors = Object.values(ipMap);

        document.getElementById("ls-visitors").textContent = visitors.length;
        document.getElementById("ls-requests").textContent = webRequests;
        document.getElementById("ls-bruteforce").textContent = allAlerts.filter(a => classifyAttack(a.rule_name) === "Brute Force").length;
        document.getElementById("ls-suspicious").textContent = visitors.filter(v => v.count >= 5).length;

        // Visitors table
        const vt = document.getElementById("ls-visitors-table");
        if (!visitors.length) {
            vt.innerHTML = `<tr><td colspan="4" class="loading">No live visitors yet. Visit DVWA from your phone/browser to see IPs appear here.</td></tr>`;
        } else {
            vt.innerHTML = visitors.map(v => `
                <tr>
                    <td class="mono ip-danger">${escapeHtml(v.ip)}</td>
                    <td>${v.count}</td>
                    <td class="mono">${escapeHtml(v.last)}</td>
                    <td class="${v.count >= 5 ? "risk-critical" : "risk-low"}">${v.count >= 5 ? "SUSPICIOUS" : "Normal"}</td>
                </tr>
            `).join("");
        }

        // Live alerts table
        const at = document.getElementById("ls-alerts-table");
        if (!allAlerts.length) {
            at.innerHTML = `<tr><td colspan="8" class="loading">No attack alerts yet. Trigger an attack to see MITRE ATT&CK mapping here.</td></tr>`;
        } else {
            at.innerHTML = allAlerts.map(a => {
                const type = classifyAttack(a.rule_name);
                const cls = riskBadgeClass(a.risk_level);
                const mitre = mitreAttack(a.rule_name);
                return `
                    <tr>
                        <td class="mono"><strong>${escapeHtml(a.alert_id || "")}</strong></td>
                        <td>${escapeHtml(type)}</td>
                        <td class="mono mitre-cell">${escapeHtml(mitre)}</td>
                        <td class="mono ip-danger">${escapeHtml(a.source_ip || "N/A")}</td>
                        <td class="${cls}">${Number(a.risk_score || 0).toFixed(1)}/10</td>
                        <td class="${cls}">${escapeHtml(a.severity || "Unknown")}</td>
                        <td class="mono">${escapeHtml(a.status || "New")}</td>
                        <td class="mono">${escapeHtml(a.created_at || "")}</td>
                    </tr>
                `;
            }).join("");
        }
    } catch (error) {
        console.error("Live server error:", error);
    }
}

// ============================================================
// ALERTS (kept for reference)
// ============================================================

async function loadAlerts() {
    try {
        const data = await apiRequest("/api/alerts?limit=10");
        const tbody = document.getElementById("alerts-table");
        if (!tbody) return;
        if (!data.alerts.length) {
            tbody.innerHTML = `<tr><td colspan="7" class="loading">No security alerts found.</td></tr>`;
            return;
        }
        tbody.innerHTML = data.alerts.map(a => {
            const cls = riskBadgeClass(a.risk_level);
            const mitre = mitreAttack(a.rule_name);
            return `
                <tr>
                    <td><strong>${escapeHtml(a.alert_id || "")}</strong></td>
                    <td>${escapeHtml(a.rule_name || "Unknown")}</td>
                    <td class="mono mitre-cell">${escapeHtml(mitre)}</td>
                    <td class="mono ip-danger">${escapeHtml(a.source_ip || "N/A")}</td>
                    <td class="${cls}">${Number(a.risk_score || 0).toFixed(1)}/10</td>
                    <td class="${cls}">${escapeHtml(a.severity || "Unknown")}</td>
                    <td class="mono">${escapeHtml(a.status || "New")}</td>
                </tr>
            `;
        }).join("");
    } catch (error) {
        console.error("Alert error:", error);
    }
}

// ============================================================
// LIVE AUTO-REFRESH
// ============================================================

let liveRefreshInterval = null;

function startLiveRefresh() {
    if (liveRefreshInterval) clearInterval(liveRefreshInterval);
    liveRefreshInterval = setInterval(() => {
        if (currentSection === "dashboard") loadDashboard();
        else loadLiveServer();
    }, 5000);
}

function stopLiveRefresh() {
    if (liveRefreshInterval) { clearInterval(liveRefreshInterval); liveRefreshInterval = null; }
}

document.addEventListener("visibilitychange", () => {
    if (document.hidden) stopLiveRefresh();
    else startLiveRefresh();
});

// ============================================================
// UPLOAD MODAL
// ============================================================

function openUploadModal() {
    const modal = document.getElementById("upload-modal");
    if (!modal) return;
    modal.style.display = "flex";
    selectedLogFile = null;
    const fileInput = document.getElementById("log-file");
    if (fileInput) fileInput.value = "";
    const selectedFile = document.getElementById("selected-file");
    if (selectedFile) { selectedFile.style.display = "none"; selectedFile.innerHTML = ""; }
    const submitButton = document.getElementById("upload-submit-btn");
    if (submitButton) { submitButton.disabled = true; submitButton.textContent = "Upload & Analyze"; }
    const status = document.getElementById("upload-status");
    if (status) { status.style.display = "none"; status.innerHTML = ""; }
}

function closeUploadModal() {
    const modal = document.getElementById("upload-modal");
    if (modal) modal.style.display = "none";
}

function handleFileSelection(event) {
    const file = event.target.files[0];
    const submitButton = document.getElementById("upload-submit-btn");
    if (!file) { selectedLogFile = null; if (submitButton) submitButton.disabled = true; return; }
    const filename = file.name.toLowerCase();
    if (!filename.endsWith(".log") && !filename.endsWith(".txt")) {
        showUploadStatus("error", `<strong>Unsupported file type</strong><br>Please select a <strong>.log</strong> or <strong>.txt</strong> file.`);
        event.target.value = "";
        selectedLogFile = null;
        if (submitButton) submitButton.disabled = true;
        return;
    }
    selectedLogFile = file;
    const selectedFile = document.getElementById("selected-file");
    if (selectedFile) {
        selectedFile.innerHTML = `<strong>Selected:</strong> ${escapeHtml(file.name)}<br><small>${formatFileSize(file.size)}</small>`;
        selectedFile.style.display = "block";
    }
    if (submitButton) submitButton.disabled = false;
    const status = document.getElementById("upload-status");
    if (status) { status.style.display = "none"; }
}

async function uploadLog() {
    if (!selectedLogFile) {
        showUploadStatus("error", `<strong>Please select a log file first.</strong>`);
        return;
    }
    const submitButton = document.getElementById("upload-submit-btn");
    if (submitButton) { submitButton.disabled = true; submitButton.textContent = "Processing..."; }
    showUploadStatus("processing", `<strong>Analyzing log...</strong><br>Hyperion Veloce is parsing events, applying correlation rules and calculating risk.`);
    const formData = new FormData();
    formData.append("file", selectedLogFile);
    try {
        await apiRequest("/api/reset", { method: "POST" });
        const data = await apiRequest("/api/logs/upload", { method: "POST", body: formData });
        closeUploadModal();
        await loadDashboard();
    } catch (error) {
        console.error("Log upload error:", error);
        showUploadStatus("error", `<strong>Upload failed</strong><br>${escapeHtml(error.message)}`);
    } finally {
        if (submitButton) { submitButton.disabled = false; submitButton.textContent = "Upload & Analyze"; }
    }
}

function displayUploadResult(data) {
    const alerts = data.alerts || [];
    let alertDetails = "";
    if (alerts.length > 0) {
        alertDetails = alerts.map(item => {
            const alert = item.alert || {};
            const risk = item.risk || {};
            return `
                <div class="upload-alert">
                    <strong>${escapeHtml(alert.rule_name || "Security Alert")}</strong>
                    <span>Risk: ${risk.risk_score ?? "--"}/10</span>
                    <span>${escapeHtml(risk.risk_level || "Unknown")}</span>
                </div>
            `;
        }).join("");
    }
    const resultHTML = `
        <div class="upload-success">
            <div class="result-title">✓ Log Analysis Complete</div>
            <div class="result-grid">
                <div class="result-item"><span>Events Parsed</span><strong>${data.events_parsed ?? 0}</strong></div>
                <div class="result-item"><span>New Events</span><strong>${data.new_events ?? 0}</strong></div>
                <div class="result-item"><span>Duplicates</span><strong>${data.duplicate_events ?? 0}</strong></div>
                <div class="result-item"><span>Alerts Generated</span><strong>${data.alerts_generated ?? 0}</strong></div>
            </div>
            ${alertDetails ? `<div class="upload-alerts"><h4>Detections</h4>${alertDetails}</div>` : `<div class="no-alerts">✓ No new security alerts generated.</div>`}
        </div>
    `;
    showUploadStatus("success", resultHTML);
}

function showUploadStatus(type, message) {
    const status = document.getElementById("upload-status");
    if (!status) return;
    status.className = `upload-status ${type}`;
    status.innerHTML = message;
    status.style.display = "block";
}

// ============================================================
// FILE SIZE
// ============================================================

function formatFileSize(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

// ============================================================
// HTML ESCAPING
// ============================================================

function escapeHtml(value) {
    const div = document.createElement("div");
    div.textContent = String(value);
    return div.innerHTML;
}

// ============================================================
// MODAL OUTSIDE CLICK
// ============================================================

document.addEventListener("DOMContentLoaded", function () {
    const modal = document.getElementById("upload-modal");
    if (modal) {
        modal.addEventListener("click", function (event) {
            if (event.target === modal) closeUploadModal();
        });
    }
});

// ============================================================
// INITIAL LOAD
// ============================================================

document.addEventListener("DOMContentLoaded", function () {
    showSection("dashboard");
    startLiveRefresh();
});
