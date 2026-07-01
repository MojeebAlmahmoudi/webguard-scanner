/**
 * WebGuard Scanner - Dashboard JavaScript
 * =========================================
 * Handles dynamic loading of scan session data into the dashboard table
 * by fetching from the /api/scans endpoint.
 *
 * TODO: Implement real-time polling or WebSocket updates.
 */

"use strict";

/**
 * Fetch scan sessions from the API and populate the history table.
 * @returns {Promise<void>}
 */
async function loadScanHistory() {
    const tbody = document.getElementById("scan-history-body");
    if (!tbody) return;

    try {
        const response = await fetch("/api/scans");
        if (!response.ok) throw new Error(`API error: ${response.status}`);

        const scans = await response.json();

        if (!scans || scans.length === 0) {
            tbody.innerHTML = `
                <tr>
                    <td colspan="6" class="empty-state">
                        No scans yet. <a href="/scan">Run your first scan →</a>
                    </td>
                </tr>
            `;
            return;
        }

        // TODO: Render scan rows when API returns real data.
        tbody.innerHTML = scans
            .map(
                (scan) => `
                <tr>
                    <td>#${scan.id}</td>
                    <td>${escapeHtml(scan.url ?? "—")}</td>
                    <td>${scan.status ?? "—"}</td>
                    <td>${scan.findings_count ?? "—"}</td>
                    <td>${scan.created_at ?? "—"}</td>
                    <td>
                        <a href="/scan/${scan.id}" class="btn btn-secondary" style="padding:.25rem .75rem;font-size:.75rem;">
                            View
                        </a>
                    </td>
                </tr>
            `
            )
            .join("");
    } catch (err) {
        console.error("Failed to load scan history:", err);
    }
}

/**
 * Escape HTML special characters to prevent XSS in dynamic content.
 * @param {string} str - Raw string input.
 * @returns {string} - HTML-escaped string.
 */
function escapeHtml(str) {
    const map = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
    return String(str).replace(/[&<>"']/g, (m) => map[m]);
}

// ── Init ──────────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", () => {
    loadScanHistory();
});
