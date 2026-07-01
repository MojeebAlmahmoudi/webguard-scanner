/**
 * WebGuard Scanner - Results Page JavaScript
 * ============================================
 * Handles loading and displaying detailed scan results for a specific
 * scan session by fetching from the /api/scans/<id> endpoint.
 *
 * TODO: Render individual vulnerability findings by category.
 */

"use strict";

/**
 * Extract session ID from the current page URL.
 * @returns {string|null} - Session ID string or null if not found.
 */
function getSessionIdFromUrl() {
    const parts = window.location.pathname.split("/");
    return parts[parts.length - 1] || null;
}

/**
 * Load scan results for the current session from the API.
 * @returns {Promise<void>}
 */
async function loadScanResults() {
    const sessionId = getSessionIdFromUrl();
    if (!sessionId) return;

    try {
        const response = await fetch(`/api/scans/${sessionId}`);
        if (!response.ok) throw new Error(`API error: ${response.status}`);

        const data = await response.json();
        console.log("Scan results:", data);

        // TODO: Render vulnerability findings into the DOM.
    } catch (err) {
        console.error("Failed to load scan results:", err);
    }
}

// ── Init ──────────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", () => {
    loadScanResults();
});
