/**
 * WebGuard Scanner - Scan Form JavaScript
 * =========================================
 * Handles client-side validation and submission of the new scan form.
 * Provides user feedback during scan submission.
 *
 * TODO: Add real-time progress tracking after form submission.
 */

"use strict";

/**
 * Validate the scan form before submission.
 * @param {HTMLFormElement} form - The scan form element.
 * @returns {boolean} - True if valid, false otherwise.
 */
function validateScanForm(form) {
    const urlInput = form.querySelector("#target-url");
    const modules  = form.querySelectorAll('input[name="modules"]:checked');

    if (!urlInput.value.trim()) {
        showError(urlInput, "Please enter a target URL.");
        return false;
    }

    try {
        new URL(urlInput.value.trim());
    } catch {
        showError(urlInput, "Please enter a valid URL (e.g. https://example.com).");
        return false;
    }

    if (modules.length === 0) {
        alert("Please select at least one scan module.");
        return false;
    }

    return true;
}

/**
 * Show an inline validation error beneath an input element.
 * @param {HTMLElement} input   - The input element.
 * @param {string}      message - Error message text.
 */
function showError(input, message) {
    clearErrors(input.form);
    const error = document.createElement("span");
    error.className = "form-error";
    error.style.cssText = "color:#ef4444;font-size:.8rem;margin-top:.25rem;display:block;";
    error.textContent   = message;
    input.style.borderColor = "#ef4444";
    input.after(error);
    input.focus();
}

/**
 * Remove all inline validation errors from the form.
 * @param {HTMLFormElement} form - The scan form element.
 */
function clearErrors(form) {
    form.querySelectorAll(".form-error").forEach((el) => el.remove());
    form.querySelectorAll(".form-input").forEach((el) => (el.style.borderColor = ""));
}

// ── Init ──────────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", () => {
    const form   = document.getElementById("scan-form");
    const button = document.getElementById("submit-scan-btn");
    if (!form) return;

    form.addEventListener("submit", async (e) => {
        e.preventDefault();
        clearErrors(form);

        if (!validateScanForm(form)) return;

        // Disable button during submission
        button.disabled    = true;
        button.textContent = "⏳ Submitting…";

        try {
            const data = new FormData(form);
            const response = await fetch("/scan", { method: "POST", body: data });
            const result   = await response.json();

            if (response.ok || response.status === 202) {
                button.textContent = "✅ Scan Queued";
                setTimeout(() => (window.location.href = "/"), 1500);
            } else {
                button.disabled    = false;
                button.textContent = "🚀 Launch Scan";
                alert(result.message || "Failed to submit scan. Please try again.");
            }
        } catch (err) {
            console.error("Scan submission error:", err);
            button.disabled    = false;
            button.textContent = "🚀 Launch Scan";
            alert("Network error. Please check your connection and try again.");
        }
    });
});
