/**
 * Shared frontend interactions: collapsible mobile sidebar, URL scanner submission lock,
 * clear input control, and CSRF-safe delete confirmations.
 */

document.addEventListener("DOMContentLoaded", function () {
  const sidebar = document.getElementById("sidebar");
  const backdrop = document.getElementById("sidebarBackdrop");
  const menuToggle = document.getElementById("mobileMenuToggle");

  if (menuToggle && sidebar && backdrop) {
    const closeSidebar = function () {
      sidebar.classList.remove("open");
      backdrop.classList.remove("open");
    };

    menuToggle.addEventListener("click", function () {
      sidebar.classList.toggle("open");
      backdrop.classList.toggle("open");
    });

    backdrop.addEventListener("click", closeSidebar);
  }

  // URL Scanner form handler: prevent duplicate submissions & show loading state
  const scanForm = document.getElementById("urlScanForm");
  const urlInput = document.getElementById("urlInput");
  const analyzeBtn = document.getElementById("analyzeBtn");
  const clearBtn = document.getElementById("clearBtn");
  const loadingBox = document.getElementById("scanLoadingState");
  const clientErrorBox = document.getElementById("clientErrorBox");
  let isSubmitting = false;

  if (clearBtn && urlInput) {
    clearBtn.addEventListener("click", function () {
      urlInput.value = "";
      if (clientErrorBox) {
        clientErrorBox.classList.add("d-none");
        clientErrorBox.textContent = "";
      }
      urlInput.focus();
    });
  }

  if (scanForm && urlInput && analyzeBtn) {
    scanForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      if (isSubmitting) {
        return;
      }

      const rawUrl = urlInput.value.trim();
      if (!rawUrl) {
        if (clientErrorBox) {
          clientErrorBox.textContent = "Please enter a URL before clicking Analyze URL.";
          clientErrorBox.classList.remove("d-none");
        }
        return;
      }

      if (/[\s\x00-\x1f\x7f]/.test(rawUrl) || rawUrl.startsWith("//")) {
        if (clientErrorBox) {
          clientErrorBox.textContent =
            "Invalid URL format. URLs cannot contain spaces or missing protocol markers.";
          clientErrorBox.classList.remove("d-none");
        }
        return;
      }

      let candidate = rawUrl;
      if (!rawUrl.includes("://")) {
        if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rawUrl) && !/^[a-zA-Z0-9.-]+:\d+(?:[/?#]|$)/.test(rawUrl)) {
          if (clientErrorBox) {
            clientErrorBox.textContent =
              "Unsupported URL scheme. Only http:// and https:// URLs are supported.";
            clientErrorBox.classList.remove("d-none");
          }
          return;
        }
        candidate = "https://" + rawUrl;
      }

      try {
        const parsed = new URL(candidate);
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
          throw new Error("Unsupported protocol");
        }
      } catch (_err) {
        if (clientErrorBox) {
          clientErrorBox.textContent =
            "Malformed URL format. Please enter a valid domain or web address (for example, https://example.com or example.com).";
          clientErrorBox.classList.remove("d-none");
        }
        return;
      }

      if (clientErrorBox) {
        clientErrorBox.classList.add("d-none");
      }

      isSubmitting = true;
      analyzeBtn.disabled = true;
      analyzeBtn.textContent = "Analyzing...";
      if (loadingBox) {
        loadingBox.classList.remove("d-none");
      }

      const csrfMeta = document.querySelector('meta[name="csrf-token"]');
      const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") : "";

      try {
        const response = await fetch("/scan", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Accept: "application/json",
            "X-CSRF-Token": csrfToken || "",
          },
          body: JSON.stringify({ url: rawUrl }),
        });

        const data = await response.json();
        if (!response.ok || !data.ok) {
          throw new Error(data.error || "Unable to analyze URL.");
        }

        window.location.href = data.redirect_url;
      } catch (err) {
        isSubmitting = false;
        analyzeBtn.disabled = false;
        analyzeBtn.textContent = "Analyze URL";
        if (loadingBox) {
          loadingBox.classList.add("d-none");
        }
        if (clientErrorBox) {
          clientErrorBox.textContent = err.message || "An error occurred while analyzing the URL.";
          clientErrorBox.classList.remove("d-none");
        }
      }
    });
  }
});
