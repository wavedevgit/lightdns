"use strict";

(async () => {
  const hostname = window.location.hostname.toLowerCase().replace(/\.$/, "");
  const domain = document.getElementById("blocked-domain");
  const category = document.getElementById("domain-category");
  const explanation = document.getElementById("category-explanation");
  domain.textContent = hostname;
  const copy = document.getElementById("copy-domain");
  const copyLabel = document.getElementById("copy-label");
  let resetCopy;
  copy.hidden = false;
  copy.addEventListener("click", async () => {
    const status = document.getElementById("copy-status");
    clearTimeout(resetCopy);
    status.textContent = "";
    let copied = false;
    try {
      if (!navigator.clipboard || !window.isSecureContext) throw new Error("Clipboard unavailable");
      await navigator.clipboard.writeText(hostname);
      copied = true;
    } catch {}
    if (!copied) {
      // Legacy clipboard copying remains useful on this plain-HTTP page.
      const field = document.createElement("textarea");
      field.value = hostname;
      field.setAttribute("readonly", "");
      field.setAttribute("aria-label", "Domain to copy");
      field.style.cssText = "position:fixed;left:-9999px;top:0;font-size:16px";
      document.body.appendChild(field);
      try {
        field.select();
        field.setSelectionRange(0, hostname.length);
        copied = document.execCommand("copy");
      } catch {} finally {
        field.remove();
        copy.focus({ preventScroll: true });
      }
    }
    copy.dataset.state = copied ? "success" : "error";
    copyLabel.textContent = copied ? "Copied" : "Retry";
    copy.setAttribute("aria-label", copied ? "Domain copied to clipboard" : "Retry copying domain");
    if (!copied) status.textContent = "Clipboard access was blocked by your browser. Try again or copy the address directly.";
    else status.textContent = "";
    resetCopy = setTimeout(() => {
      delete copy.dataset.state;
      copyLabel.textContent = "Copy";
      copy.setAttribute("aria-label", "Copy requested domain");
    }, 2500);
  });
  if (hostname.includes(":") || /^\d+(?:\.\d+){3}$/.test(hostname) || hostname === "localhost") {
    category.textContent = "Preview";
    explanation.textContent = "Visit through a blocked domain to see its blocklist category.";
    return;
  }
  category.textContent = "Checking…";
  try {
    const response = await fetch("/api/blocklist?domain=" + encodeURIComponent(hostname), {
      signal: AbortSignal.timeout(10000),
      credentials: "omit",
    });
    if (!response.ok) throw new Error("Category request failed");
    const result = await response.json();
    category.textContent = result.label;
    category.dataset.status = result.category === "threat"
      ? "threat"
      : result.blocked ? "blocked" : "neutral";
    document.querySelectorAll("[data-category]").forEach((row) => {
      row.classList.toggle("active", row.dataset.category === result.label);
    });
    explanation.textContent = result.explanation;
    if (result.updated) explanation.title = "Lists updated: " + result.updated;
  } catch {
    category.textContent = "Unavailable";
    explanation.textContent = "Category lookup is temporarily unavailable.";
  }
})();
