(() => {
  const root = document.documentElement;
  const toggle = document.getElementById("theme-toggle");
  const live = document.getElementById("live-status");

  const getStoredTheme = () => {
    try {
      return window.localStorage.getItem("criptykey-theme");
    } catch {
      return null;
    }
  };

  const setStoredTheme = (theme) => {
    try {
      window.localStorage.setItem("criptykey-theme", theme);
    } catch {
      // Ignore storage errors (private browsing, restricted environments).
    }
  };

  const stored = getStoredTheme();
  if (stored === "light" || stored === "dark") {
    root.setAttribute("data-theme", stored);
  } else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) {
    root.setAttribute("data-theme", "light");
  }

  if (toggle) {
    toggle.addEventListener("click", () => {
      const next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
      root.setAttribute("data-theme", next);
      setStoredTheme(next);
      if (live) {
        live.textContent = `Theme set to ${next}.`;
      }
    });
  }

  const copyText = async (text) => {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return;
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.className = "sr-only";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    document.body.removeChild(ta);
  };

  document.querySelectorAll(".copy-btn").forEach((btn) => {
    const label = btn.textContent;
    btn.addEventListener("click", async () => {
      const value = btn.getAttribute("data-copy");
      if (!value) return;
      try {
        await copyText(value);
        btn.textContent = "Copied";
        if (live) {
          live.textContent = "Command copied to clipboard.";
        }
        window.setTimeout(() => {
          btn.textContent = label;
        }, 1600);
      } catch {
        btn.textContent = "Failed";
        window.setTimeout(() => {
          btn.textContent = label;
        }, 1600);
      }
    });
  });
})();
