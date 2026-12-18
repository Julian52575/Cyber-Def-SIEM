// Refreshes the results in place, and switches the theme. Every page works without it.
// Polled, not streamed: some proxies hold a never-ending response forever.
const results = document.getElementById("results");
const live = document.getElementById("live");
const toggle = document.getElementById("live-toggle");
const liveStatus = document.getElementById("live-status");
const every = document.getElementById("live-every");
const EVERY_KEY = "my_siem.refresh-every";

let paused = false;
let timer = null;
let inFlight = false;

// Set only when it changes: it is a live region, which screen readers announce.
function say(text) {
  if (liveStatus.textContent !== text) liveStatus.textContent = text;
}

function schedule() {
  clearTimeout(timer);
  if (!paused) timer = setTimeout(refresh, Number(every.value) * 1000);
}

// Replacing what the reader is on would drop the keyboard focus, or a selection.
function inUse() {
  return (
    results.contains(document.activeElement) ||
    document.querySelector(":popover-open") !== null ||
    !(window.getSelection()?.isCollapsed ?? true) ||
    document.hidden
  );
}

async function refresh() {
  inFlight = true;
  if (!inUse()) {
    try {
      const res = await fetch(results.dataset.fragment, { cache: "no-store" });
      // A proxy whose session expired may redirect to its login page; never show that.
      if (!res.ok || res.redirected) throw new Error(`HTTP ${res.status}`);
      const html = await res.text();
      if (!paused && !inUse()) {
        const open = results.querySelector("details")?.open;
        const scrolled = results.querySelector(".table")?.scrollLeft ?? 0;
        // Rendered by the server with autoescaping on; the CSP runs no inline script.
        results.innerHTML = html;
        if (open) results.querySelector("details")?.setAttribute("open", "");
        results.querySelector(".table").scrollLeft = scrolled;
        // The filters are outside: reload to disable them too.
        if (results.querySelector("[data-disabled]")) location.reload();
      }
      say("");
    } catch {
      say("Disconnected, trying again");
    }
  }
  inFlight = false;
  // Scheduled after each answer, so a slow search never gets overlapping requests.
  schedule();
}

if (live) {
  live.hidden = false;
  // The choice is kept by the browser, whose storage may be blocked.
  try {
    const saved = localStorage.getItem(EVERY_KEY);
    if ([...every.options].some((o) => o.value === saved)) every.value = saved;
  } catch {}
  every.addEventListener("change", () => {
    try {
      localStorage.setItem(EVERY_KEY, every.value);
    } catch {}
    if (!inFlight) schedule();
  });
  toggle.addEventListener("click", () => {
    paused = !paused;
    toggle.textContent = paused ? "Resume refresh" : "Pause refresh";
    say(paused ? "Refresh paused" : "");
    if (!inFlight) schedule();
  });
  schedule();
} else if (results?.querySelector("[data-disabled]")) {
  // Comes back on its own once auditd runs.
  setTimeout(() => location.reload(), 30000);
}

// A cookie, not localStorage, so the server renders the choice and nothing flashes.
const themeToggle = document.getElementById("theme-toggle");
const root = document.documentElement;

function showTheme() {
  themeToggle.textContent = root.dataset.theme === "light" ? "Dark mode" : "Light mode";
}

showTheme();
themeToggle.hidden = false;
themeToggle.addEventListener("click", () => {
  root.dataset.theme = root.dataset.theme === "light" ? "dark" : "light";
  document.cookie = `my_siem_theme=${root.dataset.theme}; path=/; max-age=31536000; SameSite=Lax`;
  showTheme();
});
