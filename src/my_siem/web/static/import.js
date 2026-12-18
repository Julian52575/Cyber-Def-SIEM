// The status page's log import: ask for an estimate, show it, then import on a second click.
const form = document.getElementById("import-form");
const job = document.getElementById("import-job");
const message = document.getElementById("import-status");
// The backend picks a request up within a second or so, longer when it is busy.
const PATIENCE = 30000;

const ENDINGS = {
  estimated: "Estimate ready, below.",
  done: "Import finished.",
  failed: "It failed, see below.",
};

function state() {
  return document.getElementById("import-state").dataset;
}

function say(text, failed = false) {
  message.textContent = text;
  message.classList.toggle("error", failed);
}

async function send(request) {
  request.token = form.dataset.token;
  let res = await fetch(form.dataset.url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(request),
  });
  // HACK(web): a proxy that forwards GET only answered 405, which the siem does not here.
  // Goes with /import/ask in app.py.
  if (res.status === 405) {
    const { sources = [], ...rest } = request;
    const query = new URLSearchParams(rest);
    for (const s of sources) query.append("sources", s);
    res = await fetch(`${form.dataset.url}/ask?${query}`, { cache: "no-store" });
  }
  const type = res.headers.get("Content-Type") ?? "";
  const body = type.includes("json") ? await res.json() : {};
  if (!res.ok || !body.id) {
    const detail = typeof body.detail === "string" ? body.detail : "It was refused.";
    throw new Error(`${detail} (HTTP ${res.status})`);
  }
  return body.id;
}

async function show() {
  const res = await fetch(`${form.dataset.url}/job`, { cache: "no-store" });
  if (!res.ok || res.redirected) throw new Error(`HTTP ${res.status}`);
  // Rendered by the server with autoescaping on; the CSP runs no inline script.
  job.innerHTML = await res.text();
}

// Until the job `id` ends; without one, the job already running.
async function follow(id) {
  busy(true);
  const limit = Date.now() + PATIENCE;
  for (;;) {
    await new Promise((resolve) => setTimeout(resolve, 1000));
    try {
      await show();
    } catch {
      say("Disconnected, trying again");
      continue;
    }
    const { job: current, state: now, active } = state();
    if (id && current !== id) {
      if (Date.now() < limit) continue;
      say("The siem did not answer. Try again.", true);
    } else if (active !== undefined) {
      say(now === "importing" ? "Importing…" : "Estimating…");
      continue;
    } else {
      say(ENDINGS[now] ?? "", now === "failed");
    }
    break;
  }
  busy(false);
}

function busy(on) {
  form.querySelector("button[type=submit]").disabled = on;
  const go = document.getElementById("import-go");
  if (go) go.disabled = on;
}

async function ask(request, text) {
  say(text);
  busy(true);
  await follow(await send(request));
}

function fail(error) {
  say(error.message, true);
  busy(false);
}

if (form) {
  const { count, unit } = form.elements;
  form.hidden = false;
  unit.addEventListener("change", () => {
    count.max = unit.selectedOptions[0].dataset.max;
  });
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const sources = [...form.querySelectorAll("[name=sources]:checked")].map((x) => x.value);
    const request = { sources, unit: unit.value, count: Number(count.value) };
    ask(request, "Reading the logs to estimate…").catch(fail);
  });
  // The button comes with the estimate: listen above it.
  job.addEventListener("click", (event) => {
    if (event.target.id === "import-go") ask({ estimate: state().job }, "Importing…").catch(fail);
  });
  if (state().active !== undefined) {
    try {
      await follow();
    } catch (error) {
      fail(error);
    }
  }
}
