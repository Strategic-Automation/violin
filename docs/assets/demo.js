// Self-contained pure-JS asciinema v2 cast player for Violin's reproducible demo.

const terminalEl = document.getElementById("demo-terminal");
const statusEl = document.getElementById("demo-player-status");
const playBtn = document.getElementById("demo-play-btn");
const restartBtn = document.getElementById("demo-restart-btn");
const speedSelect = document.getElementById("demo-speed-select");
const scrubInput = document.getElementById("demo-scrub");
const timeLabel = document.getElementById("demo-time-label");
const stepButtons = [...document.querySelectorAll("[data-step-jump]")];
const manifestSummaryEl = document.getElementById("demo-manifest-summary");

const SGR_CLASSES = {
  "1": "ansi-bold",
  "31": "ansi-red",
  "32": "ansi-green",
  "33": "ansi-yellow",
  "36": "ansi-cyan",
};

const ANSI_SGR_RE = /\x1b\[([0-9;]*)m/g;
const STEP_MARKER_RE = /\[(\d+)\/9\]/;

let events = [];
let stepTimes = new Map();
let totalDuration = 0;
let currentTime = 0;
let playing = false;
let playbackSpeed = 1;
let lastFrameMs = 0;
let rafId = null;

function formatSeconds(sec) {
  const clamped = Math.max(0, sec);
  const mins = Math.floor(clamped / 60);
  const rem = clamped - mins * 60;
  return `${String(mins).padStart(2, "0")}:${rem.toFixed(1).padStart(4, "0")}`;
}

function parseCastNdjson(raw) {
  const lines = raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  if (lines.length === 0) {
    throw new Error("Empty asciinema v2 recording");
  }
  const header = JSON.parse(lines[0]);
  if (header.version !== 2) {
    throw new Error(`Unsupported asciicast version: ${header.version}`);
  }
  const parsedEvents = [];
  const steps = new Map();
  for (let i = 1; i < lines.length; i += 1) {
    const entry = JSON.parse(lines[i]);
    if (!Array.isArray(entry) || entry.length < 3 || entry[1] !== "o") {
      continue;
    }
    const time = Number(entry[0]);
    const text = String(entry[2]);
    parsedEvents.push({ time, text });
    const match = STEP_MARKER_RE.exec(text);
    if (match) {
      const stepNum = Number(match[1]);
      if (!steps.has(stepNum)) {
        steps.set(stepNum, time);
      }
    }
  }
  const duration =
    parsedEvents.length > 0 ? parsedEvents[parsedEvents.length - 1].time : 0;
  return { header, parsedEvents, steps, duration };
}

function appendAnsiText(container, text) {
  const fragment = document.createDocumentFragment();
  let activeClasses = [];
  let cursor = 0;

  ANSI_SGR_RE.lastIndex = 0;
  let match = ANSI_SGR_RE.exec(text);
  while (match !== null) {
    if (match.index > cursor) {
      const chunk = text.slice(cursor, match.index).replace(/\r\n/g, "\n");
      if (chunk) {
        if (activeClasses.length > 0) {
          const span = document.createElement("span");
          span.className = activeClasses.join(" ");
          span.textContent = chunk;
          fragment.appendChild(span);
        } else {
          fragment.appendChild(document.createTextNode(chunk));
        }
      }
    }
    const codes = match[1] ? match[1].split(";") : ["0"];
    if (codes.includes("0") || codes.includes("")) {
      activeClasses = [];
    } else {
      for (const code of codes) {
        const cls = SGR_CLASSES[code];
        if (cls && !activeClasses.includes(cls)) {
          activeClasses.push(cls);
        }
      }
    }
    cursor = match.index + match[0].length;
    match = ANSI_SGR_RE.exec(text);
  }
  if (cursor < text.length) {
    const tail = text.slice(cursor).replace(/\r\n/g, "\n");
    if (tail) {
      if (activeClasses.length > 0) {
        const span = document.createElement("span");
        span.className = activeClasses.join(" ");
        span.textContent = tail;
        fragment.appendChild(span);
      } else {
        fragment.appendChild(document.createTextNode(tail));
      }
    }
  }
  container.replaceChildren(fragment);
}

function activeStepForTime(t) {
  let active = 1;
  for (const [stepNum, startTime] of stepTimes.entries()) {
    if (t + 0.001 >= startTime) {
      active = stepNum;
    }
  }
  return active;
}

function renderAt(t) {
  if (!terminalEl || events.length === 0) return;
  const clamped = Math.max(0, Math.min(t, totalDuration));
  let buffer = "";
  for (const ev of events) {
    if (ev.time <= clamped + 0.001) {
      buffer += ev.text;
    } else {
      break;
    }
  }
  appendAnsiText(terminalEl, buffer);
  terminalEl.scrollTop = terminalEl.scrollHeight;

  if (scrubInput && totalDuration > 0) {
    scrubInput.value = String(Math.round((clamped / totalDuration) * 1000));
  }
  if (timeLabel) {
    timeLabel.textContent = `${formatSeconds(clamped)} / ${formatSeconds(totalDuration)}`;
  }

  const currentStep = activeStepForTime(clamped);
  for (const btn of stepButtons) {
    const num = Number(btn.dataset.stepJump);
    const isActive = num === currentStep;
    btn.classList.toggle("active", isActive);
    btn.setAttribute("aria-pressed", String(isActive));
  }
}

function stopLoop() {
  playing = false;
  if (rafId !== null) {
    cancelAnimationFrame(rafId);
    rafId = null;
  }
  if (playBtn) {
    playBtn.textContent = currentTime >= totalDuration ? "Replay" : "Play";
    playBtn.setAttribute("aria-pressed", "false");
  }
  if (statusEl) {
    statusEl.textContent =
      currentTime >= totalDuration ? "COMPLETE" : "PAUSED";
  }
}

function tick(nowMs) {
  if (!playing) return;
  if (lastFrameMs > 0) {
    const deltaSec = ((nowMs - lastFrameMs) / 1000) * playbackSpeed;
    currentTime = Math.min(totalDuration, currentTime + deltaSec);
    renderAt(currentTime);
  }
  lastFrameMs = nowMs;
  if (currentTime >= totalDuration) {
    stopLoop();
    return;
  }
  rafId = requestAnimationFrame(tick);
}

function startPlayback() {
  if (events.length === 0) return;
  if (currentTime >= totalDuration) {
    currentTime = 0;
  }
  playing = true;
  lastFrameMs = 0;
  if (playBtn) {
    playBtn.textContent = "Pause";
    playBtn.setAttribute("aria-pressed", "true");
  }
  if (statusEl) {
    statusEl.textContent = `PLAYING · ${playbackSpeed}x`;
  }
  rafId = requestAnimationFrame(tick);
}

function seekTo(seconds) {
  currentTime = Math.max(0, Math.min(seconds, totalDuration));
  renderAt(currentTime);
  if (statusEl && !playing) {
    statusEl.textContent =
      currentTime >= totalDuration ? "COMPLETE" : "PAUSED";
  }
}

async function loadDemoAssets() {
  try {
    const resp = await fetch("assets/demo.cast");
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    const raw = await resp.text();
    const parsed = parseCastNdjson(raw);
    events = parsed.parsedEvents;
    stepTimes = parsed.steps;
    totalDuration = parsed.duration;
    currentTime = totalDuration;
    renderAt(currentTime);
    if (statusEl) {
      statusEl.className = "sim-status pass";
      statusEl.textContent = "READY · 9 STEPS";
    }
  } catch (err) {
    if (terminalEl) {
      terminalEl.textContent =
        "Unable to fetch assets/demo.cast in this context. Serve docs via `npm --prefix docs run dev` or inspect `docs/assets/demo.cast` and `docs/DEMO.md` directly.";
    }
    if (statusEl) {
      statusEl.className = "sim-status fail";
      statusEl.textContent = `LOAD ERROR (${err.message})`;
    }
  }

  if (manifestSummaryEl) {
    try {
      const mResp = await fetch("demo-manifest.json");
      if (mResp.ok) {
        const manifest = await mResp.json();
        manifestSummaryEl.textContent =
          `Violin ${manifest.violin_version} · Fixture ${manifest.fixture?.id} (${manifest.fixture?.revision}) · Generated ${manifest.generated_at_utc}`;
      }
    } catch {
      // Keep static fallback text if manifest fetch is unavailable.
    }
  }
}

if (playBtn) {
  playBtn.addEventListener("click", () => {
    if (playing) {
      stopLoop();
    } else {
      startPlayback();
    }
  });
}

if (restartBtn) {
  restartBtn.addEventListener("click", () => {
    stopLoop();
    currentTime = 0;
    renderAt(0);
    startPlayback();
  });
}

if (speedSelect) {
  speedSelect.addEventListener("change", () => {
    playbackSpeed = Number(speedSelect.value) || 1;
    if (playing && statusEl) {
      statusEl.textContent = `PLAYING · ${playbackSpeed}x`;
    }
  });
}

if (scrubInput) {
  scrubInput.addEventListener("input", () => {
    stopLoop();
    const ratio = Number(scrubInput.value) / 1000;
    seekTo(ratio * totalDuration);
  });
}

for (const btn of stepButtons) {
  btn.addEventListener("click", () => {
    const stepNum = Number(btn.dataset.stepJump);
    if (!stepTimes.has(stepNum)) return;
    stopLoop();
    seekTo(stepTimes.get(stepNum));
  });
}

loadDemoAssets();
