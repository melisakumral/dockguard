(() => {
  "use strict";

  const SEVS = ["critical", "high", "medium", "low", "info"];
  const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  const PAGES = {
    overview: ["Overview", "Container posture"],
    layers: ["Layer stack", "Every instruction is a layer"],
    findings: ["Findings", "What to fix, and how"],
    compose: ["Compose services", "Runtime hardening per service"],
    rules: ["Rules", "The rule catalog"],
    about: ["About", "How dockguard works"],
  };
  const SVGNS = "http://www.w3.org/2000/svg";
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const qs = new URLSearchParams(location.search);
  const token = qs.get("token") || sessionStorage.getItem("dockguard-token") || "";
  if (qs.get("token")) sessionStorage.setItem("dockguard-token", token);

  const ui = {
    state: null,
    file: Number(sessionStorage.getItem("dockguard-file") || 0),
    layer: null,
    sev: new Set(SEVS),
    search: "",
    target: "all",
    ruleSearch: "",
    lastLayerKey: "",
  };

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const sevColor = (s) => `var(--sev-${s || "info"})`;
  const scoreColor = (n) => (n >= 90 ? "var(--sea)" : n >= 75 ? "var(--sea-2)" : n >= 60 ? "var(--sev-medium)" : n >= 40 ? "var(--sev-high)" : "var(--sev-critical)");
  const baseName = (p) => String(p).split(/[\\/]/).slice(-2).join("/");
  const svgEl = (tag, attrs) => {
    const el = document.createElementNS(SVGNS, tag);
    for (const k in attrs) el.setAttribute(k, attrs[k]);
    return el;
  };

  /* Theme */
  const savedTheme = localStorage.getItem("dockguard-theme");
  if (savedTheme) document.documentElement.dataset.theme = savedTheme;
  $("theme").addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    localStorage.setItem("dockguard-theme", next);
  });

  /* Data */
  async function load() {
    try {
      const res = await fetch("api/state", { headers: { "X-Dockguard-Token": token } });
      if (res.status === 401) {
        showAuthError();
        return;
      }
      ui.state = await res.json();
      if (ui.file >= ui.state.files.length) ui.file = 0;
      render();
    } catch (e) {
      setLive(false, "offline");
    }
  }

  function showAuthError() {
    setLive(false, "token needed");
    $("hero-line").textContent = "Open the link printed by dockguard serve (it carries ?token=...).";
  }

  function setLive(on, text) {
    const el = $("live");
    el.classList.toggle("on", on);
    el.classList.toggle("off", !on);
    el.querySelector("span").textContent = text;
  }

  function connect() {
    if (!window.EventSource) return;
    const es = new EventSource("api/events?token=" + encodeURIComponent(token));
    es.addEventListener("open", () => setLive(true, "live"));
    es.addEventListener("error", () => setLive(false, "reconnecting"));
    es.addEventListener("state", (ev) => {
      setLive(true, "live");
      try {
        const v = JSON.parse(ev.data).version;
        if (!ui.state || v !== ui.state.version) load();
      } catch (e) { /* ignore malformed events */ }
    });
  }

  /* Routing */
  function page() {
    const p = (location.hash.replace(/^#\/?/, "") || "overview").split("/")[0];
    return PAGES[p] ? p : "overview";
  }

  function route() {
    const p = page();
    document.querySelectorAll(".page").forEach((s) => { s.hidden = s.dataset.page !== p; });
    document.querySelectorAll(".nav a").forEach((a) => a.classList.toggle("active", a.dataset.page === p));
    $("crumb").textContent = PAGES[p][0];
    $("title").textContent = PAGES[p][1];
    $("file-pick").style.visibility = ["layers", "findings", "compose"].includes(p) ? "visible" : "hidden";
    if (ui.state) renderPage(p);
  }
  window.addEventListener("hashchange", route);

  function render() {
    fillFileSelect();
    const total = ui.state.summary.findings;
    $("nav-findings").textContent = total;
    $("about-meta").textContent = `${ui.state.rules.length} rules loaded. State version ${ui.state.version}, generated ${new Date(ui.state.generatedAt).toLocaleString("en-US")}.`;
    route();
  }

  function renderPage(p) {
    ({ overview: renderOverview, layers: renderLayers, findings: renderFindings, compose: renderCompose, rules: renderRules, about: () => {} })[p]();
  }

  function fillFileSelect() {
    const sel = $("file-select");
    const files = ui.state.files;
    sel.innerHTML = files.map((f, i) => `<option value="${i}">${esc(baseName(f.path))} (${esc(f.kind)}, ${f.score})</option>`).join("");
    sel.value = String(ui.file);
  }
  $("file-select").addEventListener("change", (e) => {
    ui.file = Number(e.target.value);
    ui.layer = null;
    sessionStorage.setItem("dockguard-file", ui.file);
    renderPage(page());
  });

  function pickFile(kind) {
    const files = ui.state.files;
    const cur = files[ui.file];
    if (cur && cur.kind === kind) return cur;
    let best = -1;
    files.forEach((f, i) => {
      if (f.kind !== kind || f.error) return;
      const size = (f.layers || f.services || []).length + f.findings.length;
      const bs = best < 0 ? -1 : (files[best].layers || files[best].services || []).length + files[best].findings.length;
      if (size > bs) best = i;
    });
    if (best < 0) return null;
    ui.file = best;
    $("file-select").value = String(best);
    return files[best];
  }

  /* Overview */
  function renderOverview() {
    const st = ui.state;
    const s = st.summary;
    const min = s.files ? s.minScore : 0;
    const C = 2 * Math.PI * 82;
    const fill = $("gauge-fill");
    fill.style.strokeDasharray = C;
    fill.style.strokeDashoffset = C * (1 - min / 100);
    $("gauge-num").textContent = min;
    $("gauge-num").style.fill = scoreColor(min);
    const ticks = $("gauge-ticks");
    if (!ticks.childNodes.length) {
      for (let i = 0; i < 40; i++) {
        const a = (i / 40) * 2 * Math.PI;
        ticks.appendChild(svgEl("line", { x1: 100 + Math.sin(a) * 96, y1: 100 - Math.cos(a) * 96, x2: 100 + Math.sin(a) * (i % 5 ? 92 : 89), y2: 100 - Math.cos(a) * (i % 5 ? 92 : 89) }));
      }
    }
    const crit = s.counts.critical || 0;
    const worst = st.files.slice().sort((a, b) => a.score - b.score)[0];
    $("hero-line").textContent = s.findings === 0
      ? `${s.files} ${s.files === 1 ? "file" : "files"}, no findings. The recipe is clean.`
      : `${s.findings} findings in ${s.files} ${s.files === 1 ? "file" : "files"}` + (crit ? `, ${crit} critical` : "");
    $("hero-sub").textContent = worst
      ? `Weakest file: ${baseName(worst.path)} at ${worst.score}/100 (grade ${worst.grade}).` + (s.errors ? ` ${s.errors} could not be parsed.` : "")
      : "";
    const strip = $("sev-strip");
    strip.innerHTML = SEVS.map((k) => `<span style="flex-grow:${s.counts[k] || 0};background:${sevColor(k)}" title="${k}: ${s.counts[k] || 0}"></span>`).join("");
    if (!s.findings) strip.innerHTML = `<span style="flex-grow:1;background:var(--sea)"></span>`;
    let key = strip.nextElementSibling;
    if (!key || !key.classList.contains("sev-key")) {
      key = document.createElement("div");
      key.className = "sev-key";
      strip.after(key);
    }
    key.innerHTML = SEVS.map((k) => `<span><i class="dot" style="background:${sevColor(k)}"></i>${k} <b>${s.counts[k] || 0}</b></span>`).join("");

    $("file-cards").innerHTML = st.files.map((f, i) => fileCard(f, i)).join("");
    document.querySelectorAll("#file-cards .card").forEach((c) => c.addEventListener("click", () => {
      ui.file = Number(c.dataset.i);
      ui.layer = null;
      sessionStorage.setItem("dockguard-file", ui.file);
      location.hash = st.files[ui.file].kind === "compose" ? "#/compose" : "#/layers";
    }));

    const hits = Object.entries(st.ruleHits || {}).sort((a, b) => b[1] - a[1]).slice(0, 6);
    const maxHit = hits.length ? hits[0][1] : 1;
    const ruleById = Object.fromEntries(st.rules.map((r) => [r.id, r]));
    $("top-rules").innerHTML = hits.length
      ? hits.map(([id, n]) => `<div class="bar-row"><span class="mono">${esc(id)}</span><div class="bar"><span style="width:${(n / maxHit) * 100}%"></span></div><b>${n}</b><span class="title">${esc(ruleById[id] ? ruleById[id].title : "")}</span></div>`).join("")
      : emptyState("No rule fired. Every file passed.");
    renderDonut(s.counts, s.findings);
  }

  function fileCard(f, i) {
    const C = 2 * Math.PI * 22;
    const ring = `<svg class="mini-ring" viewBox="0 0 54 54"><circle class="t" cx="27" cy="27" r="22"/><circle class="f" cx="27" cy="27" r="22" stroke="${scoreColor(f.score)}" stroke-dasharray="${C}" stroke-dashoffset="${C * (1 - f.score / 100)}"/><text x="27" y="32">${f.score}</text></svg>`;
    const pills = SEVS.filter((k) => f.counts && f.counts[k]).map((k) => `<span class="pill sev-${k}">${f.counts[k]} ${k}</span>`).join("") || `<span class="pill ok">clean</span>`;
    let mini = "";
    if (f.layers) {
      const n = f.layers.length;
      mini = `<div class="mini-stack">` + f.layers.slice(0, 16).map((l, j) => {
        const w = 92 - (j / Math.max(n, 1)) * 40;
        return `<i style="width:${w}%;background:${l.severity ? sevColor(l.severity) : blockColor(l.cmd)}"></i>`;
      }).join("") + `</div>`;
    } else if (f.services) {
      mini = `<div class="card-counts">` + f.services.map((s) => `<span class="tag" style="border-color:${s.worst ? sevColor(s.worst) : "var(--line)"}">${esc(s.name)}</span>`).join("") + `</div>`;
    }
    return `<article class="glass card" data-i="${i}">
      <div class="card-top">${ring}<div><div class="card-name">${esc(baseName(f.path))}</div><span class="kind ${esc(f.kind)}">${esc(f.kind)}</span> <span class="muted small">grade ${esc(f.grade)}</span></div></div>
      ${f.error ? `<div class="card-error">${esc(f.error)}</div>` : `<div class="card-counts">${pills}</div>${mini}`}
    </article>`;
  }

  function renderDonut(counts, total) {
    const svg = $("sev-donut");
    svg.innerHTML = "";
    const r = 44;
    const C = 2 * Math.PI * r;
    svg.appendChild(svgEl("circle", { cx: 60, cy: 60, r, stroke: "var(--line-2)" }));
    let off = 0;
    SEVS.forEach((k) => {
      const n = counts[k] || 0;
      if (!n || !total) return;
      const len = (n / total) * C;
      svg.appendChild(svgEl("circle", { cx: 60, cy: 60, r, stroke: sevColor(k), "stroke-dasharray": `${Math.max(len - 1.5, 0.5)} ${C}`, "stroke-dashoffset": -off }));
      off += len;
    });
    const t = svgEl("text", { x: 60, y: 64 });
    t.textContent = total;
    svg.appendChild(t);
    const cap = svgEl("text", { x: 60, y: 77, class: "cap" });
    cap.textContent = "FINDINGS";
    svg.appendChild(cap);
    $("sev-legend").innerHTML = SEVS.map((k) => `<li><i class="dot" style="background:${sevColor(k)}"></i>${k}<b>${counts[k] || 0}</b></li>`).join("");
  }

  /* Layer stack: the signature view */
  function blockColor(cmd) {
    switch (cmd) {
      case "FROM": return "var(--block-from)";
      case "RUN": return "var(--orange)";
      case "COPY": case "ADD": return "var(--sea)";
      case "ENV": case "ARG": return "var(--block-env)";
      default: return "var(--block-meta)";
    }
  }

  // A jagged crack across a block, deterministic per layer.
  function crackPath(x, y, w, h, seed) {
    let s = seed * 9301 + 49297;
    const rnd = () => { s = (s * 9301 + 49297) % 233280; return s / 233280; };
    const startX = x + w * (0.35 + rnd() * 0.3);
    let px = startX;
    let py = y;
    let d = `M${px.toFixed(1)} ${py.toFixed(1)}`;
    const steps = 4;
    for (let i = 1; i <= steps; i++) {
      px += (rnd() - 0.5) * 22;
      py = y + (h * i) / steps;
      d += ` L${px.toFixed(1)} ${py.toFixed(1)}`;
    }
    const bx = startX + (rnd() > 0.5 ? 1 : -1) * (14 + rnd() * 12);
    d += ` M${(startX + (px - startX) * 0.4).toFixed(1)} ${(y + h * 0.45).toFixed(1)} L${bx.toFixed(1)} ${(y + h * 0.7).toFixed(1)}`;
    return d;
  }

  function renderLayers() {
    const f = pickFile("dockerfile");
    const svg = $("stack");
    const detail = $("layer-detail");
    if (!f) {
      svg.innerHTML = "";
      svg.setAttribute("viewBox", "0 0 600 200");
      $("stack-meta").textContent = "";
      detail.innerHTML = emptyState("No Dockerfile among the watched files.");
      return;
    }
    const layers = f.layers || [];
    const risky = layers.filter((l) => l.severity).length;
    $("stack-meta").textContent = `${baseName(f.path)} - ${layers.length} layers, ${risky} cracked - score ${f.score}/100`;
    const W = 800;
    const H = 30;
    const GAP = 5;
    const top = 26;
    const stageGap = 24;
    const stageBreaks = layers.filter((l, i) => l.cmd === "FROM" && i > 0).length;
    const deckY = top + layers.length * (H + GAP) + stageBreaks * stageGap + 6;
    const height = deckY + 46;
    svg.setAttribute("viewBox", `0 0 ${W} ${height}`);
    svg.innerHTML = "";
    const key = f.path + ":" + ui.state.version;
    const animate = !reduced && ui.lastLayerKey !== key;
    ui.lastLayerKey = key;
    svg.classList.toggle("anim", animate);

    // Stack bottom-up: the first instruction sits on the deck.
    const n = layers.length;
    let y = deckY;
    const pos = [];
    for (let i = 0; i < n; i++) {
      const l = layers[i];
      if (l.cmd === "FROM" && i > 0) y -= stageGap;
      y -= H + GAP;
      pos.push(y);
    }
    // Stage separators and names.
    layers.forEach((l, i) => {
      if (l.cmd !== "FROM") return;
      const st = (f.stages || []).find((s) => s.index === l.stage) || {};
      const yy = pos[i] + H + GAP + 2;
      if (i > 0) svg.appendChild(svgEl("line", { x1: 40, x2: W - 20, y1: yy + 8, y2: yy + 8, class: "stage-line" }));
      const label = svgEl("text", { x: 70, y: pos[i] + H + 16, class: "stage-name" });
      label.textContent = (st.final ? "final stage" : "stage " + st.index) + (st.name ? " / " + st.name : "");
      if (i > 0 || (f.stages || []).length > 1) svg.appendChild(label);
    });

    layers.forEach((l, i) => {
      const t = n > 1 ? i / (n - 1) : 0;
      const w = 640 - t * 210;
      const x = 70 + (640 - w) / 2;
      const yy = pos[i];
      const g = svgEl("g", { class: "blk" + (l.severity ? " risk" : "") + (ui.layer === i ? " sel" : ""), tabindex: "0", role: "button", "aria-label": `${l.cmd} at line ${l.line}` });
      if (animate) g.style.animationDelay = (i * 45) + "ms";
      g.appendChild(svgEl("rect", { x, y: yy, width: w, height: H, rx: 4, fill: blockColor(l.cmd), class: "body" }));
      const ribs = svgEl("g", { class: "ribs" });
      for (let rx = x + 14; rx < x + w - 8; rx += 14) ribs.appendChild(svgEl("line", { x1: rx, x2: rx, y1: yy + 4, y2: yy + H - 4 }));
      g.appendChild(ribs);
      const plate = svgEl("rect", { x: x + 8, y: yy + 5, width: Math.min(w - 16, 420), height: H - 10, rx: 3, fill: "rgba(8,16,24,.55)" });
      g.appendChild(plate);
      const label = svgEl("text", { x: x + 16, y: yy + 19, class: "lbl" });
      const kw = svgEl("tspan", { class: "kw" });
      kw.textContent = l.cmd + " ";
      label.appendChild(kw);
      const rest = svgEl("tspan", {});
      const firstLine = l.text.split("\n")[0].replace(/^\s*\S+\s*/, "");
      const room = Math.floor((Math.min(w - 16, 420) - 16) / 6.7) - l.cmd.length - 1;
      rest.textContent = firstLine.length > room ? firstLine.slice(0, Math.max(room - 1, 0)) + "…" : firstLine;
      label.appendChild(rest);
      g.appendChild(label);
      const ln = svgEl("text", { x: x - 10, y: yy + 19, class: "ln" });
      ln.textContent = l.line;
      g.appendChild(ln);
      g.appendChild(svgEl("rect", { x: x - 1, y: yy - 1, width: w + 2, height: H + 2, rx: 5, class: "outline", fill: "none" }));
      if (l.severity) {
        const d = crackPath(x + w * 0.55, yy, w * 0.4, H, l.line);
        g.appendChild(svgEl("path", { d, class: "crack-glow" }));
        const c = svgEl("path", { d, class: "crack" });
        if (animate) c.style.animationDelay = (n * 45 + 200 + i * 60) + "ms";
        g.appendChild(c);
        const tag = svgEl("text", { x: x + w + 10, y: yy + 19, class: "sevtag", fill: sevColor(l.severity) });
        tag.textContent = l.severity + (l.rules && l.rules.length > 1 ? " x" + l.rules.length : "");
        g.appendChild(tag);
      }
      const choose = () => { ui.layer = i; renderLayers(); };
      g.addEventListener("click", choose);
      g.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); choose(); } });
      svg.appendChild(g);
    });

    // Deck and sea.
    svg.appendChild(svgEl("rect", { x: 40, y: deckY, width: W - 80, height: 8, rx: 3, class: "deck" }));
    const sea = svgEl("g", { class: "sea" });
    const wave = (yy, amp) => {
      let d = `M-60 ${yy}`;
      for (let x = -60; x <= W + 60; x += 60) d += ` q15 ${-amp} 30 0 t30 0`;
      return d + ` V${height} H-60 Z`;
    };
    sea.appendChild(svgEl("path", { d: wave(deckY + 16, 6) }));
    sea.appendChild(svgEl("path", { d: wave(deckY + 24, 5), class: "b" }));
    svg.appendChild(sea);

    renderLayerDetail(f);
  }

  function renderLayerDetail(f) {
    const detail = $("layer-detail");
    const layers = f.layers || [];
    let i = ui.layer;
    if (i == null || !layers[i]) {
      i = layers.findIndex((l) => l.severity);
      if (i < 0) {
        detail.innerHTML = emptyState(f.findings.length ? "Select a layer to inspect it." : "No cracked layers. Select one to inspect it.", true);
        return;
      }
    }
    const l = layers[i];
    const fs = f.findings.filter((x) => x.line === l.line);
    detail.innerHTML = `
      <h3><span class="kw-chip" style="background:${blockColor(l.cmd)}">${esc(l.cmd)}</span> line ${l.line}${l.endLine > l.line ? "-" + l.endLine : ""}</h3>
      <pre>${esc(l.text)}</pre>
      ${fs.length ? fs.map(findingBlock).join("") : `<p class="muted">This layer passed every rule.</p>`}`;
  }

  function findingBlock(x) {
    return `<div class="glass finding" style="box-shadow:none"><div class="edge" style="background:${sevColor(x.severity)}"></div><div class="body">
      <div class="row1"><span class="pill sev-${esc(x.severity)}">${esc(x.severity)}</span><span class="rule">${esc(x.rule)}</span><b>${esc(x.title)}</b></div>
      <p class="msg muted">${esc(x.message)}</p>
      ${x.suggestion ? `<span class="lbl-sm">${x.fixable ? "automatic fix" : "suggested fix"}</span><code class="code fixline">${esc(x.suggestion)}</code>` : ""}
    </div></div>`;
  }

  /* Findings */
  function renderFindings() {
    const chips = $("sev-filter");
    if (!chips.childNodes.length) {
      chips.innerHTML = SEVS.map((k) => `<button type="button" class="chip on" data-sev="${k}">${k}</button>`).join("");
      chips.querySelectorAll(".chip").forEach((c) => c.addEventListener("click", () => {
        const k = c.dataset.sev;
        if (ui.sev.has(k)) ui.sev.delete(k); else ui.sev.add(k);
        c.classList.toggle("on", ui.sev.has(k));
        renderFindings();
      }));
    }
    const f = ui.state.files[ui.file];
    const list = $("findings-list");
    if (!f) {
      list.innerHTML = emptyState("No files.");
      return;
    }
    const q = ui.search.toLowerCase();
    const items = f.findings
      .filter((x) => ui.sev.has(x.severity))
      .filter((x) => !q || [x.rule, x.title, x.message, x.service, x.evidence].join(" ").toLowerCase().includes(q))
      .sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity] || a.line - b.line);
    list.innerHTML = f.error
      ? emptyState("This file could not be parsed: " + f.error)
      : items.length
        ? items.map((x, n) => `<article class="glass finding"><div class="edge" style="background:${sevColor(x.severity)}"></div><div class="body">
            <div class="row1"><span class="pill sev-${esc(x.severity)}">${esc(x.severity)}</span><span class="rule">${esc(x.rule)}</span><b>${esc(x.title)}</b>${x.service ? `<span class="tag">${esc(x.service)}</span>` : ""}<span class="where">${esc(baseName(f.path))}:${x.line}</span></div>
            <p class="msg">${esc(x.message)}</p>
            <details${n === 0 ? " open" : ""}><summary>Evidence and fix</summary>
              ${x.evidence ? `<span class="lbl-sm">evidence</span><code class="code">${esc(x.evidence)}</code>` : ""}
              ${x.suggestion ? `<span class="lbl-sm">${x.fixable ? "automatic fix" : "suggested fix"}</span><code class="code fixline">${esc(x.suggestion)}</code>` : ""}
            </details></div></article>`).join("")
        : emptyState(f.findings.length ? "No findings match the filter." : "Nothing to fix in this file.", true);
    const panel = $("fix-panel");
    if (f.fix && f.fix.diff) {
      panel.hidden = false;
      $("fix-meta").textContent = `${f.fix.applied} automatic fixes, ${f.fix.hinted} hints - score ${f.score} -> ${f.fix.scoreAfter}`;
      $("fix-diff").innerHTML = f.fix.diff.split("\n").map((line) => {
        const cls = line.startsWith("@@") ? "hunk" : line.startsWith("+") && !line.startsWith("+++") ? "add" : line.startsWith("-") && !line.startsWith("---") ? "del" : "";
        const body = esc(line).replace(/(# dockguard DG\d+:)/, '<span class="hint">$1</span>');
        return cls ? `<span class="${cls}">${body}</span>` : body + "\n";
      }).join("");
    } else {
      panel.hidden = true;
    }
  }
  $("find-search").addEventListener("input", (e) => { ui.search = e.target.value; renderFindings(); });

  /* Compose */
  const ICON_OK = '<svg viewBox="0 0 24 24"><path d="M9 16.2 4.8 12l-1.4 1.4L9 19 21 7l-1.4-1.4z"/></svg>';
  const ICON_BAD = '<svg viewBox="0 0 24 24"><path d="M19 6.4 17.6 5 12 10.6 6.4 5 5 6.4 10.6 12 5 17.6 6.4 19 12 13.4 17.6 19 19 17.6 13.4 12z"/></svg>';

  function renderCompose() {
    const f = pickFile("compose");
    const box = $("services");
    if (!f) {
      box.innerHTML = emptyState("No compose file among the watched files.");
      return;
    }
    if (!(f.services || []).length) {
      box.innerHTML = emptyState("This compose file defines no services.");
      return;
    }
    box.innerHTML = f.services.map((s) => {
      const C = 2 * Math.PI * 22;
      const checks = [
        [!s.privileged, "not privileged"],
        [s.networkMode !== "host", "own network"],
        [!!s.user && s.user !== "root" && s.user !== "0" && !/^(0|root):/.test(s.user), s.user ? "user " + s.user : "non-root user"],
        [s.readOnly, "read-only root fs"],
        [s.capDropAll, "cap_drop ALL"],
        [s.noNewPrivileges, "no-new-privileges"],
      ];
      return `<article class="glass svc" style="--sev-c:${s.worst ? sevColor(s.worst) : "var(--sea)"}">
        <div class="svc-head">
          <svg class="mini-ring" viewBox="0 0 54 54"><circle class="t" cx="27" cy="27" r="22"/><circle class="f" cx="27" cy="27" r="22" stroke="${scoreColor(s.score)}" stroke-dasharray="${C}" stroke-dashoffset="${C * (1 - s.score / 100)}"/><text x="27" y="32">${s.score}</text></svg>
          <div><div class="svc-name">${esc(s.name)}</div><div class="svc-image">${esc(s.image || (s.build ? "built locally" : "no image"))}</div></div>
        </div>
        <div class="checks">${checks.map(([ok, label]) => `<span class="${ok ? "ok" : "bad"}">${ok ? ICON_OK : ICON_BAD}${esc(label)}</span>`).join("")}</div>
        ${s.ports.length ? `<span class="lbl-sm">ports</span><div class="chiprow">${s.ports.map((p) => `<span class="tag ${/^(127\.0\.0\.1|\[?::1\]?|localhost):/.test(p) ? "" : "warn"}">${esc(p)}</span>`).join("")}</div>` : ""}
        ${s.volumes.length ? `<span class="lbl-sm">volumes</span><div class="chiprow">${s.volumes.map((v) => `<span class="tag ${/docker\.sock|^\/(:|(etc|proc|sys|root|dev|var\/run|run)(\/|:))/.test(v) ? "warn" : ""}">${esc(v)}</span>`).join("")}</div>` : ""}
        ${s.capAdd.length ? `<span class="lbl-sm">cap_add</span><div class="chiprow">${s.capAdd.map((c) => `<span class="tag warn">${esc(c)}</span>`).join("")}</div>` : ""}
        <span class="lbl-sm">${s.findings} findings</span><div class="chiprow">${s.rules.map((r) => `<span class="tag">${esc(r)}</span>`).join("") || '<span class="pill ok">hardened</span>'}</div>
      </article>`;
    }).join("");
  }

  /* Rules */
  function renderRules() {
    const chips = $("target-filter");
    if (!chips.childNodes.length) {
      chips.innerHTML = ["all", "dockerfile", "compose"].map((k) => `<button type="button" class="chip ${k === ui.target ? "on" : ""}" data-t="${k}">${k}</button>`).join("");
      chips.querySelectorAll(".chip").forEach((c) => c.addEventListener("click", () => {
        ui.target = c.dataset.t;
        chips.querySelectorAll(".chip").forEach((x) => x.classList.toggle("on", x === c));
        renderRules();
      }));
    }
    const q = ui.ruleSearch.toLowerCase();
    const hits = ui.state.ruleHits || {};
    const list = ui.state.rules
      .filter((r) => ui.target === "all" || r.target === ui.target)
      .filter((r) => !q || [r.id, r.name, r.title, r.description, (r.tags || []).join(" ")].join(" ").toLowerCase().includes(q));
    $("rules-grid").innerHTML = list.length ? list.map((r) => `<article class="glass rule-card">
      <div class="head"><span class="rid">${esc(r.id)}</span><span class="pill sev-${esc(r.severity)}">${esc(r.severity)}</span><span class="kind ${esc(r.target)}">${esc(r.target)}</span><span class="pill">${r.fix === "auto" ? "auto-fix" : "manual"}</span><span class="hits"><b>${hits[r.id] || 0}</b> ${(hits[r.id] || 0) === 1 ? "hit" : "hits"}</span></div>
      <b>${esc(r.title)}</b>
      <p>${esc(r.description)}</p>
      <p class="fix">${esc(r.remediation)}</p>
      <div class="tags">${(r.tags || []).map((t) => `<span>${esc(t)}</span>`).join("")}</div>
    </article>`).join("") : emptyState("No rule matches.");
  }
  $("rule-search").addEventListener("input", (e) => { ui.ruleSearch = e.target.value; renderRules(); });

  function emptyState(text, good) {
    const mark = good ? '<path d="M44 52l12 12 22-26"/>' : '<path d="M60 22l-6 12 8 6-5 12"/>';
    return `<div class="empty"><svg viewBox="0 0 120 90" aria-hidden="true"><rect x="20" y="60" width="80" height="16" rx="3"/><rect x="30" y="40" width="60" height="16" rx="3"/><rect x="40" y="20" width="40" height="16" rx="3"/>${mark}</svg><p>${esc(text)}</p></div>`;
  }

  route();
  load();
  connect();
})();
