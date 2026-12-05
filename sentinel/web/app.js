import { buildGraph, camera, glyph, svg } from "/topology.js";

const $ = (id) => document.getElementById(id);
const $$ = (selector) => [...document.querySelectorAll(selector)];
const fragment = new URLSearchParams(location.hash.slice(1));
let token =
  fragment.get("token") || sessionStorage.getItem("sentinel-token") || "";
if (fragment.has("token"))
  history.replaceState(null, "", location.pathname + location.search);
const state = {
  session: null,
  snapshot: null,
  full: null,
  graph: null,
  mode: "demo",
  replay: false,
  playing: false,
  start: 0,
  end: 0,
  cursor: 0,
  selected: "",
  tab: "overview",
  entities: "devices",
  view: "3d",
  request: 0,
  analysis: null,
  rule: null,
  audit: [],
  bookmarks: [],
  confirm: null,
};
const notice = (message = "") => {
  $("notice").textContent = message;
  $("notice").hidden = !message;
};
const time = (value) => new Date(value).toISOString().slice(11, 19);
const num = new Intl.NumberFormat("en-US");
const amount = (value) =>
  value >= 1048576
    ? (value / 1048576).toFixed(1) + " MB"
    : value >= 1024
      ? (value / 1024).toFixed(1) + " KB"
      : value + " B";
const analystAllowed = () => state.session && state.session.role !== "viewer";

function h(tag, className, ...children) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  element.append(...children);
  return element;
}

function button(text, action, className = "button", icon = "") {
  const element = h("button", className, ...(icon ? [glyph(icon)] : []), text);
  element.type = "button";
  element.addEventListener("click", action);
  return element;
}

async function api(path, body = undefined, query = undefined) {
  const url = query ? path + "?" + new URLSearchParams(query) : path;
  const response = await fetch(url, {
    headers: {
      Authorization: "Bearer " + token,
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    ...(body ? { method: "POST", body: JSON.stringify(body) } : {}),
  });
  const result = await response.json();
  if (!response.ok) {
    if (response.status === 401 && state.session) showAccess();
    throw new Error(result.error || "Request failed");
  }
  return result;
}

function track(promise) {
  promise.catch((error) => notice(error.message));
}

const highlighted = () =>
  state.snapshot?.events.find((event) => event.id === state.selected)?.flow ||
  state.selected;
const topology = camera(
  $("graph"),
  () => ({
    data: state.graph,
    mode: state.mode,
    selected: highlighted(),
    animate: !state.replay || state.playing,
  }),
  selectEntity,
);

function scope() {
  return {
    mode: state.mode,
    start: state.start,
    end: state.end,
    cursor: state.cursor,
  };
}

async function refresh() {
  if (!state.session) return;
  if (state.mode === "live" && !state.replay) {
    state.end = Date.now();
    state.start = state.end - 240000;
    state.cursor = state.end;
  }
  const sequence = ++state.request;
  const snapshot = await api("/api/state", undefined, scope());
  if (sequence !== state.request) return;
  state.snapshot = snapshot;
  if (!state.replay || (!state.full && state.cursor === state.end))
    state.full = snapshot;
  if (!state.selected && !state.replay)
    state.selected =
      [...snapshot.alerts].reverse().find((alert) => !alert.dismissed)?.flow ||
      (snapshot.events.length ? snapshot.events.at(-1).flow : "");
  render();
}

function render() {
  const snap = state.snapshot;
  if (!snap) return;
  const query = $("search").value.trim().toLowerCase();
  const protocol = $("protocol").value;
  state.graph = buildGraph(snap, protocol, query, highlighted());
  $("mode").className = "mode mode-" + (state.replay ? "replay" : state.mode);
  $("mode").querySelector("span").textContent = state.replay
    ? "REPLAY"
    : state.mode.toUpperCase();
  $("mode").setAttribute(
    "aria-label",
    state.replay
      ? "Replay mode. Return to latest"
      : state.mode + " mode. Switch dataset",
  );
  $("top-time").textContent = time(state.cursor) + " UTC";
  $("intro").textContent =
    state.mode === "demo"
      ? "Investigate a recorded demo incident across the network."
      : "Follow observed Linux traffic from topology to evidence.";
  $("m-nodes").textContent = num.format(state.graph.nodes.size);
  $("m-flows").textContent = num.format(state.graph.edges.size);
  const bytes = snap.events.reduce((sum, item) => sum + item.bytes, 0);
  $("m-bytes").dataset.bytes = bytes;
  renderTrafficTrend(snap.events);
  $("m-bytes").textContent =
    snap.events.length &&
    snap.events.every((item) => ["sockets", "ebpf"].includes(item.source))
      ? "—"
      : amount(bytes);
  $("m-alerts").textContent = num.format(
    snap.alerts.filter((item) => !item.dismissed).length,
  );
  $("scene-status").textContent = state.graph.visible.length
    ? state.graph.graphic.length +
      " DEVICES / " +
      state.graph.visible.length +
      " FLOWS"
    : "NO VISIBLE FLOWS";
  $("scene-empty").hidden = Boolean(state.graph.visible.length);
  $("scene-empty").textContent =
    query || protocol
      ? "No connections match the current filters."
      : snap.health.state === "denied" && state.mode === "live"
        ? "Collector permission denied. " + snap.health.reason
        : "No events in this window.";
  const health = snap.health;
  $("collector-dot").classList.toggle(
    "warn",
    state.mode === "live" && health.state !== "ready",
  );
  $("collector-state").textContent =
    state.mode === "demo"
      ? "Recorded demo"
      : {
          ready: "Collector connected",
          denied: "Permission denied",
          waiting: "Waiting for collector",
          error: "Collector disconnected",
          off: "Collector off",
        }[health.state] || "Collector status unknown";
  $("collector-source").textContent =
    state.mode === "demo"
      ? "Deterministic fixture · no capture"
      : health.source + " · " + num.format(health.drops) + " drops";
  $("collector-source").title = health.reason || "";
  if (snap.truncated)
    notice(
      "This window is limited to the latest " +
        snap.events.length +
        " events. Select a narrower window.",
    );
  renderEntities(query);
  renderTimeline();
  renderTopologyView();
  renderInspector();
}

function renderTrafficTrend(events) {
  const bins = Array(14).fill(0);
  const duration = Math.max(1, state.cursor - state.start);
  for (const event of events) {
    const bucket = Math.min(
      bins.length - 1,
      Math.floor(((event.ms - state.start) * bins.length) / duration),
    );
    bins[bucket] += event.bytes;
  }
  const peak = Math.max(...bins);
  $("traffic-trend").replaceChildren(
    ...bins.map((value, index) => {
      const height = peak ? 3 + (25 * value) / peak : 3;
      return svg("rect", {
        x: index * 7,
        y: 33 - height,
        width: 4,
        height,
        rx: 1.5,
      });
    }),
  );
}

function renderTopologyView() {
  const list = state.view === "list";
  $("scene").hidden = list;
  $("flow-list").hidden = !list;
  $("topology-legend").hidden = list;
  $("flow-count").hidden = !list;
  $("flow-count").textContent =
    num.format(state.graph.candidates.length) + " matching flows";
  const selection = state.graph.edges.get(highlighted());
  const item =
    state.graph.nodes.get(state.selected) ||
    state.graph.processes.get(state.selected);
  $("inspect-selection").disabled = !state.selected;
  $("selection-label").textContent = selection
    ? selection.protocol + " " + selection.latest.remote + ":" + selection.port
    : item?.name || (state.selected ? "Inspect selection" : "Select an entity");
  if (!list) {
    topology.draw();
    return;
  }
  const focused = $("flow-rows").contains(document.activeElement)
    ? document.activeElement.dataset.entity
    : "";
  const candidates = state.graph.candidates;
  $("flow-empty").hidden = Boolean(candidates.length);
  $("flow-limit").hidden = candidates.length <= 100;
  $("flow-limit").textContent =
    "Showing " +
    Math.min(100, candidates.length) +
    " of " +
    candidates.length +
    " matching flows";
  $("flow-rows").replaceChildren(
    ...candidates.slice(0, 100).map((edge) => {
      const target = state.graph.nodes.get(edge.b);
      const selected = highlighted() === edge.id;
      const control = button(
        "",
        () => selectEntity(edge.id),
        "flow-select",
        edge.alert ? "alert" : target.icon,
      );
      control.dataset.entity = edge.id;
      control.setAttribute("aria-pressed", String(selected));
      control.setAttribute(
        "aria-label",
        (edge.alert ? "Flagged flow: " : "Flow: ") +
          edge.latest.remote +
          " port " +
          edge.port,
      );
      const targetLabel =
        target.name === "Unknown device"
          ? h("strong", "mono", edge.latest.remote)
          : h(
              "div",
              "",
              h("strong", "", target.name),
              h("small", "mono", edge.latest.remote),
            );
      control.append(targetLabel);
      return h(
        "tr",
        selected ? "selected" : "",
        h("td", "", control),
        h("td", "mono", edge.protocol + " " + edge.port),
        h(
          "td",
          "mono",
          ["sockets", "ebpf"].includes(edge.latest.source)
            ? "—"
            : amount(edge.bytes),
        ),
        h("td", "mono flow-seen", time(edge.latest.ms) + " UTC"),
      );
    }),
  );
  if (focused)
    [...$("flow-rows").querySelectorAll("button")]
      .find((control) => control.dataset.entity === focused)
      ?.focus();
}

function renderEntities(query) {
  const devices = state.entities === "devices";
  const list = devices
    ? [...state.graph.nodes.values()]
    : [...state.graph.processes.values()];
  const visible = list.filter((row) =>
    (row.name + " " + (row.ip || row.pid)).toLowerCase().includes(query),
  );
  $("entity-count").textContent = visible.length
    ? num.format(visible.length)
    : "";
  const active = $("entities").contains(document.activeElement)
    ? document.activeElement.dataset.entity
    : null;
  $("entities").replaceChildren(
    ...visible.slice(0, 60).map((row) => {
      const element = button(
        "",
        () => selectEntity(row.id),
        "entity" +
          (row.alert ? " alert" : "") +
          (row.id === state.selected ? " selected" : ""),
        row.alert ? "alert" : row.icon || "device",
      );
      element.append(
        h(
          "div",
          "",
          h("strong", "", row.name),
          h("small", "", devices ? row.ip : "PID " + row.pid),
        ),
      );
      element.dataset.entity = row.id;
      element.setAttribute("aria-pressed", String(row.id === state.selected));
      return element;
    }),
  );
  if (active)
    [...$("entities").children]
      .find((item) => item.dataset.entity === active)
      ?.focus();
  if (!visible.length)
    $("entities").append(
      h(
        "p",
        "subtle",
        query ? "No matching entities." : "No entities observed.",
      ),
    );
}

function renderTimeline() {
  const history = state.full || state.snapshot;
  const width = Math.max(1, state.end - state.start);
  const bars = Array.from({ length: 48 }, () => 0);
  const alerts = new Set();
  const bucket = (ms) =>
    Math.max(0, Math.min(47, Math.floor(((ms - state.start) * 48) / width)));
  history.events.forEach((item) => bars[bucket(item.ms)]++);
  history.alerts
    .filter((item) => !item.dismissed)
    .forEach((item) => alerts.add(bucket(item.ms)));
  const max = Math.max(1, ...bars);
  $("histogram").replaceChildren(
    ...bars.map((count, index) => {
      const height = alerts.has(index) ? 31 : 2 + (24 * count) / max;
      return svg("rect", {
        x: (index * 500) / bars.length,
        y: 33 - height,
        width: 7,
        height,
        class: alerts.has(index) ? "hist-alert" : "",
      });
    }),
  );
  $("scrub").min = state.start;
  $("scrub").max = state.end;
  $("scrub").value = state.cursor;
  $("scrub").setAttribute("aria-valuetext", time(state.cursor) + " UTC");
  $("time-range").textContent =
    time(state.start) + "–" + time(state.end) + " UTC";
  $("cursor-time").textContent =
    time(state.cursor) +
    (state.replay ? (state.playing ? " · PLAYING" : " · PAUSED") : "");
  $("timeline-ticks").replaceChildren(
    ...[0, 0.25, 0.5, 0.75, 1].map((f) =>
      h("span", "", time(state.start + width * f)),
    ),
  );
  $("play").replaceChildren(glyph(state.playing ? "pause" : "play"));
  $("play").setAttribute(
    "aria-label",
    state.playing ? "Pause replay" : "Play replay",
  );
  $("resume").hidden = !state.replay;
  $("next-alert").disabled = !history.alerts.some((alert) => !alert.dismissed);
  $("bookmark").disabled = !analystAllowed();
  $("bookmarks").hidden = !state.bookmarks.length;
  $("bookmarks").replaceChildren(
    ...state.bookmarks
      .slice(0, 5)
      .map((mark) =>
        button(
          time(mark.start) + "–" + time(mark.end),
          () => track(openBookmark(mark)),
          "button",
          "bookmark",
        ),
      ),
  );
}

function kv(entries) {
  return h(
    "dl",
    "kv",
    ...entries.map(([label, value]) =>
      h("div", "", h("dt", "", label), h("dd", "", value)),
    ),
  );
}

function entityEvents() {
  return state.snapshot.events.filter((item) =>
    [item.id, item.flow, item.a, item.b, item.process.id].includes(
      state.selected,
    ),
  );
}

function activeAlert() {
  const ids = new Set(entityEvents().map((event) => event.id));
  return [...state.snapshot.alerts]
    .reverse()
    .find((item) => ids.has(item.event) && !item.dismissed);
}

function evidenceButton(item) {
  return button(
    time(item.ms ?? Date.parse(item.utc)) + " UTC",
    () => selectEntity(item.id || item.event),
    "button",
    "clock",
  );
}

function overview() {
  const rows = entityEvents();
  const edge = state.graph.edges.get(state.selected);
  const node = state.graph.nodes.get(state.selected);
  const event = rows.at(-1);
  const root = h("div", "");
  if (!event) {
    root.append(
      h(
        "p",
        "",
        state.selected
          ? "This selection has no evidence at the current replay cursor."
          : "Select a device or connection to inspect its evidence.",
      ),
    );
    if (analystAllowed())
      root.append(
        h(
          "div",
          "inspector-actions",
          button(
            "Ask analyst",
            () => {
              setTab("analyst");
              track(ask("changes"));
            },
            "button",
            "spark",
          ),
        ),
      );
    return root;
  }
  const alert = activeAlert(),
    proc = event.process;
  if (alert)
    root.append(
      h(
        "div",
        "finding",
        h("div", "summary", glyph("alert"), h("h3", "", alert.title)),
        h(
          "p",
          "subtle",
          "Heuristic finding · " + alert.confidence + " confidence",
        ),
      ),
    );
  else
    root.append(
      h(
        "div",
        "summary",
        h(
          "h3",
          "",
          node?.name ||
            (proc.id === state.selected && proc.name) ||
            "Connection evidence",
        ),
      ),
    );
  const endpoint = (label, address) =>
    h("div", "endpoint", h("span", "", label), h("b", "mono", address));
  root.append(
    h(
      "div",
      "route-card",
      endpoint("Source", event.src),
      glyph("arrow"),
      endpoint("Destination", event.dst),
    ),
    kv([
      ["Protocol", event.protocol + " / " + event.port],
      [
        edge ? "Observed bytes" : "Latest event size",
        ["sockets", "ebpf"].includes(event.source)
          ? "Unavailable"
          : amount(edge?.bytes ?? event.bytes),
      ],
      ["Latest observation", time(event.ms) + " UTC"],
    ]),
  );
  const process = h(
    "div",
    "process-card",
    h(
      "div",
      "",
      h("strong", "", proc.name || "Unknown process"),
      h(
        "span",
        "badge " + (proc.confidence === "observed" ? "observed" : "medium"),
        proc.confidence.toUpperCase(),
      ),
    ),
    h(
      "small",
      "",
      proc.id ? "PID " + proc.pid + " · start " + proc.start : proc.reason,
    ),
  );
  root.append(process);
  if (alert)
    root.append(
      h("div", "section-title", "Indicators"),
      h(
        "ul",
        "indicator-list",
        ...alert.indicators.map((indicator) =>
          h("li", "", h("strong", "", indicator.kind), indicator.detail),
        ),
      ),
    );
  const evidence = h(
    "div",
    "evidence",
    ...rows
      .slice(-3)
      .reverse()
      .map((item) => {
        const link = evidenceButton(item);
        link.append(h("span", "mono", item.id.slice(0, 10)));
        return link;
      }),
  );
  root.append(h("div", "section-title", "Evidence"), evidence);
  if (analystAllowed()) {
    const actions = h(
      "div",
      "inspector-actions",
      button(
        "Ask analyst",
        () => {
          setTab("analyst");
          track(ask("changes"));
        },
        "button primary",
        "spark",
      ),
    );
    if (alert)
      actions.append(
        button(
          "Preview response",
          () => setTab("response"),
          "button",
          "shield",
        ),
      );
    root.append(actions);
  }
  return root;
}

function analystPanel() {
  if (!analystAllowed())
    return h(
      "p",
      "",
      "An Analyst or Operator token is required to query evidence.",
    );
  const root = h(
    "div",
    "",
    h("h3", "", "Investigate this selection"),
    h(
      "p",
      "subtle",
      "Local evidence only · " +
        time(state.start) +
        "–" +
        time(state.cursor) +
        " UTC",
    ),
    h(
      "div",
      "inspector-actions",
      button("What changed?", () => track(ask("changes")), "button", "spark"),
      button("Which process?", () => track(ask("process"))),
    ),
  );
  if (state.session.model)
    root.append(
      h(
        "p",
        "subtle",
        "Optional loopback model receives event IDs, UTC times, source, protocol, port, attribution status and indicator types.",
      ),
      h(
        "div",
        "inspector-actions",
        button("Ask local model", () => track(ask("changes", true))),
      ),
    );
  if (state.analysis) {
    root.append(h("div", "section-title", state.analysis.title));
    for (const claim of state.analysis.claims)
      root.append(
        h("div", "claim", h("p", "", claim.text), evidenceButton(claim)),
      );
    root.append(h("p", "subtle", state.analysis.missing));
    if (state.analysis.model_note)
      root.append(
        h("div", "section-title", "Model triage"),
        h("p", "subtle", state.analysis.model_note),
      );
  }
  return root;
}

function responsePanel() {
  if (!analystAllowed())
    return h(
      "p",
      "",
      "An Analyst or Operator token is required to view response drafts.",
    );
  const alert = activeAlert();
  const root = h(
    "div",
    "",
    h("div", "summary", glyph("shield"), h("h3", "", "Simulated containment")),
    h(
      "p",
      "subtle",
      "Rules are recorded locally and do not change the host firewall.",
    ),
  );
  if (alert) {
    const span = h("select", "");
    for (const [seconds, name] of [
      [300, "5 minutes"],
      [60, "1 minute"],
      [900, "15 minutes"],
      [5, "5 seconds"],
    ]) {
      const option = h("option", "", name);
      option.value = seconds;
      span.append(option);
    }
    span.setAttribute("aria-label", "Rule expiry");
    root.append(
      h(
        "div",
        "response-form",
        h("label", "", "Expiry after approval", span),
        button(
          "Draft simulation",
          () => track(preview(alert.id, Number(span.value))),
          "button",
          "shield",
        ),
      ),
    );
    const input = h("input", "");
    input.maxLength = 180;
    input.placeholder = "Reason for dismissal";
    input.setAttribute("aria-label", "Dismissal reason");
    const dismiss = h(
      "details",
      "",
      h("summary", "", "Dismiss alert"),
      h(
        "div",
        "response-form",
        input,
        button("Dismiss with reason", () =>
          track(dismissAlert(alert.id, input.value, false)),
        ),
        button("Dismiss and suppress scope for 1 hour", () =>
          track(dismissAlert(alert.id, input.value, true)),
        ),
      ),
    );
    root.append(dismiss);
  } else
    root.append(h("p", "subtle", "Select an active alert to draft a rule."));
  if (state.rule) {
    const rule = state.rule;
    const box = h(
      "div",
      "rule",
      h("div", "section-title", "Proposed change"),
      kv([
        ["Rule", "Deny outbound IP"],
        ["Target", rule.target],
        ["State", rule.state.replace("_", " ")],
        [
          "Expiry",
          rule.expires
            ? time(rule.expires) + " UTC"
            : rule.duration + " s after approval",
        ],
      ]),
      h("p", "", rule.proposal.expected_impact),
      h("p", "", "Rollback: " + rule.proposal.rollback),
      evidenceButton(rule.proposal.evidence),
    );
    if (
      state.session.role === "operator" &&
      ["draft", "active"].includes(rule.state)
    ) {
      const rollback = rule.state === "active";
      box.append(
        button(
          rollback ? "Roll back simulation" : "Approve simulation",
          () => openConfirm(rollback ? "rollback" : "apply"),
          "button primary",
          "shield",
        ),
      );
    }
    root.append(box);
  }
  const audit = h("div", "", h("div", "section-title", "Audit trail"));
  for (const item of state.audit.slice(0, 12))
    audit.append(
      h(
        "div",
        "audit-entry",
        h("p", "", item.action + " · " + item.outcome + " · " + item.target),
        h("time", "mono", time(item.ms) + " UTC · " + item.actor),
        h("p", "subtle", item.reason),
      ),
    );
  if (!state.audit.length)
    audit.append(h("p", "subtle", "No actions recorded in this dataset."));
  root.append(audit);
  return root;
}

function renderInspector() {
  if (!state.snapshot) return;
  const alert = activeAlert();
  const severity = $("severity");
  severity.textContent = alert ? alert.severity.toUpperCase() : "EVIDENCE";
  severity.className = "badge " + (alert?.severity || "neutral");
  const position = $("inspector-body");
  if (
    position.contains(document.activeElement) &&
    state.mode === "live" &&
    !state.replay &&
    state.tab === "response" &&
    ["SELECT", "INPUT", "SUMMARY"].includes(document.activeElement.tagName)
  )
    return;
  $("inspector-context").textContent = state.graph.nodes.has(state.selected)
    ? "Selected device"
    : state.graph.processes.has(state.selected)
      ? "Selected process"
      : "Selected connection";
  position.replaceChildren(
    { overview, analyst: analystPanel, response: responsePanel }[state.tab](),
  );
}

function selectEntity(id) {
  state.selected = id;
  state.analysis = null;
  state.tab = "overview";
  syncTabs();
  render();
}

function syncTabs() {
  $$("[data-tab]").forEach((control) => {
    control.classList.toggle("active", control.dataset.tab === state.tab);
    control.setAttribute(
      "aria-pressed",
      String(control.dataset.tab === state.tab),
    );
  });
  $$("[data-panel]").forEach((control) =>
    control.classList.toggle("active", control.dataset.panel === state.tab),
  );
}

function setTab(tab) {
  state.tab = tab;
  syncTabs();
  renderInspector();
  if (tab === "response" && analystAllowed()) track(refreshRules());
}

async function ask(question, model = false) {
  const view = { ...scope(), entity: state.selected, question, model };
  const result = await api("/api/analyst", view);
  if (
    (view.cursor !== state.cursor && state.replay) ||
    view.entity !== state.selected ||
    view.mode !== state.mode
  )
    return;
  state.analysis = result;
  renderInspector();
}

async function refreshRules() {
  const mode = state.mode;
  const data = await api("/api/rules", undefined, { mode });
  if (mode !== state.mode) return;
  const selection = entityEvents();
  const ids = new Set(selection.map((event) => event.id));
  const relevant = data.rules.filter((rule) => ids.has(rule.event));
  state.rule =
    relevant.find((rule) => rule.id === state.rule?.id) || relevant[0] || null;
  const rules = new Set(relevant.map((rule) => rule.id));
  state.audit = data.audit.filter((entry) => rules.has(entry.rule));
  if (
    state.tab === "response" &&
    !$("inspector-body").contains(document.activeElement)
  )
    renderInspector();
}

async function preview(alert, duration) {
  state.rule = await api("/api/preview", { ...scope(), alert, duration });
  await refreshRules();
  renderInspector();
}

async function dismissAlert(alert, reason, suppress) {
  await api("/api/dismiss", {
    ...scope(),
    alert,
    reason,
    suppress_seconds: suppress ? 3600 : 0,
  });
  await refresh();
}

function openConfirm(action) {
  state.confirm = {
    action,
    rule: state.rule.id,
    request: window.crypto.getRandomValues(new Uint32Array(4)).join("-"),
  };
  $("confirm-title").textContent =
    action === "apply" ? "Approve simulated rule" : "Roll back simulated rule";
  $("confirm-detail").textContent =
    "Target " +
    state.rule.target +
    " · Simulation does not change the host firewall.";
  $("confirm-reason").value = "";
  $("confirm").showModal();
}

let scrubTimer;
function moveCursor(cursor, playing = false) {
  state.replay = true;
  state.playing = playing;
  state.cursor = cursor;
  state.analysis = null;
  window.clearTimeout(scrubTimer);
  scrubTimer = window.setTimeout(() => track(refresh()), 45);
}

async function setMode(mode) {
  state.mode = mode;
  state.replay = state.playing = false;
  state.selected = "";
  state.analysis = state.rule = state.full = null;
  state.audit = [];
  if (mode === "demo") {
    state.start = state.session.demo.start;
    state.cursor = state.end = state.session.demo.end;
  }
  await refresh();
  if (analystAllowed()) await refreshRules();
}

async function resume() {
  state.replay = state.playing = false;
  state.analysis = null;
  if (state.mode === "demo") {
    state.start = state.session.demo.start;
    state.cursor = state.end = state.session.demo.end;
  }
  await refresh();
}

async function openBookmark(mark) {
  state.mode = mark.mode;
  state.replay = true;
  state.playing = false;
  state.start = mark.start;
  state.cursor = state.end = mark.end;
  state.selected = mark.entity;
  state.full = state.analysis = state.rule = null;
  state.audit = [];
  await refresh();
  if (analystAllowed()) await refreshRules();
}

function showAccess() {
  if (!$("access").open) $("access").showModal();
  $("access-cancel").disabled = !state.session;
}

async function connect() {
  const session = await api("/api/session");
  state.session = session;
  sessionStorage.setItem("sentinel-token", token);
  $("profile").textContent = { viewer: "VW", analyst: "AN", operator: "OP" }[
    session.role
  ];
  $("profile").title = session.role + " access";
  $("version").textContent = "v" + session.version;
  $("export").disabled = !analystAllowed();
  if ($("access").open) $("access").close();
  state.bookmarks = await api("/api/bookmarks");
  await setMode(session.mode);
}

$$("[data-entities]").forEach((control) =>
  control.addEventListener("click", () => {
    state.entities = control.dataset.entities;
    $$("[data-entities]").forEach((item) => {
      item.classList.toggle("active", item === control);
      item.setAttribute("aria-pressed", String(item === control));
    });
    render();
  }),
);
$$("[data-view]").forEach((control) =>
  control.addEventListener("click", () => {
    state.view = control.dataset.view;
    $$("[data-view]").forEach((item) =>
      item.setAttribute("aria-pressed", String(item === control)),
    );
    if (state.view !== "list") topology.setView(state.view);
    if (state.graph) renderTopologyView();
  }),
);
$("inspect-selection").addEventListener("click", () => $("inspector").focus());
$$("[data-tab]").forEach((control) =>
  control.addEventListener("click", () => setTab(control.dataset.tab)),
);
$$("[data-panel]").forEach((control) =>
  control.addEventListener("click", () => {
    const panel = control.dataset.panel;
    if (panel === "timeline") {
      $("timeline").focus();
      return;
    }
    setTab(panel);
    $(panel === "overview" ? "topology" : "inspector").focus();
  }),
);
$("search").addEventListener("input", render);
$("protocol").addEventListener("change", render);
$("zoom-in").addEventListener("click", () => topology.zoom(1.16));
$("zoom-out").addEventListener("click", () => topology.zoom(1 / 1.16));
$("orbit").addEventListener("click", () => {
  if (state.view === "2d") document.querySelector('[data-view="3d"]').click();
  topology.orbit();
});
$("reset").addEventListener("click", topology.reset);
$("scrub").addEventListener("input", (event) =>
  moveCursor(Number(event.target.value)),
);
$("resume").addEventListener("click", () => track(resume()));
$("mode").addEventListener("click", () => {
  if (state.session)
    track(
      state.replay
        ? resume()
        : setMode(state.mode === "demo" ? "live" : "demo"),
    );
});
$("range").addEventListener("click", () => {
  if (!state.snapshot) return;
  $("range-start").value = new Date(state.start).toISOString().slice(0, 19);
  $("range-end").value = new Date(state.end).toISOString().slice(0, 19);
  $("range-error").textContent = "";
  $("window-dialog").showModal();
});
$("window-cancel").addEventListener("click", () => $("window-dialog").close());
$("window-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const start = Date.parse($("range-start").value + "Z");
  const end = Date.parse($("range-end").value + "Z");
  if (
    !Number.isFinite(start) ||
    !Number.isFinite(end) ||
    start >= end ||
    end - start > 86400000
  ) {
    $("range-error").textContent =
      "Choose a valid UTC range of up to 24 hours.";
    return;
  }
  state.start = start;
  state.end = end;
  state.full = null;
  $("window-dialog").close();
  moveCursor(end);
});
$("collapse").addEventListener("click", () => {
  const content = $("timeline-content"),
    collapsed = !content.hidden;
  content.hidden = collapsed;
  $("collapse").setAttribute("aria-expanded", String(!collapsed));
  $("collapse").setAttribute(
    "aria-label",
    collapsed ? "Expand timeline" : "Collapse timeline",
  );
});
$("next-alert").addEventListener("click", () => {
  const alerts = (state.full || state.snapshot).alerts.filter(
    (alert) => !alert.dismissed,
  );
  const next = alerts.find((alert) => alert.ms > state.cursor) || alerts[0];
  if (next) {
    state.selected = next.flow;
    moveCursor(next.ms);
  }
});
$("play").addEventListener("click", () => {
  if (!state.snapshot) return;
  if (state.playing) {
    state.playing = false;
    renderTimeline();
    topology.draw();
    return;
  }
  moveCursor(state.cursor === state.end ? state.start : state.cursor, true);
});
$("bookmark").addEventListener("click", () =>
  track(
    (async () => {
      await api("/api/bookmark", { ...scope(), entity: state.selected });
      state.bookmarks = await api("/api/bookmarks");
      renderTimeline();
      notice("Bookmarked the selected window.");
    })(),
  ),
);
$("export").addEventListener("click", () =>
  track(
    (async () => {
      const report = await api("/api/export", undefined, {
        ...scope(),
        entity: state.selected,
      });
      const url = URL.createObjectURL(
        new Blob([JSON.stringify(report, null, 2) + "\n"], {
          type: "application/json",
        }),
      );
      const link = h("a", "");
      link.href = url;
      link.download = "sentinel-incident.json";
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 800);
    })(),
  ),
);
$("profile").addEventListener("click", showAccess);
$("access-cancel").addEventListener("click", () => $("access").close());
$("access").addEventListener("cancel", (event) => {
  if (!state.session) event.preventDefault();
});
$("access-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const prior = token;
  token = $("token").value.trim();
  try {
    await connect();
    $("token").value = "";
    $("access-error").textContent = "";
  } catch (error) {
    token = prior;
    $("access-error").textContent = error.message;
  }
});
$("confirm-cancel").addEventListener("click", () => $("confirm").close());
$("confirm-form").addEventListener("submit", (event) => {
  event.preventDefault();
  track(
    (async () => {
      state.rule = await api("/api/transition", {
        ...state.confirm,
        reason: $("confirm-reason").value,
        confirm: true,
      });
      $("confirm").close();
      await refreshRules();
      renderInspector();
    })(),
  );
});
window.setInterval(() => {
  if (state.playing) {
    const cursor = Math.min(
      state.end,
      state.cursor + Number($("speed").value) * 1000,
    );
    moveCursor(cursor, cursor < state.end);
  } else if (state.session && state.mode === "live" && !state.replay)
    track(refresh());
  if (state.tab === "response" && analystAllowed()) track(refreshRules());
}, 1000);
syncTabs();
if (token)
  connect().catch((error) => {
    $("access-error").textContent = error.message;
    showAccess();
  });
else showAccess();
