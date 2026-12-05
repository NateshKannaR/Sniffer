const NS = "http://www.w3.org/2000/svg";
const layout = {
  local: ["sentinel-host", "192.168.1.42", "host", 0, 0, 25],
  gateway: ["Gateway", "192.168.1.1", "gateway", -211, -78, -18],
  dns: ["DNS resolver", "1.1.1.1", "dns", -32, -115, 35],
  updates: ["Package registry", "104.16.26.34", "cloud", 150, -112, -3],
  docs: ["Workspace CDN", "198.51.100.18", "cloud", 226, -15, -25],
  storage: ["Backup storage", "192.168.1.24", "database", -216, 56, 22],
  laptop: ["Build runner", "192.168.1.32", "device", -69, 103, -5],
  external: ["Unknown endpoint", "203.0.113.77", "device", 161, 89, 42],
};

const compactLayout = {
  local: [0, 0, 25],
  gateway: [-98, -122, -18],
  dns: [99, -129, 35],
  updates: [96, -53, -3],
  docs: [-98, -43, -25],
  storage: [-104, 51, 22],
  laptop: [-92, 133, -5],
  external: [91, 95, 42],
};

export const glyph = (name, className) =>
  svg(
    "svg",
    { class: className || "", "aria-hidden": "true", viewBox: "0 0 24 24" },
    svg("use", { href: "#icon-" + name }),
  );

export function svg(tag, attrs = {}, ...children) {
  const out = document.createElementNS(NS, tag);
  for (const [name, value] of Object.entries(attrs))
    out.setAttribute(name, value);
  out.append(...children);
  return out;
}

export function buildGraph(snapshot, protocol, query, selected) {
  const alerts = new Map();
  for (const alert of snapshot.alerts)
    if (!alert.dismissed) alerts.set(alert.flow, alert);
  const nodes = new Map(),
    edges = new Map(),
    processes = new Map();
  for (const event of snapshot.events) {
    if (event.process.id) processes.set(event.process.id, event.process);
    for (const [id, ip] of [
      [event.a, event.local || event.src],
      [event.b, event.remote],
    ]) {
      if (!nodes.has(id)) {
        const info =
          snapshot.mode === "demo"
            ? layout[id]
            : id === "local"
              ? ["Monitored host", ip, "host"]
              : ["Unknown device", ip, "device"];
        nodes.set(id, {
          id,
          name: info?.[0] || "Unknown device",
          ip: info?.[1] || ip,
          icon: info?.[2] || "device",
          alert: false,
        });
      }
    }
    const edge = edges.get(event.flow) || {
      id: event.flow,
      a: event.a,
      b: event.b,
      protocol: event.protocol,
      port: event.port,
      bytes: 0,
      count: 0,
      latest: event,
      alert: alerts.get(event.flow),
      processes: new Set(),
    };
    edge.bytes += event.bytes;
    edge.count++;
    edge.latest = event;
    if (event.process.id) edge.processes.add(event.process.id);
    edges.set(edge.id, edge);
    if (edge.alert) nodes.get(event.b).alert = true;
  }
  const candidates = [...edges.values()].filter((edge) => {
    if (protocol && edge.protocol !== protocol) return false;
    if (!query) return true;
    const a = nodes.get(edge.a),
      b = nodes.get(edge.b);
    return [
      a.name,
      a.ip,
      b.name,
      b.ip,
      edge.protocol,
      edge.port,
      edge.latest.domain,
      ...[...edge.processes].flatMap((id) => [
        processes.get(id).name,
        processes.get(id).pid,
      ]),
    ].some((value) => String(value).toLowerCase().includes(query));
  });
  function score(edge) {
    return (
      (edge.id === selected ||
      edge.a === selected ||
      edge.b === selected ||
      edge.processes.has(selected)
        ? 4e14
        : 0) +
      (edge.alert ? 3e14 : 0) +
      edge.bytes
    );
  }
  candidates.sort((a, b) => score(b) - score(a));
  const graphic = new Set(),
    visible = [];
  for (const edge of candidates) {
    if (visible.length === 36) break;
    if (
      graphic.size +
        Number(!graphic.has(edge.a)) +
        Number(!graphic.has(edge.b)) >
      19
    )
      continue;
    graphic.add(edge.a);
    graphic.add(edge.b);
    visible.push(edge);
  }
  return {
    nodes,
    edges,
    processes,
    graphic: [...graphic].map((id) => nodes.get(id)),
    visible,
    candidates,
  };
}

export function camera(svgElement, getGraph, onSelect) {
  const initial = { yaw: 0, pitch: 0, zoom: 1 };
  let camera = { ...initial },
    view = "3d",
    pointer;
  const quiet = matchMedia("(prefers-reduced-motion: reduce)");
  const compact = matchMedia("(max-width: 620px)");
  compact.addEventListener("change", draw);
  quiet.addEventListener("change", draw);

  function toScreen(x, y, z) {
    const [centerX, centerY] = compact.matches ? [180, 185] : [345, 167];
    if (view === "2d")
      return [centerX + x * camera.zoom, centerY + y * camera.zoom];
    const rx = x * Math.cos(camera.yaw) + z * Math.sin(camera.yaw);
    const rz = -x * Math.sin(camera.yaw) + z * Math.cos(camera.yaw);
    const ry = y * Math.cos(camera.pitch) - rz * Math.sin(camera.pitch);
    const factor =
      (1 + (rz * Math.cos(camera.pitch) + y * Math.sin(camera.pitch)) / 1100) *
      camera.zoom;
    return [centerX + rx * factor, centerY + ry * factor];
  }

  function draw() {
    const { data, mode, selected, animate } = getGraph();
    if (!data) return;
    const active = svgElement.contains(document.activeElement)
      ? document.activeElement.dataset.entity
      : null;
    svgElement.setAttribute(
      "viewBox",
      compact.matches ? "0 0 360 382" : "0 0 690 350",
    );
    svgElement.replaceChildren();
    if (!data.visible.length) return;
    const ring = svg("g", { "aria-hidden": "true" });
    const contours = compact.matches
      ? [
          [62, 39],
          [105, 71],
          [149, 108],
        ]
      : [
          [90, 41],
          [146, 68],
          [205, 94],
          [267, 121],
        ];
    for (const [rx, ry] of contours) {
      const guide = [];
      for (let i = 0; i <= 48; i++) {
        const angle = (i * Math.PI) / 24;
        const [x, y] = toScreen(
          rx * Math.cos(angle),
          ry * Math.sin(angle),
          -15,
        );
        guide.push((i ? "L" : "M") + x + "," + y);
      }
      ring.append(svg("path", { d: guide.join(" "), class: "guide" }));
    }
    for (const angle of [0, Math.PI / 2, Math.PI, Math.PI * 1.5]) {
      const [x1, y1] = toScreen(
        33 * Math.cos(angle),
        33 * Math.sin(angle),
        -15,
      );
      const [rx, ry] = contours.at(-1);
      const [x2, y2] = toScreen(
        rx * Math.cos(angle),
        ry * Math.sin(angle),
        -15,
      );
      ring.append(
        svg("path", { d: `M${x1},${y1} L${x2},${y2}`, class: "guide axis" }),
      );
    }
    svgElement.append(ring);
    const positions = new Map(
      data.graphic.map((node, index) => {
        const angle =
          (index * Math.PI * 2) / Math.max(1, data.graphic.length - 1) -
          Math.PI / 2;
        const demo = compact.matches
          ? compactLayout[node.id]
          : layout[node.id]?.slice(3);
        const [radiusX, radiusY] = compact.matches ? [117, 122] : [238, 120];
        const [x, y, z] =
          mode === "demo" && demo
            ? demo
            : node.id === "local"
              ? [0, 0, 18]
              : [
                  radiusX * Math.cos(angle),
                  radiusY * Math.sin(angle),
                  (index % 3) * 24 - 24,
                ];
        return [node.id, toScreen(x, y, z)];
      }),
    );
    function selectable(element, id, label) {
      element.setAttribute("role", "button");
      element.setAttribute("tabindex", "0");
      element.setAttribute("aria-label", label);
      element.setAttribute("aria-pressed", String(selected === id));
      element.dataset.entity = id;
      element.addEventListener("click", () => onSelect(id));
      element.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          onSelect(id);
        }
      });
    }
    for (const edge of [...data.visible].reverse()) {
      const [x1, y1] = positions.get(edge.a),
        [x2, y2] = positions.get(edge.b);
      const turn = edge.alert ? 25 : ((edge.port % 7) - 3) * 5;
      const cx = (x1 + x2) / 2,
        cy = (y1 + y2) / 2 + turn;
      const path =
        "M" + x1 + "," + y1 + " Q" + cx + "," + cy + " " + x2 + "," + y2;
      const g = svg("g", {
        class:
          "edge" +
          (edge.alert ? " danger" : "") +
          (selected === edge.id ? " selected" : ""),
      });
      selectable(
        g,
        edge.id,
        (edge.alert ? "Flagged connection: " : "Connection: ") +
          edge.latest.remote +
          " port " +
          edge.port,
      );
      g.append(
        svg("path", {
          d: path,
          class: "edge-visible",
          "stroke-width": Math.min(4, 1.05 + Math.log10(edge.bytes + 1) / 2),
        }),
        svg("path", { d: path, class: "edge-hit" }),
      );
      if (edge.alert) {
        const px = (x1 + x2) / 2,
          py = (y1 + y2) / 2 + turn / 2;
        const label = svg("g", {
          class: "threat-label",
          transform: "translate(" + (px - 4) + "," + (py + 12) + ")",
        });
        label.append(
          svg("rect", { x: -28, y: -8, width: 56, height: 17, rx: 4 }),
          svg("text", { x: 0, y: 1 }, edge.protocol + " " + edge.port),
        );
        g.append(label);
      }
      if (
        animate &&
        !quiet.matches &&
        (edge.alert || selected === edge.id || edge === data.visible[2])
      ) {
        g.append(
          svg(
            "circle",
            { class: "edge-point", r: 2.4 },
            svg("animateMotion", {
              path,
              dur: "3s",
              repeatCount: "indefinite",
            }),
          ),
        );
      }
      svgElement.append(g);
    }
    for (const node of data.graphic) {
      const [x, y] = positions.get(node.id),
        host = node.id === "local";
      const label = svg("g", {
        class:
          "node " +
          (host ? "host " : "") +
          (node.alert ? "danger " : "") +
          (selected === node.id ? "selected" : ""),
        transform: "translate(" + x + "," + y + ")",
      });
      selectable(label, node.id, node.name + " " + node.ip);
      const radius = host ? 25 : 16;
      if (host)
        label.append(svg("circle", { r: radius + 16, class: "host-orbit" }));
      label.append(
        svg("rect", {
          x: -radius - 5,
          y: -radius - 5,
          width: (radius + 5) * 2,
          height: (radius + 5) * 2,
          rx: host ? 17 : 13,
          class: "node-halo",
        }),
        svg("rect", {
          x: -radius,
          y: -radius,
          width: radius * 2,
          height: radius * 2,
          rx: host ? 13 : 9,
          class: "node-dot",
        }),
        svg("use", {
          href: "#icon-" + (node.alert ? "alert" : node.icon),
          x: host ? -12 : -9,
          y: host ? -12 : -9,
          width: host ? 24 : 18,
          height: host ? 24 : 18,
          class: "node-symbol",
        }),
        svg("text", { y: radius + 19, class: "node-label" }, node.name),
        svg(
          "text",
          { y: radius + 32, class: "node-label node-label-detail" },
          node.ip,
        ),
      );
      svgElement.append(label);
    }
    if (active)
      [...svgElement.querySelectorAll("[data-entity]")]
        .find((node) => node.dataset.entity === active)
        ?.focus();
  }

  svgElement.addEventListener("pointerdown", (event) => {
    if (
      event.target.closest("[data-entity]") ||
      view === "2d" ||
      event.pointerType === "touch"
    )
      return;
    pointer = [event.clientX, event.clientY, camera.yaw, camera.pitch];
    svgElement.setPointerCapture(event.pointerId);
    svgElement.classList.add("orbiting");
  });
  svgElement.addEventListener("pointermove", (event) => {
    if (!pointer) return;
    camera.yaw = pointer[2] + (event.clientX - pointer[0]) / 125;
    camera.pitch = Math.max(
      -0.75,
      Math.min(0.75, pointer[3] + (event.clientY - pointer[1]) / 175),
    );
    draw();
  });
  function end() {
    pointer = null;
    svgElement.classList.remove("orbiting");
  }
  svgElement.addEventListener("pointerup", end);
  svgElement.addEventListener("pointercancel", end);
  return {
    draw,
    setView(value) {
      view = value;
      camera = { ...initial };
    },
    zoom(change) {
      camera.zoom = Math.max(0.6, Math.min(2.1, camera.zoom * change));
      draw();
    },
    orbit() {
      view = "3d";
      camera.yaw += 0.32;
      draw();
    },
    reset() {
      camera = { ...initial };
      draw();
    },
  };
}
