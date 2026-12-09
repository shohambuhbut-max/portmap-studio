window.AdviceTopology = (() => {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const SW_W = 196, SW_H = 82;
  const CORE_W = 216, CORE_H = 74;
  const DEV_W = 158, DEV_H = 44;

  const tState = {
    graph: null,
    summary: null,
    positions: new Map(), // nodeId -> { x, y }
    showAllDevices: false,
    expandedSwitches: new Set(),
    showLabels: true,
    search: "",
    selectedNodeId: null,
    tx: 40,
    ty: 40,
    scale: 1,
    draggingNode: null,
    dragOffset: { x: 0, y: 0 },
    panning: false,
    panStart: { x: 0, y: 0, tx: 0, ty: 0 },
    initialized: false,
    callbacks: {},
  };

  const $ = (id) => document.getElementById(id);

  function init(callbacks) {
    if (tState.initialized) return;
    tState.initialized = true;
    tState.callbacks = callbacks || {};

    $("topoSearch").addEventListener("input", (e) => {
      tState.search = e.target.value.trim().toLowerCase();
      render();
    });
    $("chkTopoDevices").addEventListener("change", (e) => {
      tState.showAllDevices = e.target.checked;
      computeLayout(true);
      render();
      fitToView();
    });
    $("chkTopoLabels").addEventListener("change", (e) => {
      tState.showLabels = e.target.checked;
      render();
    });
    $("btnTopoZoomIn").addEventListener("click", () => zoomBy(1.18));
    $("btnTopoZoomOut").addEventListener("click", () => zoomBy(1 / 1.18));
    $("btnTopoFit").addEventListener("click", fitToView);
    $("btnTopoReset").addEventListener("click", () => {
      tState.positions.clear();
      computeLayout(true);
      render();
      fitToView();
    });
    $("btnCloseTopoInsp").addEventListener("click", () => {
      tState.selectedNodeId = null;
      $("topoInspector").classList.add("hidden");
      render();
    });
    $("btnTopoExportSvg").addEventListener("click", () => exportTopology("svg"));
    $("btnTopoExportPng").addEventListener("click", () => exportTopology("png"));

    const wrap = $("topoCanvasWrap");
    wrap.addEventListener("wheel", onWheel, { passive: false });
    wrap.addEventListener("mousedown", onCanvasMouseDown);
    window.addEventListener("mousemove", onMouseMove);
    window.addEventListener("mouseup", onMouseUp);
  }

  async function loadFromServer(summary) {
    tState.summary = summary;
    if (!summary) {
      tState.graph = null;
      $("emptyTopology").classList.remove("hidden");
      $("topoContent").classList.add("hidden");
      updateBadge(0);
      return;
    }
    try {
      const res = await fetch("/api/topology");
      tState.graph = await res.json();
      tState.positions.clear();
      tState.expandedSwitches.clear();
      tState.selectedNodeId = null;
      $("topoInspector").classList.add("hidden");
      $("emptyTopology").classList.add("hidden");
      $("topoContent").classList.remove("hidden");
      const infraCount = (tState.graph.stats?.switchNodes || 0) + (tState.graph.stats?.externalNodes || 0);
      updateBadge(infraCount);
      const hud = $("topoHud");
      if (hud) {
        const st = tState.graph.stats || {};
        hud.textContent = `${st.switchNodes || 0} Switches • ${st.externalNodes || 0} Core • ${st.switchLinks || 0} Uplinks • ${st.deviceNodes || 0} Devices`;
        hud.classList.remove("hidden");
      }
      computeLayout(true);
      render();
      requestAnimationFrame(fitToView);
    } catch (err) {
      console.error("Failed to load topology:", err);
    }
  }

  function updateBadge(n) {
    const el = $("badgeTopoCount");
    if (el) el.textContent = String(n);
  }

  function onViewShown() {
    if (tState.graph) {
      render();
      requestAnimationFrame(fitToView);
    }
  }

  function visibleNodes() {
    if (!tState.graph) return [];
    return tState.graph.nodes.filter((n) => {
      if (n.kind !== "device") return true;
      return tState.showAllDevices || tState.expandedSwitches.has(n.parentNodeId);
    });
  }

  function visibleLinks(visSet) {
    if (!tState.graph) return [];
    return tState.graph.links.filter((l) => visSet.has(l.source) && visSet.has(l.target));
  }

  function nodeSize(n) {
    if (n.kind === "core") return { w: CORE_W, h: CORE_H };
    if (n.kind === "device") return { w: DEV_W, h: DEV_H };
    return { w: SW_W, h: SW_H };
  }

  // Dynamic bounding-box-aware tower layout:
  // Measures every switch's expanded device grid first so neither lower switches in the same tower
  // nor adjacent tower columns EVER overlap when devices are opened!
  function computeLayout(forceReset) {
    if (!tState.graph) return;
    const nodes = tState.graph.nodes;
    const cores = nodes.filter((n) => n.kind === "core");
    const switches = nodes.filter((n) => n.kind === "switch");

    // Pre-group currently visible end devices by parent switch
    const devicesByParent = new Map();
    nodes.filter((n) => n.kind === "device").forEach((d) => {
      if (!tState.showAllDevices && !tState.expandedSwitches.has(d.parentNodeId)) return;
      if (!devicesByParent.has(d.parentNodeId)) devicesByParent.set(d.parentNodeId, []);
      devicesByParent.get(d.parentNodeId).push(d);
    });
    // Sort devices by port number for neat port-ordered visual layout
    devicesByParent.forEach((devs) => {
      devs.sort((a, b) => (a.parentPort || "").localeCompare(b.parentPort || "", undefined, { numeric: true }));
    });

    const DEV_GAP_X = 14;
    const DEV_GAP_Y = 12;
    const DEV_TOP_OFFSET = 28; // space between switch bottom and first device row

    // Compute exact bounding footprint for each switch (including its expanded devices, if any)
    const footprint = new Map();
    switches.forEach((sw) => {
      const devs = devicesByParent.get(sw.id) || [];
      if (devs.length === 0) {
        footprint.set(sw.id, { w: SW_W, h: SW_H, cols: 0, rows: 0, devs });
        return;
      }
      // Keep columns compact (2 cols when many switches expanded, up to 3 for single/large switch)
      const cols = devs.length <= 2 ? devs.length : (devs.length <= 6 ? 2 : 3);
      const rows = Math.ceil(devs.length / cols);
      const gridW = cols * DEV_W + (cols - 1) * DEV_GAP_X;
      const gridH = rows * DEV_H + (rows - 1) * DEV_GAP_Y;
      footprint.set(sw.id, {
        w: Math.max(SW_W, gridW),
        h: SW_H + DEV_TOP_OFFSET + gridH,
        cols,
        rows,
        devs,
      });
    });

    // Group switches by towerGroup
    const towerMap = new Map();
    switches.forEach((sw) => {
      const grp = sw.towerGroup || "Switches";
      if (!towerMap.has(grp)) towerMap.set(grp, []);
      towerMap.get(grp).push(sw);
    });

    const towerNames = Array.from(towerMap.keys()).sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
    const TOWER_GAP_X = 76;
    const SW_GAP_Y = 64;
    const startY = cores.length ? 215 : 70;

    // Place each tower column using its real maximum width so adjacent towers NEVER collide
    let cursorX = 80;
    const towerCenters = [];

    towerNames.forEach((tName) => {
      const list = towerMap.get(tName);
      list.sort((a, b) => {
        if (a.tier !== b.tier) return a.tier - b.tier;
        return a.label.localeCompare(b.label, undefined, { numeric: true });
      });

      let colW = SW_W;
      list.forEach((sw) => {
        const fp = footprint.get(sw.id);
        if (fp && fp.w > colW) colW = fp.w;
      });

      const colCenterX = cursorX + colW / 2;
      towerCenters.push(colCenterX);

      let cursorY = startY;
      list.forEach((sw) => {
        const fp = footprint.get(sw.id);
        const swCenterY = cursorY + SW_H / 2;
        if (forceReset || !tState.positions.has(sw.id)) {
          tState.positions.set(sw.id, { x: colCenterX, y: swCenterY });
        }
        const swPos = tState.positions.get(sw.id);

        // Place this switch's expanded devices cleanly in a centered grid underneath it
        if (fp && fp.devs.length > 0) {
          const gridTopY = swPos.y + SW_H / 2 + DEV_TOP_OFFSET;
          fp.devs.forEach((d, idx) => {
            if (forceReset || !tState.positions.has(d.id)) {
              const r = Math.floor(idx / fp.cols);
              const c = idx % fp.cols;
              const rowCount = (r === fp.rows - 1 && fp.devs.length % fp.cols !== 0)
                ? fp.devs.length % fp.cols
                : fp.cols;
              const rowW = rowCount * DEV_W + (rowCount - 1) * DEV_GAP_X;
              const dx = -rowW / 2 + DEV_W / 2 + c * (DEV_W + DEV_GAP_X);
              const dy = gridTopY + DEV_H / 2 + r * (DEV_H + DEV_GAP_Y);
              tState.positions.set(d.id, { x: swPos.x + dx, y: dy });
            }
          });
        }

        cursorY += (fp ? fp.h : SW_H) + SW_GAP_Y;
      });

      cursorX += colW + TOWER_GAP_X;
    });

    // Center core node(s) over the full dynamic horizontal span of all towers
    const spanCenterX = towerCenters.length
      ? (towerCenters[0] + towerCenters[towerCenters.length - 1]) / 2
      : 300;
    const coreSpacing = 270;
    const coreStartX = spanCenterX - ((cores.length - 1) * coreSpacing) / 2;
    cores.forEach((c, idx) => {
      if (forceReset || !tState.positions.has(c.id)) {
        tState.positions.set(c.id, { x: coreStartX + idx * coreSpacing, y: 58 });
      }
    });
  }

  function matchesSearch(n) {
    if (!tState.search) return true;
    const q = tState.search;
    const hay = `${n.label} ${n.subLabel} ${n.ip} ${n.mac} ${n.manufacturer} ${n.model} ${n.deviceType} ${n.location} ${n.towerGroup}`.toLowerCase();
    return hay.includes(q);
  }

  function render() {
    const svg = $("topoSvg");
    if (!svg || !tState.graph) return;

    const nodes = visibleNodes();
    const visSet = new Set(nodes.map((n) => n.id));
    const links = visibleLinks(visSet);
    const nodeById = new Map(nodes.map((n) => [n.id, n]));

    // Determine spotlighted nodes if search active
    const matchSet = new Set();
    if (tState.search) {
      nodes.forEach((n) => {
        if (matchesSearch(n)) {
          matchSet.add(n.id);
          if (n.parentNodeId) matchSet.add(n.parentNodeId);
        }
      });
      // Also match switches whose hidden devices match search!
      tState.graph.nodes.forEach((n) => {
        if (n.kind === "device" && matchesSearch(n) && n.parentNodeId) {
          matchSet.add(n.parentNodeId);
        }
      });
    }

    svg.innerHTML = "";
    const rootG = svgEl("g", {
      id: "topoViewport",
      transform: `translate(${tState.tx.toFixed(1)}, ${tState.ty.toFixed(1)}) scale(${tState.scale.toFixed(3)})`,
    });
    svg.appendChild(rootG);

    // 1. Draw subtle Tower Zone backplates behind grouped switches AND their expanded devices
    const towerBoxes = new Map();
    nodes.filter((n) => n.kind !== "core" && n.towerGroup && n.towerGroup !== "Switches").forEach((n) => {
      const pos = tState.positions.get(n.id);
      if (!pos) return;
      const sz = nodeSize(n);
      const b = towerBoxes.get(n.towerGroup) || { minX: Infinity, minY: Infinity, maxX: -Infinity, maxY: -Infinity, count: 0 };
      b.minX = Math.min(b.minX, pos.x - sz.w / 2);
      b.minY = Math.min(b.minY, pos.y - sz.h / 2);
      b.maxX = Math.max(b.maxX, pos.x + sz.w / 2);
      b.maxY = Math.max(b.maxY, pos.y + sz.h / 2);
      b.count++;
      towerBoxes.set(n.towerGroup, b);
    });

    const groupLayer = svgEl("g", { class: "topo-layer-groups" });
    towerBoxes.forEach((b, tName) => {
      const padX = 16, padTop = 28, padBot = 16;
      const rect = svgEl("rect", {
        x: b.minX - padX,
        y: b.minY - padTop,
        width: (b.maxX - b.minX) + padX * 2,
        height: (b.maxY - b.minY) + padTop + padBot,
        rx: 10,
        fill: "rgba(255, 255, 255, 0.55)",
        stroke: "#cfcdc3",
        "stroke-width": 1.2,
        "stroke-dasharray": "5 4",
      });
      const lbl = svgEl("text", {
        x: b.minX - padX + 10,
        y: b.minY - padTop + 16,
        fill: "#5a5f6b",
        "font-family": "Consolas, monospace",
        "font-size": 10.5,
        "font-weight": 700,
        "letter-spacing": "0.08em",
      });
      lbl.textContent = tName.toUpperCase();
      groupLayer.appendChild(rect);
      groupLayer.appendChild(lbl);
    });
    rootG.appendChild(groupLayer);

    // 2. Draw Links (Cables)
    const linkLayer = svgEl("g", { class: "topo-layer-links" });
    links.forEach((l) => {
      const p1 = tState.positions.get(l.source);
      const p2 = tState.positions.get(l.target);
      if (!p1 || !p2) return;

      const isDim = tState.search && !(matchSet.has(l.source) && matchSet.has(l.target));
      const isHighlight = tState.selectedNodeId && (l.source === tState.selectedNodeId || l.target === tState.selectedNodeId);

      // Route clean cables:
      // - Access device links exit from switch bottom-center to device top-center (neat fan/tree)
      // - Uplink cables route cleanly around expanded device grids when switches are stacked vertically
      const n1 = nodeById.get(l.source);
      const n2 = nodeById.get(l.target);
      let pathD;
      let labelX = (p1.x + p2.x) / 2;
      let labelY = (p1.y + p2.y) / 2;

      if (l.kind === "access") {
        const sY = p1.y + SW_H / 2;
        const tY = p2.y - DEV_H / 2;
        const busY = sY + 13;
        pathD = `M ${p1.x} ${sY} L ${p1.x} ${busY} L ${p2.x} ${busY} L ${p2.x} ${tY}`;
        labelX = p2.x;
        labelY = tY - 11;
      } else {
        const dx = p2.x - p1.x;
        const dy = p2.y - p1.y;
        const sameColumn = Math.abs(dx) < 25 && Math.abs(dy) > 40;
        const upperNode = p1.y < p2.y ? n1 : n2;
        const upperHasDevs = upperNode && upperNode.kind === "switch" &&
          (tState.showAllDevices || tState.expandedSwitches.has(upperNode.id)) &&
          (upperNode.accessDevices > 0);

        if (sameColumn && upperHasDevs) {
          // Route uplink gracefully along the right outer edge of the expanded device grid so it never cuts across device cards!
          const halfGridW = upperNode.accessDevices > 6 ? (DEV_W * 1.5 + 14) : (DEV_W + 7);
          const sideX = Math.max(p1.x, p2.x) + halfGridW + 24;
          pathD = `M ${p1.x + SW_W / 2} ${p1.y} C ${sideX} ${p1.y}, ${sideX} ${p2.y}, ${p2.x + SW_W / 2} ${p2.y}`;
          labelX = sideX - 8;
          labelY = (p1.y + p2.y) / 2;
        } else if (Math.abs(dy) >= Math.abs(dx) * 0.45) {
          const my = (p1.y + p2.y) / 2;
          pathD = `M ${p1.x} ${p1.y} C ${p1.x} ${my}, ${p2.x} ${my}, ${p2.x} ${p2.y}`;
        } else {
          const mx = (p1.x + p2.x) / 2;
          pathD = `M ${p1.x} ${p1.y} C ${mx} ${p1.y}, ${mx} ${p2.y}, ${p2.x} ${p2.y}`;
        }
      }

      let stroke = "#4b5563";
      let sw = 2;
      let dash = "";
      if (l.kind === "uplink") {
        if (l.mediaType === "SFP" || l.speedMbps >= 10000) {
          stroke = "#2563eb";
          sw = 2.6;
        } else {
          stroke = "#374151";
          sw = 2.1;
        }
      } else {
        stroke = l.poeWatts > 0 ? "#d97706" : "#9ca3af";
        sw = 1.5;
        dash = l.poeWatts > 0 ? "5 3" : "";
      }
      if (isHighlight) {
        stroke = "#e05219";
        sw = Math.max(sw + 1, 3.2);
      }

      const pathAttrs = {
        d: pathD,
        fill: "none",
        stroke,
        "stroke-width": sw,
        opacity: isDim ? 0.16 : 0.92,
      };
      if (dash) pathAttrs["stroke-dasharray"] = dash;
      linkLayer.appendChild(svgEl("path", pathAttrs));

      // Port / Speed pill label at midpoint
      if (tState.showLabels && (l.kind === "uplink" || isHighlight)) {
        const mx = labelX;
        const my = labelY;
        let text = "";
        if (l.kind === "uplink") {
          const pA = l.sourcePort || "";
          const pB = l.targetPort || "";
          const sp = l.speedLabel && l.speedLabel !== "Up" ? ` • ${l.speedLabel}` : "";
          text = pA && pB ? `${pA} ↔ ${pB}${sp}` : `${pA || pB}${sp}`;
        } else if (l.sourcePort) {
          text = l.poeWatts > 0 ? `${l.sourcePort} • ${l.poeWatts.toFixed(1)}W` : l.sourcePort;
        }
        if (text) {
          const padW = text.length * 6.1 + 12;
          const pillG = svgEl("g", { opacity: isDim ? 0.15 : 1 });
          pillG.appendChild(svgEl("rect", {
            x: mx - padW / 2,
            y: my - 9,
            width: padW,
            height: 18,
            rx: 9,
            fill: isHighlight ? "#fdece5" : "#ffffff",
            stroke: isHighlight ? "#e05219" : (l.mediaType === "SFP" ? "#93c5fd" : "#d1d5db"),
            "stroke-width": 1,
          }));
          const tEl = svgEl("text", {
            x: mx,
            y: my + 3.5,
            "text-anchor": "middle",
            fill: isHighlight ? "#9a3412" : "#1f2937",
            "font-family": "Consolas, monospace",
            "font-size": 9.5,
            "font-weight": 700,
          });
          tEl.textContent = text;
          pillG.appendChild(tEl);
          linkLayer.appendChild(pillG);
        }
      }
    });
    rootG.appendChild(linkLayer);

    // 3. Draw Nodes
    const nodeLayer = svgEl("g", { class: "topo-layer-nodes" });
    nodes.forEach((n) => {
      const pos = tState.positions.get(n.id);
      if (!pos) return;
      const isDim = tState.search && !matchSet.has(n.id);
      const isSel = tState.selectedNodeId === n.id;
      const g = drawNode(n, pos, isSel, isDim);
      nodeLayer.appendChild(g);
    });
    rootG.appendChild(nodeLayer);

    $("topoZoomPct").textContent = `${Math.round(tState.scale * 100)}%`;
  }

  function drawNode(n, pos, isSel, isDim) {
    const { w, h } = nodeSize(n);
    const x0 = pos.x - w / 2;
    const y0 = pos.y - h / 2;

    const g = svgEl("g", {
      class: "topo-node",
      "data-id": n.id,
      opacity: isDim ? 0.2 : 1,
      style: "cursor: grab;",
    });

    if (n.kind === "core") {
      // Dark Anodized Core Switch / Router Card
      g.appendChild(svgEl("rect", {
        x: x0, y: y0, width: w, height: h, rx: 8,
        fill: "#16181d",
        stroke: isSel ? "#e05219" : "#3a404e",
        "stroke-width": isSel ? 2.8 : 1.5,
      }));
      // Vermilion top hardware strip
      g.appendChild(svgEl("rect", {
        x: x0 + 1, y: y0 + 1, width: w - 2, height: 5, rx: 3,
        fill: "#e05219",
      }));
      // CORE pill
      g.appendChild(svgEl("rect", {
        x: x0 + 10, y: y0 + 13, width: 42, height: 15, rx: 3,
        fill: "#e05219",
      }));
      const cTxt = svgEl("text", {
        x: x0 + 31, y: y0 + 23.5, "text-anchor": "middle",
        fill: "#ffffff", "font-family": "Consolas, monospace", "font-size": 9, "font-weight": 800,
      });
      cTxt.textContent = "CORE";
      g.appendChild(cTxt);

      const title = svgEl("text", {
        x: x0 + 59, y: y0 + 25,
        fill: "#ffffff", "font-family": "Segoe UI, sans-serif", "font-size": 13, "font-weight": 800,
      });
      title.textContent = clip(n.label, 18);
      g.appendChild(title);

      const ipTxt = svgEl("text", {
        x: x0 + 12, y: y0 + 46,
        fill: "#34d399", "font-family": "Consolas, monospace", "font-size": 11, "font-weight": 700,
      });
      ipTxt.textContent = n.ip || n.mac || "Upstream Switch";
      g.appendChild(ipTxt);

      const mdlTxt = svgEl("text", {
        x: x0 + 12, y: y0 + 62,
        fill: "#9ca3af", "font-family": "Segoe UI, sans-serif", "font-size": 10,
      });
      mdlTxt.textContent = clip(n.model || n.manufacturer || "Core / Router", 30);
      g.appendChild(mdlTxt);
    } else if (n.kind === "switch") {
      // Advice Switch Hardware Card
      g.appendChild(svgEl("rect", {
        x: x0, y: y0, width: w, height: h, rx: 7,
        fill: "#ffffff",
        stroke: isSel ? "#e05219" : (n.success ? "#16181d" : "#dc2626"),
        "stroke-width": isSel ? 2.8 : 1.5,
      }));
      // Top dark bezel
      g.appendChild(svgEl("rect", {
        x: x0 + 0.5, y: y0 + 0.5, width: w - 1, height: 26, rx: 6,
        fill: n.success ? "#16181d" : "#991b1b",
      }));
      g.appendChild(svgEl("rect", {
        x: x0 + 0.5, y: y0 + 20, width: w - 1, height: 7,
        fill: n.success ? "#16181d" : "#991b1b",
      }));
      // Status LED
      g.appendChild(svgEl("circle", {
        cx: x0 + 14, cy: y0 + 14, r: 4,
        fill: n.success ? "#10b981" : "#f87171",
      }));
      // Switch Name
      const nameTxt = svgEl("text", {
        x: x0 + 24, y: y0 + 18,
        fill: "#ffffff", "font-family": "Segoe UI, sans-serif", "font-size": 12, "font-weight": 800,
      });
      nameTxt.textContent = clip(n.label, 19);
      g.appendChild(nameTxt);

      // IP + Model
      const ipTxt = svgEl("text", {
        x: x0 + 10, y: y0 + 44,
        fill: "#14161a", "font-family": "Consolas, monospace", "font-size": 11, "font-weight": 700,
      });
      ipTxt.textContent = n.ip;
      g.appendChild(ipTxt);

      const mdlTxt = svgEl("text", {
        x: x0 + w - 10, y: y0 + 44, "text-anchor": "end",
        fill: "#5a5f6b", "font-family": "Consolas, monospace", "font-size": 9.5,
      });
      mdlTxt.textContent = clip(n.model || "Advice", 13);
      g.appendChild(mdlTxt);

      // Bottom metrics bar (Ports | Devices | PoE W)
      const portBadge = svgEl("text", {
        x: x0 + 10, y: y0 + 68,
        fill: "#0f9d68", "font-family": "Consolas, monospace", "font-size": 10, "font-weight": 700,
      });
      portBadge.textContent = `${n.activePorts}/${n.totalPorts} up • ${n.accessDevices} dev`;
      g.appendChild(portBadge);

      if (n.poeWatts > 0) {
        const poeStr = `${n.poeWatts.toFixed(1)}W`;
        const pw = poeStr.length * 6.4 + 10;
        g.appendChild(svgEl("rect", {
          x: x0 + w - pw - 8, y: y0 + 56, width: pw, height: 16, rx: 4,
          fill: "#fef3c7", stroke: "#f59e0b", "stroke-width": 0.9,
        }));
        const pt = svgEl("text", {
          x: x0 + w - pw / 2 - 8, y: y0 + 67.5, "text-anchor": "middle",
          fill: "#92400e", "font-family": "Consolas, monospace", "font-size": 9.5, "font-weight": 800,
        });
        pt.textContent = poeStr;
        g.appendChild(pt);
      }
    } else {
      // End-Device Leaf Card (Radar / Camera / Speaker / ADAM / Intercom)
      const accent = deviceAccentColor(n);
      g.appendChild(svgEl("rect", {
        x: x0, y: y0, width: w, height: h, rx: 6,
        fill: "#ffffff",
        stroke: isSel ? "#e05219" : accent,
        "stroke-width": isSel ? 2.4 : 1.3,
      }));
      g.appendChild(svgEl("rect", {
        x: x0, y: y0, width: 5, height: h, rx: 2,
        fill: accent,
      }));
      const topTxt = svgEl("text", {
        x: x0 + 11, y: y0 + 17,
        fill: "#14161a", "font-family": "Segoe UI, sans-serif", "font-size": 10.5, "font-weight": 700,
      });
      topTxt.textContent = clip(n.model || n.label, 21);
      g.appendChild(topTxt);

      const subTxt = svgEl("text", {
        x: x0 + 11, y: y0 + 34,
        fill: "#5a5f6b", "font-family": "Consolas, monospace", "font-size": 9.5,
      });
      subTxt.textContent = clip(`${n.ip || n.mac}${n.poeWatts > 0 ? " • " + n.poeWatts.toFixed(1) + "W" : ""}`, 24);
      g.appendChild(subTxt);
    }

    g.addEventListener("mousedown", (e) => {
      e.stopPropagation();
      const pt = clientToWorld(e.clientX, e.clientY);
      tState.draggingNode = { id: n.id, startX: e.clientX, startY: e.clientY, moved: false };
      tState.dragOffset = { x: pos.x - pt.x, y: pos.y - pt.y };
    });

    return g;
  }

  function deviceAccentColor(n) {
    const t = `${n.deviceType} ${n.manufacturer} ${n.label}`.toLowerCase();
    if (t.includes("radar") || t.includes("crisp") || t.includes("magos")) return "#e05219";
    if (t.includes("adam") || t.includes("i/o") || t.includes("advantech")) return "#d97706";
    if (t.includes("speaker") || t.includes("horn") || t.includes("intercom") || t.includes("fanvil") || t.includes("axis")) return "#0f9d68";
    if (t.includes("camera") || t.includes("ptz") || t.includes("hikvision") || t.includes("balter")) return "#2563eb";
    return "#6b7280";
  }

  // ==================== INTERACTION: PAN, ZOOM, DRAG, SELECT ====================
  function clientToWorld(cx, cy) {
    const rect = $("topoSvg").getBoundingClientRect();
    return {
      x: (cx - rect.left - tState.tx) / tState.scale,
      y: (cy - rect.top - tState.ty) / tState.scale,
    };
  }

  function onWheel(e) {
    e.preventDefault();
    const factor = e.deltaY < 0 ? 1.12 : 1 / 1.12;
    const rect = $("topoSvg").getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const my = e.clientY - rect.top;
    const nextScale = Math.min(2.6, Math.max(0.2, tState.scale * factor));
    const ratio = nextScale / tState.scale;
    tState.tx = mx - (mx - tState.tx) * ratio;
    tState.ty = my - (my - tState.ty) * ratio;
    tState.scale = nextScale;
    render();
  }

  function zoomBy(factor) {
    const rect = $("topoSvg").getBoundingClientRect();
    const cx = rect.width / 2;
    const cy = rect.height / 2;
    const nextScale = Math.min(2.6, Math.max(0.2, tState.scale * factor));
    const ratio = nextScale / tState.scale;
    tState.tx = cx - (cx - tState.tx) * ratio;
    tState.ty = cy - (cy - tState.ty) * ratio;
    tState.scale = nextScale;
    render();
  }

  function onCanvasMouseDown(e) {
    if (e.button !== 0) return;
    tState.panning = true;
    tState.panStart = { x: e.clientX, y: e.clientY, tx: tState.tx, ty: tState.ty, moved: false };
    $("topoCanvasWrap").classList.add("panning");
  }

  function onMouseMove(e) {
    if (tState.draggingNode) {
      const d = tState.draggingNode;
      if (Math.hypot(e.clientX - d.startX, e.clientY - d.startY) > 4) d.moved = true;
      if (d.moved) {
        const pt = clientToWorld(e.clientX, e.clientY);
        tState.positions.set(d.id, { x: pt.x + tState.dragOffset.x, y: pt.y + tState.dragOffset.y });
        render();
      }
      return;
    }
    if (tState.panning) {
      if (Math.hypot(e.clientX - tState.panStart.x, e.clientY - tState.panStart.y) > 4) {
        tState.panStart.moved = true;
      }
      tState.tx = tState.panStart.tx + (e.clientX - tState.panStart.x);
      tState.ty = tState.panStart.ty + (e.clientY - tState.panStart.y);
      render();
    }
  }

  function onMouseUp() {
    if (tState.draggingNode) {
      const d = tState.draggingNode;
      tState.draggingNode = null;
      if (!d.moved) selectNode(d.id);
    }
    if (tState.panning) {
      const moved = tState.panStart.moved;
      tState.panning = false;
      $("topoCanvasWrap").classList.remove("panning");
      if (!moved && tState.selectedNodeId) {
        tState.selectedNodeId = null;
        $("topoInspector").classList.add("hidden");
        render();
      }
    }
  }

  function fitToView() {
    const svg = $("topoSvg");
    if (!svg || !tState.graph) return;
    const rect = svg.getBoundingClientRect();
    if (rect.width < 50 || rect.height < 50) return;
    const nodes = visibleNodes();
    if (!nodes.length) return;

    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    nodes.forEach((n) => {
      const p = tState.positions.get(n.id);
      if (!p) return;
      const sz = nodeSize(n);
      minX = Math.min(minX, p.x - sz.w / 2 - 24);
      minY = Math.min(minY, p.y - sz.h / 2 - 36);
      maxX = Math.max(maxX, p.x + sz.w / 2 + 24);
      maxY = Math.max(maxY, p.y + sz.h / 2 + 24);
    });
    const bw = Math.max(100, maxX - minX);
    const bh = Math.max(100, maxY - minY);
    const pad = 42;
    const sc = Math.min(1.15, Math.max(0.22, Math.min((rect.width - pad * 2) / bw, (rect.height - pad * 2) / bh)));
    tState.scale = sc;
    tState.tx = (rect.width - bw * sc) / 2 - minX * sc;
    tState.ty = (rect.height - bh * sc) / 2 - minY * sc;
    render();
  }

  // ==================== NODE INSPECTOR ====================
  function selectNode(id) {
    tState.selectedNodeId = id;
    render();
    const n = tState.graph?.nodes.find((x) => x.id === id);
    if (!n) return;

    $("tiTitle").textContent = n.label;
    $("tiSub").textContent = [n.ip, n.location || n.model].filter(Boolean).join(" • ");
    $("topoInspector").classList.remove("hidden");

    const body = $("tiBody");
    const uplinks = tState.graph.links.filter((l) => l.kind === "uplink" && (l.source === id || l.target === id));
    const childDevs = tState.graph.nodes.filter((x) => x.kind === "device" && x.parentNodeId === id);

    let html = `
      <div class="ti-kv-grid">
        <div class="ti-kv"><span>Manufacturer</span><strong>${esc(n.manufacturer || "—")}</strong></div>
        <div class="ti-kv"><span>Model</span><strong class="mono">${esc(n.model || n.deviceType || "—")}</strong></div>
        <div class="ti-kv"><span>IP Address</span><strong class="mono">${esc(n.ip || "—")}</strong></div>
        <div class="ti-kv"><span>MAC Address</span><strong class="mono">${esc(n.mac || "—")}</strong></div>
      </div>`;

    if (n.kind === "switch") {
      const poeVal = n.poeWatts > 0 ? `${n.poeWatts.toFixed(1)}W${n.poeBudgetWatts ? " / " + n.poeBudgetWatts + "W" : ""}` : "0.0W";
      html += `
        <div class="ti-kv-grid">
          <div class="ti-kv"><span>Active Ports</span><strong class="mono">${n.activePorts} / ${n.totalPorts}</strong></div>
          <div class="ti-kv"><span>PoE Load</span><strong class="mono">${esc(poeVal)}</strong></div>
        </div>
        <div class="ti-actions">
          <button class="btn btn-primary btn-full" id="btnTiOpenFaceplate">Open 1U Switch Faceplate &rarr;</button>
          <button class="btn btn-outline btn-full" id="btnTiToggleDevs">${tState.expandedSwitches.has(id) ? "Hide This Switch's Devices on Map" : `Show ${childDevs.length} Connected Devices on Map`}</button>
        </div>`;
    }

    if (uplinks.length) {
      html += `<div><div class="ti-section-title">Uplink Connections (${uplinks.length})</div><div class="ti-list">`;
      uplinks.forEach((l) => {
        const peerId = l.source === id ? l.target : l.source;
        const myPort = l.source === id ? l.sourcePort : l.targetPort;
        const peerPort = l.source === id ? l.targetPort : l.sourcePort;
        const peer = tState.graph.nodes.find((x) => x.id === peerId);
        html += `
          <div class="ti-item clickable" data-jump="${esc(peerId)}">
            <div class="ti-item-top">
              <span>${esc(peer ? peer.label : peerId)}</span>
              <span class="badge badge-uplink">${esc(l.speedLabel || l.mediaType || "Link")}</span>
            </div>
            <div class="ti-item-sub mono">${esc(myPort || "?")} &harr; ${esc(peerPort || "?")} ${peer && peer.ip ? "• " + esc(peer.ip) : ""}</div>
          </div>`;
      });
      html += `</div></div>`;
    }

    if (childDevs.length) {
      html += `<div><div class="ti-section-title">Connected Access Devices (${childDevs.length})</div><div class="ti-list">`;
      childDevs.forEach((d) => {
        html += `
          <div class="ti-item">
            <div class="ti-item-top">
              <span>${esc(d.parentPort)} &bull; ${esc(d.model || d.label)}</span>
              ${d.poeWatts > 0 ? `<span class="badge badge-poe">${d.poeWatts.toFixed(1)}W</span>` : ""}
            </div>
            <div class="ti-item-sub mono">${esc(d.ip || "Unmatched")} • ${esc(d.manufacturer || d.deviceType || "")}</div>
          </div>`;
      });
      html += `</div></div>`;
    }

    body.innerHTML = html;

    const btnFp = $("btnTiOpenFaceplate");
    if (btnFp && tState.callbacks.onOpenSwitch) {
      btnFp.addEventListener("click", () => tState.callbacks.onOpenSwitch(n.switchId));
    }
    const btnTog = $("btnTiToggleDevs");
    if (btnTog) {
      btnTog.addEventListener("click", () => {
        if (tState.expandedSwitches.has(id)) tState.expandedSwitches.delete(id);
        else tState.expandedSwitches.add(id);
        computeLayout(true);
        render();
        fitToView();
        selectNode(id);
      });
    }
    body.querySelectorAll("[data-jump]").forEach((el) => {
      el.addEventListener("click", () => selectNode(el.dataset.jump));
    });
  }

  // ==================== EXPORT STANDALONE SVG & 2x PNG ====================
  function buildStandaloneSVG() {
    const nodes = visibleNodes();
    if (!nodes.length) return null;

    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    nodes.forEach((n) => {
      const p = tState.positions.get(n.id);
      if (!p) return;
      const sz = nodeSize(n);
      minX = Math.min(minX, p.x - sz.w / 2 - 40);
      minY = Math.min(minY, p.y - sz.h / 2 - 64);
      maxX = Math.max(maxX, p.x + sz.w / 2 + 40);
      maxY = Math.max(maxY, p.y + sz.h / 2 + 40);
    });
    const w = Math.max(600, Math.ceil(maxX - minX));
    const h = Math.max(400, Math.ceil(maxY - minY));

    const viewport = document.getElementById("topoViewport");
    const inner = viewport ? viewport.innerHTML : "";
    const stamp = new Date().toISOString().slice(0, 16).replace("T", " ");
    const stats = tState.graph.stats || {};

    const svgText = `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}">
  <defs>
    <pattern id="grid" width="24" height="24" patternUnits="userSpaceOnUse">
      <path d="M 24 0 L 0 0 0 24" fill="none" stroke="rgba(20,22,26,0.05)" stroke-width="1"/>
    </pattern>
  </defs>
  <rect width="100%" height="100%" fill="#f8f7f2"/>
  <rect width="100%" height="100%" fill="url(#grid)"/>
  <g transform="translate(${(-minX).toFixed(1)}, ${(-minY).toFixed(1)})">${inner}</g>
  <rect x="14" y="12" width="365" height="28" rx="5" fill="#16181d"/>
  <text x="24" y="30" fill="#ffffff" font-family="Segoe UI, sans-serif" font-size="12" font-weight="800">PORTMAP STUDIO — TOPOLOGY</text>
  <text x="235" y="30" fill="#9ca3af" font-family="Consolas, monospace" font-size="10">${stats.switchNodes || 0} switches • ${stamp}</text>
</svg>`;
    return { svgText, width: w, height: h };
  }

  async function exportTopology(format) {
    const built = buildStandaloneSVG();
    if (!built) return;
    const toast = tState.callbacks.toast || (() => {});
    const toastWithActions = tState.callbacks.toastWithActions || toast;

    try {
      let data = built.svgText;
      if (format === "png") {
        data = await svgToPngDataURL(built.svgText, built.width, built.height);
      }
      const res = await fetch("/api/topology/save", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ format, data }),
      });
      const out = await res.json();
      if (out.cancelled) return;
      if (out.error) throw new Error(out.error);
      if (out.saved && out.path) {
        toastWithActions(`Exported Topology ${format.toUpperCase()} (${Math.round(out.bytes / 1024)} KB)`, out.path);
      }
    } catch (err) {
      toast(`Topology export failed: ${err.message}`, "err");
    }
  }

  function svgToPngDataURL(svgText, width, height) {
    return new Promise((resolve, reject) => {
      const scale = width > 2400 ? 1 : 2; // Crisp Retina PNG without exceeding canvas limits
      const img = new Image();
      const blob = new Blob([svgText], { type: "image/svg+xml;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      img.onload = () => {
        const canvas = document.createElement("canvas");
        canvas.width = Math.round(width * scale);
        canvas.height = Math.round(height * scale);
        const ctx = canvas.getContext("2d");
        ctx.scale(scale, scale);
        ctx.drawImage(img, 0, 0);
        URL.revokeObjectURL(url);
        resolve(canvas.toDataURL("image/png"));
      };
      img.onerror = (e) => {
        URL.revokeObjectURL(url);
        reject(new Error("PNG render failed"));
      };
      img.src = url;
    });
  }

  function svgEl(tag, attrs) {
    const el = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      Object.entries(attrs).forEach(([k, v]) => el.setAttribute(k, String(v)));
    }
    return el;
  }

  function clip(s, max) {
    s = String(s || "");
    return s.length > max ? s.slice(0, max - 1) + "…" : s;
  }

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  return { init, loadFromServer, onViewShown };
})();
