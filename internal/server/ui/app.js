(() => {
  "use strict";

  const state = {
    view: "setup",
    switches: [],
    subnets: [],
    selectedSubnets: new Set(),
    profiles: [],
    savedNetworks: [],
    activeSnapshot: null, // SavedNetworkMeta when viewing a loaded snapshot
    scanning: false,
    summary: null,
    selectedSwitchId: "ALL",
    selectedPortName: null,
    tableFilter: "connected", // connected | all | unmatched
    searchQuery: "",
    collapseUplinks: true,
    editingSwitchIdx: -1,
    testStatus: {}, // id -> { state, msg }
    selectedFreeSubnet: null,
    freeIpMode: "list", // list | grid | used
    freeIpSearch: "",
    freeIpFrom: 1,
    freeIpTo: 254,
  };

  const $ = (id) => document.getElementById(id);

  // ==================== INITIALIZATION ====================
  async function init() {
    bindEvents();
    connectSSE();
    await Promise.all([loadSubnets(), loadProfiles(), loadSavedNetworks(), loadExistingResults()]);
    renderSwitchList();
    updateBadges();
  }

  function bindEvents() {
    // View tabs
    $("tabSetup").addEventListener("click", () => switchView("setup"));
    $("tabResults").addEventListener("click", () => switchView("results"));
    $("tabTopology").addEventListener("click", () => switchView("topology"));
    $("tabFreeIps").addEventListener("click", () => switchView("freeips"));
    $("btnEmptyGoSetup").addEventListener("click", () => switchView("setup"));
    $("btnTopoGoSetup").addEventListener("click", () => switchView("setup"));
    $("btnFreeIpGoSetup").addEventListener("click", () => switchView("setup"));
    $("btnDemoToSetup").addEventListener("click", () => switchView("setup"));

    // Demo buttons
    $("btnLoadDemo").addEventListener("click", loadDemoData);
    $("btnEmptyDemo").addEventListener("click", loadDemoData);
    $("btnTopoDemo").addEventListener("click", loadDemoData);
    $("btnFreeIpDemo").addEventListener("click", loadDemoData);

    // Initialize interactive topology module
    if (window.AdviceTopology) {
      window.AdviceTopology.init({
        toast,
        toastWithActions,
        onOpenSwitch: (switchId) => {
          if (!switchId) return;
          state.selectedSwitchId = switchId;
          state.selectedPortName = null;
          switchView("results");
          renderSwitchTabs();
          renderRackVisualizer();
          renderPortInspector();
          renderPortTable();
        },
      });
    }

    // Save Network Snapshots
    $("btnSaveNetwork").addEventListener("click", openSaveNetModal);
    $("btnCloseSaveNet").addEventListener("click", () => $("saveNetModal").classList.add("hidden"));
    $("btnCancelSaveNet").addEventListener("click", () => $("saveNetModal").classList.add("hidden"));
    $("btnConfirmSaveNet").addEventListener("click", () => saveCurrentNetwork(false));
    $("btnSaveNetToFile").addEventListener("click", () => saveCurrentNetwork(true));
    $("snName").addEventListener("keydown", (e) => { if (e.key === "Enter") saveCurrentNetwork(false); });
    $("snNotes").addEventListener("keydown", (e) => { if (e.key === "Enter") saveCurrentNetwork(false); });
    $("btnImportNetworkFile").addEventListener("click", importNetworkFile);

    // Password eye toggle + Clear All + Switch Jump + Global Escape
    $("btnToggleDefPass").addEventListener("click", () => {
      const inp = $("defPass");
      inp.type = inp.type === "password" ? "text" : "password";
    });
    $("btnClearSwitches").addEventListener("click", () => {
      if (!confirm(`Clear all ${state.switches.length} switches from the scan list?`)) return;
      state.switches = [];
      state.testStatus = {};
      renderSwitchList();
      updateBadges();
    });
    $("switchJumpSelect").addEventListener("change", (e) => {
      state.selectedSwitchId = e.target.value;
      state.selectedPortName = null;
      renderSwitchTabs();
      renderRackVisualizer();
      renderPortInspector();
      renderPortTable();
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        $("switchModal").classList.add("hidden");
        $("bulkModal").classList.add("hidden");
        $("saveNetModal").classList.add("hidden");
        $("autoLabelModal").classList.add("hidden");
        $("exportPopover").classList.add("hidden");
      }
    });
    $("btnSnapRescan").addEventListener("click", () => {
      if (!state.switches.length) {
        toast("This snapshot has no switch targets saved; add switches on Setup.", "err");
        switchView("setup");
        return;
      }
      startScan();
    });
    $("btnSnapExportFile").addEventListener("click", () => {
      if (state.activeSnapshot) {
        $("snName").value = state.activeSnapshot.name || "";
        $("snNotes").value = state.activeSnapshot.notes || "";
      }
      saveCurrentNetwork(true);
    });

    // Scan CTA
    $("btnScanNow").addEventListener("click", () => {
      if (state.scanning) cancelScan();
      else startScan();
    });

    // Export popover
    $("btnExportMenu").addEventListener("click", (e) => {
      e.stopPropagation();
      const hasData = !!state.summary;
      $("exportReadyPane").classList.toggle("hidden", !hasData);
      $("exportEmptyPane").classList.toggle("hidden", hasData);
      $("exportPopover").classList.toggle("hidden");
    });
    document.addEventListener("click", (e) => {
      if (!$("exportPopover").contains(e.target) && !$("btnExportMenu").contains(e.target)) {
        $("exportPopover").classList.add("hidden");
      }
    });
    $("btnDoExportSave").addEventListener("click", () => exportExcel(false));
    $("btnDoExportQuick").addEventListener("click", () => exportExcel(true));
    $("btnPopScanNow").addEventListener("click", () => {
      $("exportPopover").classList.add("hidden");
      startScan();
    });
    $("btnPopDemo").addEventListener("click", () => {
      $("exportPopover").classList.add("hidden");
      loadDemoData();
    });
    $("btnExpCatToggle").addEventListener("click", () => {
      $("expCatGrid").classList.toggle("hidden");
    });
    $("btnExpClearCreds").addEventListener("click", () => {
      EXP_CRED_IDS.forEach((id) => { $(id).value = ""; });
      try { localStorage.removeItem(EXP_CRED_STORAGE_KEY); } catch (_) {}
      toast("Cleared Excel auto-fill credentials.", "ok");
    });
    loadSavedExportCreds();
    EXP_CRED_IDS.forEach((id) => {
      $(id).addEventListener("input", persistExportCreds);
    });

    // Defaults & Switches
    $("btnApplyDefaults").addEventListener("click", applyDefaultsToAll);
    $("btnAutoDiscover").addEventListener("click", autoDiscoverSwitches);
    $("btnAddSwitch").addEventListener("click", () => openSwitchModal(-1));
    $("btnQuickAdd").addEventListener("click", quickAddSwitch);
    $("qaHost").addEventListener("keydown", (e) => { if (e.key === "Enter") quickAddSwitch(); });
    $("qaName").addEventListener("keydown", (e) => { if (e.key === "Enter") quickAddSwitch(); });

    // Profiles
    $("btnSaveProfile").addEventListener("click", saveCurrentProfile);
    $("profileSelect").addEventListener("change", onProfileSelected);
    $("btnDeleteProfile").addEventListener("click", deleteSelectedProfile);

    // Subnets & Router
    $("btnRefreshSubnets").addEventListener("click", loadSubnets);
    $("btnAddCidr").addEventListener("click", addCustomCidr);
    $("customCidr").addEventListener("keydown", (e) => { if (e.key === "Enter") addCustomCidr(); });
    $("optActiveSweep").addEventListener("change", (e) => {
      $("subnetBox").style.opacity = e.target.checked ? "1" : "0.45";
    });
    $("optRouterEnabled").addEventListener("change", (e) => {
      $("routerFields").classList.toggle("hidden", !e.target.checked);
    });

    // Switch Edit Modal
    $("mSnmpVer").addEventListener("change", toggleSnmpV3Fields);
    $("btnCloseModal").addEventListener("click", closeSwitchModal);
    $("btnCancelModal").addEventListener("click", closeSwitchModal);
    $("btnSaveModal").addEventListener("click", saveSwitchFromModal);

    // Bulk Import Modal
    $("btnBulkImport").addEventListener("click", () => {
      $("bulkText").value = "";
      $("bulkModal").classList.remove("hidden");
      $("bulkText").focus();
    });
    $("btnCloseBulk").addEventListener("click", () => $("bulkModal").classList.add("hidden"));
    $("btnCancelBulk").addEventListener("click", () => $("bulkModal").classList.add("hidden"));
    $("btnDoBulk").addEventListener("click", importBulkSwitches);

    // Results Table Controls
    $("tableSearch").addEventListener("input", (e) => {
      state.searchQuery = e.target.value.trim();
      $("btnClearSearch").classList.toggle("hidden", !state.searchQuery);
      renderPortTable();
    });
    $("btnClearSearch").addEventListener("click", () => {
      $("tableSearch").value = "";
      state.searchQuery = "";
      $("btnClearSearch").classList.add("hidden");
      renderPortTable();
    });
    document.querySelectorAll(".filter-pills .pill").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".filter-pills .pill").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.tableFilter = btn.dataset.filter;
        renderPortTable();
      });
    });
    $("chkCollapseUplinks").addEventListener("change", (e) => {
      state.collapseUplinks = e.target.checked;
      renderPortTable();
    });
    $("btnClearPortFilter").addEventListener("click", () => {
      state.selectedPortName = null;
      renderRackVisualizer();
      renderPortInspector();
      renderPortTable();
    });

    // Hardware Port Controls & Auto-Label
    $("btnPcPoeRestart").addEventListener("click", () => runSelectedPortAction("poe_restart"));
    $("btnPcPoeToggle").addEventListener("click", () => {
      const p = getSelectedPortObj();
      if (!p) return;
      runSelectedPortAction(p.poeEnabled ? "poe_disable" : "poe_enable");
    });
    $("btnPcPortToggle").addEventListener("click", () => {
      const p = getSelectedPortObj();
      if (!p) return;
      const isDown = String(p.adminStatus || "").toLowerCase() === "down";
      runSelectedPortAction(isDown ? "port_enable" : "port_disable");
    });
    $("btnPcSetDesc").addEventListener("click", () => runSelectedPortAction("set_description"));
    $("pcDescInput").addEventListener("keydown", (e) => { if (e.key === "Enter") runSelectedPortAction("set_description"); });
    $("btnPcSetVlan").addEventListener("click", () => runSelectedPortAction("set_vlan"));
    $("pcVlanInput").addEventListener("keydown", (e) => { if (e.key === "Enter") runSelectedPortAction("set_vlan"); });
    $("btnPcToggleCreds").addEventListener("click", () => {
      $("pcCredsRow").classList.toggle("hidden");
    });
    $("btnSaveSwitchCfg").addEventListener("click", saveActiveSwitchConfig);
    $("btnAutoLabelPorts").addEventListener("click", openAutoLabelModal);
    $("btnCloseAutoLabel").addEventListener("click", () => $("autoLabelModal").classList.add("hidden"));
    $("btnCancelAutoLabel").addEventListener("click", () => $("autoLabelModal").classList.add("hidden"));
    $("btnConfirmAutoLabel").addEventListener("click", applyAutoLabels);

    // Available IPs View Controls
    $("freeIpSearch").addEventListener("input", (e) => {
      state.freeIpSearch = e.target.value.trim();
      $("btnClearFipSearch").classList.toggle("hidden", !state.freeIpSearch);
      renderFreeIpsDisplay();
    });
    $("btnClearFipSearch").addEventListener("click", () => {
      $("freeIpSearch").value = "";
      state.freeIpSearch = "";
      $("btnClearFipSearch").classList.add("hidden");
      renderFreeIpsDisplay();
    });
    const onRangeChange = () => {
      const a = Math.max(1, Math.min(254, Number($("freeIpFrom").value) || 1));
      const b = Math.max(1, Math.min(254, Number($("freeIpTo").value) || 254));
      state.freeIpFrom = Math.min(a, b);
      state.freeIpTo = Math.max(a, b);
      renderFreeIpsDisplay();
    };
    $("freeIpFrom").addEventListener("input", onRangeChange);
    $("freeIpTo").addEventListener("input", onRangeChange);
    $("fipModePills").querySelectorAll(".pill").forEach((btn) => {
      btn.addEventListener("click", () => {
        $("fipModePills").querySelectorAll(".pill").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.freeIpMode = btn.dataset.fipmode;
        renderFreeIpsDisplay();
      });
    });
    $("fipNextCard").addEventListener("click", () => {
      const ip = $("fipKpiNext").textContent.trim();
      if (ip && ip !== "—" && ip !== "None") copyText(ip, `Copied next free IP: ${ip}`);
    });
    $("btnCopyNext5").addEventListener("click", () => {
      const ips = getFilteredFreeIPs().slice(0, 5);
      if (!ips.length) { toast("No available IPs match the current filter.", "err"); return; }
      copyText(ips.join("\n"), `Copied next ${ips.length} available IP(s)`);
    });
    $("btnCopyAllFree").addEventListener("click", () => {
      const ips = getFilteredFreeIPs();
      if (!ips.length) { toast("No available IPs match the current filter.", "err"); return; }
      copyText(ips.join("\n"), `Copied all ${ips.length} available IP(s)`);
    });
    $("btnVerifyActiveSubnet").addEventListener("click", verifyActiveSubnetLive);
    $("btnVerifyNoticeSubnet").addEventListener("click", verifyActiveSubnetLive);
  }

  function switchView(v) {
    state.view = v;
    $("tabSetup").classList.toggle("active", v === "setup");
    $("tabResults").classList.toggle("active", v === "results");
    $("tabTopology").classList.toggle("active", v === "topology");
    $("tabFreeIps").classList.toggle("active", v === "freeips");
    $("viewSetup").classList.toggle("active", v === "setup");
    $("viewResults").classList.toggle("active", v === "results");
    $("viewTopology").classList.toggle("active", v === "topology");
    $("viewFreeIps").classList.toggle("active", v === "freeips");
    if (v === "topology" && window.AdviceTopology) {
      window.AdviceTopology.onViewShown();
    }
  }

  function updateBadges() {
    $("badgeSwitchCount").textContent = String(state.switches.length);
    const devCount = state.summary ? (state.summary.accessDevices || state.summary.totalDevices) : 0;
    $("badgeDeviceCount").textContent = String(devCount);
    let totalFree = 0;
    if (state.summary && state.summary.subnets) {
      state.summary.subnets.forEach((s) => { totalFree += s.availableCount || 0; });
    }
    $("badgeFreeIpCount").textContent = String(totalFree);
    $("btnExportMenu").style.opacity = state.summary ? "1" : "0.72";
    $("btnSaveNetwork").style.opacity = state.summary ? "1" : "0.62";
  }

  // ==================== SUBNETS & PROFILES ====================
  async function loadSubnets() {
    try {
      const res = await fetch("/api/subnets");
      const list = (await res.json()) || [];
      state.subnets = list;
      state.selectedSubnets.clear();
      list.forEach((s) => state.selectedSubnets.add(s.cidr));
      renderSubnets();
    } catch (err) {
      console.error(err);
    }
  }

  function renderSubnets() {
    const el = $("subnetList");
    if (!state.subnets.length) {
      el.innerHTML = `<div class="subnet-meta">No local IPv4 subnets detected. Add a CIDR below.</div>`;
      return;
    }
    el.innerHTML = state.subnets
      .map((s) => {
        const checked = state.selectedSubnets.has(s.cidr) ? "checked" : "";
        return `
          <div class="subnet-item">
            <label>
              <input type="checkbox" data-cidr="${esc(s.cidr)}" ${checked} />
              <span class="mono"><strong>${esc(s.cidr)}</strong></span>
            </label>
            <span class="subnet-meta">${esc(s.interfaceName)} &bull; ${s.hostCount} hosts</span>
          </div>`;
      })
      .join("");
    el.querySelectorAll("input[type=checkbox]").forEach((cb) => {
      cb.addEventListener("change", () => {
        if (cb.checked) state.selectedSubnets.add(cb.dataset.cidr);
        else state.selectedSubnets.delete(cb.dataset.cidr);
      });
    });
  }

  function addCustomCidr() {
    const raw = $("customCidr").value.trim();
    if (!raw) return;
    const cidr = raw.includes("/") ? raw : raw + "/24";
    if (!state.subnets.some((s) => s.cidr === cidr)) {
      state.subnets.push({ interfaceName: "Custom", localIp: "", cidr, hostCount: 254 });
    }
    state.selectedSubnets.add(cidr);
    $("customCidr").value = "";
    renderSubnets();
  }

  async function loadProfiles() {
    try {
      const res = await fetch("/api/profiles");
      state.profiles = (await res.json()) || [];
      renderProfileSelect();
    } catch (_) {}
  }

  function renderProfileSelect() {
    const sel = $("profileSelect");
    const prev = sel.value;
    sel.innerHTML = `<option value="">Load Profile (${state.profiles.length})...</option>` +
      state.profiles.map((p) => `<option value="${esc(p.name)}">${esc(p.name)} (${p.switches.length} sw)</option>`).join("");
    if (prev && state.profiles.some((p) => p.name === prev)) sel.value = prev;
    $("btnDeleteProfile").classList.toggle("hidden", !sel.value);
  }

  async function saveCurrentProfile() {
    if (!state.switches.length) {
      toast("Add at least one switch before saving a profile.", "err");
      return;
    }
    const name = prompt("Enter a site profile name (saved in portable JSON next to the app):", $("profileSelect").value || "Main Office");
    if (!name || !name.trim()) return;
    try {
      const payload = {
        name: name.trim(),
        switches: state.switches,
        options: buildScanOptions(),
      };
      const res = await fetch("/api/profiles", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      state.profiles = await res.json();
      renderProfileSelect();
      $("profileSelect").value = name.trim();
      $("btnDeleteProfile").classList.remove("hidden");
      toast(`Profile "${name.trim()}" saved.`, "ok");
    } catch (err) {
      toast("Failed to save profile: " + err.message, "err");
    }
  }

  function onProfileSelected() {
    const name = $("profileSelect").value;
    $("btnDeleteProfile").classList.toggle("hidden", !name);
    if (!name) return;
    const prof = state.profiles.find((p) => p.name === name);
    if (!prof) return;
    state.switches = JSON.parse(JSON.stringify(prof.switches || []));
    if (prof.options) {
      $("optLocalArp").checked = !!prof.options.useLocalArp;
      $("optActiveSweep").checked = !!prof.options.activeArpSweep;
      $("optResolveDns").checked = !!prof.options.resolveDns;
      $("optFingerprint").checked = prof.options.fingerprintDevices !== false;
      if (prof.options.uplinkThreshold) $("optUplinkThresh").value = prof.options.uplinkThreshold;
      if (prof.options.timeoutSeconds) $("optTimeout").value = prof.options.timeoutSeconds;
      if (prof.options.routerArp) {
        const r = prof.options.routerArp;
        $("optRouterEnabled").checked = !!r.enabled;
        $("routerFields").classList.toggle("hidden", !r.enabled);
        $("rtrHost").value = r.host || "";
        $("rtrProto").value = r.protocol || "auto";
        $("rtrComm").value = r.snmpCommunity || "public";
        $("rtrUser").value = r.username || "";
        $("rtrPass").value = r.password || "";
      }
    }
    renderSwitchList();
    updateBadges();
    toast(`Loaded profile "${prof.name}" (${state.switches.length} switches).`, "ok");
  }

  async function deleteSelectedProfile() {
    const name = $("profileSelect").value;
    if (!name) return;
    if (!confirm(`Delete saved profile "${name}"?`)) return;
    const res = await fetch(`/api/profiles?name=${encodeURIComponent(name)}`, { method: "DELETE" });
    state.profiles = await res.json();
    $("profileSelect").value = "";
    renderProfileSelect();
    toast(`Deleted profile "${name}".`, "ok");
  }

  // ==================== SWITCH ROSTER MANAGEMENT ====================
  function getDefaultCreds() {
    return {
      protocol: $("defProto").value || "auto",
      username: $("defUser").value.trim() || "admin",
      password: $("defPass").value,
      snmpVersion: "2c",
      snmpCommunity: $("defCommunity").value.trim() || "public",
    };
  }

  async function autoDiscoverSwitches() {
    const btn = $("btnAutoDiscover");
    const subnets = Array.from(state.selectedSubnets);
    if (!subnets.length) {
      toast("Select or add at least one subnet on the right to Auto-Discover switches.", "err");
      return;
    }
    const d = getDefaultCreds();
    btn.disabled = true;
    btn.textContent = "Discovering...";
    appendLog(nowTime(), "info", `Auto-discovering managed switches on ${subnets.join(", ")} (SNMP: ${d.snmpCommunity})...`);
    try {
      const res = await fetch("/api/discover-switches", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ subnets, community: d.snmpCommunity }),
      });
      const found = (await res.json()) || [];
      let added = 0;
      for (const sw of found) {
        if (state.switches.some((x) => x.host === sw.host)) continue;
        state.switches.push({
          id: "sw-" + Date.now() + "-" + Math.random().toString(36).slice(2, 6) + added,
          name: sw.name || `SW-${sw.host.split(".").pop()}`,
          host: sw.host,
          deviceRole: sw.deviceRole || "switch",
          protocol: d.protocol,
          username: d.username,
          password: d.password,
          snmpVersion: "2c",
          snmpCommunity: d.snmpCommunity,
        });
        state.testStatus[state.switches[state.switches.length - 1].id] = {
          state: "ok",
          msg: `${sw.model}${sw.location ? " • " + sw.location : ""}`,
        };
        added++;
      }
      renderSwitchList();
      updateBadges();
      if (found.length === 0) {
        appendLog(nowTime(), "warn", "No SNMP switches discovered on selected subnets. Try adding the switch management subnet (e.g. 192.168.66.0/24).");
        toast("No switches found on selected subnets. Add the management CIDR on the right.", "err");
      } else {
        appendLog(nowTime(), "ok", `Auto-discovered ${found.length} switch(es) (${added} newly added).`);
        toast(`Discovered ${found.length} switch(es)! (${added} added)`, "ok");
      }
    } catch (err) {
      toast("Auto-discover failed: " + err.message, "err");
    } finally {
      btn.disabled = false;
      btn.textContent = "Auto-Discover";
    }
  }

  function applyDefaultsToAll() {
    const d = getDefaultCreds();
    state.switches.forEach((s) => {
      s.protocol = d.protocol;
      s.username = d.username;
      s.password = d.password;
      s.snmpCommunity = d.snmpCommunity;
    });
    renderSwitchList();
    toast(`Applied default credentials to ${state.switches.length} switch(es).`, "ok");
  }

  function quickAddSwitch() {
    const host = $("qaHost").value.trim();
    if (!host) {
      $("qaHost").focus();
      return;
    }
    const name = $("qaName").value.trim() || `SW-${host.split(".").pop()}`;
    const d = getDefaultCreds();
    state.switches.push({
      id: "sw-" + Date.now() + "-" + Math.random().toString(36).slice(2, 6),
      name,
      host,
      protocol: d.protocol,
      username: d.username,
      password: d.password,
      snmpVersion: d.snmpVersion,
      snmpCommunity: d.snmpCommunity,
    });
    $("qaHost").value = "";
    $("qaName").value = "";
    $("qaHost").focus();
    renderSwitchList();
    updateBadges();
  }

  function importBulkSwitches() {
    const lines = $("bulkText").value.split(/\r?\n/);
    const d = getDefaultCreds();
    let added = 0;
    for (const raw of lines) {
      const line = raw.trim();
      if (!line || line.startsWith("#")) continue;
      const parts = line.split(/[,\t;]+/).map((p) => p.trim());
      const host = parts[0];
      if (!host) continue;
      const name = parts[1] || `SW-${host.split(".").pop()}`;
      state.switches.push({
        id: "sw-" + Date.now() + "-" + Math.random().toString(36).slice(2, 6) + added,
        name,
        host,
        protocol: d.protocol,
        username: d.username,
        password: d.password,
        snmpVersion: d.snmpVersion,
        snmpCommunity: d.snmpCommunity,
      });
      added++;
    }
    $("bulkModal").classList.add("hidden");
    renderSwitchList();
    updateBadges();
    if (added > 0) toast(`Added ${added} switch(es).`, "ok");
  }

  function renderSwitchList() {
    const list = $("switchList");
    $("btnClearSwitches").classList.toggle("hidden", state.switches.length < 2);
    if (!state.switches.length) {
      list.innerHTML = `
        <div class="switch-empty">
          <strong>No switches added yet.</strong><br/>
          Enter a switch IP below, use <strong>Bulk Paste IPs</strong>, or click <strong>Demo</strong> in the top bar to preview immediately.
        </div>`;
      return;
    }
    list.innerHTML = state.switches
      .map((s, idx) => {
        const ts = state.testStatus[s.id] || {};
        const ledCls = ts.state || "";
        const msgCls = ts.state === "ok" ? "ok" : ts.state === "err" ? "err" : "";
        const msg = ts.msg || (s.snmpVersion === "3" ? `SNMPv3 (${s.snmpv3User || "—"})` : `Comm: ${s.snmpCommunity || "public"} • User: ${s.username || "admin"}`);
        const roleBadge = s.deviceRole === "firewall"
          ? `<span class="badge badge-forti-fw">FIREWALL</span> `
          : (s.deviceRole === "fortiswitch" ? `<span class="badge badge-forti-sw">FORTISWITCH</span> ` : "");
        return `
          <div class="switch-row">
            <span class="sw-led ${ledCls}"></span>
            <div class="sw-name" title="${esc(s.name)}">${roleBadge}${esc(s.name)}</div>
            <div class="sw-host">${esc(s.host)}</div>
            <div class="sw-proto">${esc(s.protocol || "auto")}</div>
            <div class="sw-test-msg ${msgCls}" title="${esc(msg)}">${esc(msg)}</div>
            <div class="sw-actions">
              <button class="btn btn-xs btn-outline" data-act="test" data-idx="${idx}">Test</button>
              <button class="btn btn-xs btn-outline" data-act="edit" data-idx="${idx}">Edit</button>
              <button class="btn btn-xs btn-ghost-danger" data-act="del" data-idx="${idx}">&times;</button>
            </div>
          </div>`;
      })
      .join("");

    list.querySelectorAll("button[data-act]").forEach((btn) => {
      const idx = Number(btn.dataset.idx);
      const act = btn.dataset.act;
      btn.addEventListener("click", () => {
        if (act === "test") testSingleSwitch(idx);
        else if (act === "edit") openSwitchModal(idx);
        else if (act === "del") {
          state.switches.splice(idx, 1);
          renderSwitchList();
          updateBadges();
        }
      });
    });
  }

  async function testSingleSwitch(idx) {
    const sw = state.switches[idx];
    if (!sw) return;
    state.testStatus[sw.id] = { state: "testing", msg: "Connecting..." };
    renderSwitchList();
    try {
      const res = await fetch("/api/test-switch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(sw),
      });
      const data = await res.json();
      if (data.ok) {
        state.testStatus[sw.id] = { state: "ok", msg: `${data.protocol}: ${data.info}` };
        toast(`${sw.name}: Connected via ${data.protocol}`, "ok");
      } else {
        state.testStatus[sw.id] = { state: "err", msg: data.error || "Connection failed" };
        toast(`${sw.name}: ${data.error || "Connection failed"}`, "err");
      }
    } catch (err) {
      state.testStatus[sw.id] = { state: "err", msg: err.message };
    }
    renderSwitchList();
  }

  // Modal helpers
  function openSwitchModal(idx) {
    state.editingSwitchIdx = idx;
    const d = getDefaultCreds();
    const sw = idx >= 0 ? state.switches[idx] : {
      name: "", host: "", protocol: d.protocol, username: d.username, password: d.password,
      enablePassword: "", snmpVersion: "2c", snmpCommunity: d.snmpCommunity,
    };
    $("modalTitle").textContent = idx >= 0 ? `Edit Switch — ${sw.name || sw.host}` : "Add Managed Switch";
    $("mName").value = sw.name || "";
    $("mHost").value = sw.host || "";
    $("mProto").value = sw.protocol || "auto";
    $("mSnmpVer").value = sw.snmpVersion || "2c";
    $("mUser").value = sw.username || "";
    $("mPass").value = sw.password || "";
    $("mEnablePass").value = sw.enablePassword || "";
    $("mCommunity").value = sw.snmpCommunity || "public";
    $("mWriteCommunity").value = sw.snmpWriteCommunity || "";
    $("mSnmpPort").value = sw.snmpPort || "";
    $("mSshPort").value = sw.sshPort || "";
    $("mTelnetPort").value = sw.telnetPort || "";
    $("mV3User").value = sw.snmpv3User || "";
    $("mV3Auth").value = sw.snmpv3Auth || "SHA";
    $("mV3AuthKey").value = sw.snmpv3AuthKey || "";
    $("mV3Priv").value = sw.snmpv3Priv || "AES";
    $("mV3PrivKey").value = sw.snmpv3PrivKey || "";
    toggleSnmpV3Fields();
    $("switchModal").classList.remove("hidden");
    $("mHost").focus();
  }

  function closeSwitchModal() { $("switchModal").classList.add("hidden"); }

  function toggleSnmpV3Fields() {
    const isV3 = $("mSnmpVer").value === "3";
    $("mSnmpV3Group").classList.toggle("hidden", !isV3);
  }

  function saveSwitchFromModal() {
    const host = $("mHost").value.trim();
    if (!host) {
      toast("Switch IP / Hostname is required.", "err");
      return;
    }
    const item = {
      id: state.editingSwitchIdx >= 0 ? state.switches[state.editingSwitchIdx].id : "sw-" + Date.now(),
      name: $("mName").value.trim() || `SW-${host.split(".").pop()}`,
      host,
      protocol: $("mProto").value,
      snmpVersion: $("mSnmpVer").value,
      username: $("mUser").value.trim(),
      password: $("mPass").value,
      enablePassword: $("mEnablePass").value,
      snmpCommunity: $("mCommunity").value.trim(),
      snmpWriteCommunity: $("mWriteCommunity").value.trim(),
      snmpPort: Number($("mSnmpPort").value) || 0,
      sshPort: Number($("mSshPort").value) || 0,
      telnetPort: Number($("mTelnetPort").value) || 0,
      snmpv3User: $("mV3User").value.trim(),
      snmpv3Auth: $("mV3Auth").value,
      snmpv3AuthKey: $("mV3AuthKey").value,
      snmpv3Priv: $("mV3Priv").value,
      snmpv3PrivKey: $("mV3PrivKey").value,
    };
    if (state.editingSwitchIdx >= 0) state.switches[state.editingSwitchIdx] = item;
    else state.switches.push(item);
    closeSwitchModal();
    renderSwitchList();
    updateBadges();
  }

  // ==================== SCAN EXECUTION & SSE ====================
  function buildScanOptions() {
    return {
      subnets: Array.from(state.selectedSubnets),
      useLocalArp: $("optLocalArp").checked,
      activeArpSweep: $("optActiveSweep").checked,
      resolveDns: $("optResolveDns").checked,
      fingerprintDevices: $("optFingerprint").checked,
      uplinkThreshold: Math.max(2, Number($("optUplinkThresh").value) || 4),
      timeoutSeconds: Math.max(3, Number($("optTimeout").value) || 10),
      routerArp: {
        enabled: $("optRouterEnabled").checked,
        host: $("rtrHost").value.trim(),
        protocol: $("rtrProto").value,
        snmpCommunity: $("rtrComm").value.trim(),
        username: $("rtrUser").value.trim(),
        password: $("rtrPass").value,
      },
    };
  }

  function connectSSE() {
    const es = new EventSource("/api/scan/events");
    es.onmessage = (evt) => {
      try {
        const ev = JSON.parse(evt.data);
        if (ev.type === "log") {
          appendLog(ev.timestamp, ev.level || "info", ev.message);
        } else if (ev.type === "progress") {
          setProgress(ev.percent, ev.stage);
        } else if (ev.type === "complete" && ev.summary) {
          setScanningUI(false);
          setProgress(100, "COMPLETE");
          $("telemetryLed").className = "status-led ok";
          state.activeSnapshot = null;
          applySummary(ev.summary);
          switchView("results");
          toast(`Scan finished: ${ev.summary.accessMatched}/${ev.summary.accessDevices} access devices matched. Click "Save Network" to keep this scan!`, "ok");
        }
      } catch (_) {}
    };
  }

  async function startScan() {
    if (!state.switches.length) {
      toast("Add at least one switch first (or click Auto-Discover / Demo).", "err");
      switchView("setup");
      return;
    }
    switchView("setup");
    clearLog();
    setScanningUI(true);
    setProgress(3, "INITIALIZING");
    appendLog(nowTime(), "info", `Launching scan for ${state.switches.length} switch(es)...`);

    try {
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ switches: state.switches, options: buildScanOptions() }),
      });
      if (!res.ok) {
        const err = await res.json();
        throw new Error(err.error || "Failed to start scan");
      }
    } catch (err) {
      setScanningUI(false);
      appendLog(nowTime(), "err", err.message);
      toast(err.message, "err");
    }
  }

  async function cancelScan() {
    await fetch("/api/scan/cancel", { method: "POST" });
    appendLog(nowTime(), "warn", "Cancellation requested...");
  }

  function setScanningUI(active) {
    state.scanning = active;
    const btn = $("btnScanNow");
    btn.classList.toggle("scanning", active);
    $("scanBtnText").textContent = active ? "Stop Scan" : "Scan Switches";
    $("telemetryLed").className = active ? "status-led active" : "status-led";
  }

  function setProgress(pct, stage) {
    $("progressFill").style.width = `${Math.min(100, Math.max(0, pct || 0))}%`;
    if (stage) $("telemetryStage").textContent = stage;
  }

  function clearLog() { $("telemetryLog").innerHTML = ""; }

  function appendLog(ts, level, msg) {
    const el = $("telemetryLog");
    const div = document.createElement("div");
    div.className = `log-line ${level}`;
    div.innerHTML = `<span class="ts">[${esc(ts)}]</span>${esc(msg)}`;
    el.appendChild(div);
    el.scrollTop = el.scrollHeight;
  }

  async function loadDemoData() {
    try {
      const res = await fetch("/api/demo", { method: "POST" });
      const sum = await res.json();
      state.activeSnapshot = null;
      applySummary(sum);
      switchView("results");
      toast("Loaded 3-switch Demo Network. Click any port, open Topology Map, or Export Excel!", "ok");
    } catch (err) {
      toast("Failed to load demo: " + err.message, "err");
    }
  }

  // ==================== SAVED NETWORK SNAPSHOTS ====================
  async function loadSavedNetworks() {
    try {
      const res = await fetch("/api/networks");
      state.savedNetworks = (await res.json()) || [];
      renderSavedNetworks();
    } catch (_) {}
  }

  function renderSavedNetworks() {
    const el = $("savedNetList");
    const hint = $("savedNetHint");
    $("savedNetCount").textContent = String(state.savedNetworks.length);
    if (!state.savedNetworks.length) {
      el.classList.add("hidden");
      if (hint) hint.classList.remove("hidden");
      return;
    }
    el.classList.remove("hidden");
    if (hint) hint.classList.add("hidden");
    el.innerHTML = state.savedNetworks
      .map((n) => {
        const dt = n.scannedAt ? new Date(n.scannedAt).toLocaleString([], { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" }) : "";
        const poe = n.totalPoeWatts > 0 ? ` • ${n.totalPoeWatts.toFixed(0)}W` : "";
        const activeCls = state.activeSnapshot && state.activeSnapshot.id === n.id ? "active-snap" : "";
        return `
          <div class="saved-net-chip ${activeCls}">
            <div class="saved-net-info" data-open-net="${esc(n.id)}" title="${esc(n.notes || "Click to open saved network")}">
              <div class="saved-net-name">${esc(n.name)}</div>
              <div class="saved-net-meta">${n.switchCount} sw &bull; ${n.accessDevices} dev${esc(poe)} &bull; ${esc(dt)}</div>
            </div>
            <button class="btn btn-xs btn-ink" data-open-net="${esc(n.id)}">Open</button>
            <button class="btn btn-xs btn-ghost-danger" data-del-net="${esc(n.id)}" title="Delete saved network">&times;</button>
          </div>`;
      })
      .join("");

    el.querySelectorAll("[data-open-net]").forEach((btn) => {
      btn.addEventListener("click", () => openSavedNetwork(btn.dataset.openNet));
    });
    el.querySelectorAll("[data-del-net]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        deleteSavedNetwork(btn.dataset.delNet);
      });
    });
  }

  function openSaveNetModal() {
    if (!state.summary) {
      toast("Run a scan (or load Demo) first before saving a network.", "err");
      return;
    }
    $("snName").value = state.activeSnapshot?.name || $("profileSelect").value || `Site ${new Date().toISOString().slice(0, 10)}`;
    $("snNotes").value = state.activeSnapshot?.notes || "";
    $("saveNetModal").classList.remove("hidden");
    $("snName").focus();
    $("snName").select();
  }

  async function saveCurrentNetwork(toFile) {
    const name = $("snName").value.trim() || `Site ${new Date().toISOString().slice(0, 10)}`;
    const notes = $("snNotes").value.trim();
    $("saveNetModal").classList.add("hidden");

    const payload = {
      name,
      notes,
      switches: state.switches,
      options: buildScanOptions(),
    };
    try {
      if (toFile) {
        const res = await fetch("/api/networks/export-file", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const data = await res.json();
        if (data.cancelled) return;
        if (data.error) throw new Error(data.error);
        toastWithActions(`Exported network snapshot (${Math.round(data.bytes / 1024)} KB)`, data.path);
      } else {
        const res = await fetch("/api/networks", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const data = await res.json();
        if (data.error) throw new Error(data.error);
        state.savedNetworks = data.networks || [];
        state.activeSnapshot = data.saved;
        renderSavedNetworks();
        updateSnapshotBanner();
        toast(`Saved network "${name}" to library!`, "ok");
      }
    } catch (err) {
      toast("Failed to save network: " + err.message, "err");
    }
  }

  async function openSavedNetwork(id) {
    try {
      const res = await fetch("/api/networks/load", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id }),
      });
      const snap = await res.json();
      if (snap.error) throw new Error(snap.error);
      applyLoadedSnapshot(snap);
      toast(`Loaded saved network "${snap.name}" (${snap.switchCount} switches) — no re-scan needed!`, "ok");
    } catch (err) {
      toast("Failed to open saved network: " + err.message, "err");
    }
  }

  async function importNetworkFile() {
    try {
      const res = await fetch("/api/networks/import-file", { method: "POST" });
      const data = await res.json();
      if (data.cancelled) return;
      if (data.error) throw new Error(data.error);
      if (data.networks) {
        state.savedNetworks = data.networks;
        renderSavedNetworks();
      }
      if (data.loaded) {
        applyLoadedSnapshot(data.loaded);
        toast(`Imported & opened "${data.loaded.name}"!`, "ok");
      }
    } catch (err) {
      toast("Import failed: " + err.message, "err");
    }
  }

  function applyLoadedSnapshot(snap) {
    state.activeSnapshot = {
      id: snap.id,
      name: snap.name,
      notes: snap.notes,
      savedAt: snap.savedAt,
      scannedAt: snap.scannedAt,
      switchCount: snap.switchCount,
      accessDevices: snap.accessDevices,
      totalPoeWatts: snap.totalPoeWatts,
    };
    if (snap.switches && snap.switches.length) {
      state.switches = JSON.parse(JSON.stringify(snap.switches));
      renderSwitchList();
    }
    if (snap.options) {
      $("optLocalArp").checked = !!snap.options.useLocalArp;
      $("optActiveSweep").checked = !!snap.options.activeArpSweep;
      $("optResolveDns").checked = !!snap.options.resolveDns;
      $("optFingerprint").checked = snap.options.fingerprintDevices !== false;
      if (snap.options.uplinkThreshold) $("optUplinkThresh").value = snap.options.uplinkThreshold;
      if (snap.options.timeoutSeconds) $("optTimeout").value = snap.options.timeoutSeconds;
    }
    renderSavedNetworks();
    applySummary(snap.summary);
    switchView("results");
  }

  async function deleteSavedNetwork(id) {
    const item = state.savedNetworks.find((n) => n.id === id);
    if (!confirm(`Delete saved network "${item ? item.name : id}"?`)) return;
    const res = await fetch(`/api/networks?id=${encodeURIComponent(id)}`, { method: "DELETE" });
    state.savedNetworks = (await res.json()) || [];
    if (state.activeSnapshot && state.activeSnapshot.id === id) {
      state.activeSnapshot = null;
      updateSnapshotBanner();
    }
    renderSavedNetworks();
    toast("Deleted saved network.", "ok");
  }

  function updateSnapshotBanner() {
    const el = $("snapshotBanner");
    if (!state.activeSnapshot) {
      el.classList.add("hidden");
      return;
    }
    const dt = state.activeSnapshot.scannedAt
      ? new Date(state.activeSnapshot.scannedAt).toLocaleString()
      : "";
    const note = state.activeSnapshot.notes ? ` — ${state.activeSnapshot.notes}` : "";
    $("snapshotBannerText").innerHTML = `<strong>SAVED NETWORK:</strong> ${esc(state.activeSnapshot.name)}${esc(note)} &bull; <span class="mono">Scanned ${esc(dt)}</span>`;
    el.classList.remove("hidden");
  }

  async function loadExistingResults() {
    try {
      const res = await fetch("/api/results");
      const data = await res.json();
      if (data.summary) applySummary(data.summary);
    } catch (_) {}
  }

  // ==================== RESULTS, VISUALIZER & TABLE ====================
  function applySummary(sum) {
    state.summary = sum;
    state.selectedPortName = null;
    // Show sectioned All-Switches table by default when multiple switches exist; click any switch tab for its 1U rack faceplate!
    const okList = (sum.switches || []).filter((s) => s.success);
    state.selectedSwitchId = okList.length === 1 ? okList[0].id : "ALL";

    $("emptyResults").classList.add("hidden");
    $("resultsContent").classList.remove("hidden");
    $("demoBanner").classList.toggle("hidden", !sum.isDemo);
    updateSnapshotBanner();

    renderKPIs();
    renderFortinetSection();
    renderSwitchTabs();
    renderRackVisualizer();
    renderPortInspector();
    renderPortTable();
    renderFreeIpsView();
    updateBadges();
    if (window.AdviceTopology) {
      window.AdviceTopology.loadFromServer(sum);
    }
  }

  function renderKPIs() {
    const s = state.summary;
    if (!s) return;
    $("kpiSwitches").textContent = `${s.successCount} / ${s.totalSwitches}`;
    $("kpiSwitchesSub").textContent = s.failedCount > 0 ? `${s.failedCount} failed` : `Completed in ${(s.durationMs / 1000).toFixed(1)}s`;

    $("kpiPorts").textContent = `${s.activePorts} / ${s.totalPorts}`;
    const util = s.totalPorts > 0 ? Math.round((s.activePorts * 100) / s.totalPorts) : 0;
    $("kpiPortsSub").textContent = `${util}% ports active`;

    const accDev = s.accessDevices || 0;
    const accMatched = s.accessMatched || 0;
    const pct = accDev > 0
      ? Math.round((accMatched * 100) / accDev)
      : (s.totalDevices > 0 ? Math.round((s.matchedDevices * 100) / s.totalDevices) : 0);
    $("kpiMatch").textContent = `${pct}%`;
    $("kpiMatchSub").textContent = accDev > 0
      ? `${accMatched}/${accDev} access devices matched (${s.arpCacheSize} ARP)`
      : `${s.matchedDevices} of ${s.totalDevices} MACs matched (${s.arpCacheSize} ARP)`;

    let totalW = 0, poePorts = 0;
    (s.switches || []).forEach((sw) => {
      totalW += sw.totalPoeWatts || 0;
      poePorts += sw.poePorts || 0;
    });
    $("kpiPoe").textContent = `${totalW.toFixed(1)} W`;
    $("kpiPoeSub").textContent = `${poePorts} PoE active port(s)`;
  }

  function isFortinetSwitchUI(sw) {
    if (!sw) return false;
    if (sw.isFortinet || sw.deviceRole === "firewall" || sw.deviceRole === "fortiswitch") return true;
    if (String(sw.manufacturer || "").toLowerCase() === "fortinet") return true;
    const hay = `${sw.model || ""} ${sw.sysDescr || ""} ${sw.serialNumber || ""}`.toLowerCase();
    if (hay.includes("fortigate") || hay.includes("fortiswitch") || hay.includes("fortinet") || hay.includes("fortiwifi")) return true;
    const mac = normMacUI(sw.baseMac);
    return ["00:09:0F", "08:5B:0E", "70:4C:A5", "80:80:2C", "90:6C:AC", "AC:71:2E", "D4:76:A0", "E8:1C:BA"].includes(mac.slice(0, 8));
  }

  function getFortiDevicesUI(summary) {
    if (!summary) return [];
    if (summary.fortiDevices && summary.fortiDevices.length) return summary.fortiDevices;
    // Live fallback for older saved snapshots that predate summary.fortiDevices
    const fortinetOUIs = new Set(["00:09:0F", "08:5B:0E", "70:4C:A5", "80:80:2C", "90:6C:AC", "AC:71:2E", "D4:76:A0", "E8:1C:BA"]);
    const out = [];
    const seen = new Set();
    const addIfNew = (fd) => {
      const key = (normMacUI(fd.mac) || fd.host || fd.name || "").toLowerCase();
      if (!key || seen.has(key)) return;
      seen.add(key);
      out.push(fd);
    };
    for (const sw of (summary.switches || [])) {
      if (isFortinetSwitchUI(sw)) {
        const isFw = sw.deviceRole === "firewall" || /fortigate|fortiwifi/i.test(`${sw.model} ${sw.sysDescr} ${sw.name}`);
        addIfNew({
          id: "sw-" + sw.id,
          name: sw.name,
          role: isFw ? "Firewall (FortiGate)" : "FortiSwitch",
          roleKey: isFw ? "firewall" : "fortiswitch",
          host: sw.host,
          mac: normMacUI(sw.baseMac),
          manufacturer: "Fortinet",
          model: sw.model,
          firmware: sw.firmware,
          serialNumber: sw.serialNumber,
          status: sw.success ? "Scanned" : "Scan Failed",
          switchId: sw.id,
          totalPorts: sw.totalPorts,
          activePorts: sw.activePorts,
          totalPoeWatts: sw.totalPoeWatts,
        });
      }
    }
    for (const sw of (summary.switches || [])) {
      if (!sw.success) continue;
      for (const p of (sw.ports || [])) {
        const pDesc = `${sw.name} Port ${p.shortLabel || p.name}`;
        if (p.lldp) {
          const hay = `${p.lldp.systemName || ""} ${p.lldp.systemDesc || ""}`.toLowerCase();
          const cm = normMacUI(p.lldp.chassisId);
          if (hay.includes("forti") || fortinetOUIs.has(cm.slice(0, 8))) {
            const isSw = hay.includes("fortiswitch") || hay.includes("switch");
            addIfNew({
              id: "forti-" + (cm || p.lldp.managementIp || p.lldp.systemName),
              name: p.lldp.systemName || p.lldp.managementIp || "Fortinet",
              role: isSw ? "FortiSwitch" : "Firewall (FortiGate)",
              roleKey: isSw ? "fortiswitch" : "firewall",
              host: p.lldp.managementIp || "",
              mac: cm,
              manufacturer: "Fortinet",
              model: (p.lldp.systemDesc || "").split(",")[0] || (isSw ? "FortiSwitch" : "FortiGate"),
              status: "Detected (LLDP)",
              connectedVia: p.lldp.remotePort ? `${pDesc} -> ${p.lldp.remotePort}` : pDesc,
            });
          }
        }
        for (const d of (p.devices || [])) {
          const hay = `${d.vendor || ""} ${d.model || ""} ${d.hostname || ""} ${d.deviceHint || ""}`.toLowerCase();
          const dm = normMacUI(d.mac);
          if (hay.includes("forti") || fortinetOUIs.has(dm.slice(0, 8))) {
            const isSw = hay.includes("fortiswitch");
            addIfNew({
              id: "forti-" + (dm || d.primaryIp),
              name: d.hostname || d.model || d.primaryIp || "Fortinet",
              role: isSw ? "FortiSwitch" : "Firewall (FortiGate)",
              roleKey: isSw ? "fortiswitch" : "firewall",
              host: d.primaryIp || "",
              mac: dm,
              manufacturer: "Fortinet",
              model: d.model || (isSw ? "FortiSwitch" : "FortiGate"),
              status: "Detected (Network)",
              connectedVia: pDesc,
            });
          }
        }
      }
    }
    return out;
  }

  function renderFortinetSection() {
    const sec = $("fortiSection");
    const grid = $("fortiGrid");
    if (!sec || !grid) return;
    const devs = getFortiDevicesUI(state.summary);
    if (!devs.length) {
      sec.classList.add("hidden");
      grid.innerHTML = "";
      return;
    }
    sec.classList.remove("hidden");
    const fwCount = devs.filter((d) => d.roleKey === "firewall").length;
    const swCount = devs.filter((d) => d.roleKey === "fortiswitch").length;
    const subParts = [];
    if (fwCount) subParts.push(`${fwCount} Firewall${fwCount === 1 ? "" : "s"}`);
    if (swCount) subParts.push(`${swCount} FortiSwitch${swCount === 1 ? "" : "es"}`);
    $("fortiSectionSub").textContent = subParts.join(" • ") || "Core Management";
    $("fortiCountPill").textContent = `${devs.length} device${devs.length === 1 ? "" : "s"}`;

    grid.innerHTML = devs.map((fd, idx) => {
      const isFw = fd.roleKey === "firewall";
      const roleCls = isFw ? "badge-forti-fw" : "badge-forti-sw";
      const roleTxt = isFw ? "FIREWALL" : "FORTISWITCH";
      const metaParts = [];
      if (fd.model) metaParts.push(fd.model);
      if (fd.firmware) metaParts.push(`FW ${cleanMetaUI(fd.firmware)}`);
      if (fd.serialNumber) metaParts.push(`SN ${cleanMetaUI(fd.serialNumber)}`);
      const portMeta = fd.totalPorts > 0
        ? `${fd.activePorts}/${fd.totalPorts} ports up${fd.totalPoeWatts > 0 ? " • " + fd.totalPoeWatts.toFixed(1) + "W PoE" : ""}`
        : (fd.connectedVia ? `Via ${fd.connectedVia}` : "");
      const alreadyListed = fd.host && state.switches.some((x) => x.host === fd.host);
      const actionBtn = fd.switchId
        ? `<button class="btn btn-xs btn-outline forti-act-open" data-swid="${esc(fd.switchId)}">Inspect Ports</button>`
        : (fd.host && !alreadyListed
          ? `<button class="btn btn-xs btn-outline forti-act-add" data-fidx="${idx}" title="Add this Fortinet device to Setup scan list">+ Add to Scan</button>`
          : `<span class="badge badge-hint">${esc(fd.status || "Detected")}</span>`);
      return `
        <div class="forti-card ${fd.switchId && state.selectedSwitchId === fd.switchId ? "active" : ""}">
          <div class="forti-card-top">
            <span class="badge ${roleCls}">${roleTxt}</span>
            <strong class="forti-card-name" title="${esc(fd.name)}">${esc(fd.name || fd.model || roleTxt)}</strong>
            ${fd.host ? `<span class="mono copyable forti-card-ip" data-copy="${esc(fd.host)}" title="Click to copy IP">${esc(fd.host)}</span>` : ""}
          </div>
          <div class="forti-card-meta">${esc(metaParts.join(" • ") || "Fortinet")}</div>
          <div class="forti-card-foot">
            <span class="mono forti-card-mac">${esc(fd.mac || portMeta || fd.status || "")}${fd.mac && portMeta ? " • " + esc(portMeta) : ""}</span>
            ${actionBtn}
          </div>
        </div>`;
    }).join("");

    grid.querySelectorAll(".copyable").forEach((el) => {
      el.addEventListener("click", (e) => {
        e.stopPropagation();
        copyText(el.dataset.copy, `Copied ${el.dataset.copy}`);
      });
    });
    grid.querySelectorAll(".forti-act-open").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.selectedSwitchId = btn.dataset.swid;
        state.selectedPortName = null;
        renderFortinetSection();
        renderSwitchTabs();
        renderRackVisualizer();
        renderPortInspector();
        renderPortTable();
      });
    });
    grid.querySelectorAll(".forti-act-add").forEach((btn) => {
      btn.addEventListener("click", () => {
        const fd = devs[Number(btn.dataset.fidx)];
        if (!fd || !fd.host) return;
        const d = getDefaultCreds();
        state.switches.push({
          id: "sw-" + Date.now() + "-" + Math.random().toString(36).slice(2, 6),
          name: fd.name || (fd.roleKey === "firewall" ? `FG-${fd.host.split(".").pop()}` : `FSW-${fd.host.split(".").pop()}`),
          host: fd.host,
          deviceRole: fd.roleKey || "firewall",
          protocol: d.protocol,
          username: d.username,
          password: d.password,
          snmpVersion: d.snmpVersion,
          snmpCommunity: d.snmpCommunity,
        });
        renderSwitchList();
        renderFortinetSection();
        updateBadges();
        toast(`Added ${fd.name || fd.host} to Setup scan list.`, "ok");
      });
    });
  }

  function renderSwitchTabs() {
    const s = state.summary;
    const el = $("switchTabs");
    const allCls = state.selectedSwitchId === "ALL" ? "active" : "";
    let html = `
      <div class="sw-tab ${allCls}" data-sw="ALL">
        <div>
          <div class="sw-tab-title">All Devices (${s.switches.length})</div>
          <div class="sw-tab-meta">${s.totalDevices} devices &bull; ${s.totalPorts} ports</div>
        </div>
      </div>`;

    s.switches.forEach((sw) => {
      const act = state.selectedSwitchId === sw.id ? "active" : "";
      const errCls = sw.success ? "" : "sw-tab-err";
      const led = sw.success ? "ok" : "err";
      const isForti = isFortinetSwitchUI(sw);
      const fortiCls = isForti ? "sw-tab-forti" : "";
      const roleTag = isForti
        ? (sw.deviceRole === "firewall" ? `<span class="badge badge-forti-fw">FW</span> ` : `<span class="badge badge-forti-sw">FSW</span> `)
        : "";
      const meta = sw.success
        ? `${sw.host} • ${sw.activePorts}/${sw.totalPorts} up • ${sw.protocolUsed}`
        : `${sw.host} • FAILED`;
      html += `
        <div class="sw-tab ${act} ${errCls} ${fortiCls}" data-sw="${esc(sw.id)}">
          <span class="sw-led ${led}"></span>
          <div>
            <div class="sw-tab-title">${roleTag}${esc(sw.name)}</div>
            <div class="sw-tab-meta">${esc(meta)}</div>
          </div>
        </div>`;
    });

    // Populate quick-jump dropdown when scanning > 4 switches
    const jump = $("switchJumpSelect");
    if (s.switches.length > 4) {
      jump.classList.remove("hidden");
      jump.innerHTML = `<option value="ALL">All Switches (${s.switches.length})</option>` +
        s.switches.map((sw) => `<option value="${esc(sw.id)}">${esc(sw.name)} (${esc(sw.host)})${sw.location ? " — " + esc(sw.location) : ""}</option>`).join("");
      jump.value = state.selectedSwitchId;
    } else {
      jump.classList.add("hidden");
    }

    el.innerHTML = html;
    el.querySelectorAll(".sw-tab").forEach((tab) => {
      tab.addEventListener("click", () => {
        state.selectedSwitchId = tab.dataset.sw;
        state.selectedPortName = null;
        renderFortinetSection();
        renderSwitchTabs();
        renderRackVisualizer();
        renderPortInspector();
        renderPortTable();
      });
    });
  }

  function getSelectedSwitch() {
    if (!state.summary || state.selectedSwitchId === "ALL") return null;
    return state.summary.switches.find((sw) => sw.id === state.selectedSwitchId) || null;
  }

  function renderRackVisualizer() {
    const sw = getSelectedSwitch();
    const rack = $("rackUnit");
    if (!sw || !sw.success || !sw.ports || !sw.ports.length) {
      rack.classList.add("hidden");
      return;
    }
    rack.classList.remove("hidden");

    $("rackVendor").textContent = (sw.manufacturer || "SWITCH").toUpperCase();
    $("rackModel").textContent = cleanMetaUI(sw.model) || sw.name;
    $("rackProto").textContent = sw.protocolUsed || "SNMP";
    const rackFw = cleanMetaUI(sw.firmware);
    $("rackSpecs").innerHTML = `
      <span>IP: <b>${esc(sw.host)}</b></span>
      ${rackFw ? `<span>FW: <b>${esc(rackFw)}</b></span>` : ""}
      ${sw.uptime ? `<span>UP: <b>${esc(sw.uptime)}</b></span>` : ""}
      <span>ACTIVE: <b>${sw.activePorts}/${sw.totalPorts}</b></span>
    `;
    const poeMeter = $("rackPoeMeter");
    if (sw.totalPoeWatts > 0 || sw.poeBudgetWatts > 0) {
      poeMeter.classList.remove("hidden");
      const budget = sw.poeBudgetWatts || 0;
      const pct = budget > 0 ? Math.min(100, Math.round((sw.totalPoeWatts * 100) / budget)) : 0;
      $("rackPoeLabel").textContent = budget > 0
        ? `PoE ${sw.totalPoeWatts.toFixed(1)}W / ${budget}W (${pct}%)`
        : `PoE ${sw.totalPoeWatts.toFixed(1)}W`;
      const fill = $("rackPoeFill");
      fill.style.width = `${budget > 0 ? Math.max(4, pct) : 40}%`;
      fill.classList.toggle("high", pct >= 80);
    } else {
      poeMeter.classList.add("hidden");
    }

    const copper = sw.ports.filter((p) => p.mediaType !== "SFP");
    const sfp = sw.ports.filter((p) => p.mediaType === "SFP");

    const renderGroup = (ports, isSfp) => {
      const groupSize = isSfp ? 4 : 8;
      let html = "";
      for (let i = 0; i < ports.length; i += groupSize) {
        const slice = ports.slice(i, i + groupSize);
        html += `<div class="port-group">`;
        slice.forEach((p) => {
          const isUp = p.operStatus === "Up";
          const cls = [
            "port-jack",
            isSfp ? "is-sfp" : "",
            isUp ? (p.isUplink ? "is-uplink" : "is-up") : "",
            state.selectedPortName === p.name ? "selected" : "",
          ].filter(Boolean).join(" ");
          const linkLed = isUp ? (p.isUplink ? "link-uplink" : "link-up") : "";
          const poeLed = p.poeActive || p.poeWatts > 0 ? "poe-on" : "";
          const countPip = p.devices && p.devices.length > 1 ? `<span class="jack-count">${p.devices.length}</span>` : "";
          html += `
            <div class="${cls}" data-port="${esc(p.name)}">
              ${countPip}
              <div class="jack-leds">
                <span class="jack-led ${linkLed}"></span>
                <span class="jack-led ${poeLed}"></span>
              </div>
              <div class="jack-socket"></div>
              <div class="jack-num">${esc(p.shortLabel || String(p.portNumber))}</div>
            </div>`;
        });
        html += `</div>`;
      }
      return html;
    };

    $("copperBank").innerHTML = renderGroup(copper, false);
    const sfpEl = $("sfpBank");
    if (sfp.length > 0) {
      sfpEl.classList.remove("hidden");
      sfpEl.innerHTML = renderGroup(sfp, true);
    } else {
      sfpEl.classList.add("hidden");
      sfpEl.innerHTML = "";
    }

    // Bind click & hover tooltip on every jack
    const portMap = new Map(sw.ports.map((p) => [p.name, p]));
    const directLinks = buildDirectLinkMapUI(state.summary);
    rack.querySelectorAll(".port-jack").forEach((el) => {
      const pName = el.dataset.port;
      const p = portMap.get(pName);
      const dl = directLinks.get(`${sw.id}|${pName}`) || null;
      el.addEventListener("click", () => {
        state.selectedPortName = state.selectedPortName === pName ? null : pName;
        renderRackVisualizer();
        renderPortInspector();
        renderPortTable();
      });
      el.addEventListener("mouseenter", (e) => showPortTooltip(e, p, dl));
      el.addEventListener("mousemove", movePortTooltip);
      el.addEventListener("mouseleave", hidePortTooltip);
    });
  }

  function showPortTooltip(e, p, directLink) {
    if (!p) return;
    const tt = $("portTooltip");
    const firstDev = p.devices && p.devices[0];
    let devHtml = `<div class="tt-sub">Empty / No learned MAC</div>`;
    if (directLink && directLink.dev) {
      const d = directLink.dev;
      const mdl = d.model || (directLink.viaLLDP && p.lldp && p.lldp.systemDesc ? cleanMikroTikModelUI(p.lldp.systemDesc) : "");
      const rem = directLink.remoteSwitches && directLink.remoteSwitches.length ? ` • -> ${directLink.remoteSwitches[0]}` : "";
      devHtml = `
        <div class="tt-ip">LINK: ${esc(d.primaryIp || "Unmatched IP")} &bull; ${esc(cleanVendorUI(d.vendor))}${mdl ? " " + esc(mdl) : ""}</div>
        <div class="tt-sub">${esc(d.mac || "")}${esc(rem)} (${(p.devices || []).length} MACs)</div>`;
    } else if (p.isUplink) {
      devHtml = `<div class="tt-ip">UPLINK &bull; ${p.devices.length} MAC(s)</div><div class="tt-sub">${esc(p.uplinkNote || "")}</div>`;
    } else if (firstDev) {
      const more = p.devices.length > 1 ? ` (+${p.devices.length - 1} more)` : "";
      const mdl = firstDev.model ? ` • ${firstDev.model}` : "";
      devHtml = `
        <div class="tt-ip">${esc(firstDev.primaryIp || "Unmatched IP")} ${esc(more)}</div>
        <div class="tt-sub">${esc(firstDev.hostname || firstDev.vendor)}${esc(mdl)} &bull; ${esc(firstDev.mac)}</div>`;
    }
    const poe = p.poeWatts > 0 ? ` • PoE ${p.poeWatts.toFixed(1)}W` : (p.poeActive ? " • PoE On" : "");
    tt.innerHTML = `
      <div class="tt-head">${esc(p.name)} ${p.description ? "— " + esc(p.description) : ""}</div>
      <div class="tt-sub">${esc(p.operStatus)} • ${esc(p.speedLabel)} • VLAN ${esc(p.vlan || "1")}${esc(poe)}</div>
      ${devHtml}
    `;
    tt.classList.remove("hidden");
    movePortTooltip(e);
  }

  function movePortTooltip(e) {
    const tt = $("portTooltip");
    const x = Math.min(window.innerWidth - 310, e.clientX + 14);
    const y = Math.min(window.innerHeight - 110, e.clientY + 14);
    tt.style.left = x + "px";
    tt.style.top = y + "px";
  }

  function hidePortTooltip() { $("portTooltip").classList.add("hidden"); }

  function renderPortInspector() {
    const sw = getSelectedSwitch();
    const box = $("portInspector");
    if (!sw || !state.selectedPortName) {
      box.classList.add("hidden");
      return;
    }
    const p = sw.ports.find((x) => x.name === state.selectedPortName);
    if (!p) {
      box.classList.add("hidden");
      return;
    }
    box.classList.remove("hidden");
    $("inspPortName").textContent = p.name;
    $("inspPortDesc").textContent = p.description || (p.isUplink ? "Uplink / Trunk Port" : "Access Port");
    const poe = p.poeWatts > 0
      ? ` • PoE ${p.poeWatts.toFixed(1)}W${p.poeCurrentMa ? " (" + p.poeCurrentMa + "mA)" : ""}`
      : (p.poeActive ? " • PoE Active" : "");
    $("inspPortMeta").textContent = `${p.operStatus} • ${p.speedLabel} • ${p.mediaType} • VLAN ${p.vlan || "1"}${poe}`;

    let chips = "";
    if (p.lldp) {
      chips += `
        <div class="insp-chip">
          <strong>LLDP: ${esc(p.lldp.systemName || p.lldp.chassisId)}</strong>
          <span>Remote Port: ${esc(p.lldp.remotePort || "—")} ${p.lldp.managementIp ? "• Mgmt IP: " + esc(p.lldp.managementIp) : ""}</span>
        </div>`;
    }
    if (p.devices && p.devices.length) {
      p.devices.forEach((d) => {
        const mdl = d.model ? ` • <b>${esc(d.model)}</b>` : "";
        chips += `
          <div class="insp-chip">
            <strong>${esc(d.primaryIp || "Unmatched IP")} &nbsp; ${esc(d.mac)}</strong>
            <span>${esc(d.hostname || d.deviceHint || "Device")} • ${esc(d.vendor)}${mdl} • VLAN ${esc(d.vlan || p.vlan)}</span>
          </div>`;
      });
    } else {
      chips += `<div class="insp-chip"><strong>No active devices on this port</strong><span>Link status: ${esc(p.operStatus)}</span></div>`;
    }
    $("inspPortBody").innerHTML = chips;
    syncPortControlsBar(sw, p);
  }

  function getSelectedPortObj() {
    const sw = getSelectedSwitch();
    if (!sw || !state.selectedPortName) return null;
    return (sw.ports || []).find((x) => x.name === state.selectedPortName) || null;
  }

  function syncPortControlsBar(sw, p) {
    const isSfp = String(p.mediaType || "").toUpperCase() === "SFP";
    const isAdminDown = String(p.adminStatus || "").toLowerCase() === "down";
    const poeRestartBtn = $("btnPcPoeRestart");
    const poeToggleBtn = $("btnPcPoeToggle");
    const portToggleBtn = $("btnPcPortToggle");

    poeRestartBtn.disabled = isSfp;
    poeToggleBtn.disabled = isSfp;
    poeRestartBtn.title = isSfp
      ? "SFP / Fiber ports do not supply PoE"
      : (p.isUplink ? "WARNING: Uplink port — power-cycle PoE" : "Power-cycle PoE on this port (Off -> wait -> On)");

    poeToggleBtn.textContent = p.poeEnabled ? "PoE Off" : "PoE On";
    poeToggleBtn.classList.toggle("btn-warn-outline", !!p.poeEnabled);
    portToggleBtn.textContent = isAdminDown ? "Enable Port" : "Disable Port";
    portToggleBtn.classList.toggle("btn-ghost-danger", !isAdminDown);

    $("pcDescInput").value = p.description || "";
    const vlanNum = parseInt(p.vlan, 10);
    $("pcVlanInput").value = Number.isFinite(vlanNum) && vlanNum > 0 ? String(vlanNum) : "";
  }

  function collectWriteCreds() {
    return {
      snmpWriteCommunity: $("pcSnmpWrite").value.trim(),
      username: $("pcCliUser").value.trim(),
      password: $("pcCliPass").value,
      saveConfig: $("pcSaveCfg").checked,
      waitSeconds: Math.max(2, Math.min(15, Number($("pcPoeWait").value) || 4)),
    };
  }

  function setPortControlButtonsBusy(busy, activeAction) {
    const ids = ["btnPcPoeRestart", "btnPcPoeToggle", "btnPcPortToggle", "btnPcSetDesc", "btnPcSetVlan"];
    ids.forEach((id) => { $(id).disabled = busy; });
    if (busy && activeAction === "poe_restart") {
      $("btnPcPoeRestart").textContent = "Cycling PoE...";
    } else if (!busy) {
      $("btnPcPoeRestart").innerHTML = "&#9889; Restart PoE";
    }
  }

  function applyUpdatedSwitchToState(updatedSw) {
    if (!updatedSw || !state.summary || !state.summary.switches) return;
    const idx = state.summary.switches.findIndex((x) => x.id === updatedSw.id);
    if (idx >= 0) {
      state.summary.switches[idx] = updatedSw;
    }
    // Recompute summary activePorts
    let act = 0;
    state.summary.switches.forEach((s) => { act += s.activePorts || 0; });
    state.summary.activePorts = act;

    renderKPIs();
    renderSwitchTabs();
    renderRackVisualizer();
    renderPortInspector();
    renderPortTable();
  }

  async function runSelectedPortAction(action) {
    const sw = getSelectedSwitch();
    const p = getSelectedPortObj();
    if (!sw || !p) return;

    const creds = collectWriteCreds();
    const payload = {
      switchId: sw.id,
      portNumber: p.portNumber,
      portName: p.name,
      ifIndex: p.ifIndex || p.portNumber,
      action,
      ...creds,
    };

    if (action === "set_description") {
      payload.description = $("pcDescInput").value.trim();
    } else if (action === "set_vlan") {
      const v = parseInt($("pcVlanInput").value, 10);
      if (!Number.isFinite(v) || v < 1 || v > 4094) {
        toast("Enter a valid VLAN ID (1–4094).", "err");
        return;
      }
      payload.vlan = v;
    }

    // Safety confirmations for disruptive actions (extra strong warning on uplinks!)
    const devNote = (p.devices && p.devices[0])
      ? ` (${p.devices[0].model || p.devices[0].deviceHint || p.devices[0].primaryIp || p.devices[0].mac})`
      : "";
    if (action === "poe_restart") {
      const warn = p.isUplink ? "WARNING: This is an UPLINK port!\n\n" : "";
      if (!confirm(`${warn}Power-cycle PoE on ${sw.name} ${p.name}${devNote}?\n\nPoE will turn OFF for ${creds.waitSeconds}s and then turn back ON.`)) return;
    } else if (action === "poe_disable") {
      const warn = p.isUplink ? "WARNING: This is an UPLINK port!\n\n" : "";
      if (!confirm(`${warn}Turn OFF PoE power on ${sw.name} ${p.name}${devNote}?`)) return;
    } else if (action === "port_disable") {
      const warn = p.isUplink ? "WARNING: This is an UPLINK port! Disabling it may disconnect downstream switches.\n\n" : "";
      if (!confirm(`${warn}Admin-DISABLE ${sw.name} ${p.name}${devNote}?`)) return;
    } else if (action === "set_vlan" && p.isUplink) {
      if (!confirm(`WARNING: ${p.name} is an UPLINK port!\n\nChange its access VLAN to ${payload.vlan}?`)) return;
    }

    setPortControlButtonsBusy(true, action);
    try {
      const res = await fetch("/api/port/action", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!data.ok) {
        if (/noAccess|notWritable|auth|password|Write Credentials|SNMP error/i.test(data.error || "")) {
          $("pcCredsRow").classList.remove("hidden");
        }
        throw new Error(data.error || "Port action failed");
      }
      if (data.updatedSwitch) {
        applyUpdatedSwitchToState(data.updatedSwitch);
      }
      toast(data.message || "Port action completed.", "ok");
    } catch (err) {
      toast(err.message, "err");
    } finally {
      setPortControlButtonsBusy(false, action);
      const refreshedSw = getSelectedSwitch();
      const refreshedP = getSelectedPortObj();
      if (refreshedSw && refreshedP) syncPortControlsBar(refreshedSw, refreshedP);
    }
  }

  async function saveActiveSwitchConfig() {
    const sw = getSelectedSwitch();
    if (!sw) return;
    if (!confirm(`Save running configuration to startup flash on ${sw.name} (${sw.host})?`)) return;
    const btn = $("btnSaveSwitchCfg");
    btn.disabled = true;
    btn.textContent = "Saving...";
    try {
      const creds = collectWriteCreds();
      const res = await fetch("/api/port/action", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ switchId: sw.id, action: "save_config", ...creds }),
      });
      const data = await res.json();
      if (!data.ok) {
        $("pcCredsRow").classList.remove("hidden");
        throw new Error(data.error || "Save config failed");
      }
      toast(data.message || `Saved config on ${sw.name}.`, "ok");
    } catch (err) {
      toast(err.message, "err");
    } finally {
      btn.disabled = false;
      btn.textContent = "Save Config";
    }
  }

  function cleanMetaUI(v) {
    const s = String(v || "").trim();
    if (!s || s === "<nil>" || s.toLowerCase() === "nil" || s.toLowerCase() === "advice <nil>") return "";
    return s.replace(/\s*<nil>\s*/gi, "").trim();
  }

  function cleanMikroTikModelUI(desc) {
    const first = String(desc || "").split(",")[0].trim();
    return first.replace(/^(?:mikrotik\s+)?routeros\s+[0-9][^\s]*(?:\s*\([^)]*\))?\s*/i, "").replace(/^mikrotik\s+/i, "").trim();
  }

  function normMacUI(raw) {
    const hex = String(raw || "").replace(/[^0-9a-fA-F]/g, "").toUpperCase();
    if (hex.length !== 12) return "";
    return hex.match(/.{2}/g).join(":");
  }

  function fallbackOUIInfo(mac) {
    const m = normMacUI(mac);
    if (m.length < 8) return null;
    const pfx = m.slice(0, 8);
    const map = {
      "6C:63:F8": { vendor: "Ubiquiti Networks", hint: "Wireless Link" },
      "00:27:22": { vendor: "Ubiquiti Networks", hint: "Wireless Link" },
      "D0:21:F9": { vendor: "Ubiquiti Networks", hint: "Wireless Link" },
      "D0:EA:11": { vendor: "MikroTik", hint: "Router" },
      "30:56:0F": { vendor: "Gigabyte", hint: "Client PC / Server" },
      "C4:B2:5B": { vendor: "Ruijie Networks", hint: "Switch / Router" },
    };
    return map[pfx] || null;
  }

  function enrichDevUI(raw) {
    if (!raw) return raw;
    if (raw.vendor && raw.vendor !== "Unknown") return raw;
    const fb = fallbackOUIInfo(raw.mac);
    if (!fb) return raw;
    return { ...raw, vendor: fb.vendor, deviceHint: raw.deviceHint || fb.hint };
  }

  function isSwitchLikeUI(d, lldp) {
    const ml = String((d && d.model) || "").toLowerCase();
    const dl = String((d && d.deviceHint) || "").toLowerCase();
    if (ml.startsWith("crs") || ml.startsWith("css") || ml.startsWith("usw") || ml.startsWith("edgeswitch") || dl === "switch") return true;
    if (lldp && lldp.systemDesc && lldp.systemDesc.toLowerCase().includes("switch") && !lldp.systemDesc.toLowerCase().includes("mikrotik")) return true;
    return false;
  }

  function isWirelessLinkCandUI(d, lldp) {
    if (isSwitchLikeUI(d, lldp)) return false;
    const hay = `${(d && d.vendor) || ""} ${(d && d.deviceHint) || ""} ${(d && d.model) || ""} ${(lldp && lldp.systemName) || ""} ${(lldp && lldp.systemDesc) || ""}`.toLowerCase();
    return ["wireless link", "ubiquiti", "ubnt", "mikrotik", "routeros", "cambium", "siklu", "mimosa", "radwin", "ceragon", "airfiber", "airmax", "wave nano", "cubeg", "wireless wire"].some((k) => hay.includes(k));
  }

  function ipv4Same24DistUI(a, b) {
    const pa = String(a || "").trim().split(".");
    const pb = String(b || "").trim().split(".");
    if (pa.length !== 4 || pb.length !== 4) return null;
    if (pa[0] !== pb[0] || pa[1] !== pb[1] || pa[2] !== pb[2]) return null;
    return Math.abs(Number(pa[3]) - Number(pb[3]));
  }

  function buildDirectLinkMapUI(summary) {
    const directLinks = new Map(); // "swId|portName" -> { dev, remoteSwitches, viaLLDP }
    if (!summary || !summary.switches) return directLinks;

    const swBaseMacs = new Map();
    const swHosts = new Map();
    const swNames = new Map();
    const accessOwners = new Map();
    const claimedMacs = new Map();

    for (const sw of summary.switches) {
      swNames.set(sw.id, sw.name);
      const bm = normMacUI(sw.baseMac);
      if (bm) swBaseMacs.set(bm, sw.id);
      if (sw.host) swHosts.set(sw.host.trim(), sw.id);
    }

    const isScannedSwLLDP = (swId, lldp) => {
      if (!lldp) return false;
      const cm = normMacUI(lldp.chassisId);
      if (cm && swBaseMacs.has(cm) && swBaseMacs.get(cm) !== swId) return true;
      const ip = (lldp.managementIp || "").trim();
      if (ip && swHosts.has(ip) && swHosts.get(ip) !== swId) return true;
      return false;
    };

    const findRemoteSws = (swId, p) => {
      const seen = new Set();
      const out = [];
      for (const d of (p.devices || [])) {
        const oid = swBaseMacs.get(normMacUI(d.mac));
        if (oid && oid !== swId && !seen.has(oid)) {
          seen.add(oid);
          out.push(swNames.get(oid) || d.primaryIp || oid);
        }
      }
      return out.sort();
    };

    // Pass 1: access port owners + direct LLDP wireless link radios
    for (const sw of summary.switches) {
      if (!sw.success) continue;
      for (const p of (sw.ports || [])) {
        if (!p.isUplink) {
          for (const d of (p.devices || [])) {
            const m = normMacUI(d.mac);
            if (m) accessOwners.set(m, sw.id);
          }
        }
        if (p.isUplink && p.lldp && !isScannedSwLLDP(sw.id, p.lldp)) {
          const cm = normMacUI(p.lldp.chassisId);
          const mip = (p.lldp.managementIp || "").trim();
          let matched = null;
          for (const raw of (p.devices || [])) {
            if ((cm && normMacUI(raw.mac) === cm) || (mip && raw.primaryIp === mip)) {
              matched = enrichDevUI(raw);
              break;
            }
          }
          if (!matched && (cm || mip)) {
            matched = enrichDevUI({ mac: cm, primaryIp: mip, ips: mip ? [mip] : [], hostname: p.lldp.systemName || "" });
          }
          if (matched && (isWirelessLinkCandUI(matched, p.lldp) || ((p.poeWatts > 0 || p.poeActive) && !isSwitchLikeUI(matched, p.lldp)))) {
            if (!matched.primaryIp && mip) {
              matched = { ...matched, primaryIp: mip, ips: [mip] };
            }
            directLinks.set(`${sw.id}|${p.name}`, { dev: matched, remoteSwitches: findRemoteSws(sw.id, p), viaLLDP: true });
            const dm = normMacUI(matched.mac);
            if (dm) claimedMacs.set(dm, sw.id);
          }
        }
      }
    }

    // Pass 2: unclaimed wireless link radios on non-LLDP PoE/copper uplink ports
    const cands = [];
    for (const sw of summary.switches) {
      if (!sw.success) continue;
      for (const p of (sw.ports || [])) {
        if (!p.isUplink) continue;
        const portKey = `${sw.id}|${p.name}`;
        if (directLinks.has(portKey) || isScannedSwLLDP(sw.id, p.lldp)) continue;
        if (p.mediaType === "SFP" && !p.poeWatts && !p.poeActive) continue;
        for (const raw of (p.devices || [])) {
          const m = normMacUI(raw.mac);
          if (!m || swBaseMacs.has(m) || claimedMacs.has(m) || accessOwners.has(m)) continue;
          const dev = enrichDevUI(raw);
          if (!isWirelessLinkCandUI(dev, null)) continue;
          let score = (p.poeWatts > 0 || p.poeActive) ? 1000 : 0;
          const dist = ipv4Same24DistUI(sw.host, dev.primaryIp);
          if (dist !== null) score += 300 + (256 - dist);
          score += Math.max(0, 200 - (p.devices || []).length * 2);
          cands.push({ swId: sw.id, portKey, p, dev, mac: m, score });
        }
      }
    }
    cands.sort((a, b) => b.score - a.score || a.mac.localeCompare(b.mac));
    for (const c of cands) {
      if (directLinks.has(c.portKey) || claimedMacs.has(c.mac)) continue;
      directLinks.set(c.portKey, { dev: c.dev, remoteSwitches: findRemoteSws(c.swId, c.p), viaLLDP: false });
      claimedMacs.set(c.mac, c.swId);
    }
    return directLinks;
  }

  function suggestPortLabel(p, directLink) {
    if (directLink && directLink.dev) {
      const d = directLink.dev;
      const vendor = cleanVendorUI(d.vendor);
      const model = d.model || (directLink.viaLLDP && p.lldp && p.lldp.systemDesc ? cleanMikroTikModelUI(p.lldp.systemDesc) : "");
      const parts = [];
      if (model) {
        parts.push(vendor && vendor !== "—" && !model.toLowerCase().includes(vendor.split(" ")[0].toLowerCase()) ? `${vendor} ${model}` : model);
      } else {
        parts.push(vendor && vendor !== "—" ? `${vendor} Link` : "Wireless Link");
      }
      if (d.primaryIp) parts.push(`(.${d.primaryIp.split(".").pop()})`);
      return parts.join(" ").slice(0, 64);
    }
    if (p.isUplink) {
      if (p.lldp && p.lldp.systemName) return `Uplink -> ${p.lldp.systemName}`.slice(0, 64);
      if (p.uplinkNote) return p.uplinkNote.slice(0, 64);
      return "Uplink";
    }
    if (!p.devices || !p.devices.length) return "";
    const d = p.devices[0];
    const parts = [];
    const vendor = cleanVendorUI(d.vendor);
    if (d.model) {
      if (vendor && vendor !== "Unknown" && !d.model.toLowerCase().includes(vendor.split(" ")[0].toLowerCase())) {
        parts.push(`${vendor} ${d.model}`);
      } else {
        parts.push(d.model);
      }
    } else if (d.deviceHint) {
      if (vendor && vendor !== "Unknown" && !d.deviceHint.toLowerCase().includes(vendor.split(" ")[0].toLowerCase())) {
        parts.push(`${vendor} ${d.deviceHint}`);
      } else {
        parts.push(d.deviceHint);
      }
    } else if (d.hostname) {
      parts.push(d.hostname);
    } else if (vendor && vendor !== "Unknown") {
      parts.push(vendor);
    }
    if (d.primaryIp) {
      const last = d.primaryIp.split(".").pop();
      if (parts.length) parts.push(`(.${last})`);
      else parts.push(d.primaryIp);
    }
    return parts.join(" ").slice(0, 64);
  }

  function openAutoLabelModal() {
    const sw = getSelectedSwitch();
    if (!sw) return;
    $("alTitle").textContent = `Auto-Label Ports — ${sw.name} (${sw.host})`;
    const listEl = $("autoLabelList");
    const rows = (sw.ports || []).filter((p) => (p.devices && p.devices.length > 0) || p.lldp);
    if (!rows.length) {
      toast("No connected devices or LLDP neighbors found on this switch to label.", "err");
      return;
    }
    const directLinks = buildDirectLinkMapUI(state.summary);
    listEl.innerHTML = rows
      .map((p) => {
        const dl = directLinks.get(`${sw.id}|${p.name}`) || null;
        const proposed = suggestPortLabel(p, dl);
        const checked = (!p.isUplink || dl) && proposed ? "checked" : "";
        const tag = dl
          ? `<span class="badge badge-poe">Link</span>`
          : (p.isUplink ? `<span class="badge badge-uplink">Uplink</span>` : `<span class="badge badge-up">P${esc(p.shortLabel)}</span>`);
        return `
          <div class="al-row" data-pnum="${p.portNumber}" data-ifidx="${p.ifIndex || p.portNumber}" data-pname="${esc(p.name)}">
            <input type="checkbox" class="al-chk" ${checked} />
            <div class="al-port">${tag}</div>
            <div class="al-cur mono" title="Current description">${esc(p.description || "—")}</div>
            <span class="al-arrow">&rarr;</span>
            <input type="text" class="input input-sm al-inp" maxlength="64" value="${esc(proposed)}" placeholder="Leave blank to skip" />
          </div>`;
      })
      .join("");
    const updateCount = () => {
      const n = listEl.querySelectorAll(".al-chk:checked").length;
      $("alCountNote").textContent = `${n} of ${rows.length} port(s) selected`;
    };
    listEl.querySelectorAll(".al-chk").forEach((c) => c.addEventListener("change", updateCount));
    updateCount();
    $("autoLabelModal").classList.remove("hidden");
  }

  async function applyAutoLabels() {
    const sw = getSelectedSwitch();
    if (!sw) return;
    const items = [];
    $("autoLabelList").querySelectorAll(".al-row").forEach((row) => {
      if (!row.querySelector(".al-chk").checked) return;
      const desc = row.querySelector(".al-inp").value.trim();
      if (!desc) return;
      items.push({
        portNumber: Number(row.dataset.pnum),
        ifIndex: Number(row.dataset.ifidx),
        portName: row.dataset.pname,
        description: desc,
      });
    });
    if (!items.length) {
      toast("Select at least one port with a label to apply.", "err");
      return;
    }

    const btn = $("btnConfirmAutoLabel");
    btn.disabled = true;
    btn.textContent = `Applying (${items.length})...`;
    try {
      const creds = collectWriteCreds();
      const res = await fetch("/api/port/auto-label", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          switchId: sw.id,
          items,
          saveConfig: $("alSaveCfg").checked,
          snmpWriteCommunity: creds.snmpWriteCommunity,
          username: creds.username,
          password: creds.password,
        }),
      });
      const data = await res.json();
      if (!data.ok) {
        throw new Error(data.error || "Auto-label failed");
      }
      if (data.updatedSwitch) {
        applyUpdatedSwitchToState(data.updatedSwitch);
      }
      $("autoLabelModal").classList.add("hidden");
      toast(data.message || `Applied ${data.appliedCount} port label(s).`, "ok");
    } catch (err) {
      toast(err.message, "err");
    } finally {
      btn.disabled = false;
      btn.textContent = "Apply Labels to Switch";
    }
  }

  function renderPortTable() {
    const tbody = $("portTableBody");
    if (!state.summary) return;

    const targetSwitches = state.selectedSwitchId === "ALL"
      ? state.summary.switches
      : state.summary.switches.filter((s) => s.id === state.selectedSwitchId);

    const q = state.searchQuery.toLowerCase();
    const directLinks = buildDirectLinkMapUI(state.summary);
    const fortiDevs = getFortiDevicesUI(state.summary);
    const rows = [];
    let deviceRows = 0;

    // Dedicated Fortinet Network Management summary block at the top of All-Devices table
    if (state.selectedSwitchId === "ALL" && !state.selectedPortName && state.tableFilter !== "unmatched" && fortiDevs.length > 0) {
      const fortiRows = [];
      for (const fd of fortiDevs) {
        const hay = `${fd.name} ${fd.role} ${fd.host} ${fd.mac || ""} ${fd.model || ""} ${fd.serialNumber || ""} ${fd.connectedVia || ""} fortinet firewall fortiswitch`.toLowerCase();
        if (q && !hay.includes(q)) continue;
        const isFw = fd.roleKey === "firewall";
        const roleBadge = isFw
          ? `<span class="badge badge-forti-fw">Firewall</span>`
          : `<span class="badge badge-forti-sw">FortiSwitch</span>`;
        const statusCell = fd.totalPorts > 0
          ? `<span class="mono">${fd.activePorts}/${fd.totalPorts} up</span>${fd.totalPoeWatts > 0 ? ` <span class="badge badge-poe">${fd.totalPoeWatts.toFixed(1)}W</span>` : ""}`
          : `<span class="badge badge-hint">${esc(fd.status || "Detected")}</span>`;
        const noteStr = [
          cleanMetaUI(fd.firmware) ? `FW ${cleanMetaUI(fd.firmware)}` : "",
          cleanMetaUI(fd.serialNumber) ? `SN ${cleanMetaUI(fd.serialNumber)}` : "",
          fd.connectedVia ? `Via ${fd.connectedVia}` : "",
          fd.location || "",
        ].filter(Boolean).join(" • ");
        fortiRows.push(`
          <tr class="row-forti-self">
            <td>${roleBadge}</td>
            <td>${fd.host ? `<strong class="mono copyable" data-copy="${esc(fd.host)}" title="Click to copy IP">${esc(fd.host)}</strong>` : "&mdash;"}</td>
            <td><strong>${esc(fd.name || fd.model || fd.role)}</strong></td>
            <td>Fortinet</td>
            <td class="mono"><strong>${esc(cleanMetaUI(fd.model) || fd.role)}</strong></td>
            <td>${fd.mac ? `<span class="mono copyable" data-copy="${esc(fd.mac)}">${esc(fd.mac)}</span>` : "&mdash;"}</td>
            <td>${statusCell}</td>
            <td>${esc(noteStr || "—")}</td>
          </tr>`);
        deviceRows++;
      }
      if (fortiRows.length > 0) {
        rows.push(`
          <tr class="row-forti-banner">
            <td colspan="8">
              FORTINET NETWORK MANAGEMENT &mdash; FIREWALL &amp; FORTISWITCH
              <span class="sec-meta">${fortiRows.length} management device${fortiRows.length === 1 ? "" : "s"}</span>
            </td>
          </tr>`);
        rows.push(...fortiRows);
      }
    }

    let emittedAccessDivider = false;
    const hasFortiBlock = state.selectedSwitchId === "ALL" && (fortiDevs.length > 0 || targetSwitches.some(isFortinetSwitchUI));

    for (const sw of targetSwitches) {
      const swRows = [];
      const isFortiSw = isFortinetSwitchUI(sw);
      const swRoleLabel = isFortiSw ? (sw.deviceRole === "firewall" ? "Firewall" : "FortiSwitch") : "Switch";
      const selfTrCls = isFortiSw ? "row-forti-self" : "row-switch-self";

      if (!sw.success) {
        swRows.push(`
          <tr class="${selfTrCls}">
            <td class="mono"><strong>${esc(swRoleLabel)}</strong></td>
            <td class="mono">${esc(sw.host)}</td>
            <td colspan="6" style="color:var(--danger);font-weight:600">Connection failed: ${esc(sw.error)}</td>
          </tr>`);
      } else {
        // Row 1 of section: the Switch / Firewall itself (unless filtering to a single port or unmatched MACs)
        const mfg = isFortiSw ? "Fortinet" : (sw.manufacturer || "Advice");
        const swModelClean = cleanMetaUI(sw.model) || (isFortiSw ? swRoleLabel : "Managed Switch");
        const swFwClean = cleanMetaUI(sw.firmware);
        const swSnClean = cleanMetaUI(sw.serialNumber);
        const swHay = `${sw.name} ${sw.location || ""} ${sw.host} ${mfg} ${swModelClean} ${sw.baseMac} ${swRoleLabel} switch`.toLowerCase();
        if (!state.selectedPortName && state.tableFilter !== "unmatched" && (!q || swHay.includes(q))) {
          swRows.push(`
            <tr class="${selfTrCls}">
              <td class="mono"><strong>${esc(swRoleLabel)}</strong></td>
              <td><strong class="mono copyable" data-copy="${esc(sw.host)}" title="Click to copy IP">${esc(sw.host)}</strong></td>
              <td><strong>${esc(swRoleLabel)}</strong>${sw.username ? `<span class="cell-sub">User: ${esc(sw.username)}</span>` : ""}</td>
              <td>${esc(mfg)}</td>
              <td class="mono">${esc(swModelClean)}</td>
              <td>${sw.baseMac ? `<span class="mono copyable" data-copy="${esc(sw.baseMac)}">${esc(sw.baseMac)}</span>` : "&mdash;"}</td>
              <td class="mono">${sw.activePorts}/${sw.totalPorts} up</td>
              <td>${esc([sw.location, swFwClean ? "FW " + swFwClean : "", swSnClean ? "SN " + swSnClean : ""].filter(Boolean).join(" • ") || "—")}</td>
            </tr>`);
        }

        // Ports sorted strictly by PortNumber (1, 2, 3, ...)
        const sortedPorts = [...(sw.ports || [])].sort((a, b) => (a.portNumber || 999) - (b.portNumber || 999));

        for (const p of sortedPorts) {
          if (state.selectedPortName && p.name !== state.selectedPortName) continue;

          const lldpText = p.lldp
            ? `${p.lldp.systemName || p.lldp.chassisId}${p.lldp.remotePort ? " [" + p.lldp.remotePort + "]" : ""}`
            : "";
          const dl = directLinks.get(`${sw.id}|${p.name}`) || null;

          if ((!p.devices || p.devices.length === 0) && !dl) {
            if (state.tableFilter !== "all") continue;
            const hay = `${sw.name} ${sw.host} ${p.name} ${p.portNumber} ${p.description} ${p.vlan} ${lldpText} empty`.toLowerCase();
            if (q && !hay.includes(q)) continue;
            swRows.push(renderRowHTML(sw, p, null, false, lldpText, null));
            deviceRows++;
            continue;
          }

          if (p.isUplink && state.collapseUplinks && !state.selectedPortName && state.tableFilter !== "unmatched") {
            if (dl) {
              const d = dl.dev;
              const ips = (d.ips && d.ips.length) ? d.ips.join(", ") : (d.primaryIp || "");
              const dlModel = d.model || (dl.viaLLDP && p.lldp && p.lldp.systemDesc ? cleanMikroTikModelUI(p.lldp.systemDesc) : "");
              const hay = `${sw.name} ${sw.host} ${p.name} ${p.portNumber} ${p.description} ${ips} ${d.mac || ""} ${d.hostname || ""} ${d.vendor || ""} ${dlModel} ${d.deviceHint || ""} wireless link ${(dl.remoteSwitches || []).join(" ")} ${lldpText}`.toLowerCase();
              if (q && !hay.includes(q)) continue;
              swRows.push(renderRowHTML(sw, p, d, false, lldpText, dl));
              deviceRows++;
              continue;
            }
            const uIp = (p.lldp && p.lldp.managementIp) ? p.lldp.managementIp : "";
            const hay = `${sw.name} ${sw.host} ${p.name} ${p.portNumber} ${p.description} ${p.uplinkNote} ${lldpText} ${uIp} uplink`.toLowerCase();
            if (q && !hay.includes(q)) continue;
            swRows.push(renderRowHTML(sw, p, null, true, lldpText, null));
            deviceRows++;
            continue;
          }

          for (const rawDev of (p.devices || [])) {
            const d = enrichDevUI(rawDev);
            if (state.tableFilter === "unmatched" && d.primaryIp) continue;
            const ips = (d.ips && d.ips.length) ? d.ips.join(", ") : "";
            const hay = `${sw.name} ${sw.host} ${p.name} ${p.portNumber} ${p.description} ${d.vlan || p.vlan} ${ips} ${d.mac} ${d.hostname} ${d.vendor} ${d.model || ""} ${d.deviceHint} ${lldpText}`.toLowerCase();
            if (q && !hay.includes(q)) continue;
            swRows.push(renderRowHTML(sw, p, d, false, lldpText, null));
            deviceRows++;
          }
        }
      }

      if (swRows.length > 0) {
        if (hasFortiBlock && !isFortiSw && !emittedAccessDivider) {
          emittedAccessDivider = true;
          rows.push(`
            <tr class="row-group-divider">
              <td colspan="8">ACCESS &amp; FIELD SWITCHES</td>
            </tr>`);
        }
        const locPart = sw.location ? ` &mdash; ${esc(sw.location)}` : "";
        const poePill = sw.totalPoeWatts > 0
          ? ` &nbsp;<span class="badge badge-poe">${sw.totalPoeWatts.toFixed(1)}W${sw.poeBudgetWatts ? " / " + sw.poeBudgetWatts + "W" : ""}</span>`
          : "";
        const secModel = cleanMetaUI(sw.model);
        const secCls = isFortiSw ? "row-section row-section-forti" : "row-section";
        const roleTag = isFortiSw ? `<span class="badge ${sw.deviceRole === "firewall" ? "badge-forti-fw" : "badge-forti-sw"}" style="margin-right:8px">${esc(swRoleLabel.toUpperCase())}</span>` : "";
        rows.push(`
          <tr class="${secCls}">
            <td colspan="8">
              ${roleTag}${esc(sw.name)}${locPart}
              <span class="sec-meta">${esc(sw.host)} &bull; ${esc(isFortiSw ? "Fortinet" : (sw.manufacturer || ""))} ${esc(secModel)} &bull; ${sw.activePorts}/${sw.totalPorts} ports active</span>${poePill}
            </td>
          </tr>`);
        rows.push(...swRows);
      }
    }

    $("rowCounter").textContent = `${deviceRows} port row${deviceRows === 1 ? "" : "s"}`;
    if (!rows.length) {
      tbody.innerHTML = `<tr><td colspan="8" style="text-align:center;padding:28px;color:var(--ink-muted)">No matching ports or devices for the current filter.</td></tr>`;
      return;
    }
    tbody.innerHTML = rows.join("");

    tbody.querySelectorAll(".copyable").forEach((el) => {
      el.addEventListener("click", () => {
        const val = el.dataset.copy;
        if (val && navigator.clipboard) {
          navigator.clipboard.writeText(val).then(() => toast(`Copied ${val}`, "ok"));
        }
      });
    });
  }

  function cleanVendorUI(v) {
    if (!v || v === "Unknown") return "—";
    if (v === "Advice Electronics") return "Advice";
    if (v === "Advantech (ADAM)") return "Advantech";
    if (v === "Axis Communications") return "Axis";
    if (v === "Ubiquiti Networks") return "Ubiquiti";
    return v;
  }

  function renderRowHTML(sw, p, d, isCollapsedUplink, lldpText, directLink) {
    const trCls = (p.isUplink && !directLink) ? "row-uplink" : (!d ? "row-empty" : "");
    const poeBadge = p.poeWatts > 0
      ? ` <span class="badge badge-poe">${p.poeWatts.toFixed(1)}W</span>`
      : (p.poeActive ? ` <span class="badge badge-poe">PoE</span>` : "");

    const speedCell = `<span class="mono">${esc(p.speedLabel || "—")}</span>${poeBadge}`;
    const portNumLabel = p.portNumber > 0
      ? (p.mediaType === "SFP" ? `${p.portNumber} (SFP)` : `${p.portNumber}`)
      : p.name;
    const portCell = `<strong class="mono">${esc(portNumLabel)}</strong><span class="cell-sub">${esc(p.name)}</span>`;

    if (isCollapsedUplink) {
      const uMac = (p.lldp && p.lldp.chassisId) ? p.lldp.chassisId : "";
      let matchedDev = null;
      if (uMac) {
        const nm = normMacUI(uMac);
        matchedDev = (p.devices || []).find((x) => normMacUI(x.mac) === nm) || null;
      }
      const uIp = (p.lldp && p.lldp.managementIp) || (matchedDev && matchedDev.primaryIp) || `(${(p.devices || []).length} MACs)`;
      const uDev = (p.lldp && p.lldp.systemName)
        ? `Uplink &rarr; ${esc(p.lldp.systemName)}`
        : ((matchedDev && matchedDev.hostname) ? `Uplink &rarr; ${esc(matchedDev.hostname)}` : "Uplink / Trunk");
      const uMfg = (matchedDev && cleanVendorUI(matchedDev.vendor) !== "—")
        ? cleanVendorUI(matchedDev.vendor)
        : (p.lldp && p.lldp.systemName && p.lldp.systemName.toLowerCase().startsWith("switch-") ? "Advice" : "Network");
      const hasRealIp = (p.lldp && p.lldp.managementIp) || (matchedDev && matchedDev.primaryIp);
      return `
        <tr class="${trCls}">
          <td>${portCell}</td>
          <td class="mono">${hasRealIp ? `<strong class="copyable" data-copy="${esc(uIp)}">${esc(uIp)}</strong>` : `<strong>${esc(uIp)}</strong>`}</td>
          <td><span class="badge badge-uplink">${uDev}</span></td>
          <td>${esc(uMfg)}</td>
          <td><span class="badge badge-hint">Uplink (${(p.devices || []).length} MACs)</span></td>
          <td class="mono">${esc(uMac || "—")}</td>
          <td>${speedCell}</td>
          <td>${esc(lldpText || p.uplinkNote || p.description || "—")}</td>
        </tr>`;
    }

    if (!d) {
      return `
        <tr class="${trCls}">
          <td>${portCell}</td>
          <td>&mdash;</td>
          <td><span class="badge badge-empty">Empty</span></td>
          <td>&mdash;</td>
          <td>&mdash;</td>
          <td>&mdash;</td>
          <td>${speedCell}</td>
          <td>${esc(p.description || lldpText || "—")}</td>
        </tr>`;
    }

    const ipText = (d.ips && d.ips.length) ? d.ips.join(", ") : (d.primaryIp || "");
    const ipCell = ipText
      ? `<strong class="mono copyable" data-copy="${esc(d.primaryIp || ipText)}" title="Click to copy IP">${esc(ipText)}</strong>`
      : `<span class="badge badge-unmatched">Unmatched</span>`;

    const isGenericAlias = (s) => /^(?:gi|ge|fa|fe|te|10g|eth|port|sfp)\s?\d+(?:\/\d+){0,2}$/i.test((s || "").trim());
    const customDesc = (p.description && !isGenericAlias(p.description)) ? p.description : "";
    let devName = customDesc || d.deviceHint || d.hostname || (p.lldp && p.lldp.systemName) || "Device";
    if (directLink) {
      const hintLow = String(d.deviceHint || "").toLowerCase();
      devName = customDesc || ((d.deviceHint && hintLow !== "router" && hintLow !== "router / switch" && hintLow !== "ubiquiti device") ? d.deviceHint : "Wireless Link");
    }
    const macCell = d.mac ? `<span class="mono copyable" data-copy="${esc(d.mac)}" title="Click to copy MAC">${esc(d.mac)}</span>` : "&mdash;";
    const mfgCell = cleanVendorUI(d.vendor);
    const lldpMatch = p.lldp && (!normMacUI(p.lldp.chassisId) || normMacUI(p.lldp.chassisId) === normMacUI(d.mac));
    let detectedModel = d.model || ((lldpMatch && p.lldp.systemDesc) ? p.lldp.systemDesc.split(",")[0] : "");
    if (/mikrotik|routeros/i.test(detectedModel)) {
      detectedModel = cleanMikroTikModelUI(detectedModel);
    }
    if (detectedModel.length > 48) detectedModel = detectedModel.slice(0, 48);
    const modelCell = detectedModel
      ? `<strong class="mono">${esc(detectedModel)}</strong>${d.fingerprintSource ? `<span class="cell-sub">${esc(d.fingerprintSource)}</span>` : ""}`
      : (d.deviceHint ? `<span class="badge badge-hint">${esc(d.deviceHint)}</span>` : "—");
    const linkSub = directLink && directLink.remoteSwitches && directLink.remoteSwitches.length
      ? `Link &rarr; ${esc(directLink.remoteSwitches[0])}${directLink.remoteSwitches.length > 1 ? ` (+${directLink.remoteSwitches.length - 1} sw)` : ""}`
      : "";
    const devSub = directLink
      ? (linkSub || `${(p.devices || []).length} MACs behind link`)
      : (d.hostname && d.hostname !== devName ? esc(d.hostname) : "");
    const noteParts = [];
    if (directLink) {
      if (d.hostname && d.hostname !== devName && d.hostname !== detectedModel && d.hostname.toLowerCase() !== "mikrotik") noteParts.push(d.hostname);
      if (directLink.remoteSwitches && directLink.remoteSwitches.length === 1) noteParts.push(`Link -> ${directLink.remoteSwitches[0]}`);
      else if (directLink.remoteSwitches && directLink.remoteSwitches.length > 1) noteParts.push(`Link -> ${directLink.remoteSwitches[0]} (+${directLink.remoteSwitches.length - 1} sw)`);
      if (directLink.viaLLDP && lldpText) noteParts.push(`LLDP: ${lldpText}`);
      if ((p.devices || []).length > 1) noteParts.push(`${p.devices.length} MACs`);
    } else {
      if (d.vlan && d.vlan !== "1") noteParts.push(`VLAN ${d.vlan}`);
      if (lldpMatch && lldpText) noteParts.push(`LLDP: ${lldpText}`);
      if (customDesc && customDesc !== devName) noteParts.push(customDesc);
    }

    return `
      <tr class="${trCls}">
        <td>${portCell}</td>
        <td>${ipCell}</td>
        <td><strong>${esc(devName)}</strong>${devSub ? `<span class="cell-sub">${devSub}</span>` : ""}</td>
        <td>${esc(mfgCell)}</td>
        <td>${modelCell}</td>
        <td>${macCell}</td>
        <td>${speedCell}</td>
        <td>${esc(noteParts.join(" • ") || "—")}</td>
      </tr>`;
  }

  // ==================== AVAILABLE / EMPTY IP ADDRESSES ====================
  function getActiveFreeSubnet() {
    const subs = (state.summary && state.summary.subnets) || [];
    if (!subs.length) return null;
    const found = subs.find((s) => s.cidr === state.selectedFreeSubnet);
    return found || subs[0];
  }

  function lastOctet(ip) {
    const parts = String(ip || "").split(".");
    return parts.length === 4 ? Number(parts[3]) : 0;
  }

  function getFilteredFreeIPs() {
    const sub = getActiveFreeSubnet();
    if (!sub) return [];
    const q = state.freeIpSearch.toLowerCase();
    return (sub.availableIps || []).filter((ip) => {
      const oct = lastOctet(ip);
      if (oct < state.freeIpFrom || oct > state.freeIpTo) return false;
      if (q && !ip.toLowerCase().includes(q)) return false;
      return true;
    });
  }

  function renderFreeIpsView() {
    const subs = (state.summary && state.summary.subnets) || [];
    if (!subs.length) {
      $("emptyFreeIps").classList.remove("hidden");
      $("freeIpsContent").classList.add("hidden");
      return;
    }
    $("emptyFreeIps").classList.add("hidden");
    $("freeIpsContent").classList.remove("hidden");

    if (!state.selectedFreeSubnet || !subs.some((s) => s.cidr === state.selectedFreeSubnet)) {
      state.selectedFreeSubnet = subs[0].cidr;
    }

    const sweptCount = subs.filter((s) => s.swept).length;
    $("fipKpiSubnets").textContent = String(subs.length);
    $("fipKpiSubnetsSub").textContent = sweptCount > 0
      ? `${sweptCount} ARP-swept, ${subs.length - sweptCount} observed`
      : `${subs.length} observed from switches`;

    // Render subnet tabs
    const tabsEl = $("freeIpSubnetTabs");
    tabsEl.innerHTML = subs
      .map((s) => {
        const active = s.cidr === state.selectedFreeSubnet ? "active" : "";
        const utilPct = s.totalUsable > 0 ? Math.round((s.usedCount * 100) / s.totalUsable) : 0;
        const badge = s.swept
          ? `<span class="fip-badge fip-badge-swept">ARP + ICMP</span>`
          : `<span class="fip-badge fip-badge-obs">Observed</span>`;
        return `
          <div class="sw-tab fip-sub-tab ${active}" data-cidr="${esc(s.cidr)}">
            <div>
              <div class="sw-tab-title mono">${esc(s.cidr)} ${badge}</div>
              <div class="sw-tab-meta">${s.availableCount} free &bull; ${s.usedCount} used (${utilPct}%)</div>
              <div class="fip-mini-bar"><div class="fip-mini-fill" style="width:${utilPct}%"></div></div>
            </div>
          </div>`;
      })
      .join("");

    tabsEl.querySelectorAll(".fip-sub-tab").forEach((el) => {
      el.addEventListener("click", () => {
        state.selectedFreeSubnet = el.dataset.cidr;
        renderFreeIpsView();
      });
    });

    renderFreeIpsDisplay();
  }

  function renderFreeIpsDisplay() {
    const sub = getActiveFreeSubnet();
    if (!sub) return;

    const totalAllFree = (state.summary.subnets || []).reduce((acc, s) => acc + (s.availableCount || 0), 0);
    const utilPct = sub.totalUsable > 0 ? ((sub.usedCount * 100) / sub.totalUsable).toFixed(1) : "0.0";
    $("fipKpiFree").textContent = String(sub.availableCount);
    $("fipKpiFreeSub").textContent = `${sub.availableCount} of ${sub.totalUsable} in ${sub.cidr} (${totalAllFree} total)`;
    $("fipKpiUsed").textContent = String(sub.usedCount);
    $("fipKpiUsedSub").textContent = `${utilPct}% utilized in ${sub.cidr}`;

    // Observed notice
    const noticeEl = $("fipObservedNotice");
    noticeEl.classList.toggle("hidden", !!sub.swept);
    if (!sub.swept) $("fipNoticeCidr").textContent = sub.cidr;

    const filteredFree = getFilteredFreeIPs();
    $("fipKpiNext").textContent = filteredFree.length ? filteredFree[0] : "None";
    $("fipKpiNextSub").textContent = filteredFree.length
      ? `Click card to copy • ${filteredFree.length} matching filter`
      : "No free IPs in selected range";

    // Render compact contiguous free ranges bar
    const rangesEl = $("freeIpRangesBar");
    const ranges = sub.freeRanges || [];
    if (!ranges.length) {
      rangesEl.innerHTML = `<span class="fip-range-label">No free ranges in this subnet.</span>`;
    } else {
      const chips = ranges.slice(0, 28).map((r) => {
        const sOct = lastOctet(r.start);
        const eOct = lastOctet(r.end);
        const label = r.count === 1 ? `.${sOct}` : `.${sOct}&ndash;.${eOct} (${r.count})`;
        const active = state.freeIpFrom === sOct && state.freeIpTo === eOct ? "active" : "";
        return `<button class="fip-range-chip mono ${active}" data-s="${sOct}" data-e="${eOct}" title="Click to filter to ${esc(r.start)}${r.count > 1 ? " - " + esc(r.end) : ""}">${label}</button>`;
      }).join("");
      const more = ranges.length > 28 ? `<span class="fip-range-more">+${ranges.length - 28} more blocks</span>` : "";
      const resetBtn = (state.freeIpFrom !== 1 || state.freeIpTo !== 254)
        ? `<button class="fip-range-reset" id="btnResetOctetRange">Reset .1&ndash;.254</button>`
        : "";
      rangesEl.innerHTML = `<span class="fip-range-label">Free Blocks:</span>${chips}${more}${resetBtn}`;

      rangesEl.querySelectorAll(".fip-range-chip").forEach((btn) => {
        btn.addEventListener("click", () => {
          const s = Number(btn.dataset.s);
          const e = Number(btn.dataset.e);
          if (state.freeIpFrom === s && state.freeIpTo === e) {
            state.freeIpFrom = 1;
            state.freeIpTo = 254;
          } else {
            state.freeIpFrom = s;
            state.freeIpTo = e;
          }
          $("freeIpFrom").value = String(state.freeIpFrom);
          $("freeIpTo").value = String(state.freeIpTo);
          renderFreeIpsDisplay();
        });
      });
      const rBtn = $("btnResetOctetRange");
      if (rBtn) {
        rBtn.addEventListener("click", () => {
          state.freeIpFrom = 1;
          state.freeIpTo = 254;
          $("freeIpFrom").value = "1";
          $("freeIpTo").value = "254";
          renderFreeIpsDisplay();
        });
      }
    }

    const bodyEl = $("freeIpDisplay");
    const q = state.freeIpSearch.toLowerCase();

    if (state.freeIpMode === "list") {
      $("fipCounter").textContent = `${filteredFree.length} available IP${filteredFree.length === 1 ? "" : "s"}`;
      if (!filteredFree.length) {
        bodyEl.innerHTML = `<div class="fip-empty">No empty/available IP addresses match the current filter.</div>`;
        return;
      }
      bodyEl.innerHTML = `
        <div class="fip-list-grid">
          ${filteredFree
            .map((ip, idx) => `
              <button class="fip-ip-item" data-copy-ip="${esc(ip)}" title="Click to copy ${esc(ip)}">
                <span class="fip-ip-num">${idx + 1}</span>
                <span class="fip-ip-addr mono">${esc(ip)}</span>
                <span class="fip-ip-tag">FREE</span>
              </button>`)
            .join("")}
        </div>`;
      bodyEl.querySelectorAll("[data-copy-ip]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const ip = btn.dataset.copyIp;
          copyText(ip, `Copied ${ip}`);
          btn.classList.add("copied");
          setTimeout(() => btn.classList.remove("copied"), 900);
        });
      });
      return;
    }

    if (state.freeIpMode === "grid") {
      // Build merged ordered list of every usable host in this subnet (within octet filter)
      const usedByIp = new Map();
      (sub.usedIps || []).forEach((u) => usedByIp.set(u.ip, u));
      const allHosts = [];
      (sub.availableIps || []).forEach((ip) => allHosts.push({ ip, free: true }));
      (sub.usedIps || []).forEach((u) => allHosts.push({ ip: u.ip, free: false, used: u }));
      allHosts.sort((a, b) => ipToInt(a.ip) - ipToInt(b.ip));

      const visible = allHosts.filter((h) => {
        const oct = lastOctet(h.ip);
        if (oct < state.freeIpFrom || oct > state.freeIpTo) return false;
        if (!q) return true;
        if (h.ip.toLowerCase().includes(q)) return true;
        if (h.used && ((h.used.label || "").toLowerCase().includes(q) || (h.used.mac || "").toLowerCase().includes(q))) return true;
        return false;
      });

      const visFree = visible.filter((h) => h.free).length;
      $("fipCounter").textContent = `${visFree} free / ${visible.length} shown`;
      if (!visible.length) {
        bodyEl.innerHTML = `<div class="fip-empty">No IPs match the current filter.</div>`;
        return;
      }

      const legend = `
        <div class="fip-map-legend">
          <span><i class="fleg fleg-free"></i>Available (click to copy)</span>
          <span><i class="fleg fleg-sw"></i>Switch</span>
          <span><i class="fleg fleg-dev"></i>Connected Device</span>
          <span><i class="fleg fleg-gw"></i>Gateway / PC</span>
          <span><i class="fleg fleg-arp"></i>Active ARP Host</span>
        </div>`;

      const tiles = visible
        .map((h) => {
          const oct = lastOctet(h.ip);
          if (h.free) {
            return `<button class="fip-tile fip-tile-free mono" data-copy-ip="${esc(h.ip)}" title="${esc(h.ip)} — Available (click to copy)">.${oct}</button>`;
          }
          const kind = h.used.kind || "arp";
          const tip = `${h.ip} — ${h.used.label || "Occupied"}${h.used.mac ? " [" + h.used.mac + "]" : ""}`;
          return `<div class="fip-tile fip-tile-${esc(kind)} mono" title="${esc(tip)}">.${oct}</div>`;
        })
        .join("");

      bodyEl.innerHTML = `${legend}<div class="fip-map-grid">${tiles}</div>`;
      bodyEl.querySelectorAll("[data-copy-ip]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const ip = btn.dataset.copyIp;
          copyText(ip, `Copied ${ip}`);
          btn.classList.add("copied");
          setTimeout(() => btn.classList.remove("copied"), 900);
        });
      });
      return;
    }

    // "used" mode: clean searchable table of occupied IPs in this subnet
    const usedFiltered = (sub.usedIps || []).filter((u) => {
      const oct = lastOctet(u.ip);
      if (oct < state.freeIpFrom || oct > state.freeIpTo) return false;
      if (!q) return true;
      return (
        u.ip.toLowerCase().includes(q) ||
        (u.label || "").toLowerCase().includes(q) ||
        (u.mac || "").toLowerCase().includes(q) ||
        (u.kind || "").toLowerCase().includes(q)
      );
    });
    $("fipCounter").textContent = `${usedFiltered.length} used IP${usedFiltered.length === 1 ? "" : "s"}`;
    if (!usedFiltered.length) {
      bodyEl.innerHTML = `<div class="fip-empty">No occupied IP addresses match the current filter.</div>`;
      return;
    }
    const kindBadge = (k) => {
      switch (k) {
        case "switch": return `<span class="badge badge-sw">Switch</span>`;
        case "device": return `<span class="badge badge-dev">Device</span>`;
        case "gateway": return `<span class="badge badge-gw">Gateway</span>`;
        case "local": return `<span class="badge badge-gw">This PC</span>`;
        default: return `<span class="badge badge-empty">ARP Host</span>`;
      }
    };
    bodyEl.innerHTML = `
      <div class="table-scroll">
        <table class="port-table">
          <thead>
            <tr>
              <th style="width:160px">IP Address</th>
              <th style="width:120px">Type</th>
              <th>Device / Owner</th>
              <th style="width:180px">MAC Address</th>
            </tr>
          </thead>
          <tbody>
            ${usedFiltered
              .map((u) => `
                <tr>
                  <td><strong class="mono copyable" data-copy-ip="${esc(u.ip)}" title="Click to copy IP">${esc(u.ip)}</strong></td>
                  <td>${kindBadge(u.kind)}</td>
                  <td>${esc(u.label || "—")}</td>
                  <td><span class="mono">${esc(u.mac || "—")}</span></td>
                </tr>`)
              .join("")}
          </tbody>
        </table>
      </div>`;
    bodyEl.querySelectorAll("[data-copy-ip]").forEach((el) => {
      el.addEventListener("click", () => copyText(el.dataset.copyIp, `Copied ${el.dataset.copyIp}`));
    });
  }

  function ipToInt(ip) {
    return String(ip || "").split(".").reduce((acc, o) => ((acc << 8) + (Number(o) || 0)) >>> 0, 0);
  }

  async function verifyActiveSubnetLive() {
    const sub = getActiveFreeSubnet();
    if (!sub) return;
    if (state.summary && state.summary.isDemo) {
      toast("Demo Mode uses simulated IPs — scan your real network to run live ARP + ICMP verification.", "err");
      return;
    }
    const btn1 = $("btnVerifyActiveSubnet");
    const btn2 = $("btnVerifyNoticeSubnet");
    btn1.disabled = true;
    btn2.disabled = true;
    btn1.textContent = "Probing ARP+ICMP...";
    btn2.textContent = "Probing...";
    try {
      const res = await fetch("/api/subnets/probe", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ cidr: sub.cidr }),
      });
      const data = await res.json();
      if (data.error) throw new Error(data.error);
      if (data.subnets && state.summary) {
        state.summary.subnets = data.subnets;
      }
      renderFreeIpsView();
      updateBadges();
      const u = data.subnet;
      toast(`Verified ${u.cidr}: ${u.usedCount} used, ${u.availableCount} empty/available IPs.`, "ok");
    } catch (err) {
      toast("Subnet probe failed: " + err.message, "err");
    } finally {
      btn1.disabled = false;
      btn2.disabled = false;
      btn1.textContent = "Re-Verify Live";
      btn2.textContent = "Verify Live Now";
    }
  }

  function copyText(text, successMsg) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(
        () => toast(successMsg || "Copied to clipboard", "ok"),
        () => fallbackCopy(text, successMsg)
      );
    } else {
      fallbackCopy(text, successMsg);
    }
  }

  function fallbackCopy(text, successMsg) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      toast(successMsg || "Copied to clipboard", "ok");
    } catch (_) {
      toast("Clipboard copy failed", "err");
    }
    ta.remove();
  }

  // ==================== EXCEL EXPORT ====================
  const EXP_CRED_STORAGE_KEY = "portmap_export_creds_v1";
  const EXP_CRED_IDS = [
    "expDefUser", "expDefPass",
    "expFortiUser", "expFortiPass",
    "expSwUser", "expSwPass",
    "expCamUser", "expCamPass",
    "expAdamUser", "expAdamPass",
    "expRadarUser", "expRadarPass",
    "expLinkUser", "expLinkPass",
    "expPcUser", "expPcPass",
  ];

  function collectExportCredentials() {
    return {
      default: { username: $("expDefUser").value.trim(), password: $("expDefPass").value },
      forti:   { username: $("expFortiUser").value.trim(), password: $("expFortiPass").value },
      switch:  { username: $("expSwUser").value.trim(), password: $("expSwPass").value },
      camera:  { username: $("expCamUser").value.trim(), password: $("expCamPass").value },
      adam:    { username: $("expAdamUser").value.trim(), password: $("expAdamPass").value },
      radar:   { username: $("expRadarUser").value.trim(), password: $("expRadarPass").value },
      link:    { username: $("expLinkUser").value.trim(), password: $("expLinkPass").value },
      pc:      { username: $("expPcUser").value.trim(), password: $("expPcPass").value },
    };
  }

  function persistExportCreds() {
    try {
      const obj = {};
      EXP_CRED_IDS.forEach((id) => { obj[id] = $(id).value; });
      localStorage.setItem(EXP_CRED_STORAGE_KEY, JSON.stringify(obj));
    } catch (_) {}
  }

  function loadSavedExportCreds() {
    try {
      const raw = localStorage.getItem(EXP_CRED_STORAGE_KEY);
      if (!raw) return;
      const obj = JSON.parse(raw);
      EXP_CRED_IDS.forEach((id) => {
        if (obj[id] !== undefined) $(id).value = obj[id];
      });
    } catch (_) {}
  }

  async function exportExcel(quickDesktop = false) {
    $("exportPopover").classList.add("hidden");
    if (!state.summary) {
      toast("No scan results yet — click Scan Switches or Demo first.", "err");
      return;
    }
    const opts = {
      perSwitchSheets: $("expPerSwitch").checked,
      includeEmptyPorts: $("expEmptyPorts").checked,
      includeUplinks: $("expUplinks").checked,
      includeUplinkMacs: false,
      includeAvailableIps: $("expAvailableIps").checked,
      includeDiagnostics: $("expDiagnostics").checked,
      credentials: collectExportCredentials(),
    };

    const btn = $("btnExportMenu");
    const origHtml = btn.innerHTML;
    btn.disabled = true;
    btn.textContent = quickDesktop ? "Saving..." : "Choose Save Location...";

    const endpoint = quickDesktop ? "/api/export/quicksave" : "/api/export/save";
    try {
      const res = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(opts),
      });
      const data = await res.json();
      if (data.cancelled) return;
      if (data.error) throw new Error(data.error);
      if (data.saved && data.path) {
        toastWithActions(`Exported Excel workbook (${Math.round(data.bytes / 1024)} KB)`, data.path);
      }
    } catch (err) {
      // Fallback to direct browser download
      try {
        const res2 = await fetch("/api/export/download", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(opts),
        });
        if (!res2.ok) throw new Error("Download failed");
        const blob = await res2.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `Switch_Port_Map_${new Date().toISOString().slice(0, 10)}.xlsx`;
        a.click();
        URL.revokeObjectURL(url);
        toast("Downloaded Excel workbook (.xlsx).", "ok");
      } catch (e2) {
        toast("Export failed: " + (err.message || e2.message), "err");
      }
    } finally {
      btn.disabled = false;
      btn.innerHTML = origHtml;
    }
  }

  async function openExportedFile(path, reveal) {
    await fetch("/api/open-file", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path, reveal }),
    });
  }

  // ==================== UTILITIES ====================
  function toast(msg, type = "") {
    const stack = $("toastStack");
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  function toastWithActions(msg, filePath) {
    const stack = $("toastStack");
    const el = document.createElement("div");
    el.className = "toast ok";
    el.innerHTML = `
      <div>
        <div><strong>${esc(msg)}</strong></div>
        <div class="mono" style="font-size:10.5px;color:#9ca3af;margin-top:2px">${esc(filePath)}</div>
      </div>
      <div class="toast-actions">
        <button class="toast-btn" data-a="open">Open Excel</button>
        <button class="toast-btn" data-a="folder">Folder</button>
      </div>`;
    el.querySelector('[data-a="open"]').addEventListener("click", () => openExportedFile(filePath, false));
    el.querySelector('[data-a="folder"]').addEventListener("click", () => openExportedFile(filePath, true));
    stack.appendChild(el);
    setTimeout(() => el.remove(), 11000);
  }

  function nowTime() { return new Date().toTimeString().slice(0, 8); }

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  init();
})();
