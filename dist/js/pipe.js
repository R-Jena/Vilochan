(function () {
  "use strict";

  const ABI_MAGIC = 0x434c4956;
  const ABI_VERSION = 1;

  const STATUS_MESSAGES = {
    0: "Analysis complete",
    1: "Analysis complete (truncated trailing packet at EOF)",
    [-1]: "Empty or null PCAP buffer (VLC_ERR_NULL)",
    [-2]: "File smaller than 24-byte libpcap header (VLC_ERR_TOO_SMALL)",
    [-3]: "Unrecognized libpcap magic number (VLC_ERR_BAD_MAGIC)",
    [-4]: "Unsupported link layer; expected Ethernet II (VLC_ERR_UNSUPPORTED_LINK)",
    [-5]: "WASM arena memory limit exceeded (VLC_ERR_OOM)",
    [-6]: "Corrupt libpcap global header (VLC_ERR_CORRUPT_HEADER)"
  };

  const RULE_META = {
    1: "SYN Port Scan",
    2: "DNS Tunneling",
    3: "Cleartext Credentials",
    4: "C2 Beaconing"
  };

  const SEV_META = {
    1: "LOW",
    2: "MEDIUM",
    3: "HIGH",
    4: "CRITICAL"
  };

  const asciiDecoder = new TextDecoder("ascii");

  const dom = {
    status: document.getElementById("engine-status"),
    dropZone: document.getElementById("drop-zone"),
    fileInput: document.getElementById("file-input"),
    browseBtn: document.getElementById("browse-btn"),
    fileMeta: document.getElementById("file-meta"),
    errorBanner: document.getElementById("error-banner"),
    statPackets: document.getElementById("stat-packets"),
    statFormat: document.getElementById("stat-format"),
    statL3: document.getElementById("stat-l3"),
    statL3Sub: document.getElementById("stat-l3-sub"),
    statL4: document.getElementById("stat-l4"),
    statL4Sub: document.getElementById("stat-l4-sub"),
    statAlerts: document.getElementById("stat-alerts"),
    statAlertsSub: document.getElementById("stat-alerts-sub"),
    alertFilters: document.getElementById("alert-filters"),
    alertsList: document.getElementById("alerts-list"),
    tabHosts: document.getElementById("tab-hosts"),
    tabFlows: document.getElementById("tab-flows"),
    hostsWrap: document.getElementById("hosts-table-wrap"),
    flowsWrap: document.getElementById("flows-table-wrap"),
    nodesTbody: document.getElementById("nodes-tbody"),
    edgesTbody: document.getElementById("edges-tbody"),
    tableCount: document.getElementById("table-count"),
    graphResetBtn: document.getElementById("graph-reset-btn")
  };

  const graph = window.VilochanGraph.create(
    document.getElementById("topology-canvas"),
    document.getElementById("graph-empty"),
    document.getElementById("graph-tooltip"),
    document.getElementById("graph-subtitle")
  );

  let wasmExports = null;
  let lastResult = null;
  let activeRuleFilter = "all";
  let activeTableTab = "hosts";

  function formatBytes(bytes) {
    if (bytes < 1024) {
      return `${bytes} B`;
    }
    if (bytes < 1024 * 1024) {
      return `${(bytes / 1024).toFixed(1)} KiB`;
    }
    return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
  }

  function formatDuration(usBigInt) {
    const us = Number(usBigInt);
    if (us < 1000) {
      return `${us} us`;
    }
    if (us < 1_000_000) {
      return `${(us / 1000).toFixed(1)} ms`;
    }
    return `${(us / 1_000_000).toFixed(2)} s`;
  }

  function readIpv4(dv, offset) {
    return (
      `${dv.getUint8(offset)}.${dv.getUint8(offset + 1)}.` +
      `${dv.getUint8(offset + 2)}.${dv.getUint8(offset + 3)}`
    );
  }

  function decodeProtoMask(mask) {
    const tags = [];
    if (mask & 1) tags.push("TCP");
    if (mask & 2) tags.push("UDP");
    if (mask & 4) tags.push("DNS");
    if (mask & 8) tags.push("ARP");
    if (mask & 16) tags.push("CLEAR");
    return tags.length > 0 ? tags.join(", ") : "OTHER";
  }

  function showError(msg) {
    dom.errorBanner.textContent = msg;
    dom.errorBanner.hidden = false;
  }

  function clearError() {
    dom.errorBanner.textContent = "";
    dom.errorBanner.hidden = true;
  }

  function decodeBase64Bytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  async function initWasm() {
    try {
      let instance;
      const embeddedB64 = globalThis.__VILOCHAN_WASM_B64__ || "";
      if (embeddedB64.length > 0) {
        const bytes = decodeBase64Bytes(embeddedB64);
        const mod = await WebAssembly.instantiate(bytes, {});
        instance = mod.instance;
      } else {
        const res = await fetch("vilochan.wasm");
        if (!res.ok) {
          throw new Error(`HTTP ${res.status}`);
        }
        if (typeof WebAssembly.instantiateStreaming === "function") {
          try {
            const streamed = await WebAssembly.instantiateStreaming(Promise.resolve(res.clone()), {});
            instance = streamed.instance;
          } catch (_) {
            const buf = await res.arrayBuffer();
            instance = (await WebAssembly.instantiate(buf, {})).instance;
          }
        } else {
          const buf = await res.arrayBuffer();
          instance = (await WebAssembly.instantiate(buf, {})).instance;
        }
      }

      const exp = instance.exports;
      if (!exp || typeof exp.vilochan_abi_version !== "function") {
        throw new Error("Missing expected Vilochan WASM exports");
      }
      if (exp.vilochan_abi_version() !== ABI_VERSION) {
        throw new Error(`ABI version mismatch: ${exp.vilochan_abi_version()}`);
      }

      wasmExports = exp;
      dom.status.textContent = "Engine ready (ABI v1)";
      dom.status.className = "pill pill-ready";
      dom.browseBtn.disabled = false;
    } catch (err) {
      dom.status.textContent = "Engine unavailable";
      dom.status.className = "pill pill-error";
      showError(`Failed to initialize vilochan.wasm: ${err.message}`);
    }
  }

  function unpackBinaryResult(memBuffer, resPtr, resLen) {
    if (resLen < 80) {
      throw new Error(`Result buffer truncated (${resLen} bytes)`);
    }
    const dv = new DataView(memBuffer, resPtr, resLen);
    const magic = dv.getUint32(0x00, true);
    if (magic !== ABI_MAGIC) {
      throw new Error(`Invalid ABI magic 0x${magic.toString(16)}`);
    }

    const header = {
      abiVersion: dv.getUint16(0x04, true),
      flags: dv.getUint16(0x06, true),
      statusCode: dv.getInt32(0x08, true),
      totalBytes: dv.getUint32(0x0c, true),
      packetCount: dv.getUint32(0x10, true),
      malformedCount: dv.getUint32(0x14, true),
      ipv4Count: dv.getUint32(0x18, true),
      arpCount: dv.getUint32(0x1c, true),
      tcpCount: dv.getUint32(0x20, true),
      udpCount: dv.getUint32(0x24, true),
      dnsCount: dv.getUint32(0x28, true),
      nodeCount: dv.getUint32(0x2c, true),
      edgeCount: dv.getUint32(0x30, true),
      alertCount: dv.getUint32(0x34, true),
      nodesOffset: dv.getUint32(0x38, true),
      edgesOffset: dv.getUint32(0x3c, true),
      alertsOffset: dv.getUint32(0x40, true),
      totalResultBytes: dv.getUint32(0x44, true),
      captureSpanUs: dv.getBigUint64(0x48, true)
    };

    const nodes = [];
    for (let i = 0; i < header.nodeCount; i++) {
      const off = header.nodesOffset + i * 24;
      nodes.push({
        ip: readIpv4(dv, off),
        packetsSent: dv.getUint32(off + 0x04, true),
        packetsRecv: dv.getUint32(off + 0x08, true),
        bytesSent: dv.getUint32(off + 0x0c, true),
        bytesRecv: dv.getUint32(off + 0x10, true),
        threatMask: dv.getUint16(off + 0x14, true),
        maxSeverity: dv.getUint8(off + 0x16)
      });
    }

    const edges = [];
    for (let i = 0; i < header.edgeCount; i++) {
      const off = header.edgesOffset + i * 24;
      edges.push({
        srcIp: readIpv4(dv, off),
        dstIp: readIpv4(dv, off + 0x04),
        packetCount: dv.getUint32(off + 0x08, true),
        byteCount: dv.getUint32(off + 0x0c, true),
        protoMask: dv.getUint16(off + 0x10, true),
        primaryDstPort: dv.getUint16(off + 0x12, true),
        threatMask: dv.getUint16(off + 0x14, true)
      });
    }

    const alerts = [];
    for (let i = 0; i < header.alertCount; i++) {
      const off = header.alertsOffset + i * 96;
      const evLen = Math.min(63, dv.getUint8(off + 0x0f));
      const evBytes = new Uint8Array(memBuffer, resPtr + off + 0x20, evLen);
      alerts.push({
        srcIp: readIpv4(dv, off),
        dstIp: readIpv4(dv, off + 0x04),
        ruleId: dv.getUint8(off + 0x08),
        severity: dv.getUint8(off + 0x09),
        srcPort: dv.getUint16(off + 0x0a, true),
        dstPort: dv.getUint16(off + 0x0c, true),
        proto: dv.getUint8(off + 0x0e),
        packetIndex: dv.getUint32(off + 0x10, true),
        metricU32: dv.getUint32(off + 0x14, true),
        metricF64: dv.getFloat64(off + 0x18, true),
        evidence: asciiDecoder.decode(evBytes)
      });
    }

    return { header, nodes, edges, alerts };
  }

  function renderSummary(fileName, res) {
    const h = res.header;
    const endian = (h.flags & 1) !== 0 ? "BE" : "LE";
    const resolution = (h.flags & 2) !== 0 ? "ns" : "us";
    const trunc = (h.flags & 4) !== 0 ? " · Truncated EOF" : "";

    dom.fileMeta.textContent =
      `${fileName} (${formatBytes(h.totalBytes)}) · ${endian} ${resolution}${trunc} · Span ${formatDuration(h.captureSpanUs)}`;
    dom.statPackets.textContent = String(h.packetCount);
    dom.statFormat.textContent =
      h.malformedCount > 0 ? `${h.malformedCount} malformed skipped` : "0 malformed frames";
    dom.statL3.textContent = `${h.ipv4Count} / ${h.arpCount}`;
    dom.statL3Sub.textContent = `${h.nodeCount} unique hosts`;
    dom.statL4.textContent = `${h.tcpCount} / ${h.udpCount}`;
    dom.statL4Sub.textContent = `${h.dnsCount} DNS messages`;
    dom.statAlerts.textContent = String(h.alertCount);
    dom.statAlertsSub.textContent =
      h.alertCount === 0 ? "No threats detected" : `${h.alertCount} findings flagged`;
  }

  function renderAlerts() {
    dom.alertsList.replaceChildren();
    if (!lastResult) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent = "No findings yet.";
      dom.alertsList.appendChild(empty);
      return;
    }

    const filtered = lastResult.alerts.filter(
      (a) => activeRuleFilter === "all" || String(a.ruleId) === activeRuleFilter
    );

    if (filtered.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent = "No alerts match this filter.";
      dom.alertsList.appendChild(empty);
      return;
    }

    for (const a of filtered) {
      const card = document.createElement("div");
      card.className = "alert-item";

      const top = document.createElement("div");
      top.className = "alert-top";

      const title = document.createElement("span");
      title.className = "alert-title";
      title.textContent = RULE_META[a.ruleId] || `Rule ${a.ruleId}`;

      const badge = document.createElement("span");
      badge.className = `sev-badge sev-${a.severity}`;
      badge.textContent = SEV_META[a.severity] || "INFO";

      top.append(title, badge);

      const flow = document.createElement("div");
      flow.className = "alert-flow";
      const sp = a.srcPort > 0 ? `:${a.srcPort}` : "";
      const dp = a.dstPort > 0 ? `:${a.dstPort}` : "";
      flow.textContent = `${a.srcIp}${sp} -> ${a.dstIp}${dp} · pkt #${a.packetIndex}`;

      const ev = document.createElement("div");
      ev.className = "alert-evidence";
      ev.textContent = a.evidence || "(no snippet)";

      card.append(top, flow, ev);
      dom.alertsList.appendChild(card);
    }
  }

  function renderTables() {
    if (!lastResult) {
      return;
    }
    const { nodes, edges } = lastResult;

    dom.nodesTbody.replaceChildren();
    if (nodes.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 6;
      td.className = "table-empty";
      td.textContent = "No IPv4/ARP hosts observed.";
      tr.appendChild(td);
      dom.nodesTbody.appendChild(tr);
    } else {
      for (const n of nodes) {
        const tr = document.createElement("tr");
        const cIp = document.createElement("td");
        cIp.className = "mono";
        cIp.textContent = n.ip;

        const cPs = document.createElement("td");
        cPs.className = "num";
        cPs.textContent = String(n.packetsSent);

        const cPr = document.createElement("td");
        cPr.className = "num";
        cPr.textContent = String(n.packetsRecv);

        const cBs = document.createElement("td");
        cBs.className = "num";
        cBs.textContent = formatBytes(n.bytesSent);

        const cBr = document.createElement("td");
        cBr.className = "num";
        cBr.textContent = formatBytes(n.bytesRecv);

        const cSt = document.createElement("td");
        const pill = document.createElement("span");
        pill.className = `sev-badge ${n.maxSeverity > 0 ? `sev-${n.maxSeverity}` : ""}`;
        pill.textContent = n.maxSeverity > 0 ? (SEV_META[n.maxSeverity] || "FLAGGED") : "CLEAN";
        cSt.appendChild(pill);

        tr.append(cIp, cPs, cPr, cBs, cBr, cSt);
        dom.nodesTbody.appendChild(tr);
      }
    }

    dom.edgesTbody.replaceChildren();
    if (edges.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 6;
      td.className = "table-empty";
      td.textContent = "No directed edges observed.";
      tr.appendChild(td);
      dom.edgesTbody.appendChild(tr);
    } else {
      for (const e of edges) {
        const tr = document.createElement("tr");
        const cSrc = document.createElement("td");
        cSrc.className = "mono";
        cSrc.textContent = e.srcIp;

        const cDst = document.createElement("td");
        cDst.className = "mono";
        cDst.textContent = e.dstIp;

        const cPort = document.createElement("td");
        cPort.className = "num";
        cPort.textContent = e.primaryDstPort > 0 ? String(e.primaryDstPort) : "-";

        const cProto = document.createElement("td");
        cProto.textContent = decodeProtoMask(e.protoMask);

        const cPkt = document.createElement("td");
        cPkt.className = "num";
        cPkt.textContent = String(e.packetCount);

        const cByte = document.createElement("td");
        cByte.className = "num";
        cByte.textContent = formatBytes(e.byteCount);

        tr.append(cSrc, cDst, cPort, cProto, cPkt, cByte);
        dom.edgesTbody.appendChild(tr);
      }
    }

    dom.tableCount.textContent =
      activeTableTab === "hosts" ? `${nodes.length} hosts` : `${edges.length} edges`;
  }

  async function analyzeFile(file) {
    if (!file || !wasmExports) {
      return;
    }
    clearError();

    try {
      const buf = await file.arrayBuffer();
      const bytes = new Uint8Array(buf);
      if (bytes.byteLength === 0) {
        showError(STATUS_MESSAGES[-1]);
        return;
      }

      wasmExports.vilochan_reset();
      const ptr = wasmExports.vilochan_alloc(bytes.byteLength);
      if (ptr === 0) {
        showError(STATUS_MESSAGES[-5]);
        return;
      }

      new Uint8Array(wasmExports.memory.buffer, ptr, bytes.byteLength).set(bytes);
      const status = wasmExports.vilochan_analyze(ptr, bytes.byteLength);
      if (status < 0) {
        showError(STATUS_MESSAGES[status] || `Analysis failed with status ${status}`);
        return;
      }

      const resPtr = wasmExports.vilochan_result_ptr();
      const resLen = wasmExports.vilochan_result_len();
      lastResult = unpackBinaryResult(wasmExports.memory.buffer, resPtr, resLen);

      renderSummary(file.name, lastResult);
      renderAlerts();
      renderTables();
      graph.render(lastResult.nodes, lastResult.edges);
    } catch (err) {
      showError(`Failed to inspect capture: ${err.message}`);
    }
  }

  dom.browseBtn.addEventListener("click", () => dom.fileInput.click());
  dom.fileInput.addEventListener("change", (e) => {
    if (e.target.files && e.target.files[0]) {
      analyzeFile(e.target.files[0]);
    }
  });

  dom.dropZone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dom.dropZone.classList.add("drag-over");
  });
  dom.dropZone.addEventListener("dragleave", () => {
    dom.dropZone.classList.remove("drag-over");
  });
  dom.dropZone.addEventListener("drop", (e) => {
    e.preventDefault();
    dom.dropZone.classList.remove("drag-over");
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
      analyzeFile(e.dataTransfer.files[0]);
    }
  });

  dom.alertFilters.addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-rule]");
    if (!btn) {
      return;
    }
    activeRuleFilter = btn.dataset.rule;
    for (const tab of dom.alertFilters.querySelectorAll(".pill-tab")) {
      tab.classList.toggle("active", tab === btn);
    }
    renderAlerts();
  });

  function switchTable(tab) {
    activeTableTab = tab;
    dom.tabHosts.classList.toggle("active", tab === "hosts");
    dom.tabFlows.classList.toggle("active", tab === "flows");
    dom.hostsWrap.hidden = tab !== "hosts";
    dom.flowsWrap.hidden = tab !== "flows";
    renderTables();
  }

  dom.tabHosts.addEventListener("click", () => switchTable("hosts"));
  dom.tabFlows.addEventListener("click", () => switchTable("flows"));
  dom.graphResetBtn.addEventListener("click", () => graph.resetView());

  initWasm();
})();
