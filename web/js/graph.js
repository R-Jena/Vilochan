(function () {
  "use strict";

  const RULE_NAMES = {
    1: "SYN Scan",
    2: "DNS Tunnel",
    4: "Creds",
    8: "C2 Beacon"
  };

  function threatLabels(mask) {
    const out = [];
    for (const bit of Object.keys(RULE_NAMES)) {
      if ((mask & Number(bit)) !== 0) {
        out.push(RULE_NAMES[bit]);
      }
    }
    return out;
  }

  class TopologyGraph {
    constructor(canvas, emptyEl, tooltipEl, subtitleEl) {
      this.canvas = canvas;
      this.ctx = canvas.getContext("2d");
      this.emptyEl = emptyEl;
      this.tooltipEl = tooltipEl;
      this.subtitleEl = subtitleEl;

      this.nodes = [];
      this.edges = [];
      this.nodeMap = new Map();
      this.hovered = null;

      this.scale = 1;
      this.offsetX = 0;
      this.offsetY = 0;
      this.dragging = false;
      this.dragStartX = 0;
      this.dragStartY = 0;
      this.width = 600;
      this.height = 390;

      this.bindEvents();
      this.resize();
    }

    bindEvents() {
      if (typeof ResizeObserver !== "undefined") {
        const ro = new ResizeObserver(() => this.resize());
        ro.observe(this.canvas.parentElement);
      } else {
        window.addEventListener("resize", () => this.resize());
      }

      this.canvas.addEventListener("mousedown", (e) => {
        this.dragging = true;
        this.dragStartX = e.clientX - this.offsetX;
        this.dragStartY = e.clientY - this.offsetY;
      });

      window.addEventListener("mouseup", () => {
        this.dragging = false;
      });

      this.canvas.addEventListener("mousemove", (e) => {
        if (this.dragging) {
          this.offsetX = e.clientX - this.dragStartX;
          this.offsetY = e.clientY - this.dragStartY;
          this.draw();
          return;
        }
        this.updateHover(e);
      });

      this.canvas.addEventListener("mouseleave", () => {
        this.hovered = null;
        if (this.tooltipEl) {
          this.tooltipEl.hidden = true;
        }
        this.draw();
      });

      this.canvas.addEventListener(
        "wheel",
        (e) => {
          if (this.nodes.length === 0) {
            return;
          }
          e.preventDefault();
          const rect = this.canvas.getBoundingClientRect();
          const mx = e.clientX - rect.left;
          const my = e.clientY - rect.top;
          const factor = e.deltaY < 0 ? 1.12 : 0.89;
          const nextScale = Math.max(0.35, Math.min(4.0, this.scale * factor));
          const ratio = nextScale / this.scale;
          this.offsetX = mx - ratio * (mx - this.offsetX);
          this.offsetY = my - ratio * (my - this.offsetY);
          this.scale = nextScale;
          this.draw();
        },
        { passive: false }
      );
    }

    resize() {
      const parent = this.canvas.parentElement;
      if (!parent) {
        return;
      }
      const rect = parent.getBoundingClientRect();
      this.width = Math.max(240, Math.floor(rect.width));
      this.height = Math.max(240, Math.floor(rect.height));
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      this.canvas.width = Math.floor(this.width * dpr);
      this.canvas.height = Math.floor(this.height * dpr);
      this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      this.draw();
    }

    resetView() {
      this.scale = 1;
      this.offsetX = 0;
      this.offsetY = 0;
      this.draw();
    }

    render(rawNodes, rawEdges) {
      const MAX_DRAW_NODES = 160;
      const sorted = [...rawNodes].sort(
        (a, b) =>
          b.maxSeverity - a.maxSeverity ||
          b.packetsSent + b.packetsRecv - (a.packetsSent + a.packetsRecv)
      );
      const visible = sorted.slice(0, MAX_DRAW_NODES);
      const visibleSet = new Set(visible.map((n) => n.ip));

      this.nodes = visible.map((n, idx) => {
        const angle = (2 * Math.PI * idx) / Math.max(1, visible.length);
        const ring = visible.length === 1 ? 0 : Math.min(this.width, this.height) * 0.32;
        return {
          ...n,
          x: this.width * 0.5 + Math.cos(angle) * ring,
          y: this.height * 0.5 + Math.sin(angle) * ring,
          vx: 0,
          vy: 0,
          r: Math.max(7, Math.min(18, 6 + Math.log2(2 + n.packetsSent + n.packetsRecv) * 1.6))
        };
      });

      this.nodeMap = new Map(this.nodes.map((n) => [n.ip, n]));
      this.edges = rawEdges.filter(
        (e) => visibleSet.has(e.srcIp) && visibleSet.has(e.dstIp)
      );

      this.runLayout();
      this.resetView();

      if (this.emptyEl) {
        this.emptyEl.hidden = this.nodes.length > 0;
      }
      if (this.subtitleEl) {
        this.subtitleEl.textContent =
          rawNodes.length > MAX_DRAW_NODES
            ? `Showing top ${visible.length} of ${rawNodes.length} hosts`
            : `${rawNodes.length} hosts · ${rawEdges.length} directed flows`;
      }
      this.draw();
    }

    runLayout() {
      const nCount = this.nodes.length;
      if (nCount <= 1) {
        if (nCount === 1) {
          this.nodes[0].x = this.width * 0.5;
          this.nodes[0].y = this.height * 0.5;
        }
        return;
      }

      const cx = this.width * 0.5;
      const cy = this.height * 0.5;
      const area = this.width * this.height;
      const k = Math.sqrt(area / nCount) * 0.65;
      const iterations = Math.min(110, Math.max(40, 140 - nCount));

      for (let step = 0; step < iterations; step++) {
        for (let i = 0; i < nCount; i++) {
          this.nodes[i].vx = 0;
          this.nodes[i].vy = 0;
        }

        for (let i = 0; i < nCount; i++) {
          const a = this.nodes[i];
          for (let j = i + 1; j < nCount; j++) {
            const b = this.nodes[j];
            let dx = a.x - b.x;
            let dy = a.y - b.y;
            let dist = Math.hypot(dx, dy);
            if (dist < 1) {
              dx = 1;
              dy = 0.5;
              dist = 1.118;
            }
            const rep = (k * k) / dist;
            const fx = (dx / dist) * rep;
            const fy = (dy / dist) * rep;
            a.vx += fx;
            a.vy += fy;
            b.vx -= fx;
            b.vy -= fy;
          }
        }

        for (const e of this.edges) {
          const s = this.nodeMap.get(e.srcIp);
          const d = this.nodeMap.get(e.dstIp);
          if (!s || !d || s === d) {
            continue;
          }
          const dx = d.x - s.x;
          const dy = d.y - s.y;
          const dist = Math.max(1, Math.hypot(dx, dy));
          const att = (dist * dist) / (k * 1.35);
          const fx = (dx / dist) * att * 0.35;
          const fy = (dy / dist) * att * 0.35;
          s.vx += fx;
          s.vy += fy;
          d.vx -= fx;
          d.vy -= fy;
        }

        const temp = Math.max(2, (1 - step / iterations) * 18);
        for (const n of this.nodes) {
          n.vx += (cx - n.x) * 0.04;
          n.vy += (cy - n.y) * 0.04;
          const vlen = Math.max(1, Math.hypot(n.vx, n.vy));
          const stepLen = Math.min(vlen, temp);
          n.x = Math.max(56, Math.min(this.width - 56, n.x + (n.vx / vlen) * stepLen));
          n.y = Math.max(34, Math.min(this.height - 44, n.y + (n.vy / vlen) * stepLen));
        }
      }
    }

    updateHover(e) {
      if (this.nodes.length === 0) {
        return;
      }
      const rect = this.canvas.getBoundingClientRect();
      const sx = (e.clientX - rect.left - this.offsetX) / this.scale;
      const sy = (e.clientY - rect.top - this.offsetY) / this.scale;

      let hit = null;
      for (const n of this.nodes) {
        if (Math.hypot(sx - n.x, sy - n.y) <= n.r + 5) {
          hit = n;
          break;
        }
      }

      if (hit !== this.hovered) {
        this.hovered = hit;
        this.draw();
      }

      if (this.tooltipEl) {
        if (!hit) {
          this.tooltipEl.hidden = true;
        } else {
          const tags = threatLabels(hit.threatMask);
          const tagText = tags.length > 0 ? ` · Flagged: ${tags.join(", ")}` : " · Clean";
          this.tooltipEl.textContent =
            `${hit.ip} · ${hit.packetsSent} sent / ${hit.packetsRecv} recv${tagText}`;
          this.tooltipEl.style.left = `${Math.min(this.width - 220, Math.max(8, e.clientX - rect.left + 12))}px`;
          this.tooltipEl.style.top = `${Math.max(8, e.clientY - rect.top - 32)}px`;
          this.tooltipEl.hidden = false;
        }
      }
    }

    draw() {
      const ctx = this.ctx;
      ctx.clearRect(0, 0, this.width, this.height);
      if (this.nodes.length === 0) {
        return;
      }

      ctx.save();
      ctx.translate(this.offsetX, this.offsetY);
      ctx.scale(this.scale, this.scale);

      for (const e of this.edges) {
        const s = this.nodeMap.get(e.srcIp);
        const d = this.nodeMap.get(e.dstIp);
        if (!s || !d || s === d) {
          continue;
        }

        const isHighlighted =
          this.hovered && (this.hovered.ip === s.ip || this.hovered.ip === d.ip);
        const isThreat = e.threatMask !== 0;

        ctx.beginPath();
        ctx.moveTo(s.x, s.y);
        ctx.lineTo(d.x, d.y);
        ctx.lineWidth = Math.min(3.5, 1 + Math.log10(1 + e.packetCount));
        if (isThreat) {
          ctx.strokeStyle = isHighlighted ? "#f6887e" : "rgba(234, 67, 53, 0.58)";
        } else {
          ctx.strokeStyle = isHighlighted
            ? "rgba(150, 189, 255, 0.78)"
            : "rgba(152, 162, 179, 0.24)";
        }
        ctx.stroke();

        const angle = Math.atan2(d.y - s.y, d.x - s.x);
        const tipX = d.x - Math.cos(angle) * (d.r + 4);
        const tipY = d.y - Math.sin(angle) * (d.r + 4);
        ctx.beginPath();
        ctx.moveTo(tipX, tipY);
        ctx.lineTo(tipX - 7 * Math.cos(angle - 0.38), tipY - 7 * Math.sin(angle - 0.38));
        ctx.lineTo(tipX - 7 * Math.cos(angle + 0.38), tipY - 7 * Math.sin(angle + 0.38));
        ctx.closePath();
        ctx.fillStyle = ctx.strokeStyle;
        ctx.fill();
      }

      ctx.font = '11px -apple-system, BlinkMacSystemFont, "Segoe UI", "Helvetica Neue", Arial, sans-serif';
      ctx.textAlign = "center";

      for (const n of this.nodes) {
        const isThreat = n.threatMask !== 0;
        const isHover = this.hovered === n;

        if (isHover) {
          ctx.beginPath();
          ctx.arc(n.x, n.y, n.r + 5, 0, Math.PI * 2);
          ctx.fillStyle = isThreat ? "rgba(234, 67, 53, 0.2)" : "rgba(0, 149, 234, 0.22)";
          ctx.fill();
        }

        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fillStyle = isThreat ? "#ea4335" : "#0095ea";
        ctx.fill();
        ctx.lineWidth = 1.5;
        ctx.strokeStyle = "#141414";
        ctx.stroke();

        ctx.fillStyle = isHover ? "#ffffff" : "#d4d4d4";
        ctx.fillText(n.ip, n.x, n.y + n.r + 14);
      }

      ctx.restore();
    }
  }

  window.VilochanGraph = {
    create(canvas, emptyEl, tooltipEl, subtitleEl) {
      return new TopologyGraph(canvas, emptyEl, tooltipEl, subtitleEl);
    }
  };
})();
