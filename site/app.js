// curvefall site: reads data/*.json written by `curvefall report` and draws plain SVG.
"use strict";
const $ = (s) => document.querySelector(s);
const fmt = (n) => n.toLocaleString("en-US");
const pct = (a, b, d = 1) => (b ? (100 * a / b).toFixed(d) : "0");
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const SVG = "http://www.w3.org/2000/svg";

const tip = $("#tip");
function hover(el, html) {
  el.addEventListener("mousemove", (e) => {
    tip.innerHTML = html; tip.hidden = false;
    tip.style.left = Math.min(e.clientX + 14, innerWidth - 330) + "px";
    tip.style.top = (e.clientY + 14) + "px";
  });
  el.addEventListener("mouseleave", () => { tip.hidden = true; });
}

function node(tag, attrs, parent) {
  const n = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  if (parent) parent.appendChild(n);
  return n;
}

// Horizontal bars: rows = [{label, value (0..1 or count), text, tipHtml, color}]
function hbars(target, rows, { max, labelW = 230, width = 940, rowH = 30 } = {}) {
  const h = rows.length * rowH + 8;
  const svg = node("svg", { viewBox: `0 0 ${width} ${h}`, role: "img" });
  const plotW = width - labelW - 90;
  const m = max ?? Math.max(...rows.map((r) => r.value), 1e-9);
  rows.forEach((r, i) => {
    const y = i * rowH + 4;
    const t = node("text", { x: labelW - 10, y: y + rowH / 2 + 4, "text-anchor": "end" }, svg);
    t.textContent = r.label;
    const w = Math.max(2, (r.value / m) * plotW);
    // 4px rounded data end, square at the baseline
    const x0 = labelW, bh = 14, by = y + (rowH - bh) / 2, rr = Math.min(4, w / 2);
    const p = node("path", {
      d: `M${x0},${by} h${w - rr} a${rr},${rr} 0 0 1 ${rr},${rr} v${bh - 2 * rr} a${rr},${rr} 0 0 1 ${-rr},${rr} h${-(w - rr)} z`,
      fill: r.color || "var(--affected)",
    }, svg);
    const hit = node("rect", { x: 0, y, width, height: rowH, fill: "transparent" }, svg);
    if (r.tipHtml) hover(hit, r.tipHtml);
    const v = node("text", { x: x0 + w + 8, y: y + rowH / 2 + 4, class: "val" }, svg);
    v.textContent = r.text;
  });
  node("line", { x1: labelW, x2: labelW, y1: 0, y2: h, class: "grid" }, svg);
  target.replaceChildren(svg);
}

function line(target, pts, { width = 940, height = 220 } = {}) {
  const pad = { l: 50, r: 20, t: 14, b: 28 };
  const svg = node("svg", { viewBox: `0 0 ${width} ${height}`, role: "img" });
  const xs = pts.map((p) => new Date(p.date).getTime());
  const x0 = Math.min(...xs), x1 = Math.max(...xs, x0 + 864e5);
  const ymax = Math.max(...pts.map((p) => p.y)) * 1.15 || 1;
  const X = (t) => pad.l + (t - x0) / (x1 - x0) * (width - pad.l - pad.r);
  const Y = (v) => height - pad.b - v / ymax * (height - pad.t - pad.b);
  for (const f of [0, 0.5, 1]) {
    node("line", { x1: pad.l, x2: width - pad.r, y1: Y(ymax * f), y2: Y(ymax * f), class: "grid" }, svg);
    const t = node("text", { x: pad.l - 8, y: Y(ymax * f) + 4, "text-anchor": "end" }, svg);
    t.textContent = (ymax * f).toFixed(0) + "%";
  }
  node("path", { d: pts.map((p, i) => `${i ? "L" : "M"}${X(xs[i])},${Y(p.y)}`).join(""), fill: "none",
    stroke: "var(--affected)", "stroke-width": 2 }, svg);
  pts.forEach((p, i) => {
    const c = node("circle", { cx: X(xs[i]), cy: Y(p.y), r: 4, fill: "var(--affected)", stroke: "var(--surface)", "stroke-width": 2 }, svg);
    const hit = node("rect", { x: X(xs[i]) - 12, y: 0, width: 24, height, fill: "transparent" }, svg);
    hover(hit, `<b>${p.date}</b><br>${p.y.toFixed(2)}% affected (${fmt(p.x)} of ${fmt(p.valid)})`);
  });
  const first = node("text", { x: pad.l, y: height - 6 }, svg); first.textContent = pts[0].date;
  const last = node("text", { x: width - pad.r, y: height - 6, "text-anchor": "end" }, svg); last.textContent = pts.at(-1).date;
  target.replaceChildren(svg);
}

async function getJSON(u) { const r = await fetch(u); if (!r.ok) throw new Error(u); return r.json(); }

async function main() {
  const [s, cas] = await Promise.all([getJSON("data/summary.json"), getJSON("data/cas.json")]);
  const day = (s.scan_window[1] || s.generated).slice(0, 10);
  $("#scanDate").textContent = `scanned ${day}`;
  $("#heroPct").textContent = pct(s.x, s.valid);
  $("#heroLine").textContent = `of reachable top-100k sites with a valid certificate today (${fmt(s.x)} of ${fmt(s.valid)}) chain only through an ECDSA P-256 CA key. Chrome will show them a full-page warning unless they move to a different issuing CA; renewing from the same one changes nothing.`;
  const top = cas[0];
  const cf = s.cloudflare || {};
  $("#heroBounds").innerHTML = `<b>${pct(top.sites, s.x)}%</b> of them hang off one intermediate, ${esc(top.org)} <b>${esc(top.cn)}</b>; <b>${pct(cf.x || 0, s.x)}%</b> are served from Cloudflare's network. ${pct(s.dual, s.x)}% already hold a non-P-256 certificate they could serve instead. ` +
    (s.culprit_is_issuer === s.x ? `On every one of them the CA that signed the site's own certificate holds the P-256 key, so no alternative path can help; only a new certificate can.` : `Bounds: ${pct(s.lower, s.valid)}% to ${pct(s.upper, s.valid)}%.`);
  const days = Math.ceil((new Date("2027-03-15T00:00:00Z") - Date.now()) / 864e5);
  $("#days").textContent = Math.max(0, days);
  if (new URLSearchParams(location.search).has("still")) $(".countdown").hidden = true;  // for screenshots

  const labels = { 1000: "Top 1,000", 10000: "1,001 to 10,000", 100000: "10,001 to 100,000", 1000000: "100,001 to 1M" };
  const bk = Object.entries(s.buckets).map(([k, b]) => ({
    label: labels[k] || k, value: (b.x || 0) / (b.ok || 1),
    text: `${pct(b.x || 0, b.ok || 0)}%  (${fmt(b.x || 0)} of ${fmt(b.ok || 0)})`,
    tipHtml: `<b>${labels[k]}</b><br>${fmt(b.domains)} domains, ${fmt(b.ok || 0)} with a valid chain<br>${fmt(b.x || 0)} affected, ${fmt(b.unreachable || 0)} unreachable`,
  }));
  hbars($("#buckets"), bk, { max: Math.max(...bk.map((b) => b.value)) * 1.1 });

  const tb = $("#cas tbody");
  const maxSites = cas[0]?.sites || 1;
  tb.innerHTML = cas.slice(0, 30).map((c) => `<tr>
    <td>${esc(c.cn)}${c.is_root ? " <span class=muted>(root)</span>" : ""}</td>
    <td>${esc(c.org || c.owner)}</td>
    <td class="num">${fmt(c.sites)}</td>
    <td class="bar"><span style="width:${(100 * c.sites / maxSites).toFixed(1)}%" title="${pct(c.sites, s.x)}% of affected sites"></span></td>
    <td class="num">${fmt(c.dual)} <span class=muted>(${pct(c.dual, c.sites, 0)}%)</span></td>
    <td class="alts">${c.alternatives.length ? esc(c.alternatives.slice(0, 4).join(", ")) + (c.alternative_scope === "same CCADB owner" ? " <span class=muted>(same CCADB owner)</span>" : "") : "none in CCADB"}</td>
  </tr>`).join("");

  hbars($("#issuers"), s.top_issuers.slice(0, 15).map((i) => ({
    label: `${i.cn} [${i.kind}]`, value: i.sites, text: `${fmt(i.sites)}  ${pct(i.sites, s.valid)}%`,
    color: i.kind === "p256" ? "var(--affected)" : "var(--safe)",
    tipHtml: `<b>${esc(i.cn)}</b><br>key: ${i.kind}${i.kind === "p256" ? " (affected)" : ""}<br>${fmt(i.sites)} sites`,
  })), { labelW: 380 });

  // Only "hybrid ML-KEM or not" is reported: the classical split depends on key-share details.
  const gtotal = Object.values(s.groups).reduce((a, b) => a + b, 0);
  const pq = Object.entries(s.groups).filter(([g]) => g.includes("MLKEM")).reduce((a, [, n]) => a + n, 0);
  hbars($("#groups"), [
    { label: "Hybrid ML-KEM (post-quantum)", value: pq, text: `${pct(pq, gtotal)}%`, color: "var(--accent)",
      tipHtml: `<b>X25519MLKEM768</b><br>${fmt(pq)} of ${fmt(gtotal)} handshakes` },
    { label: "Classical ECDH only", value: gtotal - pq, text: `${pct(gtotal - pq, gtotal)}%`, color: "var(--safe)",
      tipHtml: `X25519, P-256 or P-384<br>${fmt(gtotal - pq)} of ${fmt(gtotal)} handshakes` },
  ], { labelW: 240 });

  try {
    const hist = await getJSON("data/history.json");
    if (hist.length) {
      $("#trackerSection").hidden = false;
      line($("#tracker"), hist.map((h) => ({ date: h.date, y: 100 * h.x / h.valid, x: h.x, valid: h.valid })));
    }
  } catch { /* tracker not started yet */ }

  const fail = Object.entries(s.unreachable).map(([k, v]) => `${k} ${fmt(v)}`).join(", ");
  const st = s.status;
  $("#method").innerHTML = [
    `Tranco list <a href="https://tranco-list.eu/list/${esc(s.tranco_id)}">${esc(s.tranco_id)}</a>, top ${fmt(s.domains)} domains, scanned ${esc(s.scan_window[0]?.slice(0, 16))} to ${esc(s.scan_window[1]?.slice(0, 16))} UTC from one home connection in Germany. Apex first, then www.`,
    `One TLS handshake per site, shaped like Chrome's ClientHello (cipher, signature-algorithm and group order), so servers holding both an ECDSA and an RSA certificate hand over the one Chrome gets. Checked against a real headless Chrome on dual-certificate hosts.`,
    `Not counted: unreachable (${fail}); untrusted today (${Object.entries(st).filter(([k]) => k !== "ok").map(([k, v]) => `${k.replace("_", " ")} ${fmt(v)}`).join(", ")}).`,
    `Verdict: path building from the leaf to the Chrome Root Store (${s.roots} roots, chromium ${esc((s.root_store || "").slice(0, 10))}) over the served certificates plus issuers fetched from AIA URLs, with signatures checked. A site is affected when every such path contains a CA certificate whose key is P-256. Lower bound adds all ${fmt(s.ccadb_intermediates)} CCADB-disclosed intermediates as alternatives.`,
    `Assumes the rule as Google worded it on 2026-12-03 ("stop trusting Certification Authority (CA) keys using ECDSA P-256", "certificates that chain to a P-256 CA") and that renewals come from the same issuing CA. It is a snapshot; CAs can move customers before the deadline.`,
  ].map((x) => `<li>${x}</li>`).join("");
}

async function sha1hex(t) {
  const b = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(t));
  return [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
}

$("#lookup").addEventListener("submit", async (e) => {
  e.preventDefault();
  let d = $("#q").value.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0].replace(/\.$/, "");
  const out = $("#answer");
  if (!d) return;
  const tries = d.startsWith("www.") ? [d, d.slice(4)] : [d];
  for (const dom of tries) {
    let shard;
    try { shard = await getJSON(`data/lookup/${(await sha1hex(dom)).slice(0, 2)}.json`); } catch { shard = {}; }
    const r = shard[dom];
    if (!r) continue;
    const [rank, code, issuer, culprit, host, alt, kinds] = r;
    const head = `<b>${esc(dom)}</b> <span class=muted>(Tranco #${fmt(rank)}${host && host !== dom ? `, checked as ${esc(host)}` : ""})</span>: `;
    if (code === "affected") {
      out.innerHTML = head + `<span class="v affected">affected</span>. Every path Chrome can build runs through <b>${esc(culprit)}</b>, a P-256 CA key. Issued by ${esc(issuer)}.` +
        (alt ? ` The server already holds a non-P-256 chain: stop serving the ECDSA certificate or reissue it elsewhere.` : ` It needs a certificate from a CA whose key is not P-256.`);
    } else if (code === "upper") {
      out.innerHTML = head + `<span class="v">at risk</span>: the preferred path uses a P-256 CA key but an alternative without one exists.`;
    } else if (code === "safe") {
      out.innerHTML = head + `<span class="v">not affected</span>. Issued by ${esc(issuer)}; chain key types ${esc((kinds || []).join(" ← "))}.`;
    } else if (code === "unreachable") {
      out.innerHTML = head + `no TLS handshake on 443 from our vantage point (${esc(issuer)}).`;
    } else {
      out.innerHTML = head + `already untrusted today (${esc(code.replace("_", " "))}), so the 2027 rule does not change it.`;
    }
    return;
  }
  out.innerHTML = `<b>${esc(d)}</b> is not in the scanned top 100k. Run <code>curvefall check ${esc(d)}</code> to test it.`;
});

main().catch((e) => { $("#heroLine").textContent = "Could not load data: " + e.message; });
