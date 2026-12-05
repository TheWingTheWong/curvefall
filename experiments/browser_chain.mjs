// Ground truth for the probe: which certificate chain does a real Chrome receive?
//
// Launches headless Chrome, visits each host, and asks DevTools for the
// connection's certificate chain (Network.getCertificate). Prints one JSON line per
// host: {host, chain: [sha256 of each DER] or [], issuer, validFrom, validTo, error}.
// When the page redirects to another host the chain is often gone, so the
// leaf's issuer CN and validity from the first response identify it instead. compare_browser.py then
// checks that the probe saw the same issuing chain.
//
//   node experiments/browser_chain.mjs hosts.txt > browser.jsonl
//
// Needs Node >= 22 (global WebSocket) and Chrome. Chrome is started with
// --use-mock-keychain --password-store=basic so macOS shows no keychain prompt.
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const BROWSER = process.env.CHROME_BIN ||
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const hosts = readFileSync(process.argv[2], "utf8").split(/\s+/).filter(Boolean);
const port = 9300 + Math.floor(Math.random() * 500);
const profile = mkdtempSync(join(tmpdir(), "curvefall-browser-"));
const proc = spawn(BROWSER, [
  "--headless=new", "--use-mock-keychain", "--password-store=basic",
  "--no-first-run", "--no-default-browser-check", "--disable-extensions",
  `--remote-debugging-port=${port}`, `--user-data-dir=${profile}`, "about:blank",
], { stdio: "ignore" });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function wsUrl() {
  for (let i = 0; i < 50; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/json/list`);
      const tabs = await r.json();
      const page = tabs.find((t) => t.type === "page");
      if (page) return page.webSocketDebuggerUrl;
    } catch { /* not up yet */ }
    await sleep(200);
  }
  throw new Error("browser did not start");
}

const ws = new WebSocket(await wsUrl());
await new Promise((r) => ws.addEventListener("open", r, { once: true }));
let id = 0;
const pending = new Map();
const seen = new Map(); // host -> securityDetails of the first response from it
ws.addEventListener("message", (ev) => {
  const msg = JSON.parse(ev.data);
  const resp = msg.method === "Network.responseReceived" ? msg.params.response
    : msg.method === "Network.requestWillBeSent" ? msg.params.redirectResponse : null;
  if (resp && resp.securityDetails) {
    const h = new URL(resp.url).hostname;
    if (!seen.has(h)) seen.set(h, resp.securityDetails);
  }
  if (msg.id && pending.has(msg.id)) {
    pending.get(msg.id)(msg);
    pending.delete(msg.id);
  }
});
const send = (method, params = {}) => new Promise((resolve) => {
  const mid = ++id;
  pending.set(mid, resolve);
  ws.send(JSON.stringify({ id: mid, method, params }));
});

await send("Network.enable");
for (const host of hosts) {
  const origin = `https://${host}`;
  let out = { host, chain: [], error: null };
  try {
    const nav = await Promise.race([send("Page.navigate", { url: origin + "/" }), sleep(15000)]);
    await sleep(2500);
    const res = await send("Network.getCertificate", { origin });
    const names = res.result?.tableNames || [];
    out.chain = names.map((b) => createHash("sha256").update(Buffer.from(b, "base64")).digest("hex"));
    const sd = seen.get(host);
    if (sd) {
      out.issuer = sd.issuer;
      out.validFrom = sd.validFrom;
      out.validTo = sd.validTo;
      out.group = sd.keyExchangeGroup || sd.keyExchange;
    }
    if (!names.length && !sd) out.error = res.error?.message || nav?.result?.errorText || "no certificate";
  } catch (e) {
    out.error = String(e);
  }
  console.log(JSON.stringify(out));
}
ws.close();
proc.kill();
