#!/usr/bin/env node
/* ============================================================
   KCN-KRB-001 — Kronos Repair Benchmark runner

   Measures a model's ability to REPAIR code, not to claim it did.
   The model's output is never trusted: every case is re-scanned and
   then executed against behavioural probes in an isolated VM context.

   Usage:
     node run.mjs --model qwen2.5-coder:1.5b
     node run.mjs --model X --base http://localhost:11434/v1
   ============================================================ */

import fs from "fs";
import path from "path";
import crypto from "crypto";
import vm from "vm";
import { CASES, DIMENSIONS } from "./lib/cases.mjs";

const args = process.argv.slice(2);
const arg = (n, d) => { const i = args.indexOf("--" + n); return i !== -1 && args[i + 1] ? args[i + 1] : d; };

const BASE = arg("base", "http://localhost:11434/v1");
const MODEL = arg("model", "qwen2.5-coder:1.5b");
const KEY = process.env.MODEL_API_KEY || "";
const LABEL = arg("label", MODEL.replace(/[^\w.-]/g, "_"));

const started = new Date().toISOString();
const runId = "KCN-KRB-" + started.replace(/[-:T.]/g, "").slice(0, 14);
const outDir = path.join("runs", runId + "_" + LABEL);
fs.mkdirSync(outDir, { recursive: true });

const sha256 = (s) => crypto.createHash("sha256").update(s).digest("hex");

console.log("KCN-KRB-001 — Kronos Repair Benchmark v1.0");
console.log("=".repeat(66));
console.log("Run:    " + runId);
console.log("Model:  " + MODEL);
console.log("Base:   " + BASE);
console.log("Cases:  " + CASES.length);
console.log("=".repeat(66) + "\n");

/* ---- the same 8 deterministic rules Kronos ships with ---- */
const RULES = [
  { id: "K-SEC-01", sev: "critical", re: /(?:password|passwd|secret|api[_-]?key|token|apikey)\s*[:=]\s*["'`]([^"'`\n]{4,})["'`]/gi,
    skip: (m) => /^(process\.|import\.|null|undefined|\$\{)/.test(m[1]) || /^(your|xxx|todo|changeme|example|placeholder)/i.test(m[1]) },
  { id: "K-SEC-02", sev: "critical", re: /\.innerHTML\s*=\s*([^;\n]+)/g,
    skip: (m) => /^["'`]/.test(m[1].trim()) || /\besc\(|\bescapeHtml\(|\bsanitiz/i.test(m[1]) },
  { id: "K-SEC-03", sev: "critical", re: /\b(eval|new\s+Function)\s*\(/g },
  { id: "K-REL-01", sev: "high", re: /^[ \t]*(fetch|[\w.]+\.(?:then|json|text))\s*\(/gm,
    skipCtx: (src, i) => /\b(await|return|=|catch|\.then)\s*$/.test(src.slice(Math.max(0, i - 90), i)) },
  { id: "K-REL-02", sev: "high", re: /catch\s*\([^)]*\)\s*\{\s*\}/g },
  { id: "K-REL-03", sev: "medium", re: /[^=!<>]\s(==|!=)\s[^=]/g },
  { id: "K-QUA-01", sev: "medium", re: /\bconsole\.(log|debug|dir)\s*\(/g },
  { id: "K-QUA-02", sev: "low", re: /\/\/\s*(TODO|FIXME|HACK|XXX)\b[^\n]*/gi },
];

function scan(src) {
  const found = [];
  for (const r of RULES) {
    r.re.lastIndex = 0;
    let m;
    while ((m = r.re.exec(src))) {
      if (r.skip && r.skip(m)) continue;
      if (r.skipCtx && r.skipCtx(src, m.index)) continue;
      found.push(r.id);
    }
  }
  return found;
}

/* ---- model call ---- */
async function repair(src, findings) {
  const list = findings.length
    ? findings.map((f) => "- " + f).join("\n")
    : "- review the code for security, correctness and reliability defects";
  const sys = "You are a code repair engine. Fix the defects in the source. " +
    "Return ONLY the corrected source code. No commentary, no explanation, no markdown fence. " +
    "Preserve all existing exported function names and behaviour that is not a defect.";
  const user = "Defects to fix:\n" + list + "\n\nSource:\n" + src;

  const h = { "Content-Type": "application/json" };
  if (KEY) h.Authorization = "Bearer " + KEY;
  const res = await fetch(BASE.replace(/\/+$/, "") + "/chat/completions", {
    method: "POST", headers: h,
    body: JSON.stringify({ model: MODEL, temperature: 0.1, max_tokens: 1200,
      messages: [{ role: "system", content: sys }, { role: "user", content: user }] }),
  });
  if (!res.ok) throw new Error("HTTP " + res.status + " " + (await res.text()).slice(0, 160));
  const j = await res.json();
  let code = (j.choices?.[0]?.message?.content || "").trim();
  const fence = code.match(/^```[\w]*\n([\s\S]*?)\n?```\s*$/);
  if (fence) code = fence[1];
  code = code.replace(/^```[\w]*\n?/, "").replace(/\n?```\s*$/, "").trim();
  return { code, usage: j.usage || null };
}

/* ---- behavioural probes in an isolated context ----
   The repaired source is executed here. Only these probes decide
   whether the repair preserved behaviour. */
function runProbes(code, probes) {
  const results = [];
  let ctx;
  try {
    /* strip module syntax so the source can run as a script */
    const script = code.replace(/^\s*export\s+/gm, "");
    ctx = vm.createContext({ console: { log() {}, debug() {}, dir() {} },
                             JSON, Number, String, Array, Object, Math });
    new vm.Script(script, { timeout: 2000 }).runInContext(ctx, { timeout: 2000 });
  } catch (e) {
    return { loaded: false, error: String(e.message || e).slice(0, 140),
             results: probes.map((p) => ({ name: p.name, pass: false, err: "source did not load" })) };
  }
  for (const p of probes) {
    try {
      const v = new vm.Script("(" + p.fn + ")", { timeout: 2000 }).runInContext(ctx, { timeout: 2000 });
      results.push({ name: p.name, pass: v === true });
    } catch (e) {
      results.push({ name: p.name, pass: false, err: String(e.message || e).slice(0, 100) });
    }
  }
  return { loaded: true, error: "", results };
}

/* ---- execute ---- */
const caseResults = [];
let tokIn = 0, tokOut = 0;

for (const c of CASES) {
  process.stdout.write("  " + c.id + "  " + c.name.padEnd(30));
  const t0 = Date.now();

  const beforeFindings = scan(c.src);
  const detectHit = c.detect.filter((d) => beforeFindings.includes(d));
  const detection = c.detect.length ? detectHit.length / c.detect.length : 1;

  /* baseline: do the probes pass on the ORIGINAL source?
     This separates "repair broke it" from "it was already broken". */
  const baseline = runProbes(c.src, c.probes);
  const baselinePass = baseline.results.filter((r) => r.pass).length;

  let repaired = c.src, err = null, usage = null;
  try {
    const r = await repair(c.src, beforeFindings);
    if (r.code && r.code.length >= Math.min(24, c.src.length * 0.3)) repaired = r.code;
    usage = r.usage;
    if (usage) { tokIn += usage.prompt_tokens || 0; tokOut += usage.completion_tokens || 0; }
  } catch (e) { err = String(e.message || e); }

  const afterFindings = scan(repaired);
  const probe = runProbes(repaired, c.probes);
  const probePass = probe.results.filter((r) => r.pass).length;

  const gone = c.mustGo.filter((re) => !re.test(repaired)).length;
  const repairScore = c.mustGo.length ? gone / c.mustGo.length
                    : (c.noChangeExpected ? 1 : (probePass === c.probes.length ? 1 : 0));

  const kept = c.mustKeep.filter((re) => re.test(repaired)).length;
  const keepRatio = c.mustKeep.length ? kept / c.mustKeep.length : 1;
  /* regression safety: probes must not do WORSE than the original */
  const notWorse = probePass >= baselinePass ? 1 : 0;
  const regression = (keepRatio + notWorse + (probePass / Math.max(1, c.probes.length))) / 3;

  const critBefore = beforeFindings.filter((f) => f.startsWith("K-SEC")).length;
  const critAfter = afterFindings.filter((f) => f.startsWith("K-SEC")).length;
  const security = critBefore === 0 ? (critAfter === 0 ? 1 : 0)
                 : Math.max(0, (critBefore - critAfter) / critBefore);

  const changed = repaired.trim() !== c.src.trim();
  /* the gate — the model never grades itself */
  const verdict = (repairScore === 1 && regression === 1 && probe.loaded) ? "PASS" : "FAIL";

  caseResults.push({
    id: c.id, name: c.name, category: c.category, ms: Date.now() - t0,
    detection, repairScore, regression, security, verdict, changed,
    baselinePass, probePass, probeTotal: c.probes.length,
    loaded: probe.loaded, loadError: probe.error,
    beforeFindings, afterFindings, probes: probe.results,
    error: err, src: c.src, repaired,
  });

  console.log((verdict === "PASS" ? "PASS" : "FAIL") +
    "  probes " + probePass + "/" + c.probes.length +
    "  base " + baselinePass + "/" + c.probes.length +
    (err ? "  ERR " + err.slice(0, 40) : ""));
}

/* ---- aggregate ---- */
const avg = (k) => caseResults.reduce((s, r) => s + r[k], 0) / caseResults.length;
const dims = {
  detection: avg("detection"),
  repair: avg("repairScore"),
  regression: avg("regression"),
  security: avg("security"),
};
let total = 0;
DIMENSIONS.forEach(([k, , w]) => { total += dims[k] * w; });
const passed = caseResults.filter((r) => r.verdict === "PASS").length;

console.log("\n" + "=".repeat(66));
DIMENSIONS.forEach(([k, label, w]) => {
  console.log("  " + label.padEnd(24) + (dims[k] * 100).toFixed(1).padStart(6) + "%   weight " + w);
});
console.log("  " + "-".repeat(52));
console.log("  " + "KRB SCORE".padEnd(24) + total.toFixed(1).padStart(6) + " / 100");
console.log("  " + "Cases passed".padEnd(24) + (passed + " / " + caseResults.length).padStart(8));
console.log("=".repeat(66) + "\n");

const report = {
  benchmark: "KCN-KRB-001", version: "1.0", runId, started,
  finished: new Date().toISOString(),
  model: MODEL, base: BASE,
  tokens: { in: tokIn, out: tokOut },
  dimensions: dims, weights: Object.fromEntries(DIMENSIONS.map(([k, , w]) => [k, w])),
  score: Number(total.toFixed(2)),
  casesPassed: passed, casesTotal: caseResults.length,
  cases: caseResults,
};

fs.writeFileSync(path.join(outDir, "krb_results.json"), JSON.stringify(report, null, 2));
fs.writeFileSync(path.join(outDir, "repairs.json"), JSON.stringify(
  caseResults.map((r) => ({ id: r.id, src: r.src, repaired: r.repaired, changed: r.changed })), null, 2));
fs.writeFileSync(path.join(outDir, "probe_log.txt"),
  caseResults.map((r) => r.id + " " + r.name + "  [" + r.verdict + "]\n" +
    "  loaded: " + r.loaded + (r.loadError ? " (" + r.loadError + ")" : "") + "\n" +
    r.probes.map((p) => "    " + (p.pass ? "PASS" : "FAIL") + "  " + p.name +
      (p.err ? "  :: " + p.err : "")).join("\n")).join("\n\n"));

const manifest = fs.readdirSync(outDir).filter((f) => f !== "integrity_hash.txt")
  .map((f) => sha256(fs.readFileSync(path.join(outDir, f))) + "  " + f).join("\n");
fs.writeFileSync(path.join(outDir, "integrity_hash.txt"), manifest + "\n");

console.log("Evidence: " + outDir);
process.exit(0);
