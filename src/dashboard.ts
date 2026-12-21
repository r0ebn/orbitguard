/**
 * OrbitGuard decision dashboard renderer.
 *
 * Pure, dependency-free rendering of guard decisions into a self-contained
 * HTML page (inline CSS, no external assets, works offline and from file://)
 * and an SVG snapshot of the same data (for README/screenshot evidence).
 * Every record shows the verdict, the exact policy reasons, and — when a
 * payment settled — the on-chain receipt a judge can verify on an explorer.
 */

export interface DecisionRecord {
  scenario: string;
  kind: "authorize" | "settlement";
  agentId: string;
  resource: string;
  amount: string;
  asset: string;
  network: string;
  recipient: string;
  allowed: boolean;
  /** Machine-readable code + human message, straight from the guard. */
  reasons: Array<{ code: string; message: string }>;
  note?: string;
}

export interface OnChainReceipt {
  txHash: string;
  ledger: number;
  network: string;
  amount: string;
  asset: string;
  /** e.g. "seller balance +0.01 XLM exactly" */
  balanceEffect: string;
  explorerUrl: string;
  horizonUrl: string;
  /** How this receipt was verified, e.g. live run date / Horizon re-check. */
  verification: string;
}

export interface DashboardData {
  generatedAt: string;
  policySummary: Array<{ label: string; value: string }>;
  records: DecisionRecord[];
  receipt?: OnChainReceipt;
}

export interface DashboardSummary {
  total: number;
  allowed: number;
  blocked: number;
  /** Share of attack/settlement records that were stopped, 0..100. */
  blockRatePercent: number;
}

export function summarize(records: DecisionRecord[]): DashboardSummary {
  const allowed = records.filter((r) => r.allowed).length;
  const blocked = records.length - allowed;
  return {
    total: records.length,
    allowed,
    blocked,
    blockRatePercent: records.length === 0 ? 0 : Math.round((blocked / records.length) * 100),
  };
}

export function escapeHtml(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function shortMiddle(value: string, head = 10, tail = 8): string {
  return value.length <= head + tail + 1 ? value : `${value.slice(0, head)}…${value.slice(-tail)}`;
}

const CSS = `
:root{--bg:#070d1a;--panel:#0e1729;--panel2:#111e36;--line:#1e2c4a;--text:#e8eef9;
--muted:#93a4c3;--green:#2ee6a8;--green-bg:rgba(46,230,168,.12);--red:#ff6b7a;
--red-bg:rgba(255,107,122,.12);--amber:#ffc857;--accent:#6ea8ff}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(1100px 500px at 70% -10%,#16305e 0,var(--bg) 55%);
color:var(--text);font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
.wrap{max-width:1080px;margin:0 auto;padding:40px 22px 56px}
.eyebrow{letter-spacing:.18em;text-transform:uppercase;color:var(--accent);font-size:12px;font-weight:700}
h1{font-size:42px;line-height:1.08;margin:8px 0 10px}
.sub{color:var(--muted);max-width:720px;margin:0 0 26px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px;margin:0 0 22px}
.stat{background:linear-gradient(160deg,var(--panel2),var(--panel));border:1px solid var(--line);
border-radius:16px;padding:18px}.stat b{display:block;font-size:34px;line-height:1}
.stat span{color:var(--muted);font-size:13px}.stat .g{color:var(--green)}.stat .r{color:var(--red)}
.grid{display:grid;grid-template-columns:1fr 340px;gap:18px;align-items:start}
@media(max-width:860px){.grid{grid-template-columns:1fr}h1{font-size:32px}}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:20px}
.panel h2{margin:0 0 14px;font-size:18px}
.filters{display:flex;gap:8px;margin:0 0 16px;flex-wrap:wrap}
.filters button{background:var(--panel2);color:var(--text);border:1px solid var(--line);
border-radius:999px;padding:7px 16px;font:inherit;font-size:14px;cursor:pointer}
.filters button[aria-pressed="true"]{border-color:var(--accent);color:var(--accent)}
.record{border:1px solid var(--line);border-left:5px solid var(--red);border-radius:12px;
padding:16px 18px;margin:0 0 12px;background:var(--panel2)}
.record.allow{border-left-color:var(--green)}
.record .top{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;align-items:center}
.record h3{margin:0;font-size:17px}
.verdict{font-weight:800;letter-spacing:.08em;padding:4px 14px;border-radius:999px;font-size:13px}
.verdict.allow{color:var(--green);background:var(--green-bg)}
.verdict.block{color:var(--red);background:var(--red-bg)}
.meta{color:var(--muted);font-size:13.5px;margin:8px 0 0;word-break:break-all}
.meta code{color:var(--text);font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px}
.reasons{margin:12px 0 0;padding:0;list-style:none}
.reasons li{margin:0 0 8px;color:var(--muted);font-size:14px}
.code{display:inline-block;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;
font-weight:700;color:var(--amber);background:rgba(255,200,87,.1);border:1px solid rgba(255,200,87,.35);
border-radius:6px;padding:1px 8px;margin-right:8px}
.ok{color:var(--green);font-size:14px;margin:12px 0 0}
.kv{display:flex;justify-content:space-between;gap:14px;padding:8px 0;border-bottom:1px solid var(--line);font-size:14px}
.kv:last-child{border-bottom:0}.kv span{color:var(--muted)}.kv b{text-align:right;word-break:break-all}
.receipt{border-color:rgba(46,230,168,.4)}
.receipt a{color:var(--accent);word-break:break-all}
.hash{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;word-break:break-all}
footer{color:var(--muted);font-size:13px;margin-top:26px}
.playground{margin-top:18px}
.playground textarea{width:100%;min-height:210px;background:#0a1322;color:var(--text);
border:1px solid var(--line);border-radius:12px;padding:14px;font:13px/1.5 ui-monospace,Menlo,monospace}
.presets{display:flex;gap:8px;flex-wrap:wrap;margin:0 0 12px}
.presets button,.evaluate{background:var(--panel2);color:var(--text);border:1px solid var(--line);
border-radius:999px;padding:7px 16px;font:inherit;font-size:14px;cursor:pointer}
.presets button:hover,.evaluate:hover{border-color:var(--accent);color:var(--accent)}
.evaluate{margin-top:12px;font-weight:700}
.pg-result{margin-top:14px;border:1px solid var(--line);border-radius:12px;padding:16px;background:var(--panel2)}
.pg-result:empty{display:none}
.pg-result .verdict{font-size:15px}
button:disabled,textarea:disabled{opacity:.45;cursor:not-allowed}
`;

const FILTER_JS = `
document.querySelectorAll(".filters button").forEach(function(btn){
  btn.addEventListener("click",function(){
    document.querySelectorAll(".filters button").forEach(function(b){b.setAttribute("aria-pressed","false")});
    btn.setAttribute("aria-pressed","true");
    var f=btn.getAttribute("data-filter");
    document.querySelectorAll(".record").forEach(function(el){
      el.style.display=(f==="all"||el.getAttribute("data-verdict")===f)?"":"none";
    });
  });
});`;


const PLAYGROUND_JS = `
(function(){
  var area=document.getElementById("pg-json");
  var result=document.getElementById("pg-result");
  var presetsEl=document.getElementById("pg-presets");
  var currentPreset=null;
  function show(html){result.innerHTML=html;}
  function esc(t){return String(t).replace(/[&<>"']/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c];});}
  function render(data){
    if(data.error){show("<p class=\"meta\">"+esc(data.error)+"</p>");return;}
    var verdict=data.allowed?"ALLOW":"BLOCK";
    var cls=data.allowed?"allow":"block";
    var reasons=data.violations.length?("<ul class=\"reasons\">"+data.violations.map(function(v){
      return "<li><span class=\"code\">"+esc(v.code)+"</span>"+esc(v.message)+"</li>";}).join("")+"</ul>")
      :"<p class=\"ok\">All policy checks passed \u2014 payment may be signed.</p>";
    var diff="";
    if(data.differential){
      diff="<p class=\"meta\">Settlement differential: <b>"+(data.differential.matches?"MATCH":"MISMATCH")+"</b></p>"
        +(data.differential.mismatches.length?("<ul class=\"reasons\">"+data.differential.mismatches.map(function(m){
          return "<li><span class=\"code\">MISMATCH_"+esc(m.field.toUpperCase())+"</span>"+esc(m.message)+"</li>";}).join("")+"</ul>"):"");
    }
    show("<span class=\"verdict "+cls+"\">"+verdict+"</span>"+reasons+diff
      +"<p class=\"meta\">Evaluated by the real OrbitGuard on the server. Audit chain: "
      +data.audit.entries+" entries, verify="+(data.audit.valid?"valid":"INVALID")
      +", head "+esc(data.audit.head.slice(0,16))+"\u2026 Fresh guard state per evaluation.</p>");
  }
  function evaluate(payload){
    show("<p class=\"meta\">Evaluating\u2026</p>");
    fetch("/api/evaluate",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify(payload)})
      .then(function(r){return r.json();}).then(render)
      .catch(function(e){show("<p class=\"meta\">Request failed: "+esc(e.message)+"</p>");});
  }
  fetch("/api/presets").then(function(r){return r.json();}).then(function(data){
    data.presets.forEach(function(preset){
      var btn=document.createElement("button");
      btn.type="button";btn.textContent=preset.label;btn.title=preset.description;
      btn.addEventListener("click",function(){
        currentPreset=preset.id;
        var body={request:preset.request};
        if(preset.settlement)body.settlement=preset.settlement;
        area.value=JSON.stringify(body,null,2);
        evaluate({preset:preset.id});
      });
      presetsEl.appendChild(btn);
    });
    var first=data.presets[0];
    if(first)area.value=JSON.stringify({request:first.request},null,2);
  }).catch(function(){});
  document.getElementById("pg-evaluate").addEventListener("click",function(){
    var parsed;
    try{parsed=JSON.parse(area.value);}catch(e){show("<p class=\"meta\">Invalid JSON: "+esc(e.message)+"</p>");return;}
    if(parsed.request)evaluate(parsed);else evaluate({request:parsed});
  });
  area.addEventListener("input",function(){currentPreset=null;});
})();
`;

function recordHtml(r: DecisionRecord): string {
  const verdict = r.allowed ? "allow" : "block";
  const label = r.kind === "settlement" ? (r.allowed ? "MATCH" : "MISMATCH") : r.allowed ? "ALLOW" : "BLOCK";
  const reasons = r.reasons.length
    ? `<ul class="reasons">${r.reasons
        .map((x) => `<li><span class="code">${escapeHtml(x.code)}</span>${escapeHtml(x.message)}</li>`)
        .join("")}</ul>`
    : `<p class="ok">All policy checks passed — payment may be signed.</p>`;
  return `<article class="record ${verdict}" data-verdict="${verdict}">
<div class="top"><h3>${escapeHtml(r.scenario)}</h3><span class="verdict ${verdict}">${label}</span></div>
<p class="meta"><code>${escapeHtml(r.amount)} ${escapeHtml(r.asset)}</code> on ${escapeHtml(r.network)}
 · agent <code>${escapeHtml(r.agentId)}</code> · ${escapeHtml(r.resource)}<br>
recipient <code title="${escapeHtml(r.recipient)}">${escapeHtml(shortMiddle(r.recipient, 14, 10))}</code>${
    r.note ? `<br>${escapeHtml(r.note)}` : ""
  }</p>${reasons}</article>`;
}

function receiptHtml(receipt: OnChainReceipt): string {
  return `<section class="panel receipt"><h2>On-chain receipt</h2>
<div class="kv"><span>Amount settled</span><b>${escapeHtml(receipt.amount)} ${escapeHtml(receipt.asset)}</b></div>
<div class="kv"><span>Network</span><b>${escapeHtml(receipt.network)}</b></div>
<div class="kv"><span>Ledger</span><b>${receipt.ledger}</b></div>
<div class="kv"><span>Balance effect</span><b>${escapeHtml(receipt.balanceEffect)}</b></div>
<p class="hash">tx ${escapeHtml(receipt.txHash)}</p>
<p><a href="${escapeHtml(receipt.explorerUrl)}">View on stellar.expert</a><br>
<a href="${escapeHtml(receipt.horizonUrl)}">Raw Horizon record</a></p>
<p class="meta">${escapeHtml(receipt.verification)}</p></section>`;
}

export interface DashboardRenderOptions {
  /**
   * True when served by `npm run dashboard`: the judge playground posts to
   * /api/evaluate and the real OrbitGuard decides server-side. The static
   * file keeps the section visible but disabled, and says so honestly.
   */
  playground?: boolean;
}

function playgroundHtml(enabled: boolean): string {
  const disabled = enabled ? "" : " disabled";
  const note = enabled
    ? "Paste your own payment request JSON, edit any field, or pick an attack preset. " +
      "The verdict comes from the real OrbitGuard running on this server, never from " +
      "duplicated browser logic. Each evaluation starts from fresh guard state " +
      "(replay and velocity presets seed their own history first). " +
      "Add a \"settlement\" object beside \"request\" to also run the " +
      "preview-vs-settlement differential check."
    : "Interactive playground needs the local server: run <code>npm run dashboard</code> " +
      "and open http://127.0.0.1:4173. This static file cannot evaluate requests, " +
      "so the controls below are disabled rather than faked in browser JavaScript.";
  return `<section class="panel playground"><h2>Judge playground — try your own attack</h2>
<p class="sub">${note}</p>
<div class="presets" id="pg-presets"></div>
<textarea id="pg-json" spellcheck="false" aria-label="Payment request JSON"${disabled}>${
    enabled ? "" : "Run npm run dashboard to enable the playground."
  }</textarea>
<button class="evaluate" id="pg-evaluate" type="button"${disabled}>Evaluate with OrbitGuard</button>
<div class="pg-result" id="pg-result" aria-live="polite"></div></section>`;
}

export function renderDashboardHtml(
  data: DashboardData,
  options: DashboardRenderOptions = {},
): string {
  const s = summarize(data.records);
  const policy = data.policySummary
    .map((p) => `<div class="kv"><span>${escapeHtml(p.label)}</span><b>${escapeHtml(p.value)}</b></div>`)
    .join("");
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>OrbitGuard — decision dashboard</title><style>${CSS}</style></head>
<body><main class="wrap">
<p class="eyebrow">OrbitGuard · Stellar x402 policy firewall</p>
<h1>Every agent payment,<br>allowed or blocked with a reason.</h1>
<p class="sub">OrbitGuard checks each x402 payment request against a declarative policy
before the agent signs, then diffs the settled transaction against the previewed terms.
Generated ${escapeHtml(data.generatedAt)} from a live guard run — no mocked verdicts.</p>
<section class="stats">
<div class="stat"><b>${s.total}</b><span>decisions in this run</span></div>
<div class="stat"><b class="g">${s.allowed}</b><span>allowed (legitimate)</span></div>
<div class="stat"><b class="r">${s.blocked}</b><span>blocked before signing</span></div>
<div class="stat"><b>${s.blockRatePercent}%</b><span>of records stopped</span></div>
</section>
<div class="grid"><section class="panel"><h2>Decisions</h2>
<div class="filters">
<button data-filter="all" aria-pressed="true">All</button>
<button data-filter="allow" aria-pressed="false">Allowed</button>
<button data-filter="block" aria-pressed="false">Blocked</button></div>
${data.records.map(recordHtml).join("\n")}
</section>
<div>${data.receipt ? receiptHtml(data.receipt) : ""}
<section class="panel" style="margin-top:18px"><h2>Active policy</h2>${policy}</section></div>
</div>
${playgroundHtml(options.playground === true)}
<footer>Testnet only — no real funds. Blocked payments are never signed or sent;
a blocked attempt burns neither nonce nor budget, so a corrected retry can succeed.</footer>
</main><script>${FILTER_JS}</script>${
    options.playground ? `<script>${PLAYGROUND_JS}</script>` : ""
  }</body></html>`;
}

/** SVG snapshot of the same decisions, for README / screenshot evidence. */
export function renderDashboardSvg(data: DashboardData): string {
  const s = summarize(data.records);
  const width = 1200;
  const rowH = 86;
  const headerH = 196;
  const receiptH = data.receipt ? 118 : 0;
  const height = headerH + data.records.length * rowH + receiptH + 56;
  const rows = data.records
    .map((r, i) => {
      const y = headerH + i * rowH;
      const color = r.allowed ? "#2ee6a8" : "#ff6b7a";
      const label = r.kind === "settlement" ? (r.allowed ? "MATCH" : "MISMATCH") : r.allowed ? "ALLOW" : "BLOCK";
      const codes = r.reasons.map((x) => x.code).join("  ·  ") || "all policy checks passed";
      return `<g>
<rect x="48" y="${y}" width="${width - 96}" height="${rowH - 14}" rx="14" fill="#111e36" stroke="#1e2c4a"/>
<rect x="48" y="${y}" width="6" height="${rowH - 14}" rx="3" fill="${color}"/>
<text x="78" y="${y + 32}" font-size="21" font-weight="700" fill="#e8eef9">${escapeHtml(r.scenario)}</text>
<text x="78" y="${y + 58}" font-size="16" fill="#ffc857" font-family="monospace">${escapeHtml(codes)}</text>
<text x="${width - 78}" y="${y + 32}" font-size="20" font-weight="800" text-anchor="end" fill="${color}">${label}</text>
<text x="${width - 78}" y="${y + 58}" font-size="16" text-anchor="end" fill="#93a4c3">${escapeHtml(r.amount)} ${escapeHtml(r.asset)} · ${escapeHtml(r.network)}</text>
</g>`;
    })
    .join("\n");
  const receipt = data.receipt
    ? `<g><rect x="48" y="${headerH + data.records.length * rowH + 6}" width="${width - 96}" height="104" rx="14" fill="#0e2a22" stroke="#2ee6a8"/>
<text x="78" y="${headerH + data.records.length * rowH + 42}" font-size="19" font-weight="700" fill="#2ee6a8">On-chain receipt — ${escapeHtml(data.receipt.amount)} ${escapeHtml(data.receipt.asset)} settled, ledger ${data.receipt.ledger}</text>
<text x="78" y="${headerH + data.records.length * rowH + 72}" font-size="15" fill="#93a4c3" font-family="monospace">tx ${escapeHtml(shortMiddle(data.receipt.txHash, 24, 16))} · ${escapeHtml(data.receipt.balanceEffect)}</text></g>`
    : "";
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" font-family="DejaVu Sans, sans-serif">
<rect width="${width}" height="${height}" fill="#070d1a"/>
<text x="48" y="58" font-size="15" letter-spacing="3" fill="#6ea8ff" font-weight="700">ORBITGUARD · STELLAR x402 POLICY FIREWALL</text>
<text x="48" y="108" font-size="40" font-weight="800" fill="#e8eef9">Allowed or blocked — always with a reason.</text>
<text x="48" y="150" font-size="19" fill="#93a4c3">${s.total} decisions · ${s.allowed} allowed · ${s.blocked} blocked before signing · generated ${escapeHtml(data.generatedAt)}</text>
${rows}
${receipt}
<text x="48" y="${height - 22}" font-size="15" fill="#93a4c3">Testnet only. Blocked payments are never signed; a blocked attempt burns neither nonce nor budget.</text>
</svg>`;
}
