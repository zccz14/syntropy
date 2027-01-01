use syntropy_core::Report;

/// Renders a self-contained, monochrome interactive HTML visualization dashboard for any `Report`.
pub fn render_report_html(report: &Report) -> Result<String, String> {
    let raw_json = serde_json::to_string(report)
        .map_err(|e| format!("failed to serialize report for html: {e}"))?;
    // Prevent `</script>` or `<!--` injection inside inline `<script>` tags.
    let safe_json = raw_json.replace("</", "<\\/").replace("<!--", "<\\!--");

    Ok(format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Syntropy Negentropy Report</title>
<style>
  :root {{ --bg:#ffffff; --fg:#09090b; --muted:#71717a; --card:#fafafa; --border:#e4e4e7; --live:#18181b; --live-bg:#e4e4e7; --accent:#09090b; }}
  * {{ box-sizing: border-box; }}
  body {{ margin:0; font-family: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:var(--bg); color:var(--fg); line-height:1.45; }}
  .wrap {{ max-width:1360px; margin:0 auto; padding:24px; }}
  header {{ display:flex; justify-content:space-between; align-items:baseline; border-bottom:1px solid var(--border); padding-bottom:14px; margin-bottom:20px; gap:12px; flex-wrap:wrap; }}
  h1 {{ margin:0; font-size:20px; font-weight:600; letter-spacing:-0.02em; }}
  .meta {{ color:var(--muted); font-size:12px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
  .kpis {{ display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:12px; margin-bottom:20px; }}
  @media (max-width:860px) {{ .kpis {{ grid-template-columns:repeat(2,minmax(0,1fr)); }} }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px 16px; }}
  .kpi-label {{ font-size:12px; color:var(--muted); margin-bottom:4px; }}
  .kpi-val {{ font-size:24px; font-weight:600; font-variant-numeric:tabular-nums; }}
  .kpi-sub {{ font-size:12px; color:var(--muted); margin-top:4px; }}
  .bar {{ height:6px; background:#e4e4e7; border-radius:999px; overflow:hidden; margin-top:8px; }}
  .bar > span {{ display:block; height:100%; background:#18181b; }}
  h2 {{ font-size:14px; font-weight:600; margin:20px 0 10px; }}
  .treemap {{ display:grid; grid-template-columns:repeat(auto-fill,minmax(220px,1fr)); gap:8px; margin-bottom:20px; }}
  .tile {{ border:1px solid var(--border); border-radius:8px; padding:10px 12px; cursor:pointer; background:#fff; transition:border-color .15s; text-align:left; }}
  .tile:hover, .tile.active {{ border-color:#09090b; box-shadow:0 0 0 1px #09090b; }}
  .tile-name {{ font-size:12px; font-weight:600; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; word-break:break-all; }}
  .tile-meta {{ font-size:11px; color:var(--muted); margin-top:4px; display:flex; justify-content:space-between; }}
  .controls {{ display:flex; gap:8px; flex-wrap:wrap; align-items:center; margin-bottom:12px; }}
  input, select {{ border:1px solid var(--border); border-radius:7px; padding:7px 10px; font-size:13px; background:#fff; color:var(--fg); }}
  input {{ flex:1; min-width:220px; }}
  table {{ width:100%; border-collapse:collapse; font-size:12.5px; background:#fff; border:1px solid var(--border); border-radius:10px; overflow:hidden; }}
  th, td {{ text-align:left; padding:8px 10px; border-bottom:1px solid var(--border); vertical-align:top; }}
  th {{ background:var(--card); font-weight:600; color:#3f3f46; font-size:12px; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
  .badge {{ display:inline-block; padding:2px 7px; border-radius:999px; font-size:11px; font-weight:500; border:1px solid var(--border); }}
  .b-live {{ background:#18181b; color:#fff; border-color:#18181b; }}
  .b-dead {{ background:#f4f4f5; color:#52525b; }}
  .b-guard {{ background:#ecfdf5; color:#065f46; border-color:#a7f3d0; }}
  .b-hyp {{ background:#fefce8; color:#854d0e; border-color:#fde68a; }}
  .b-exp {{ background:#fef2f2; color:#991b1b; border-color:#fecaca; }}
  .pager {{ display:flex; justify-content:space-between; align-items:center; margin-top:10px; font-size:12px; color:var(--muted); }}
  .pager button {{ border:1px solid var(--border); background:#fff; padding:5px 10px; border-radius:6px; cursor:pointer; font-size:12px; }}
  .pager button:disabled {{ opacity:0.4; cursor:default; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>Syntropy · Runtime Liveness &amp; Negentropy</h1>
    <div id="meta" class="meta"></div>
  </header>
  <div id="kpis" class="kpis"></div>
  <h2>Workspace File Heatmap</h2>
  <div id="treemap" class="treemap"></div>
  <h2>Probes &amp; Fine-Grained Branches</h2>
  <div class="controls">
    <input id="q" placeholder="Search file, function, branch label, or probe hex..." />
    <select id="status">
      <option value="all">All statuses</option>
      <option value="live">Live</option>
      <option value="dead">Dead candidates (0 hits)</option>
      <option value="guardrail_triggered">Guardrails (triggered)</option>
      <option value="guardrail_silent">Guardrails (silent / healthy)</option>
      <option value="hypothesis_active">Hypotheses (active)</option>
      <option value="hypothesis_expired">Hypotheses (expired)</option>
    </select>
    <select id="file"><option value="">All files</option></select>
  </div>
  <table>
    <thead><tr><th>Status</th><th>Location</th><th>Function</th><th>Branch / Contract</th><th>Hits</th><th>ID</th></tr></thead>
    <tbody id="rows"></tbody>
  </table>
  <div class="pager">
    <span id="page-info"></span>
    <div>
      <button id="prev">Prev</button>
      <button id="next">Next</button>
    </div>
  </div>
</div>
<script>
const REPORT = {safe_json};
const s = REPORT.summary;
const pct = s.total_probes ? ((s.live_probes / s.total_probes) * 100).toFixed(1) : "0.0";
document.getElementById("meta").textContent =
  `window=${{REPORT.window_days}}d · snapshots=${{s.snapshots_loaded}} · span=${{s.observation_span_hours}}h`;
document.getElementById("kpis").innerHTML = `
  <div class="card"><div class="kpi-label">Live Coverage</div><div class="kpi-val">${{s.live_probes}} / ${{s.total_probes}}</div><div class="kpi-sub">${{pct}}% active in window</div><div class="bar"><span style="width:${{pct}}%"></span></div></div>
  <div class="card"><div class="kpi-label">Dead Candidates</div><div class="kpi-val">${{s.dead_candidates}}</div><div class="kpi-sub">0 hits in ${{REPORT.window_days}}d window</div></div>
  <div class="card"><div class="kpi-label">Guardrails</div><div class="kpi-val">${{s.triggered_guardrails + s.silent_guardrails}}</div><div class="kpi-sub">${{s.triggered_guardrails}} triggered · ${{s.silent_guardrails}} silent (healthy)</div></div>
  <div class="card"><div class="kpi-label">Hypotheses</div><div class="kpi-val">${{s.active_hypotheses + s.expired_hypotheses}}</div><div class="kpi-sub">${{s.active_hypotheses}} active · ${{s.expired_hypotheses}} expired</div></div>
`;

const fileSel = document.getElementById("file");
const treemap = document.getElementById("treemap");
let selectedFile = "";
let page = 0;
const PAGE_SIZE = 50;

function esc(str) {{
  return String(str ?? "").replace(/[&<>"']/g, c => ({{"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}}[c]));
}}

for (const f of REPORT.files) {{
  const opt = document.createElement("option");
  opt.value = f.file;
  opt.textContent = `${{f.file}} (${{f.live_probes}}/${{f.total_probes}})`;
  fileSel.appendChild(opt);
}}

function renderTreemap() {{
  treemap.innerHTML = "";
  for (const f of REPORT.files) {{
    const r = f.total_probes ? Math.round((f.live_probes / f.total_probes) * 100) : 0;
    const btn = document.createElement("button");
    btn.className = "tile" + (selectedFile === f.file ? " active" : "");
    btn.innerHTML = `<div class="tile-name">${{esc(f.file)}}</div><div class="tile-meta"><span>${{f.live_probes}} / ${{f.total_probes}} live</span><span>${{r}}%</span></div><div class="bar"><span style="width:${{r}}%"></span></div>`;
    btn.onclick = () => {{
      selectedFile = selectedFile === f.file ? "" : f.file;
      fileSel.value = selectedFile;
      page = 0;
      renderTreemap();
      renderRows();
    }};
    treemap.appendChild(btn);
  }}
}}

function badge(st) {{
  const map = {{
    live: ["b-live", "LIVE"],
    dead: ["b-dead", "0 HITS"],
    guardrail_triggered: ["b-guard", "GUARDRAIL · HIT"],
    guardrail_silent: ["b-guard", "GUARDRAIL · SILENT"],
    hypothesis_active: ["b-hyp", "HYPOTHESIS"],
    hypothesis_expired: ["b-exp", "EXPIRED"],
  }};
  const [cls, txt] = map[st] || ["b-dead", st];
  return `<span class="badge ${{cls}}">${{txt}}</span>`;
}}

function renderRows() {{
  const q = document.getElementById("q").value.trim().toLowerCase();
  const st = document.getElementById("status").value;
  const filtered = REPORT.probes.filter(p => {{
    if (selectedFile && p.file !== selectedFile) return false;
    if (st !== "all" && p.status !== st) return false;
    if (q) {{
      const hay = `${{p.file}} ${{p.fn_name}} ${{p.label || ""}} ${{p.reason || ""}} ${{p.probe_hex}}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }}
    return true;
  }});
  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  if (page >= totalPages) page = totalPages - 1;
  const slice = filtered.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);
  document.getElementById("rows").innerHTML = slice.map(p => `
    <tr>
      <td>${{badge(p.status)}}</td>
      <td class="mono">${{esc(p.file)}}:${{p.line || 0}}</td>
      <td class="mono">${{esc(p.fn_name)}}</td>
      <td>${{esc(p.label || p.branch_path)}}${{p.reason ? `<div class="meta">${{esc(p.reason)}}</div>` : ""}}</td>
      <td class="mono">${{p.hit_snapshots}}</td>
      <td class="mono">${{esc(p.probe_hex)}}</td>
    </tr>
  `).join("");
  document.getElementById("page-info").textContent =
    `Showing ${{slice.length}} of ${{filtered.length}} probes (page ${{page + 1}} / ${{totalPages}})`;
  document.getElementById("prev").disabled = page <= 0;
  document.getElementById("next").disabled = page >= totalPages - 1;
}}

document.getElementById("q").oninput = () => {{ page = 0; renderRows(); }};
document.getElementById("status").onchange = () => {{ page = 0; renderRows(); }};
fileSel.onchange = () => {{ selectedFile = fileSel.value; page = 0; renderTreemap(); renderRows(); }};
document.getElementById("prev").onclick = () => {{ if (page > 0) {{ page--; renderRows(); }} }};
document.getElementById("next").onclick = () => {{ page++; renderRows(); }};
renderTreemap();
renderRows();
</script>
</body>
</html>
"#
    ))
}
