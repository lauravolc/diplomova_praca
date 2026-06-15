/* app.js — ECC Analyzer */

const API = "http://localhost:8001";
let state = { a:1, b:1, p:23, Gx:3, Gy:10, n:28, Qx:13, Qy:7 };

// ── Helpers ───────────────────────────────────────────────────────────────────

function get(id) {
  const el = document.getElementById(id);
  if (!el) throw new Error("Element s id '" + id + "' neexistuje.");
  return el.value;
}
function set(id, value) {
  const el = document.getElementById(id);
  if (!el) throw new Error("Element s id '" + id + "' neexistuje.");
  el.value = value;
}
function $set(id, val) { const el = document.getElementById(id); if (el) el.value = val; }
function $get(id) {
  const el = document.getElementById(id);
  if (!el) return 0;
  return el.type === "number" ? (parseInt(el.value) || 0) : el.value;
}
function readParams() {
  return { a:$get("pa"), b:$get("pb"), p:$get("pp"), Gx:$get("gx"), Gy:$get("gy"), n:$get("gn"), Qx:$get("qx"), Qy:$get("qy") };
}
function escapeHtml(text) {
  return String(text).replaceAll("&","&amp;").replaceAll("<","&lt;").replaceAll(">","&gt;").replaceAll('"',"&quot;").replaceAll("'","&#039;");
}
function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }
function shortHex(value, n = 28) {
  if (!value) return "—";
  return value.length > n ? value.slice(0, n) + "..." : value;
}
function formatPoint(point) {
  if (point === null || point === undefined) return "O";
  if (Array.isArray(point)) return `(${point[0]}, ${point[1]})`;
  return String(point);
}
async function post(path, body) {
  const r = await fetch(API + path, { method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(body) });
  const data = await r.json();
  if (data.error) throw new Error(data.error);
  return data;
}
function showToast(msg) {
  document.querySelectorAll(".toast").forEach(t => t.remove());
  const t = document.createElement("div");
  t.className = "toast";
  t.style.cssText = "position:fixed;bottom:20px;right:20px;background:var(--text);color:var(--surface);font-size:12px;padding:10px 16px;border-radius:6px;z-index:9999;max-width:320px;line-height:1.5;box-shadow:0 4px 12px rgba(0,0,0,.15);";
  t.textContent = msg;
  document.body.appendChild(t);
  setTimeout(() => t.remove(), 3500);
}

// ── Presets ───────────────────────────────────────────────────────────────────

const PRESETS = {
  small_order: { a:1,b:1,p:23,Gx:13,Gy:7,n:7,Qx:5,Qy:4, note:"Rád bodu G=(13,7) je 7 — brute force nájde kľúč za pár krokov." },
  smooth:      { a:2,b:3,p:97,Gx:3,Gy:6,n:12,Qx:80,Qy:10, note:"n=12=2²×3, malé faktory — Pohlig-Hellman funguje." },
  anomalous:   { a:3,b:9,p:11,Gx:0,Gy:3,n:11,Qx:10,Qy:7, note:"#E(F₁₁)=11=p — anomálna krivka, Smart útok." },
  safe:        { a:1,b:1,p:23,Gx:3,Gy:10,n:28,Qx:13,Qy:7, note:"Štandardná edukačná krivka — žiadny známy útok." },
};
function loadPreset(key) {
  const p = PRESETS[key]; if (!p) return;
  $set("pa",p.a); $set("pb",p.b); $set("pp",p.p);
  $set("gx",p.Gx); $set("gy",p.Gy); $set("gn",p.n);
  $set("qx",p.Qx); $set("qy",p.Qy);
  showToast(p.note);
}

// ── Analýza ───────────────────────────────────────────────────────────────────

async function analyzeClick() {
  const params = readParams();
  const btn = document.getElementById("btn-analyze");
  btn.textContent = "Analyzujem…"; btn.disabled = true;
  try {
    const res = await post("/api/analyze", params);
    state = { ...state, ...params };
    renderAnalysis(res, params);
  } catch(e) { showToast("Chyba: " + e.message); }
  finally { btn.textContent = "Analyzovať"; btn.disabled = false; }
}
document.getElementById("btn-analyze")?.addEventListener("click", analyzeClick);

function renderAnalysis(res, params) {
  document.getElementById("info-status").textContent = res.singular ? "⚠ Singulárna" : "✓ Regulárna";
  document.getElementById("info-order").textContent  = `${res.curve_order ?? res.count ?? "?"} bodov`;
  const fObj = res.factors;
  let factorsStr = "—";
  if (fObj && typeof fObj === "object") {
    factorsStr = Object.entries(fObj).map(([p,e]) => e>1?`${p}^${e}`:`${p}`).join(" × ");
  } else if (fObj) { factorsStr = String(fObj); }
  document.getElementById("info-factors").textContent   = factorsStr;
  document.getElementById("info-anomalous").textContent = res.anomalous ? "Áno ⚠" : "Nie";
  const vulns = res.vulnerabilities ?? [];
  const list = document.getElementById("vuln-list");
  const safeMsg = document.getElementById("safe-msg");
  if (vulns.length === 0) { list.innerHTML = ""; safeMsg.classList.remove("hidden"); }
  else {
    safeMsg.classList.add("hidden");
    list.innerHTML = vulns.map(v => `
      <div style="display:flex;align-items:flex-start;gap:8px;padding:8px 0;border-bottom:0.5px solid var(--border)">
        <span class="chip chip-${severityChip(v.severity)}" style="margin-top:2px;flex-shrink:0">${v.severity ?? "?"}</span>
        <div>
          <div style="font-size:12px;font-weight:600;margin-bottom:2px">${v.title}</div>
          <div style="font-size:11px;color:var(--muted)">${v.description}</div>
        </div>
      </div>`).join("");
  }
}
function severityChip(s) {
  if (!s) return "accent";
  const sl = s.toLowerCase();
  if (sl.includes("krit") || sl.includes("crit")) return "danger";
  if (sl.includes("vysok") || sl.includes("high")) return "warning";
  return "accent";
}

// ── Generovanie kľúčov ────────────────────────────────────────────────────────

async function generateKeypair() {
  try {
    const res = await post("/api/generate_keypair", readParams());
    $set("qx", res.Qx); $set("qy", res.Qy);
    const box = document.getElementById("generated-d");
    box.classList.remove("hidden");
    box.innerHTML = `<div class="result-row"><span class="rk">d</span><span class="rv">${res.d}</span></div>`;
    $set("ecdsa-d", res.d);
    syncAttackTarget(readParams());
  } catch(e) { showToast(e.message); }
}

// ── Útoky ─────────────────────────────────────────────────────────────────────

const ATTACK_META = {
  brute:  { title:"Brute Force",          endpoint:"/api/attack/brute",  start:"Skúšam jednotlivé hodnoty d od 1 po n..." },
  bsgs:   { title:"Baby-step Giant-step", endpoint:"/api/attack/bsgs",   start:"Vytváram tabuľku baby krokov..." },
  pohlig: { title:"Pohlig-Hellman",        endpoint:"/api/attack/pohlig", start:"Rozkladám rád n na faktory..." },
  smart:  { title:"Smart's Attack",        endpoint:"/api/attack/smart",  start:"Kontrolujem anomálnu krivku..." },
};
let attackAnimationToken = 0;

async function runAttack(type) {
  const meta = ATTACK_META[type]; if (!meta) return;
  const params = readParams(); syncAttackTarget(params);
  attackAnimationToken++;
  const token = attackAnimationToken;
  setActiveAttack(type); prepareAttackPanel(meta);
  const t0 = performance.now();
  try {
    const res = await post(meta.endpoint, params);
    if (token !== attackAnimationToken) return;
    const elapsed = Math.max(1, Math.round(performance.now() - t0));
    await animateAttackLines(buildAttackLines(type, res), token);
    if (token !== attackAnimationToken) return;
    finishAttack(type, res, elapsed);
  } catch(e) {
    if (token !== attackAnimationToken) return;
    document.getElementById("attack-status").textContent  = "Chyba";
    document.getElementById("attack-status").className    = "attack-status error";
    document.getElementById("attack-current-step").textContent = "Výpočet sa nepodarilo dokončiť.";
    document.getElementById("attack-final-result").className   = "attack-final-result fail";
    document.getElementById("attack-final-result").textContent = e.message;
    addAttackLine("ERR", "Chyba: " + e.message, "warn");
  }
}

function syncAttackTarget(params = readParams()) {
  const g = document.getElementById("attack-current-g");
  const q = document.getElementById("attack-current-q");
  const n = document.getElementById("attack-current-n");
  if (g) g.textContent = `(${params.Gx}, ${params.Gy})`;
  if (q) q.textContent = `(${params.Qx}, ${params.Qy})`;
  if (n) n.textContent = params.n;
}
function setActiveAttack(type) {
  document.querySelectorAll(".attack-option").forEach(btn => {
    btn.classList.remove("active","dimmed");
    btn.id === `attack-option-${type}` ? btn.classList.add("active") : btn.classList.add("dimmed");
  });
}
function prepareAttackPanel(meta) {
  document.getElementById("attack-empty")?.classList.add("hidden");
  document.getElementById("attack-active")?.classList.remove("hidden");
  document.getElementById("attack-active-title").textContent = meta.title;
  const status = document.getElementById("attack-status");
  status.textContent = "Prebieha výpočet"; status.className = "attack-status running";
  document.getElementById("attack-progress").style.width = "4%";
  document.getElementById("attack-current-step").textContent = meta.start;
  const final = document.getElementById("attack-final-result");
  final.className = "attack-final-result"; final.textContent = "Čakám na výsledok...";
  document.getElementById("attack-steps-box").innerHTML = "";
  addAttackLine("START", meta.start);
}
function buildAttackLines(type, res) {
  if (type === "brute")  return buildBruteLines(res);
  if (type === "bsgs")   return buildBsgsLines(res);
  if (type === "pohlig") return buildPohligLines(res);
  if (type === "smart")  return buildSmartLines(res);
  return [{ label:"INFO", text: res.explanation || "Výpočet dokončený." }];
}
function buildBruteLines(res) {
  const steps = Array.isArray(res.steps) ? res.steps : [];
  const shown = [];
  for (const s of steps.slice(0, 40)) {
    shown.push({ label:`d=${s.d}`, text:`Počítam ${s.d}·G = ${formatPoint(s.point)}${s.match?"  → zhoda s Q":"  → nezhoda"}`, cls:s.match?"match":"" });
    if (s.match) break;
  }
  if (steps.length > 40 && !shown.some(x => x.cls==="match")) shown.push({ label:"...", text:`Zobrazených prvých 40 z ${steps.length}.`, cls:"warn" });
  if (res.explanation) shown.push({ label:"INFO", text:res.explanation, cls:res.success?"match":"warn" });
  return shown;
}
function buildBsgsLines(res) {
  const lines = []; const steps = res.steps || {};
  lines.push({ label:"m", text:`Volím m = ⌈√n⌉ = ${steps.m ?? "?"}.` });
  const baby = Array.isArray(steps.baby) ? steps.baby : [];
  baby.slice(0,18).forEach(b => lines.push({ label:`baby ${b.j}`, text:`${b.j}·G = ${formatPoint(b.point)}` }));
  if (baby.length > 18) lines.push({ label:"baby", text:`... ${baby.length} krokov spolu.`, cls:"warn" });
  const giant = Array.isArray(steps.giant) ? steps.giant : [];
  giant.slice(0,18).forEach(g => lines.push({ label:`giant ${g.i}`, text:`Q - ${g.i}·mG = ${formatPoint(g.point)}` }));
  if (giant.length > 18) lines.push({ label:"giant", text:`... ${giant.length} krokov spolu.`, cls:"warn" });
  if (steps.match) lines.push({ label:"ZHODA", text:`i=${steps.match.i}, j=${steps.match.j}, d=${steps.match.d}.`, cls:"match" });
  if (res.explanation) lines.push({ label:"INFO", text:res.explanation, cls:res.success?"match":"warn" });
  return lines;
}
function buildPohligLines(res) {
  const lines = []; const steps = Array.isArray(res.steps) ? res.steps : [];
  if (!steps.length) { lines.push({ label:"INFO", text: res.explanation || "Žiadne kroky." }); return lines; }
  steps.forEach((s,idx) => {
    lines.push({ label:`faktor ${idx+1}`, text:`Riešim ${s.prime}^${s.exp}=${s.pk}, cofactor=${s.cofactor}.` });
    lines.push({ label:"reziduum", text:`d ≡ ${s.residue} (mod ${s.pk}).` });
  });
  if (res.explanation) lines.push({ label:"CRT", text:res.explanation, cls:res.success?"match":"warn" });
  return lines;
}
function buildSmartLines(res) {
  const lines = []; const steps = Array.isArray(res.steps) ? res.steps : [];
  steps.forEach((s,idx) => lines.push({ label:s.stage?s.stage.toUpperCase():`KROK ${idx+1}`, text:s.info||JSON.stringify(s) }));
  if (res.explanation) lines.push({ label:"INFO", text:res.explanation, cls:res.success?"match":"warn" });
  return lines.length ? lines : [{ label:"INFO", text:"Smart útok nemá dostupné kroky." }];
}
async function animateAttackLines(lines, token) {
  const progress = document.getElementById("attack-progress");
  const current  = document.getElementById("attack-current-step");
  const total    = Math.max(lines.length, 1);
  for (let i = 0; i < lines.length; i++) {
    if (token !== attackAnimationToken) return;
    const line = lines[i];
    addAttackLine(line.label, line.text, line.cls);
    current.textContent = line.text;
    progress.style.width = `${Math.round(((i+1)/total)*92)}%`;
    await sleep(line.cls === "match" ? 420 : 115);
  }
}
function finishAttack(type, res, elapsed) {
  document.getElementById("attack-progress").style.width = "100%";
  const status  = document.getElementById("attack-status");
  const final   = document.getElementById("attack-final-result");
  const current = document.getElementById("attack-current-step");
  if (res.success) {
    status.textContent = "Úspešné"; status.className = "attack-status success";
    final.className = "attack-final-result ok";
    final.innerHTML = `Nájdený súkromný kľúč:<br>d = ${res.private_key}<br><span style="font-weight:400">čas: ${elapsed} ms</span>`;
    current.textContent = `Overenie: ${res.private_key}·G = Q ✓`;
    $set("ecdsa-d", res.private_key);
    addAttackLine("OK", `Útok našiel d=${res.private_key}. Overenie prešlo.`, "match");
  } else {
    status.textContent = "Neúspešné"; status.className = "attack-status error";
    final.className = "attack-final-result fail"; final.textContent = "Súkromný kľúč sa nepodarilo nájsť.";
    current.textContent = res.explanation || "Útok skončil bez výsledku.";
    addAttackLine("FAIL", res.explanation || "Útok nebol úspešný.", "warn");
  }
}
function addAttackLine(label, text, cls = "") {
  const box = document.getElementById("attack-steps-box"); if (!box) return;
  const row = document.createElement("div");
  row.className = `attack-step-line ${cls}`.trim();
  row.innerHTML = `<span class="attack-step-num">${escapeHtml(String(label))}</span><span class="attack-step-text">${escapeHtml(String(text))}</span>`;
  box.appendChild(row); box.scrollTop = box.scrollHeight;
}

async function ecdsaSign() {
  const params = ecdsaReadParams();
  const d_val = $get("ecdsa-d");
  const msg = $get("ecdsa-msg");
  if (!d_val || !msg) { showToast("Vyplňte správu aj súkromný kľúč d."); return; }
  try {
    const res = await post("/api/ecdsa/sign", { ...params, d: d_val, message: msg });
    const box = document.getElementById("ecdsa-signature-box");
    box.classList.remove("hidden");
    document.getElementById("sig-r").textContent = res.r;
    document.getElementById("sig-s").textContent = res.s;
    document.getElementById("sig-hash").textContent = res.hash;
    $set("ecdsa-verify-msg", msg);
    $set("ecdsa-r-val", res.r);
    $set("ecdsa-s-val", res.s);
    if (res.Qx !== undefined) { $set("ecdsa-qx", res.Qx); $set("ecdsa-qy", res.Qy); }
  } catch(e) { showToast(e.message); }
}

async function ecdsaVerify() {
  const params = ecdsaReadParams();
  const data = { ...params, message: $get("ecdsa-verify-msg"), r: $get("ecdsa-r-val"), s: $get("ecdsa-s-val"), d: $get("ecdsa-d") };
  if (!data.message || !data.r || !data.s) { showToast("Vyplňte správu, r aj s."); return; }
  const resBox = document.getElementById("ecdsa-verify-result");
  try {
    const res = await post("/api/ecdsa/verify", data);
    resBox.classList.remove("hidden");
    if (res.valid) {
      resBox.style.background = "var(--success-bg)"; resBox.style.borderColor = "var(--success-border)";
      resBox.style.color = "var(--success)"; resBox.textContent = "✓ Podpis je platný";
    } else {
      resBox.style.background = "var(--danger-bg)"; resBox.style.borderColor = "var(--danger-border)";
      resBox.style.color = "var(--danger)"; resBox.textContent = "✗ Neplatný podpis";
    }
  } catch(e) { showToast(e.message); }
}

// ── Krivka ────────────────────────────────────────────────────────────────────

async function loadCurve() {
  const params = { a:$get("ca"), b:$get("cb"), p:$get("cp") };
  const singInfo = document.getElementById("curve-sing-info");
  singInfo.textContent = "Načítavam…";
  try {
    const res = await post("/api/curve_points", params);
    document.getElementById("curve-pt-count").textContent = `${res.count} bodov`;
    const disc = (4*params.a**3 + 27*params.b**2) % params.p;
    singInfo.textContent = disc === 0 ? "⚠ Singulárna krivka" : `✓ Regulárna · diskriminant ≡ ${disc} (mod ${params.p})`;
    singInfo.style.color = disc === 0 ? "var(--danger)" : "var(--success)";
    drawCurveCanvas(res.points, params.p);
    renderPointsTable(res.points);
  } catch(e) { singInfo.textContent = "Chyba: " + e.message; singInfo.style.color = "var(--danger)"; }
}
function drawCurveCanvas(points, p) {
  const canvas = document.getElementById("curve-canvas"); const ctx = canvas.getContext("2d");
  const size = 480; canvas.width = size; canvas.height = size;
  const pad = 36; const step = (size-2*pad) / (p>1?p-1:1);
  ctx.fillStyle = "#f9f8f5"; ctx.fillRect(0,0,size,size);
  ctx.strokeStyle = "#e2e0d8"; ctx.lineWidth = 0.5;
  for (let i = 0; i < p; i++) {
    const x=pad+i*step; const y=pad+i*step;
    ctx.beginPath(); ctx.moveTo(x,pad); ctx.lineTo(x,size-pad); ctx.stroke();
    ctx.beginPath(); ctx.moveTo(pad,y); ctx.lineTo(size-pad,y); ctx.stroke();
  }
  ctx.fillStyle = "#7a7870"; ctx.font = "10px monospace"; ctx.textAlign = "center";
  [0,Math.floor(p/2),p-1].forEach(v => {
    const x=pad+v*step; const y=size-pad-v*step;
    ctx.fillText(v,x,size-pad+14); ctx.textAlign="right"; ctx.fillText(v,pad-6,y+3); ctx.textAlign="center";
  });
  ctx.fillStyle = "#185FA5";
  points.forEach(pt => { const cx=pad+pt.x*step; const cy=size-pad-pt.y*step; ctx.beginPath(); ctx.arc(cx,cy,4,0,Math.PI*2); ctx.fill(); });
}
function renderPointsTable(points) {
  const tbody = document.getElementById("points-tbody"); tbody.innerHTML = "";
  points.slice(0,200).forEach(pt => {
    const tr = document.createElement("tr");
    tr.innerHTML = `<td>${pt.x}</td><td>${pt.y}</td><td>${pt.order??""}</td><td><button class="use-g-btn" onclick="useAsG(${pt.x},${pt.y},${pt.order})">Použiť G</button></td>`;
    tbody.appendChild(tr);
  });
}
function useAsG(x,y,order) {
  $set("gx",x); $set("gy",y); $set("gn",order);
  $set("pa",$get("ca")); $set("pb",$get("cb")); $set("pp",$get("cp"));
  syncAttackTarget(readParams());
  showToast(`Generátor G=(${x},${y}), rád n=${order}`);
}
function ecdsaReadParams() {
  return {
    a: $get("ecdsa-a"), b: $get("ecdsa-b"), p: $get("ecdsa-p"),
    Gx: $get("ecdsa-gx"), Gy: $get("ecdsa-gy"), n: $get("ecdsa-n"),
    Qx: $get("ecdsa-qx"), Qy: $get("ecdsa-qy"),
  };
}
async function ecdsaGenerateKeypair() {
  try {
    const res = await post("/api/generate_keypair", ecdsaReadParams());
    $set("ecdsa-d", res.d);
    $set("ecdsa-qx", res.Qx);
    $set("ecdsa-qy", res.Qy);
    showToast(`d=${res.d}, Q=(${res.Qx}, ${res.Qy})`);
  } catch(e) { showToast(e.message); }
}
// ── Stres test ────────────────────────────────────────────────────────────────

async function runStressTest() {
  const btn = document.getElementById("st-btn"); btn.disabled=true; btn.textContent="Prebieha…";
  const params = { a:$get("st-a"),b:$get("st-b"),p:$get("st-p"),Gx:$get("st-gx"),Gy:$get("st-gy"),n:$get("st-n"),count:parseInt(document.getElementById("st-count").value),priv_d:$get("st-d") };
  try {
    const res = await post("/api/stress_test", params);
    document.getElementById("st-summary").classList.remove("hidden");
    document.getElementById("st-avg-sign").textContent   = res.avg_sign;
    document.getElementById("st-avg-verify").textContent = res.avg_verify;
    document.getElementById("st-total").textContent      = res.total_ms + " ms";
    document.getElementById("st-minmax").textContent     = res.min_sign + " / " + res.max_sign + " ms";
    document.getElementById("st-ops").textContent        = res.ops_per_sec + " op/s";
    document.getElementById("st-errors").textContent     = res.errors===0?"0 ✓":res.errors+" ⚠";
    drawStressChart(res.results);
  } catch(e) { showToast(e.message); }
  finally { btn.disabled=false; btn.textContent="Spustiť test"; }
}
function drawStressChart(results) {
  const canvas=document.getElementById("st-canvas"); const ctx=canvas.getContext("2d");
  const W=canvas.width,H=canvas.height,pad={top:24,right:20,bottom:32,left:52};
  const w=W-pad.left-pad.right,h=H-pad.top-pad.bottom,n=results.length;
  ctx.clearRect(0,0,W,H); ctx.fillStyle="#f9f8f5"; ctx.fillRect(0,0,W,H);
  const sArr=results.map(r=>r.sign_ms),vArr=results.map(r=>r.verify_ms);
  const maxVal=Math.max(...sArr,...vArr)*1.15||0.001;
  for(let i=0;i<=4;i++){const y=pad.top+h-(i/4)*h;ctx.strokeStyle="#e8e6de";ctx.lineWidth=0.5;ctx.beginPath();ctx.moveTo(pad.left,y);ctx.lineTo(pad.left+w,y);ctx.stroke();ctx.fillStyle="#9a9890";ctx.font="10px monospace";ctx.textAlign="right";ctx.fillText((maxVal*i/4).toFixed(3),pad.left-5,y+3);}
  ctx.fillStyle="#9a9890";ctx.font="10px monospace";ctx.textAlign="center";
  [0,Math.floor(n*.25),Math.floor(n*.5),Math.floor(n*.75),n-1].forEach(i=>{ctx.fillText(i+1,pad.left+(i/Math.max(n-1,1))*w,H-8);});
  function drawFill(arr,color){ctx.beginPath();arr.forEach((v,i)=>{const x=pad.left+(i/Math.max(n-1,1))*w,y=pad.top+h-(v/maxVal)*h;i===0?ctx.moveTo(x,y):ctx.lineTo(x,y);});ctx.lineTo(pad.left+w,pad.top+h);ctx.lineTo(pad.left,pad.top+h);ctx.closePath();ctx.fillStyle=color;ctx.globalAlpha=0.07;ctx.fill();ctx.globalAlpha=1;}
  function drawLine(arr,color){ctx.beginPath();ctx.strokeStyle=color;ctx.lineWidth=1.8;arr.forEach((v,i)=>{const x=pad.left+(i/Math.max(n-1,1))*w,y=pad.top+h-(v/maxVal)*h;i===0?ctx.moveTo(x,y):ctx.lineTo(x,y);});ctx.stroke();}
  drawFill(sArr,"#185FA5");drawFill(vArr,"#3B6D11");drawLine(vArr,"#3B6D11");drawLine(sArr,"#185FA5");
  const avg=sArr.reduce((a,b)=>a+b,0)/sArr.length,avgY=pad.top+h-(avg/maxVal)*h;
  ctx.setLineDash([4,4]);ctx.strokeStyle="#185FA5";ctx.lineWidth=1;ctx.globalAlpha=0.4;ctx.beginPath();ctx.moveTo(pad.left,avgY);ctx.lineTo(pad.left+w,avgY);ctx.stroke();ctx.setLineDash([]);ctx.globalAlpha=1;
  ctx.fillStyle="#185FA5";ctx.font="9px monospace";ctx.textAlign="left";ctx.fillText("∅ "+avg.toFixed(3),pad.left+4,avgY-4);
}

// ── Secure Chat ───────────────────────────────────────────────────────────────

let chatState = { session: null, messages: [] };

function chatGetParticipant(name) {
  if (!chatState.session) throw new Error("Najprv inicializuj komunikáciu.");
  return chatState.session[name];
}
function chatShowOnly(phaseId) {
  ["chat-phase-1","chat-phase-2","chat-phase-3","chat-phase-export","chat-placeholder"].forEach(id => {
    const el = document.getElementById(id); if (el) el.classList.add("hidden");
  });
  document.getElementById(phaseId)?.classList.remove("hidden");
}
function chatRenderSession() {
  const s = chatState.session; if (!s) return;
  const box = document.getElementById("chat-session-box");
  if (box) {
    box.classList.remove("hidden");
    box.innerHTML =
      `<strong>Alica</strong> dA=${s.alice.d} | QA=(${s.alice.Qx},${s.alice.Qy})<br>` +
      `<strong>Bob</strong> dB=${s.bob.d} | QB=(${s.bob.Qx},${s.bob.Qy})<br>` +
      `ECDH zhodné: <strong>${s.same_secret?"ÁNO ✓":"NIE ✗"}</strong> | kľúč: ${s.shared_key_preview}`;
  }
  const ab = document.getElementById("alice-key-badge"); if (ab) ab.textContent=`Q=(${s.alice.Qx},${s.alice.Qy})`;
  const bb = document.getElementById("bob-key-badge");   if (bb) bb.textContent=`Q=(${s.bob.Qx},${s.bob.Qy})`;
}
async function chatInit() {
  try {
    const res = await post("/api/chat/init", readParams());
    chatState.session = res; chatState.messages = [];
    chatRenderSession();
    renderWindowBubbles("alice"); renderWindowBubbles("bob");
    chatShowOnly("chat-phase-1");
  } catch(e) { showToast(e.message); }
}
async function chatSend(sender) {
  try {
    if (!chatState.session) throw new Error("Najprv inicializuj komunikáciu.");
    const receiver=sender==="alice"?"bob":"alice";
    const senderData=chatGetParticipant(sender), receiverData=chatGetParticipant(receiver);
    const msgInputId=sender==="alice"?"chat-alice-msg":"chat-bob-msg";
    const message=get(msgInputId);
    if (!message||!message.trim()) throw new Error("Správa nemôže byť prázdna.");
    const btn=document.querySelector(sender==="alice"?".btn-send-alice":".btn-send-bob");
    if (btn) { btn.textContent="…"; btn.disabled=true; }
    const res = await post("/api/chat/send", { ...readParams(),sender,receiver, sender_d:senderData.d,sender_Qx:senderData.Qx,sender_Qy:senderData.Qy, receiver_Qx:receiverData.Qx,receiver_Qy:receiverData.Qy,message });
    res.package._plaintext = message;
    chatState.messages.push(res.package);
    set(msgInputId,"");
    if (btn) { btn.textContent="➤"; btn.disabled=false; }
    renderWindowBubbles("alice"); renderWindowBubbles("bob");
  } catch(e) {
    showToast(e.message);
    document.querySelectorAll(".btn-send").forEach(b=>{b.textContent="➤";b.disabled=false;});
  }
}
function renderWindowBubbles(perspective) {
  const win=document.getElementById(`chat-window-${perspective}`); if (!win) return;
  const relevant=chatState.messages.filter(m=>m.from===perspective||m.to===perspective);
  if (!relevant.length) { win.innerHTML=`<div class="chat-empty-hint">Zatiaľ žiadne správy…</div>`; return; }
  const existing=win.querySelectorAll(".chat-bubble-wrap").length;
  if (existing===relevant.length) return;
  if (existing===0) win.innerHTML="";
  relevant.slice(existing).forEach((m,offset)=>{
    const i=existing+offset, isSent=m.from===perspective;
    const time=new Date().toLocaleTimeString("sk-SK",{hour:"2-digit",minute:"2-digit"});
    const wrap=document.createElement("div");
    wrap.className=`chat-bubble-wrap ${isSent?"sent":"received"} chat-bubble-new`;
    wrap.innerHTML=`
      <div class="chat-bubble ${isSent?"sent":"received"}">${escapeHtml(m._plaintext||"[ správa ]")}</div>
      <div class="chat-bubble-meta">${isSent?`ty → ${m.to}`:m.from} · ${time}</div>`;
    win.appendChild(wrap);
    requestAnimationFrame(()=>requestAnimationFrame(()=>wrap.classList.remove("chat-bubble-new")));
  });
  win.scrollTop=win.scrollHeight;
}

// ── Fáza 2: šifrovací log ─────────────────────────────────────────────────────

async function chatEncryptPhase() {
  if (!chatState.messages.length) { showToast("Najprv pošli aspoň jednu správu."); return; }
  chatShowOnly("chat-phase-2");
  document.getElementById("chat-phase-2-btns")?.classList.add("hidden");
  const box=document.getElementById("encrypt-log-box");
  const progress=document.getElementById("encrypt-progress");
  const status=document.getElementById("encrypt-status");
  box.innerHTML=""; progress.style.width="0%";
  status.textContent="Prebieha…"; status.className="attack-status running";
  const s=chatState.session, lines=[];
  lines.push({label:"ECDH",     text:"Výmena verejných kľúčov medzi Alicou a Bobom."});
  lines.push({label:"QA",       text:`Verejný kľúč Alicy: (${s.alice.Qx}, ${s.alice.Qy})`});
  lines.push({label:"QB",       text:`Verejný kľúč Boba: (${s.bob.Qx}, ${s.bob.Qy})`});
  lines.push({label:"ECDH bod", text:`Zdieľaný bod = ${JSON.stringify(s.shared_point_alice)}`, cls:"match"});
  lines.push({label:"kľúč",     text:`SHA256(bod) = ${s.shared_key_preview}`, cls:"match"});
  chatState.messages.forEach((m,i)=>{
    const sig=m.signature||{};
    lines.push({label:`── správa ${i+1}`, text:`${m.from} → ${m.to}`});
    lines.push({label:"plaintext",  text:`"${m._plaintext||"?"}"`});
    lines.push({label:"nonce",      text:m.nonce});
    lines.push({label:"ciphertext", text:shortHex(m.ciphertext,48)});
    lines.push({label:"ECDSA r",    text:String(sig.r)});
    lines.push({label:"ECDSA s",    text:String(sig.s), cls:"match"});
  });
  lines.push({label:"HOTOVO", text:"Všetky správy úspešne zašifrované a podpísané ✓", cls:"match"});
  const total=lines.length;
  for (let i=0;i<lines.length;i++) {
    const ln=lines[i];
    const row=document.createElement("div");
    row.className=`attack-step-line ${ln.cls||""}`.trim();
    row.innerHTML=`<span class="attack-step-num">${escapeHtml(ln.label)}</span><span class="attack-step-text">${escapeHtml(ln.text)}</span>`;
    box.appendChild(row); box.scrollTop=box.scrollHeight;
    progress.style.width=`${Math.round(((i+1)/total)*100)}%`;
    await sleep(ln.cls==="match"?350:90);
  }
  status.textContent="Dokončené ✓"; status.className="attack-status success";
  document.getElementById("chat-phase-2-btns")?.classList.remove("hidden");
}
function chatBackToPhase1() { chatShowOnly("chat-phase-1"); }
function chatBackToPhase2() { chatShowOnly("chat-phase-2"); document.getElementById("chat-phase-2-btns")?.classList.remove("hidden"); }

// ── Fáza 3: dešifrovanie ──────────────────────────────────────────────────────

async function chatDecryptPhase() {
  chatShowOnly("chat-phase-3");
  const container=document.getElementById("decrypt-cards"); container.innerHTML="";
  chatState.messages.forEach((m,i)=>{
    const sig=m.signature||{};
    const card=document.createElement("div");
    card.className=`decrypt-card${m.from==="bob"?" bob-card":""}`;
    card.id=`dcard-${i}`;
    card.innerHTML=`
      <div class="decrypt-header">
        <span>#${i+1} &nbsp; ${m.from} → ${m.to}</span>
        <button class="btn-decrypt-card" id="dbtn-${i}" onclick="decryptOne(${i})">🔓 Dešifrovať + overiť podpis</button>
      </div>
      <div class="decrypt-fields">
        <div class="decrypt-row"><span class="dk">nonce</span><span class="dv">${m.nonce}</span></div>
        <div class="decrypt-row"><span class="dk">ciphertext</span><span class="dv">${shortHex(m.ciphertext,52)}</span></div>
        <div class="decrypt-row"><span class="dk">podpis r</span><span class="dv">${sig.r}</span></div>
        <div class="decrypt-row"><span class="dk">podpis s</span><span class="dv">${sig.s}</span></div>
      </div>
      <div id="dresult-${i}"></div>`;
    container.appendChild(card);
  });
}
async function decryptOne(idx) {
  const btn=document.getElementById(`dbtn-${idx}`);
  if (btn) { btn.textContent="…"; btn.disabled=true; }
  try {
    const pkg=chatState.messages[idx];
    const res=await post("/api/chat/decrypt_verify",{...readParams(),receiver_d:chatGetParticipant(pkg.to).d,package:pkg});
    pkg._plaintext=res.plaintext;
    const el=document.getElementById(`dresult-${idx}`);
    if (el) el.innerHTML=`
      <div class="decrypt-fields" style="margin-top:6px;padding-top:8px;border-top:0.5px dashed var(--border);">
        <div class="decrypt-row"><span class="dk">stav</span><span class="dv ${res.valid_signature?"verify-ok":"verify-err"}">${res.valid_signature?"✓ podpis platný":"✗ podpis neplatný"}</span></div>
        <div class="decrypt-row"><span class="dk">plaintext</span><span class="dv"><strong>${escapeHtml(res.plaintext)}</strong></span></div>
        <div class="decrypt-row"><span class="dk">ECDH bod</span><span class="dv">${JSON.stringify(res.shared_point)}</span></div>
        <div class="decrypt-row"><span class="dk">kľúč</span><span class="dv">${res.shared_key_preview}</span></div>
      </div>`;
    if (btn) btn.textContent="✓ Hotovo";
  } catch(e) { showToast(e.message); if(btn){btn.textContent="🔓 Skúsiť znova";btn.disabled=false;} }
}

// ── Export + reset ────────────────────────────────────────────────────────────

function chatExport() {
  try {
    if (!chatState.session) throw new Error("Žiadna aktívna session.");
    const exportData={
      type:"ECC_SECURE_CHAT_EXPORT",version:"1.0",curve:readParams(),
      participants:{alice:{public_key:[chatState.session.alice.Qx,chatState.session.alice.Qy]},bob:{public_key:[chatState.session.bob.Qx,chatState.session.bob.Qy]}},
      demo_private_keys:{alice_d:chatState.session.alice.d,bob_d:chatState.session.bob.d},
      messages:chatState.messages,
    };
    const json=JSON.stringify(exportData,null,2);
    set("chat-export-json",json);
    chatShowOnly("chat-phase-export");
    const a=document.createElement("a");
    a.href=URL.createObjectURL(new Blob([json],{type:"application/json"}));
    a.download="ecc_secure_chat_export.json"; a.click();
  } catch(e) { showToast(e.message); }
}
function chatReset() {
  chatState={session:null,messages:[]};
  chatShowOnly("chat-placeholder");
  const box=document.getElementById("chat-session-box");
  if(box){box.classList.add("hidden");box.innerHTML="";}
}
async function chatImportAndVerify() {
  const resultBox=document.getElementById("chat-import-result");
  try {
    const raw=get("chat-import-json");
    if(!raw||!raw.trim()) throw new Error("Najprv vlož exportovaný JSON.");
    const imported=JSON.parse(raw);
    if(imported.type!=="ECC_SECURE_CHAT_EXPORT") throw new Error("Neplatný formát exportu.");
    if(!imported.messages||!Array.isArray(imported.messages)) throw new Error("JSON neobsahuje pole messages.");
    if(!imported.demo_private_keys) throw new Error("Export neobsahuje demo_private_keys.");
    const keys=imported.demo_private_keys; resultBox.innerHTML="";
    for(let i=0;i<imported.messages.length;i++){
      const pkg=imported.messages[i];
      const receiverD=pkg.to==="alice"?keys.alice_d:pkg.to==="bob"?keys.bob_d:null;
      if(!receiverD) throw new Error("Neznámy príjemca: "+pkg.to);
      const res=await post("/api/chat/decrypt_verify",{...imported.curve,receiver_d:receiverD,package:pkg});
      const card=document.createElement("div");
      card.className=`decrypt-card${pkg.from==="bob"?" bob-card":""}`;
      card.innerHTML=`
        <div class="decrypt-header">#${i+1} ${pkg.from} → ${pkg.to}</div>
        <div class="decrypt-fields">
          <div class="decrypt-row"><span class="dk">ciphertext</span><span class="dv">${shortHex(pkg.ciphertext,52)}</span></div>
          <div class="decrypt-row"><span class="dk">stav</span><span class="dv ${res.valid_signature?"verify-ok":"verify-err"}">${res.valid_signature?"✓ platný":"✗ neplatný"}</span></div>
          <div class="decrypt-row"><span class="dk">plaintext</span><span class="dv"><strong>${escapeHtml(res.plaintext)}</strong></span></div>
        </div>`;
      resultBox.appendChild(card);
    }
  } catch(e) {
    resultBox.innerHTML=`<div class="decrypt-card" style="border-left-color:var(--danger)"><strong>Chyba:</strong> ${escapeHtml(e.message)}</div>`;
  }
}

// ── Init ──────────────────────────────────────────────────────────────────────

window.addEventListener("DOMContentLoaded", () => {
  syncAttackTarget(readParams());
  if (document.getElementById("curve-canvas")) loadCurve();
});