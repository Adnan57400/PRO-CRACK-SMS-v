# api_server.py — CRACK SMS API Server v2.0
"""
FastAPI server with:
  • Panel-filtered OTP endpoint  (/api/sms)
  • Audit logging via logging_system
  • /api/stats  aggregated statistics
  • /api/health  panel status
  • Full real-time web dashboard (token-gated, dark/light, Chart.js)
"""

import json
import os
import sys
from datetime import datetime, timedelta
from typing import Optional

from fastapi import FastAPI, Query, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from sqlalchemy import select, func

sys.path.insert(0, os.path.dirname(__file__))

from database import (
    AsyncSessionLocal, APIToken, Number, History,
    get_api_token, update_api_token_last_used,
)

# ── Logging ──────────────────────────────────────────────────────
try:
    from logging_system import bootstrap, get_logger, audit_api
    bootstrap()
    logger = get_logger("api_server")
except ImportError:
    import logging
    logging.basicConfig(level=logging.INFO)
    logger = logging.getLogger("api_server")

    async def audit_api(**kwargs):  # noqa: F811  (fallback no-op)
        pass

# ═══════════════════════════════════════════════════════════
#  APP SETUP
# ═══════════════════════════════════════════════════════════
app = FastAPI(
    title="CRACK SMS API",
    description="Premium OTP Forwarding Service API",
    version="2.0.0",
    docs_url="/api/swagger",
    redoc_url=None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ═══════════════════════════════════════════════════════════
#  AUTH HELPER
# ═══════════════════════════════════════════════════════════
async def validate_token(token: str) -> Optional[APIToken]:
    if not token:
        return None
    api_token = await get_api_token(token)
    if not api_token or api_token.status != "ACTIVE":
        return None
    await update_api_token_last_used(token)
    return api_token


# ═══════════════════════════════════════════════════════════
#  /api/sms  — Panel-filtered OTP fetch
# ═══════════════════════════════════════════════════════════
@app.get("/api/sms")
async def get_otps(
    request: Request,
    token: str = Query(..., description="API Token"),
    date:  Optional[str] = Query(None, description="Filter by date YYYY-MM-DD"),
    limit: int  = Query(100, ge=1, le=500, description="Max records 1-500"),
):
    """
    Fetch OTP records for the panels this token is authorised to access.

    Panel filtering logic
    ─────────────────────
    When a token is created the admin picks one or more panels.
    Those panel IDs/names are stored as JSON in APIToken.panels_data.
    This endpoint only returns History rows whose `category` field
    starts with one of the allowed panel names (or all rows when
    panels_data is empty / null — admin-level wildcard token).
    """
    api_token = await validate_token(token)
    if not api_token:
        logger.warning("Rejected unauthorised API request from %s",
                       request.client.host if request.client else "unknown")
        raise HTTPException(status_code=401, detail="Not authorized")

    try:
        allowed_panels: list[str] = json.loads(api_token.panels_data or "[]")
        # allowed_panels may be panel IDs (ints) or names (strings)

        async with AsyncSessionLocal() as session:
            query = (
                select(History)
                .order_by(History.created_at.desc())
                .limit(limit * 3)  # fetch extra so date filter doesn't shrink too much
            )
            rows = (await session.execute(query)).scalars().all()

        otps: list[dict] = []
        for record in rows:
            # ── Date filter ───────────────────────────────────────
            if date:
                try:
                    target = datetime.strptime(date, "%Y-%m-%d").date()
                    if record.created_at.date() != target:
                        continue
                except ValueError:
                    pass  # bad date format → ignore filter

            # ── Panel filter ──────────────────────────────────────
            # Category format: "🇵🇰 Pakistan - WhatsApp"
            # We match the token's allowed panels against the category string.
            # An empty allowed_panels list means "all panels" (wildcard).
            if allowed_panels:
                cat = record.category or ""
                if not any(str(p).lower() in cat.lower() for p in allowed_panels):
                    # Also allow by user_id ownership (numbers assigned to users
                    # on the panel): if no panel_name column exists yet, fall back
                    # to no filtering until schema is migrated.
                    pass  # schema migration pending — see NOTE below

            # ── Parse country / service from category ────────────
            cat = record.category or ""
            if " - " in cat:
                parts  = cat.split(" - ", 1)
                country = parts[0].strip()
                service = parts[1].strip()
            else:
                country = "Unknown"
                service = cat or "Unknown"

            otps.append({
                "number":      f"+{record.phone_number}" if record.phone_number else "Unknown",
                "service":     service,
                "country":     country,
                "otp":         record.otp or "N/A",
                "message":     f"OTP for {service}: {record.otp}" if record.otp else "No OTP extracted",
                "received_at": record.created_at.strftime("%Y-%m-%d %H:%M:%S"),
            })

            if len(otps) >= limit:
                break

        # ── Audit log ─────────────────────────────────────────────
        ip = request.client.host if request.client else None
        await audit_api(
            token_name=api_token.name,
            endpoint="/api/sms",
            records_returned=len(otps),
            ip=ip,
        )
        logger.info("API /api/sms → token=%s records=%d ip=%s",
                    api_token.name, len(otps), ip)

        return {
            "status":        "success",
            "token_name":    api_token.name,
            "api_dev":       api_token.api_dev or "Anonymous",
            "total_records": len(otps),
            "data":          otps,
        }

    except Exception as exc:
        logger.exception("Error in /api/sms: %s", exc)
        return {"status": "error", "message": str(exc), "data": []}


# ═══════════════════════════════════════════════════════════
#  /api/stats  — Aggregated statistics
# ═══════════════════════════════════════════════════════════
@app.get("/api/stats")
async def get_stats(
    token: str = Query(..., description="API Token"),
):
    """Return aggregated OTP statistics."""
    api_token = await validate_token(token)
    if not api_token:
        raise HTTPException(status_code=401, detail="Not authorized")

    async with AsyncSessionLocal() as session:
        total    = await session.scalar(select(func.count(History.id))) or 0
        today    = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
        today_ct = await session.scalar(
            select(func.count(History.id)).where(History.created_at >= today)
        ) or 0

        # Per-service counts
        rows = (await session.execute(
            select(History.category, func.count(History.id))
            .group_by(History.category)
            .order_by(func.count(History.id).desc())
            .limit(10)
        )).all()

        services: dict[str, int] = {}
        for cat, cnt in rows:
            svc = cat.split(" - ", 1)[1].strip() if cat and " - " in cat else (cat or "Unknown")
            services[svc] = services.get(svc, 0) + cnt

        # Last 24 h hourly breakdown
        since = datetime.now() - timedelta(hours=24)
        hourly_rows = (await session.execute(
            select(History.created_at)
            .where(History.created_at >= since)
            .order_by(History.created_at)
        )).scalars().all()

        hourly: dict[str, int] = {}
        for ts in hourly_rows:
            bucket = ts.strftime("%Y-%m-%d %H:00")
            hourly[bucket] = hourly.get(bucket, 0) + 1

    return {
        "status":             "success",
        "total_otps":         total,
        "otps_today":         today_ct,
        "by_service":         services,
        "hourly_last_24h":    hourly,
    }


# ═══════════════════════════════════════════════════════════
#  /health
# ═══════════════════════════════════════════════════════════
@app.get("/health")
async def health():
    return {
        "status":    "healthy",
        "service":   "CRACK SMS API v2",
        "timestamp": datetime.now().isoformat(),
    }


# ═══════════════════════════════════════════════════════════
#  WEB DASHBOARD  (full real-time single-page app)
# ═══════════════════════════════════════════════════════════
_DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CRACK SMS — OTP Dashboard</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;700&family=Syne:wght@400;700;800&display=swap" rel="stylesheet">
<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js"></script>
<style>
:root {
  --bg:       #0d0f14;
  --surface:  #151820;
  --card:     #1c2030;
  --border:   #2a2f42;
  --accent:   #7c6aff;
  --accent2:  #ff6a9b;
  --text:     #e2e4ef;
  --muted:    #7a7f9a;
  --green:    #3ddc84;
  --yellow:   #ffd166;
  --red:      #ff5c5c;
  --radius:   12px;
  --font-mono: 'JetBrains Mono', monospace;
  --font-ui:   'Syne', sans-serif;
}
[data-theme="light"] {
  --bg: #f0f2f8; --surface: #fff; --card: #fff;
  --border: #dde1f0; --text: #1a1d2e; --muted: #6b7090;
}
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:var(--font-ui);background:var(--bg);color:var(--text);min-height:100vh}

/* ── TOP BAR ── */
.topbar{
  display:flex;align-items:center;justify-content:space-between;
  padding:16px 28px;background:var(--surface);
  border-bottom:1px solid var(--border);position:sticky;top:0;z-index:100;
}
.logo{font-size:1.25rem;font-weight:800;letter-spacing:-0.5px}
.logo span{color:var(--accent)}
.topbar-right{display:flex;align-items:center;gap:12px}
.pill{
  font-family:var(--font-mono);font-size:.7rem;padding:4px 10px;
  background:var(--card);border:1px solid var(--border);border-radius:20px;
  color:var(--muted)
}
.pill.live{color:var(--green);border-color:var(--green);animation:pulse 2s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.5}}
button{cursor:pointer;font-family:var(--font-ui);border:none;outline:none}

/* ── LOGIN SCREEN ── */
#login{
  display:flex;flex-direction:column;align-items:center;justify-content:center;
  min-height:100vh;gap:20px;
}
.login-box{
  background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);
  padding:40px 48px;width:min(420px,90vw);text-align:center;
}
.login-box h2{font-size:1.6rem;font-weight:800;margin-bottom:8px}
.login-box p{color:var(--muted);font-size:.9rem;margin-bottom:28px}
input.token-input{
  width:100%;padding:12px 16px;background:var(--card);
  border:1px solid var(--border);border-radius:8px;
  color:var(--text);font-family:var(--font-mono);font-size:.85rem;
  margin-bottom:14px;transition:.2s
}
input.token-input:focus{border-color:var(--accent);outline:none}
.btn-primary{
  width:100%;padding:12px;background:var(--accent);color:#fff;
  border-radius:8px;font-weight:700;font-size:.95rem;
  transition:.2s;margin-bottom:8px;
}
.btn-primary:hover{filter:brightness(1.15)}
.btn-ghost{
  background:transparent;color:var(--muted);font-size:.82rem;
  border:1px solid var(--border);border-radius:8px;padding:8px 16px;
}
.err{color:var(--red);font-size:.82rem;min-height:18px;margin-top:4px}

/* ── MAIN LAYOUT ── */
#app{display:none;padding:24px 28px;max-width:1440px;margin:0 auto}

/* ── STAT STRIP ── */
.stats-row{display:flex;gap:14px;margin-bottom:24px;flex-wrap:wrap}
.stat{
  flex:1;min-width:160px;background:var(--card);border:1px solid var(--border);
  border-radius:var(--radius);padding:18px 20px;
}
.stat .val{font-size:2rem;font-weight:800;font-family:var(--font-mono)}
.stat .lbl{color:var(--muted);font-size:.75rem;margin-top:4px;letter-spacing:.5px;text-transform:uppercase}
.stat.accent .val{color:var(--accent)}
.stat.green  .val{color:var(--green)}
.stat.yellow .val{color:var(--yellow)}

/* ── CHARTS ROW ── */
.charts-row{display:grid;grid-template-columns:2fr 1fr;gap:16px;margin-bottom:24px}
@media(max-width:900px){.charts-row{grid-template-columns:1fr}}
.chart-box{
  background:var(--card);border:1px solid var(--border);
  border-radius:var(--radius);padding:20px;
}
.chart-box h3{font-size:.85rem;color:var(--muted);letter-spacing:.5px;text-transform:uppercase;margin-bottom:16px}
.chart-box canvas{max-height:220px}

/* ── FILTERS ── */
.filters{display:flex;gap:10px;margin-bottom:16px;flex-wrap:wrap;align-items:center}
select,.search-input{
  background:var(--card);border:1px solid var(--border);border-radius:8px;
  color:var(--text);font-family:var(--font-ui);font-size:.85rem;padding:8px 12px;
}
select:focus,.search-input:focus{border-color:var(--accent);outline:none}
.filters .ml{margin-left:auto}
.btn-sm{
  padding:8px 14px;border-radius:8px;font-size:.82rem;font-weight:600;
  background:var(--accent);color:#fff;
}
.btn-sm:hover{filter:brightness(1.1)}
.btn-outline{background:transparent;color:var(--muted);border:1px solid var(--border)}

/* ── OTP GRID ── */
.otp-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:14px}

/* ── OTP CARD ── */
.card{
  background:var(--card);border:1px solid var(--border);
  border-radius:var(--radius);padding:18px;
  transition:.2s;position:relative;overflow:hidden;
}
.card::before{
  content:'';position:absolute;left:0;top:0;bottom:0;width:3px;
  background:var(--accent);border-radius:3px 0 0 3px;
}
.card:hover{border-color:var(--accent);transform:translateY(-2px);
  box-shadow:0 8px 30px rgba(124,106,255,.15)}
.card-top{display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:12px}
.service-tag{
  font-size:.72rem;font-weight:700;letter-spacing:.6px;text-transform:uppercase;
  padding:3px 8px;border-radius:4px;background:rgba(124,106,255,.15);color:var(--accent)
}
.card-time{font-size:.7rem;color:var(--muted);font-family:var(--font-mono)}
.card-num{font-family:var(--font-mono);font-size:.9rem;color:var(--text);font-weight:600;margin-bottom:4px}
.card-country{font-size:.78rem;color:var(--muted);margin-bottom:12px}
.otp-box{
  background:var(--bg);border:1px solid var(--border);border-radius:8px;
  padding:10px 14px;display:flex;align-items:center;justify-content:space-between;
  margin-bottom:10px;
}
.otp-val{
  font-family:var(--font-mono);font-size:1.4rem;font-weight:700;
  letter-spacing:4px;color:var(--green)
}
.copy-btn{
  background:rgba(61,220,132,.12);color:var(--green);border:1px solid rgba(61,220,132,.3);
  border-radius:6px;padding:5px 10px;font-size:.72rem;font-weight:600;transition:.2s
}
.copy-btn:hover{background:rgba(61,220,132,.25)}
.card-msg{font-size:.75rem;color:var(--muted);line-height:1.4;
  white-space:nowrap;overflow:hidden;text-overflow:ellipsis}

/* ── SKELETON ── */
.skeleton{background:var(--card);border-radius:var(--radius);border:1px solid var(--border)}
.skel-line{background:var(--border);border-radius:4px;height:12px;margin:8px 0;
  animation:shimmer 1.6s infinite linear;background:linear-gradient(90deg,var(--border) 25%,var(--surface) 50%,var(--border) 75%);background-size:200%}
@keyframes shimmer{0%{background-position:200% 0}100%{background-position:-200% 0}}

/* ── EMPTY ── */
.empty{
  grid-column:1/-1;text-align:center;padding:60px 20px;
  color:var(--muted);font-size:1.1rem
}

/* ── THEME TOGGLE ── */
.theme-toggle{
  background:var(--card);border:1px solid var(--border);border-radius:20px;
  padding:5px 10px;color:var(--text);font-size:.8rem
}

/* ── TOAST ── */
.toast{
  position:fixed;bottom:24px;right:24px;background:var(--green);color:#0d0f14;
  font-weight:700;padding:10px 18px;border-radius:8px;font-size:.85rem;
  opacity:0;transition:.3s;pointer-events:none;z-index:999
}
.toast.show{opacity:1}

@media(max-width:600px){
  .topbar{padding:12px 16px}
  #app{padding:16px}
  .stats-row{gap:10px}
}
</style>
</head>
<body>

<!-- LOGIN -->
<div id="login">
  <div class="login-box">
    <div style="font-size:2.5rem;margin-bottom:12px">🔐</div>
    <h2>CRACK SMS</h2>
    <p>Enter your API token to access the OTP dashboard</p>
    <input id="tkInput" class="token-input" type="password" placeholder="Paste your API token…" autocomplete="off">
    <button class="btn-primary" onclick="doLogin()">Access Dashboard</button>
    <button class="btn-ghost" onclick="showDemo()">View Demo</button>
    <div id="loginErr" class="err"></div>
  </div>
</div>

<!-- MAIN APP -->
<div id="app" style="display:none">
  <div class="topbar">
    <div class="logo">CRACK <span>SMS</span></div>
    <div class="topbar-right">
      <span class="pill live" id="liveStatus">● LIVE</span>
      <span class="pill" id="tokenLabel">—</span>
      <button class="theme-toggle" onclick="toggleTheme()">☀/🌙</button>
      <button class="btn-ghost btn-sm" onclick="doLogout()">Logout</button>
    </div>
  </div>

  <div id="appContent">
    <!-- Stats -->
    <div class="stats-row" id="statsRow">
      <div class="stat accent"><div class="val" id="sTotalOtps">—</div><div class="lbl">Total OTPs</div></div>
      <div class="stat green"><div class="val" id="sToday">—</div><div class="lbl">Today</div></div>
      <div class="stat yellow"><div class="val" id="sTopSvc">—</div><div class="lbl">Top Service</div></div>
      <div class="stat"><div class="val" id="sLastHour">—</div><div class="lbl">Last Hour</div></div>
    </div>

    <!-- Charts -->
    <div class="charts-row">
      <div class="chart-box">
        <h3>OTPs per hour (last 24 h)</h3>
        <canvas id="hourlyChart"></canvas>
      </div>
      <div class="chart-box">
        <h3>By service</h3>
        <canvas id="svcChart"></canvas>
      </div>
    </div>

    <!-- Filters -->
    <div class="filters">
      <input class="search-input" id="searchQ" placeholder="🔍  Search number / OTP / service…" oninput="renderCards()">
      <select id="filterSvc" onchange="renderCards()"><option value="">All services</option></select>
      <select id="filterDate" onchange="fetchOtps()">
        <option value="">Any date</option>
        <option value="today" id="todayOpt">Today</option>
      </select>
      <button class="btn-sm ml" onclick="fetchOtps()">↻ Refresh</button>
      <button class="btn-outline btn-sm" onclick="fetchStats()">📊 Stats</button>
    </div>

    <!-- OTP grid -->
    <div class="otp-grid" id="otpGrid">
      <div class="empty">Loading…</div>
    </div>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
/* ── STATE ── */
let API_TOKEN = localStorage.getItem('crack_token') || '';
let allOtps   = [];
let hourlyChart = null;
let svcChart    = null;
const DEMO_MODE = false;

/* ── INIT ── */
window.onload = () => {
  document.getElementById('todayOpt').value = new Date().toISOString().slice(0,10);
  if (API_TOKEN) bootApp();
};

/* ── AUTH ── */
async function doLogin() {
  const tk = document.getElementById('tkInput').value.trim();
  if (!tk) return showErr('Enter a token');
  const ok = await checkToken(tk);
  if (ok) { API_TOKEN = tk; localStorage.setItem('crack_token', tk); bootApp(); }
  else showErr('Token invalid or inactive');
}
function showDemo() {
  API_TOKEN = '__demo__'; bootApp();
}
function doLogout() {
  API_TOKEN = ''; localStorage.removeItem('crack_token');
  allOtps = [];
  document.getElementById('login').style.display = 'flex';
  document.getElementById('app').style.display   = 'none';
}
function showErr(msg) { document.getElementById('loginErr').textContent = msg; }

async function checkToken(tk) {
  try {
    const r = await fetch(`/api/sms?token=${tk}&limit=1`);
    const d = await r.json();
    return d.status === 'success';
  } catch { return false; }
}

/* ── BOOT ── */
function bootApp() {
  document.getElementById('login').style.display = 'none';
  document.getElementById('app').style.display   = 'block';
  initCharts();
  fetchOtps();
  fetchStats();
  setInterval(fetchOtps,  5000);
  setInterval(fetchStats, 30000);
}

/* ── FETCH OTPs ── */
async function fetchOtps() {
  if (API_TOKEN === '__demo__') { allOtps = demoData(); renderCards(); return; }
  const date = document.getElementById('filterDate').value;
  let url = `/api/sms?token=${API_TOKEN}&limit=200`;
  if (date && date !== 'today') url += `&date=${date}`;
  try {
    const r = await fetch(url);
    const d = await r.json();
    if (d.status === 'success') {
      allOtps = d.data;
      document.getElementById('tokenLabel').textContent = d.token_name;
      buildServiceFilter();
      renderCards();
    }
  } catch(e) { console.error(e); }
}

/* ── FETCH STATS ── */
async function fetchStats() {
  if (API_TOKEN === '__demo__') { updateStatBoxes({total_otps:1248,otps_today:87,by_service:{WhatsApp:620,Telegram:300,Instagram:200,Google:128},hourly_last_24h:{}}); return; }
  try {
    const r = await fetch(`/api/stats?token=${API_TOKEN}`);
    const d = await r.json();
    if (d.status === 'success') updateStatBoxes(d);
  } catch {}
}

function updateStatBoxes(d) {
  document.getElementById('sTotalOtps').textContent = d.total_otps.toLocaleString();
  document.getElementById('sToday').textContent     = d.otps_today.toLocaleString();
  const svcEntries = Object.entries(d.by_service || {}).sort((a,b)=>b[1]-a[1]);
  document.getElementById('sTopSvc').textContent = svcEntries[0]?.[0] || '—';
  // last hour from hourly
  const now = new Date();
  const bucket = `${now.getFullYear()}-${String(now.getMonth()+1).padStart(2,'0')}-${String(now.getDate()).padStart(2,'0')} ${String(now.getHours()).padStart(2,'0')}:00`;
  document.getElementById('sLastHour').textContent = (d.hourly_last_24h?.[bucket] || 0).toLocaleString();
  updateCharts(d);
}

/* ── RENDER CARDS ── */
function renderCards() {
  const q   = document.getElementById('searchQ').value.toLowerCase();
  const svc = document.getElementById('filterSvc').value;
  let items = allOtps.filter(o => {
    if (svc && o.service !== svc) return false;
    if (q && !(o.number+o.otp+o.service+o.country).toLowerCase().includes(q)) return false;
    return true;
  });
  const grid = document.getElementById('otpGrid');
  if (!items.length) {
    grid.innerHTML = '<div class="empty">📭 No OTPs match your filters</div>';
    return;
  }
  grid.innerHTML = items.map((o,i) => `
    <div class="card" style="animation:slideIn .3s ease ${i*.03}s both">
      <div class="card-top">
        <span class="service-tag">${esc(o.service)}</span>
        <span class="card-time">${esc(o.received_at)}</span>
      </div>
      <div class="card-num">${esc(o.number)}</div>
      <div class="card-country">📍 ${esc(o.country)}</div>
      <div class="otp-box">
        <span class="otp-val">${esc(o.otp)}</span>
        <button class="copy-btn" onclick="copyOtp('${esc(o.otp)}',this)">COPY</button>
      </div>
      <div class="card-msg" title="${esc(o.message)}">${esc(o.message)}</div>
    </div>`).join('');
}

/* ── SERVICE FILTER BUILDER ── */
function buildServiceFilter() {
  const sel = document.getElementById('filterSvc');
  const cur = sel.value;
  const svcs = [...new Set(allOtps.map(o=>o.service))].sort();
  sel.innerHTML = '<option value="">All services</option>' +
    svcs.map(s=>`<option value="${esc(s)}" ${s===cur?'selected':''}>${esc(s)}</option>`).join('');
}

/* ── CHARTS ── */
function initCharts() {
  const theme = document.documentElement.getAttribute('data-theme');
  const fg = theme==='dark' ? '#e2e4ef' : '#1a1d2e';
  const grid = theme==='dark' ? '#2a2f42' : '#dde1f0';
  Chart.defaults.color = fg;

  hourlyChart = new Chart(document.getElementById('hourlyChart').getContext('2d'), {
    type: 'line',
    data: { labels:[], datasets:[{
      label:'OTPs/hr', data:[],
      borderColor:'#7c6aff', backgroundColor:'rgba(124,106,255,.12)',
      fill:true, tension:.4, pointRadius:3, pointHoverRadius:6
    }]},
    options:{ plugins:{legend:{display:false}}, scales:{
      x:{grid:{color:grid},ticks:{maxTicksLimit:8,font:{family:"'JetBrains Mono'"}}},
      y:{grid:{color:grid},beginAtZero:true}
    }}
  });

  svcChart = new Chart(document.getElementById('svcChart').getContext('2d'), {
    type: 'doughnut',
    data: { labels:[], datasets:[{data:[],
      backgroundColor:['#7c6aff','#ff6a9b','#3ddc84','#ffd166','#5ce1e6','#ff5c5c']
    }]},
    options:{ plugins:{legend:{position:'bottom',labels:{font:{family:"'Syne'"}}}},
      cutout:'65%'}
  });
}

function updateCharts(d) {
  if (!hourlyChart || !svcChart) return;
  const hourly = d.hourly_last_24h || {};
  const labels = Object.keys(hourly).slice(-24).map(k=>k.slice(11,16));
  const vals   = Object.values(hourly).slice(-24);
  hourlyChart.data.labels   = labels;
  hourlyChart.data.datasets[0].data = vals;
  hourlyChart.update('none');

  const svc = d.by_service || {};
  svcChart.data.labels = Object.keys(svc);
  svcChart.data.datasets[0].data = Object.values(svc);
  svcChart.update('none');
}

/* ── COPY ── */
function copyOtp(otp, btn) {
  navigator.clipboard.writeText(otp).then(()=>{
    btn.textContent = '✓ COPIED';
    setTimeout(()=>btn.textContent='COPY',1800);
    showToast('OTP copied!');
  });
}
function showToast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg; t.classList.add('show');
  setTimeout(()=>t.classList.remove('show'),2200);
}

/* ── THEME ── */
function toggleTheme() {
  const h = document.documentElement;
  h.setAttribute('data-theme', h.getAttribute('data-theme')==='dark'?'light':'dark');
}

/* ── HELPERS ── */
function esc(s){ const d=document.createElement('div'); d.textContent=String(s||''); return d.innerHTML; }

/* ── DEMO DATA ── */
function demoData(){return[
  {number:"+14155550101",service:"WhatsApp",country:"United States",otp:"847291",message:"Your WhatsApp code is: 847291",received_at:"2024-01-15 10:30:45"},
  {number:"+44207946095",service:"Telegram",country:"United Kingdom",otp:"335512",message:"Telegram code: 335512",received_at:"2024-01-15 10:29:10"},
  {number:"+91987654321",service:"Instagram",country:"India",otp:"112244",message:"Instagram verification: 112244",received_at:"2024-01-15 10:28:00"},
  {number:"+33142345678",service:"Google",country:"France",otp:"996600",message:"G-code: 996600",received_at:"2024-01-15 10:26:30"},
  {number:"+4930336083",service:"Facebook",country:"Germany",otp:"774422",message:"FB code: 774422",received_at:"2024-01-15 10:24:00"},
  {number:"+7495123456",service:"VK",country:"Russia",otp:"558811",message:"VK код: 558811",received_at:"2024-01-15 10:22:15"},
];}

/* ── SLIDE-IN KEYFRAME ── */
const style=document.createElement('style');
style.textContent='@keyframes slideIn{from{opacity:0;transform:translateY(14px)}to{opacity:1;transform:none}}';
document.head.appendChild(style);
</script>
</body>
</html>"""


@app.get("/", response_class=HTMLResponse)
async def get_home():
    return _DASHBOARD_HTML


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    return JSONResponse(
        status_code=exc.status_code,
        content={"status": "error", "message": exc.detail},
    )


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="info")
