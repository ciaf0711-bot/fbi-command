const http = require("http");
const { Pool } = require("pg");
const crypto = require("crypto");

const PORT = process.env.PORT || 3000;
const DATABASE_URL = process.env.DATABASE_URL;
const OWNER_USER = process.env.OWNER_USER || "owner";
const OWNER_PASS = process.env.OWNER_PASS || "FBI@2026";

const DEFAULT_DISCORD_URL = "https://discord.gg/hm4x5drWU";
const DEFAULT_TIKTOK_URL = "https://www.tiktok.com/@fbi.hq1?_r=1&_t=ZS-9CQAADDoBW8";

if (!DATABASE_URL) {
  console.error("Missing DATABASE_URL environment variable.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: DATABASE_URL.includes("localhost") ? false : { rejectUnauthorized: false }
});

const sessions = new Map();

function hashPass(pass) {
  return crypto.createHash("sha256").update(pass).digest("hex");
}

function sendJson(res, status, data) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(data));
}

function parseBody(req) {
  return new Promise((resolve) => {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      try {
        resolve(body ? JSON.parse(body) : {});
      } catch {
        resolve({});
      }
    });
  });
}

function getSession(req) {
  const cookie = req.headers.cookie || "";
  const match = cookie.match(/fbi_token=([a-f0-9]+)/);
  return match ? sessions.get(match[1]) || null : null;
}

const HIGH_LEADERSHIP = new Set(["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR"]);
const EMERGENCY_SENDERS = new Set(["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "MINISTER", "DEPUTY_MINISTER"]);

const SECTOR_RANKS = {
  reports: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "COMMANDER", "SUPERVISOR", "SENIOR", "AGENT", "CADET"],
  investigations: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "COMMANDER", "SUPERVISOR", "INVESTIGATOR", "SENIOR"],
  hr_citizens: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "HR_MANAGER", "HR_OFFICER", "SUPERVISOR"],
  investigators: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "COMMANDER", "INVESTIGATOR"],
  lspd: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "LSPD_CHIEF", "LSPD_OFFICER"],
  swat: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "SWAT_CMD", "SWAT_OP"],
  cia: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "CIA_DIR", "CIA_AGENT"],
  jd: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "MINISTER", "DEPUTY_MINISTER", "JD_JUDGE", "JD_PROSECUTOR"],
  esm: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "ESM_DIR", "ESM_MEDIC"]
};

const ALL_RANKS = [
  "CADET", "AGENT", "SENIOR", "SUPERVISOR", "COMMANDER",
  "INVESTIGATOR", "HR_OFFICER", "HR_MANAGER",
  "DEPUTY_DIRECTOR", "FBI_DIRECTOR", "DEPUTY_MINISTER", "MINISTER",
  "LSPD_CHIEF", "LSPD_OFFICER", "SWAT_CMD", "SWAT_OP",
  "CIA_DIR", "CIA_AGENT", "JD_JUDGE", "JD_PROSECUTOR",
  "ESM_DIR", "ESM_MEDIC", "OWNER"
];

function canAccessSector(rank, sector) {
  if (rank === "OWNER") return true;
  const allowed = SECTOR_RANKS[sector];
  return Array.isArray(allowed) && allowed.includes(rank);
}

async function logAudit(actor, action, details = "") {
  try {
    await pool.query("INSERT INTO fbi_audit_logs (actor, action, details) VALUES ($1, $2, $3)", [actor, action, details]);
  } catch (e) {
    console.error("Audit log error:", e.message);
  }
}

async function sendPrivateMsg(toUser, title, body) {
  try {
    await pool.query("INSERT INTO fbi_messages (to_username, title, body) VALUES ($1, $2, $3)", [toUser, title, body]);
  } catch (e) {
    console.error("Message error:", e.message);
  }
}

async function initDB() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_users (
      id SERIAL PRIMARY KEY,
      username VARCHAR(50) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      rank VARCHAR(30) NOT NULL DEFAULT 'CADET',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);
  for (const col of [
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS full_name TEXT DEFAULT '';",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS badge_number VARCHAR(30) DEFAULT '';",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS division VARCHAR(50) DEFAULT 'FIELD OPS';",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS id_photo TEXT DEFAULT '';",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS onboarded BOOLEAN DEFAULT FALSE;",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS radio_freq VARCHAR(10) DEFAULT '1.0';",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS on_duty BOOLEAN DEFAULT FALSE;",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS lang VARCHAR(5) DEFAULT 'ar';",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS panel_side VARCHAR(10) DEFAULT 'right';",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS duty_seconds INTEGER DEFAULT 0;",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS duty_started_at TIMESTAMP NULL;",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP;"
  ]) await pool.query(col);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_reports (
      id SERIAL PRIMARY KEY,
      report_code VARCHAR(30) NOT NULL,
      report_type VARCHAR(40) NOT NULL DEFAULT 'FIELD',
      summary TEXT NOT NULL,
      status VARCHAR(20) NOT NULL DEFAULT 'PENDING',
      created_by VARCHAR(50),
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_investigations (
      id SERIAL PRIMARY KEY,
      case_code VARCHAR(30) NOT NULL,
      title TEXT NOT NULL,
      suspect TEXT DEFAULT 'غير محدد',
      evidence TEXT DEFAULT '',
      lead_investigator VARCHAR(60) DEFAULT '',
      status VARCHAR(20) NOT NULL DEFAULT 'OPEN',
      created_by VARCHAR(50),
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_hr_citizens (
      id SERIAL PRIMARY KEY,
      citizen_name TEXT NOT NULL,
      national_id VARCHAR(40) NOT NULL,
      request_type VARCHAR(40) NOT NULL DEFAULT 'APPLICATION',
      notes TEXT DEFAULT '',
      status VARCHAR(20) NOT NULL DEFAULT 'REVIEW',
      created_by VARCHAR(50),
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_investigators_roster (
      id SERIAL PRIMARY KEY,
      agent_username VARCHAR(60) NOT NULL,
      clearance_level VARCHAR(20) NOT NULL DEFAULT 'L2',
      assigned_case VARCHAR(40) DEFAULT '',
      status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE',
      created_by VARCHAR(50),
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_ministry_records (
      id SERIAL PRIMARY KEY,
      ministry VARCHAR(20) NOT NULL,
      ref_code VARCHAR(40) NOT NULL,
      subject TEXT NOT NULL,
      directive TEXT DEFAULT '',
      status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE',
      created_by VARCHAR(50),
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);

  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_audit_logs (id SERIAL PRIMARY KEY, actor VARCHAR(50) NOT NULL, action VARCHAR(80) NOT NULL, details TEXT DEFAULT '', created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_settings (key VARCHAR(50) PRIMARY KEY, value TEXT NOT NULL);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_messages (id SERIAL PRIMARY KEY, to_username VARCHAR(50) NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, is_read BOOLEAN DEFAULT FALSE, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_alerts (id SERIAL PRIMARY KEY, level VARCHAR(20) NOT NULL DEFAULT 'CRITICAL', title TEXT NOT NULL, message TEXT NOT NULL, sector VARCHAR(60) DEFAULT 'SECTOR-01', active BOOLEAN DEFAULT TRUE, created_by VARCHAR(50), created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_radar_pings (id SERIAL PRIMARY KEY, label TEXT NOT NULL, sector VARCHAR(40) NOT NULL, angle REAL NOT NULL, radius REAL NOT NULL, threat VARCHAR(20) NOT NULL DEFAULT 'ALERT', created_by VARCHAR(50), created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);

  const defaults = [
    ["app_name", "FBI COMMAND"],
    ["theme_color", "#dc2626"],
    ["training_media_url", ""],
    ["training_notes", "مرحباً بك في الوكالة. أكمل بيانات هويتك الفدرالية للبدء."],
    ["discord_url", DEFAULT_DISCORD_URL],
    ["tiktok_url", DEFAULT_TIKTOK_URL]
  ];
  for (const [k, v] of defaults) {
    await pool.query("INSERT INTO fbi_settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING", [k, v]);
  }

  const existing = await pool.query("SELECT id FROM fbi_users WHERE username = $1", [OWNER_USER]);
  if (existing.rows.length === 0) {
    await pool.query(
      "INSERT INTO fbi_users (username, password_hash, rank, full_name, badge_number, division, onboarded, on_duty, duty_started_at) VALUES ($1, $2, 'OWNER', 'Edward Mark', 'FBI-0001', 'HIGH COMMAND', TRUE, TRUE, CURRENT_TIMESTAMP)",
      [OWNER_USER, hashPass(OWNER_PASS)]
    );
  }
}

async function getSettings() {
  const q = await pool.query("SELECT key, value FROM fbi_settings");
  const obj = { app_name: "FBI COMMAND", theme_color: "#dc2626", training_media_url: "", training_notes: "", discord_url: DEFAULT_DISCORD_URL, tiktok_url: DEFAULT_TIKTOK_URL };
  for (const r of q.rows) obj[r.key] = r.value;
  return obj;
}

function sanitizeExternalUrl(raw, fallback) {
  if (typeof raw !== "string") return fallback;
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol === "https:" || parsed.protocol === "http:") return parsed.toString();
  } catch {}
  return fallback;
}

async function settleDutyTime(userId) {
  await pool.query(`
    UPDATE fbi_users
    SET duty_seconds = duty_seconds + COALESCE(EXTRACT(EPOCH FROM (CURRENT_TIMESTAMP - duty_started_at))::int, 0),
        duty_started_at = CASE WHEN on_duty THEN CURRENT_TIMESTAMP ELSE NULL END
    WHERE id = $1 AND on_duty = TRUE AND duty_started_at IS NOT NULL
  `, [userId]);
}

const HTML_PAGE = `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>FBI COMMAND — NATIONAL CONTROL</title>
  <style>
    :root { --accent: #dc2626; --bg: #06070a; --panel: #0d0f15; --panel-2: #090a0e; --border: #222733; --text: #f1f5f9; --muted: #94a3b8; }
    * { box-sizing: border-box; font-family: system-ui, -apple-system, 'Segoe UI', sans-serif; }
    body { margin: 0; background: var(--bg); color: var(--text); min-height: 100vh; overflow-x: hidden; }
    .hidden { display: none !important; }
    input, select, textarea, button, a.btn-link { padding: 9px 12px; border-radius: 6px; border: 1px solid #2b303c; background: #0a0c12; color: #fff; font-size: 13px; outline: none; text-decoration: none; }
    input:focus, select:focus, textarea:focus { border-color: var(--accent); box-shadow: 0 0 0 2px color-mix(in srgb, var(--accent) 28%, transparent); }
    button, a.btn-link { background: var(--accent); border: none; cursor: pointer; font-weight: 700; transition: 0.2s; display: inline-flex; align-items: center; justify-content: center; gap: 6px; }
    button:hover, a.btn-link:hover { transform: translateY(-1px); filter: brightness(1.14); }
    button.secondary, a.btn-link.secondary { background: #151923; border: 1px solid #2c3342; color: #e2e8f0; }
    button.danger { background: #991b1b; }
    .svg-ico { width: 16px; height: 16px; flex-shrink: 0; fill: currentColor; }

    .emergency-bar { position: sticky; top: 0; z-index: 60; background: linear-gradient(90deg, #7f1d1d, #dc2626, #7f1d1d); background-size: 200% 100%; animation: alertSlide 3s linear infinite; color: #fff; padding: 8px 16px; display: flex; justify-content: space-between; align-items: center; gap: 10px; font-size: 12.5px; font-weight: 700; }
    @keyframes alertSlide { 0% { background-position: 0% 50%; } 100% { background-position: 200% 50%; } }

    .login-wrap { position: relative; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px; background: radial-gradient(circle at 50% 10%, rgba(220,38,38,0.25), #06070a 62%); }
    #bgCanvas { position: fixed; inset: 0; z-index: 0; pointer-events: none; opacity: 0.45; }
    .login-box { position: relative; z-index: 1; width: 100%; max-width: 440px; background: rgba(13, 15, 21, 0.95); border: 1px solid rgba(220,38,38,0.5); border-radius: 12px; padding: 28px; box-shadow: 0 25px 70px rgba(0,0,0,0.85); }
    .seal { width: 80px; height: 80px; margin: 0 auto 12px; border-radius: 50%; border: 2px solid var(--accent); background: radial-gradient(circle, #240b0e, #07080b); display: flex; align-items: center; justify-content: center; }

    .shell { display: flex; flex-direction: column; min-height: 100vh; }
    .menu-btn { background: #141822; border: 1px solid #2b3140; color: #fff; width: 40px; height: 40px; border-radius: 8px; font-size: 21px; }
    .sidebar-backdrop { position: fixed; inset: 0; background: rgba(0,0,0,0.68); z-index: 95; display: none; }
    .sidebar-backdrop.open { display: block; }
    .sidebar { position: fixed; top: 0; bottom: 0; right: 0; width: 320px; max-width: 90vw; background: var(--panel-2); border-left: 1px solid var(--border); padding: 16px 12px; overflow-y: auto; z-index: 100; transform: translateX(105%); transition: transform 0.25s ease; }
    html[dir="ltr"] .sidebar { right: auto; left: 0; border-left: none; border-right: 1px solid var(--border); transform: translateX(-105%); }
    .sidebar.open { transform: translateX(0); }

    .topbar { height: 58px; background: #0a0c12; border-bottom: 1px solid var(--border); padding: 0 20px; display: flex; align-items: center; justify-content: space-between; gap: 12px; position: sticky; top: 0; z-index: 25; }
    .topbar-left, .topbar-right { display: flex; align-items: center; gap: 10px; font-weight: 700; }
    .bars { display: inline-flex; gap: 3px; }
    .bars i { width: 5px; height: 18px; background: var(--accent); transform: skewX(-18deg); display: block; }
    .online-pill { display: inline-flex; align-items: center; gap: 7px; padding: 4px 12px; border-radius: 999px; border: 1px solid rgba(34,197,94,0.45); background: rgba(22,163,74,0.12); color: #4ade80; font-size: 12px; }
    .online-pill i { width: 8px; height: 8px; border-radius: 50%; background: #22c55e; }

    .content { padding: 18px 20px; flex: 1; }
    .hero-banner { position: relative; border-radius: 12px; overflow: hidden; border: 1px solid var(--border); min-height: 165px; display: flex; align-items: center; justify-content: center; text-align: center; background: linear-gradient(90deg, rgba(6,7,10,0.95), rgba(38,8,14,0.75), rgba(6,7,10,0.95)); margin-bottom: 16px; }
    .hero-inner h1 { margin: 4px 0; font-size: 30px; }
    .hero-inner h1 span { color: var(--accent); }

    .kpi-grid { display: grid; grid-template-columns: repeat(4, minmax(160px, 1fr)); gap: 12px; margin-bottom: 16px; }
    @media (max-width: 1100px) { .kpi-grid { grid-template-columns: repeat(2, 1fr); } }
    .kpi-card { background: var(--panel); border: 1px solid var(--border); border-top: 2px solid var(--accent); border-radius: 10px; padding: 16px; }
    .kpi-card .val { font-size: 28px; font-weight: 800; margin-top: 6px; }

    .two-col { display: grid; grid-template-columns: 1fr 1.45fr; gap: 14px; }
    @media (max-width: 1050px) { .two-col { grid-template-columns: 1fr; } }
    .panel { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
    .panel-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; font-weight: 700; }

    table { width: 100%; border-collapse: collapse; }
    th, td { padding: 9px 8px; text-align: start; border-bottom: 1px solid #1b1f29; font-size: 12.5px; }
    th { color: var(--muted); font-size: 11px; }
    .tag { padding: 2px 8px; border-radius: 5px; font-size: 11px; font-weight: 700; background: #1c202b; color: #e2e8f0; border: 1px solid #2e3545; }
    .st-ok { background: rgba(22,163,74,0.16); color: #4ade80; border-color: rgba(34,197,94,0.35); }
    .st-open { background: rgba(220,38,38,0.18); color: #f87171; border-color: rgba(248,113,113,0.4); }

    .cat-title { font-size: 11.5px; color: #f87171; padding: 10px 8px 4px; font-weight: 800; }
    .nav-item { width: 100%; background: transparent; color: #e2e8f0; border: 1px solid transparent; border-radius: 7px; padding: 9px 12px; margin-bottom: 3px; display: flex; justify-content: space-between; align-items: center; font-size: 13px; text-align: start; }
    .nav-item:hover { background: #141822; }
    .nav-item.active { background: rgba(220,38,38,0.2); border-color: rgba(220,38,38,0.7); }
    .nav-item.locked { opacity: 0.48; }

    .radar-wrap { display: grid; grid-template-columns: 310px 1fr; gap: 16px; }
    @media (max-width: 900px) { .radar-wrap { grid-template-columns: 1fr; } }
    #radarCanvas { width: 300px; height: 300px; border-radius: 50%; border: 2px solid rgba(220,38,38,0.65); background: #07090e; display: block; margin: 0 auto; }

    .duty-widget { position: fixed; bottom: 54px; left: 16px; width: 268px; z-index: 90; background: rgba(11, 13, 19, 0.96); border: 1px solid rgba(220,38,38,0.6); border-radius: 10px; overflow: hidden; }
    .duty-widget.right-side { left: auto; right: 16px; }
    .duty-head { background: #141720; padding: 8px 10px; display: flex; justify-content: space-between; align-items: center; cursor: move; font-size: 12px; font-weight: 700; }
    .duty-body { padding: 10px; max-height: 280px; overflow-y: auto; }
    .duty-row { display: flex; justify-content: space-between; align-items: center; background: #080a0f; border: 1px solid #1e2330; border-radius: 6px; padding: 6px 8px; margin-bottom: 5px; font-size: 11.5px; }
    .freq-tag { font-family: ui-monospace, monospace; background: rgba(220,38,38,0.2); color: #fca5a5; padding: 1px 6px; border-radius: 4px; font-size: 11px; }

    .grid-form { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 12px; }
    .grid-form > * { flex: 1; min-width: 145px; }
    .footer-bar { background: #08090c; border-top: 1px solid var(--border); padding: 10px 20px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; font-size: 12px; color: var(--muted); }
    .err { color: #f87171; font-size: 12.5px; margin-top: 8px; text-align: center; }
    .ok { color: #4ade80; font-size: 12.5px; margin-top: 8px; }
  </style>
</head>
<body>
  <canvas id="bgCanvas"></canvas>

  <div id="emergencyBar" class="emergency-bar hidden">
    <div style="display:flex;align-items:center;gap:8px;">
      <span>EMERGENCY</span>
      <span id="alertSectorTag" class="tag" style="background:#000;color:#fca5a5;">HQ</span>
      <span id="alertText">...</span>
    </div>
    <button id="clearAlertBtn" class="secondary hidden" style="padding:3px 9px;font-size:11px;" onclick="clearAlert()">إيقاف</button>
  </div>

  <div id="loginView" class="login-wrap">
    <div class="login-box">
      <div class="seal"><svg class="svg-ico" style="width:38px;height:38px;color:#fff;" viewBox="0 0 24 24"><path d="M12 2 4 5.5v6.2c0 5.3 3.4 10.1 8 11.8 4.6-1.7 8-6.5 8-11.8V5.5L12 2z"/></svg></div>
      <h2 id="loginTitle" style="margin:0;text-align:center;">FBI COMMAND</h2>
      <div style="text-align:center;color:var(--muted);font-size:11.5px;margin:4px 0 18px;">NATIONAL CONTROL</div>
      <div class="grid-form" style="flex-direction:column;">
        <input id="loginUser" placeholder="اسم المستخدم" />
        <input id="loginPass" type="password" placeholder="كلمة المرور" />
        <button onclick="login()">دخول</button>
      </div>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:10px;">
        <a id="loginDiscordLink" class="btn-link secondary" href="https://discord.gg/hm4x5drWU" target="_blank" rel="noopener noreferrer">Discord</a>
        <a id="loginTiktokLink" class="btn-link secondary" href="https://www.tiktok.com/@fbi.hq1?_r=1&_t=ZS-9CQAADDoBW8" target="_blank" rel="noopener noreferrer">TikTok</a>
      </div>
      <div id="loginErr" class="err"></div>
    </div>
  </div>

  <div id="menuBackdrop" class="sidebar-backdrop" onclick="toggleMenu(false)"></div>

  <div id="appView" class="shell hidden">
    <header class="topbar">
      <div class="topbar-left">
        <button class="menu-btn" onclick="toggleMenu()">≡</button>
        <span class="bars"><i></i><i></i><i></i></span>
        <span id="topBrand">FBI COMMAND — NATIONAL CONTROL</span>
        <span class="online-pill"><i></i> SYSTEM ONLINE</span>
      </div>
      <div class="topbar-right">
        <button class="secondary" style="padding:5px 10px;" onclick="openTab('inbox')">🔔 <span id="topUnread">0</span></button>
        <div style="text-align:end;line-height:1.2;">
          <b id="topUserName">Agent</b><br>
          <small style="color:var(--muted);" id="topUserRank">RANK</small>
        </div>
        <button class="secondary" style="padding:5px 10px;" onclick="logout()">⎋</button>
      </div>
    </header>

    <main class="content">
      <!-- Dashboard -->
      <section id="tab-dash">
        <div class="hero-banner">
          <div class="hero-inner">
            <div style="letter-spacing:4px;font-size:12px;color:#cbd5e1;">FBI COMMAND</div>
            <h1>Welcome back, <span id="heroName">Agent</span></h1>
            <div style="color:#cbd5e1;font-size:13px;">Control • Manage • Serve</div>
          </div>
        </div>
        <div class="kpi-grid">
          <div class="kpi-card"><div style="color:var(--muted);font-size:12px;">On Duty</div><div class="val" id="kpiDuty">0</div></div>
          <div class="kpi-card"><div style="color:var(--muted);font-size:12px;">Reports</div><div class="val" id="kpiReports">0</div></div>
          <div class="kpi-card"><div style="color:var(--muted);font-size:12px;">Investigations</div><div class="val" id="kpiInv">0</div></div>
          <div class="kpi-card"><div style="color:var(--muted);font-size:12px;">HR Citizens</div><div class="val" id="kpiHr">0</div></div>
        </div>
        <div class="two-col">
          <div class="panel"><div class="panel-head"><span>آخر التحقيقات</span></div><table><thead><tr><th>الكود</th><th>الملف</th><th>الحالة</th></tr></thead><tbody id="dashInvTable"></tbody></table></div>
          <div class="panel"><div class="panel-head"><span>آخر التقارير</span></div><table><thead><tr><th>الكود</th><th>النوع</th><th>الحالة</th></tr></thead><tbody id="dashRepTable"></tbody></table></div>
        </div>
      </section>

      <!-- 1. قسم التقارير -->
      <section id="tab-reports" class="hidden">
        <div class="panel">
          <div class="panel-head"><span>قسم التقارير الميدانية</span><span class="tag st-open">REPORTS</span></div>
          <div class="grid-form">
            <input id="repCode" placeholder="رمز التقرير (REP-101)" />
            <select id="repType"><option value="FIELD">ميداني</option><option value="INCIDENT">حادثة</option><option value="INTEL">استخباراتي</option></select>
            <input id="repSummary" placeholder="ملخص التقرير" />
            <button onclick="addReport()">+ رفع تقرير</button>
          </div>
          <table><thead><tr><th>الكود</th><th>النوع</th><th>الملخص</th><th>الحالة</th><th>بواسطة</th><th>إجراء</th></tr></thead><tbody id="reportsTable"></tbody></table>
        </div>
      </section>

      <!-- 2. قسم التحقيقات -->
      <section id="tab-investigations" class="hidden">
        <div class="panel">
          <div class="panel-head"><span>قسم التحقيقات</span><span class="tag st-open">INVESTIGATIONS</span></div>
          <div class="grid-form">
            <input id="invCode" placeholder="رمز القضية (INV-202)" />
            <input id="invTitle" placeholder="عنوان التحقيق" />
            <input id="invSuspect" placeholder="المشتبه به" />
            <input id="invEvidence" placeholder="الأدلة" />
            <input id="invLead" placeholder="المحقق المسؤول" />
            <button onclick="addInv()">+ فتح تحقيق</button>
          </div>
          <table><thead><tr><th>الكود</th><th>العنوان</th><th>المشتبه به</th><th>الأدلة</th><th>المحقق</th><th>الحالة</th><th>إجراء</th></tr></thead><tbody id="invTable"></tbody></table>
        </div>
      </section>

      <!-- 3. قسم HR للمواطنين -->
      <section id="tab-hr_citizens" class="hidden">
        <div class="panel">
          <div class="panel-head"><span>قسم HR للمواطنين</span><span class="tag">CITIZEN HR</span></div>
          <div class="grid-form">
            <input id="hrName" placeholder="اسم المواطن" />
            <input id="hrId" placeholder="رقم الهوية" />
            <select id="hrType"><option value="APPLICATION">تقديم وظيفة</option><option value="COMPLAINT">شكوى</option><option value="PERMIT">تصريح</option></select>
            <input id="hrNotes" placeholder="ملاحظات" />
            <button onclick="addHr()">+ تسجيل طلب</button>
          </div>
          <table><thead><tr><th>المواطن</th><th>الهوية</th><th>النوع</th><th>ملاحظات</th><th>الحالة</th><th>إجراء</th></tr></thead><tbody id="hrTable"></tbody></table>
        </div>
      </section>

      <!-- 4. قسم المحققين -->
      <section id="tab-investigators" class="hidden">
        <div class="panel">
          <div class="panel-head"><span>قسم المحققين</span><span class="tag">INVESTIGATORS</span></div>
          <div class="grid-form">
            <input id="irAgent" placeholder="اسم المحقق" />
            <select id="irClearance"><option value="L1">L1</option><option value="L2">L2</option><option value="L3">L3</option><option value="DIRECTOR">DIRECTOR</option></select>
            <input id="irCase" placeholder="القضية المسندة" />
            <button onclick="addInvestigator()">+ إسناد محقق</button>
          </div>
          <table><thead><tr><th>المحقق</th><th>التصريح</th><th>القضية</th><th>الحالة</th></tr></thead><tbody id="irTable"></tbody></table>
        </div>
      </section>

      <!-- 5. قسم الوزارات (LSPD, SWAT, CIA, JD, ESM) -->
      <section id="tab-ministry" class="hidden">
        <div class="panel">
          <div class="panel-head"><span id="minTitle">الوزارة</span><span class="tag st-open" id="minBadge">MINISTRY</span></div>
          <div class="grid-form">
            <input id="minRef" placeholder="رقم المعاملة" />
            <input id="minSubject" placeholder="الموضوع" />
            <input id="minDirective" placeholder="التوجيه / القرار" />
            <button onclick="addMinistryRec()">+ إصدار سجل</button>
          </div>
          <table><thead><tr><th>المرجع</th><th>الموضوع</th><th>التوجيه</th><th>الحالة</th><th>بواسطة</th></tr></thead><tbody id="minTable"></tbody></table>
        </div>
      </section>

      <!-- الرادار والطوارئ والراديو والخاص والأعضاء والإعدادات -->
      <section id="tab-radar" class="hidden">
        <div class="panel">
          <div class="panel-head"><span>الرادار التكتيكي</span></div>
          <div class="radar-wrap">
            <canvas id="radarCanvas" width="300" height="300"></canvas>
            <div>
              <div class="grid-form">
                <input id="pingLabel" placeholder="اسم البلاغ" />
                <input id="pingSector" placeholder="القطاع" />
                <select id="pingThreat"><option value="ALERT">ALERT</option><option value="HOSTILE">HOSTILE</option><option value="UNIT">UNIT</option></select>
                <button onclick="addPing()">+ بث</button>
              </div>
              <table><thead><tr><th>النقطة</th><th>القطاع</th><th>التصنيف</th></tr></thead><tbody id="pingsTable"></tbody></table>
            </div>
          </div>
        </div>
      </section>

      <section id="tab-emergency" class="hidden">
        <div class="panel" style="max-width:650px;">
          <div class="panel-head"><span>بث الطوارئ</span></div>
          <div class="grid-form">
            <input id="emSector" placeholder="القطاع" />
            <select id="emLevel"><option value="CRITICAL">CRITICAL</option><option value="LOCKDOWN">LOCKDOWN</option></select>
          </div>
          <textarea id="emMsg" rows="3" style="width:100%;margin-bottom:10px;" placeholder="نص البلاغ"></textarea>
          <button class="danger" onclick="sendEmergency()">بث فوري</button>
          <div id="emStatus" class="ok"></div>
        </div>
      </section>

      <section id="tab-radio" class="hidden">
        <div class="panel" style="max-width:560px;">
          <div class="panel-head"><span>الراديو (1.0 - 5.5)</span><span class="tag" id="radioStatusBadge">STANDBY</span></div>
          <div class="grid-form">
            <select id="radioFreqSelectMain"></select>
            <button onclick="setRadioFreqFromMain()">ضبط</button>
            <button class="secondary" id="radioPowerBtn" onclick="toggleRadioAudio()">تشغيل الصوت</button>
          </div>
          <button onmousedown="pttDown()" onmouseup="pttUp()">PTT للتحدث</button>
        </div>
      </section>

      <section id="tab-inbox" class="hidden"><div class="panel"><div class="panel-head"><span>الخاص</span></div><div id="inboxList"></div></div></section>

      <section id="tab-users" class="hidden">
        <div class="panel">
          <div class="panel-head"><span>إدارة الأعضاء والرتب</span></div>
          <div class="grid-form">
            <input id="newUser" placeholder="اسم المستخدم" />
            <input id="newPass" type="password" placeholder="كلمة المرور" />
            <select id="newRank"></select>
            <button onclick="addUser()">+ إنشاء حساب</button>
          </div>
          <table><thead><tr><th>المستخدم</th><th>الرتبة</th><th>الموجة</th><th>ساعات</th><th>تغيير الرتبة</th><th>حذف</th></tr></thead><tbody id="usersTable"></tbody></table>
        </div>
      </section>

      <section id="tab-logs" class="hidden">
        <div class="panel"><div class="panel-head"><span>سجل التدقيق (Owner)</span></div><table><thead><tr><th>الوقت</th><th>المنفّذ</th><th>الإجراء</th><th>التفاصيل</th></tr></thead><tbody id="logsTable"></tbody></table></div>
      </section>

      <section id="tab-settings" class="hidden">
        <div class="panel" style="max-width:620px;">
          <div class="panel-head"><span>إعداداتي</span></div>
          <div class="grid-form">
            <select id="prefLang"><option value="ar">العربية</option><option value="en">English</option></select>
            <select id="prefSide"><option value="left">يسار</option><option value="right">يمين</option></select>
            <select id="prefDuty"><option value="true">مباشر</option><option value="false">خارج الخدمة</option></select>
            <select id="prefFreq"></select>
          </div>
          <button onclick="saveMyPrefs()">حفظ</button>
        </div>
      </section>
    </main>

    <footer class="footer-bar">
      <span>FBI COMMAND — NATIONAL CONTROL</span>
      <div style="display:flex;gap:8px;">
        <a class="btn-link secondary" style="padding:4px 9px;" href="https://discord.gg/hm4x5drWU" target="_blank" rel="noopener noreferrer">Discord</a>
        <a class="btn-link secondary" style="padding:4px 9px;" href="https://www.tiktok.com/@fbi.hq1?_r=1&_t=ZS-9CQAADDoBW8" target="_blank" rel="noopener noreferrer">TikTok</a>
      </div>
    </footer>
  </div>

  <!-- قائمة ≡ المنزلقة -->
  <aside class="sidebar" id="drawerSidebar">
    <div class="sidebar-seal" style="text-align:center;padding-bottom:10px;border-bottom:1px solid var(--border);">
      <b>FBI COMMAND</b><br><small style="color:#f87171;">SECTOR ACCESS</small>
    </div>
    <div id="menuTree"></div>
  </aside>

  <!-- المباشرون والراديو -->
  <div id="dutyWidget" class="duty-widget hidden">
    <div class="duty-head" id="dutyDragHandle">
      <span>DUTY & RADIO</span>
      <button class="secondary" style="padding:2px 6px;font-size:10px;" onclick="flipDutySide()">⇄</button>
    </div>
    <div class="duty-body">
      <div style="display:flex;gap:5px;margin-bottom:8px;">
        <span class="freq-tag" id="myFreqPill">1.0</span>
        <select id="quickFreq" style="flex:1;padding:4px;" onchange="quickSetFreq(this.value)"></select>
        <button class="secondary" style="padding:4px 7px;" id="quickAudioBtn" onclick="toggleRadioAudio()">OFF</button>
      </div>
      <div id="dutyList"></div>
    </div>
  </div>

  <script>
    const ALL_RANKS = ${JSON.stringify(ALL_RANKS)};
    const SECTOR_RANKS = ${JSON.stringify(SECTOR_RANKS)};
    let me = null, currentTab = "dash", currentMinistry = "lspd", radarSweep = 0, radarPings = [], audioCtx = null, radioOn = false, noiseNode = null;

    const MENU_GROUPS = [
      { title: "عام", items: [
        ["dash", "الرئيسية", null],
        ["radar", "الرادار التكتيكي", null],
        ["emergency", "بث الطوارئ", null],
        ["radio", "الراديو (1.0-5.5)", null],
        ["inbox", "الخاص", null]
      ]},
      { title: "الأقسام المتخصصة", items: [
        ["reports", "قسم التقارير", "reports"],
        ["investigations", "قسم التحقيقات", "investigations"],
        ["hr_citizens", "قسم HR للمواطنين", "hr_citizens"],
        ["investigators", "قسم المحققين", "investigators"]
      ]},
      { title: "الوزارات والقطاعات", items: [
        ["min:lspd", "وزارة الداخلية — LSPD", "lspd"],
        ["min:swat", "قوات التدخل — SWAT", "swat"],
        ["min:cia", "الاستخبارات — CIA", "cia"],
        ["min:jd", "وزارة العدل — JD", "jd"],
        ["min:esm", "الطوارئ الطبية — ESM", "esm"]
      ]},
      { title: "الإدارة", items: [
        ["users", "الأعضاء والرتب", null],
        ["logs", "سجل التدقيق", null],
        ["settings", "الإعدادات", null]
      ]}
    ];

    function canAccess(sector) {
      if (!sector || !me) return true;
      if (me.rank === "OWNER") return true;
      return (SECTOR_RANKS[sector] || []).includes(me.rank);
    }

    function renderMenu() {
      document.getElementById("menuTree").innerHTML = MENU_GROUPS.map(g => \`
        <div class="cat-title">\${g.title}</div>
        \${g.items.map(([key, label, sec]) => {
          const ok = key === "users" ? ["OWNER","FBI_DIRECTOR","DEPUTY_DIRECTOR"].includes(me.rank) : key === "logs" ? me.rank === "OWNER" : canAccess(sec);
          const active = (currentTab === key || (key.startsWith("min:") && currentTab === "ministry" && currentMinistry === key.split(":")[1]));
          return \`<button class="nav-item \${active?'active':''} \${ok?'':'locked'}" onclick="\${ok?\`selectMenu('\${key}')\`:'alert(\\'رتبتك لا تملك صلاحية هذا القطاع\\')'}"><span>\${label}</span><span>\${ok?'›':'🔒'}</span></button>\`;
        }).join("")}
      \`).join("");
    }

    function toggleMenu(force) {
      const sb = document.getElementById("drawerSidebar"), bd = document.getElementById("menuBackdrop");
      const open = typeof force === "boolean" ? force : !sb.classList.contains("open");
      sb.classList.toggle("open", open); bd.classList.toggle("open", open);
    }

    function selectMenu(key) {
      toggleMenu(false);
      if (key.startsWith("min:")) {
        currentMinistry = key.split(":")[1];
        openTab("ministry");
      } else {
        openTab(key);
      }
    }

    function openTab(tab) {
      currentTab = tab;
      document.querySelectorAll("main section").forEach(s => s.classList.add("hidden"));
      document.getElementById("tab-" + tab).classList.remove("hidden");
      renderMenu();
      if (tab === "reports") loadReports();
      if (tab === "investigations") loadInv();
      if (tab === "hr_citizens") loadHr();
      if (tab === "investigators") loadInvestigators();
      if (tab === "ministry") loadMinistry();
      if (tab === "radar") loadPings();
      if (tab === "users") loadUsers();
      if (tab === "logs") loadLogs();
      if (tab === "inbox") loadInbox();
    }

    async function api(url, method="GET", body=null) {
      const res = await fetch(url, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : null });
      let data = {}; try { data = await res.json(); } catch {}
      return { ok: res.ok, status: res.status, data };
    }

    function fillFreqs(cur) {
      const opts = []; for (let i=10;i<=55;i++) { const f=(i/10).toFixed(1); opts.push(\`<option value="\${f}" \${f===cur?'selected':''}>\${f} MHz</option>\`); }
      for (const id of ["quickFreq","prefFreq","radioFreqSelectMain"]) { const el = document.getElementById(id); if (el) el.innerHTML = opts.join(""); }
      document.getElementById("myFreqPill").innerText = cur || "1.0";
    }

    async function boot() {
      const m = await api("/api/me");
      if (!m.ok) { document.getElementById("loginView").classList.remove("hidden"); return; }
      me = m.data;
      document.getElementById("loginView").classList.add("hidden");
      document.getElementById("appView").classList.remove("hidden");
      document.getElementById("dutyWidget").classList.remove("hidden");
      if (me.panel_side === "right") document.getElementById("dutyWidget").classList.add("right-side");
      document.getElementById("topUserName").innerText = me.full_name || me.username;
      document.getElementById("topUserRank").innerText = me.rank;
      document.getElementById("heroName").innerText = me.full_name || me.username;
      document.getElementById("newRank").innerHTML = ALL_RANKS.map(r => \`<option value="\${r}">\${r}</option>\`).join("");
      fillFreqs(me.radio_freq || "1.0");
      renderMenu();
      await Promise.all([loadDash(), loadDutyList(), pollAlert()]);
      setInterval(() => { loadDutyList(); pollAlert(); }, 10000);
    }

    async function login() {
      const res = await api("/api/login","POST",{ username:document.getElementById("loginUser").value.trim(), password:document.getElementById("loginPass").value });
      if (!res.ok) return document.getElementById("loginErr").innerText = res.data.error || "فشل الدخول";
      location.reload();
    }
    async function logout() { await api("/api/logout","POST"); location.reload(); }

    async function loadDash() {
      const [r, inv, hr] = await Promise.all([api("/api/reports"), api("/api/investigations"), api("/api/hr-citizens")]);
      const rr = r.ok ? r.data : [], ir = inv.ok ? inv.data : [], hrR = hr.ok ? hr.data : [];
      document.getElementById("kpiReports").innerText = rr.length;
      document.getElementById("kpiInv").innerText = ir.length;
      document.getElementById("kpiHr").innerText = hrR.length;
      document.getElementById("dashInvTable").innerHTML = ir.slice(0,5).map(x => \`<tr><td>\${x.case_code}</td><td>\${x.title}</td><td><span class="tag st-open">\${x.status}</span></td></tr>\`).join("");
      document.getElementById("dashRepTable").innerHTML = rr.slice(0,5).map(x => \`<tr><td>\${x.report_code}</td><td>\${x.report_type}</td><td><span class="tag">\${x.status}</span></td></tr>\`).join("");
    }

    async function loadReports() { const r = await api("/api/reports"); document.getElementById("reportsTable").innerHTML = (r.data||[]).map(x => \`<tr><td><b>\${x.report_code}</b></td><td>\${x.report_type}</td><td>\${x.summary}</td><td><span class="tag">\${x.status}</span></td><td>\${x.created_by}</td><td><button class="secondary" onclick="upd('/api/reports/'+x.id,'APPROVED')">اعتماد</button></td></tr>\`).join(""); }
    async function addReport() { await api("/api/reports","POST",{ report_code:repCode.value, report_type:repType.value, summary:repSummary.value }); loadReports(); }

    async function loadInv() { const r = await api("/api/investigations"); document.getElementById("invTable").innerHTML = (r.data||[]).map(x => \`<tr><td><b>\${x.case_code}</b></td><td>\${x.title}</td><td>\${x.suspect}</td><td>\${x.evidence}</td><td>\${x.lead_investigator}</td><td><span class="tag st-open">\${x.status}</span></td><td><button class="secondary" onclick="upd('/api/investigations/'+x.id,'CLOSED')">إغلاق</button></td></tr>\`).join(""); }
    async function addInv() { await api("/api/investigations","POST",{ case_code:invCode.value, title:invTitle.value, suspect:invSuspect.value, evidence:invEvidence.value, lead_investigator:invLead.value }); loadInv(); }

    async function loadHr() { const r = await api("/api/hr-citizens"); document.getElementById("hrTable").innerHTML = (r.data||[]).map(x => \`<tr><td><b>\${x.citizen_name}</b></td><td>\${x.national_id}</td><td>\${x.request_type}</td><td>\${x.notes}</td><td><span class="tag">\${x.status}</span></td><td><button class="secondary" onclick="upd('/api/hr-citizens/'+x.id,'APPROVED')">قبول</button></td></tr>\`).join(""); }
    async function addHr() { await api("/api/hr-citizens","POST",{ citizen_name:hrName.value, national_id:hrId.value, request_type:hrType.value, notes:hrNotes.value }); loadHr(); }

    async function loadInvestigators() { const r = await api("/api/investigators"); document.getElementById("irTable").innerHTML = (r.data||[]).map(x => \`<tr><td><b>\${x.agent_username}</b></td><td><span class="tag st-open">\${x.clearance_level}</span></td><td>\${x.assigned_case}</td><td>\${x.status}</td></tr>\`).join(""); }
    async function addInvestigator() { await api("/api/investigators","POST",{ agent_username:irAgent.value, clearance_level:irClearance.value, assigned_case:irCase.value }); loadInvestigators(); }

    async function loadMinistry() {
      minTitle.innerText = "قطاع الوزارة — " + currentMinistry.toUpperCase();
      minBadge.innerText = currentMinistry.toUpperCase();
      const r = await api("/api/ministries/" + currentMinistry);
      document.getElementById("minTable").innerHTML = (r.data||[]).map(x => \`<tr><td><b>\${x.ref_code}</b></td><td>\${x.subject}</td><td>\${x.directive}</td><td><span class="tag">\${x.status}</span></td><td>\${x.created_by}</td></tr>\`).join("");
    }
    async function addMinistryRec() { await api("/api/ministries/" + currentMinistry,"POST",{ ref_code:minRef.value, subject:minSubject.value, directive:minDirective.value }); loadMinistry(); }

    async function upd(url, status) { await api(url,"PATCH",{ status }); if (currentTab==="reports") loadReports(); if (currentTab==="investigations") loadInv(); if (currentTab==="hr_citizens") loadHr(); }

    async function loadUsers() {
      const r = await api("/api/users"); if (!r.ok) return;
      document.getElementById("usersTable").innerHTML = r.data.map(u => \`<tr><td><b>\${u.username}</b></td><td><span class="tag">\${u.rank}</span></td><td><span class="freq-tag">\${u.radio_freq}</span></td><td>\${((u.duty_seconds||0)/3600).toFixed(1)}h</td><td><select onchange="upd('/api/users/'+u.id,'',this.value)">\${ALL_RANKS.map(rk=>\`<option value="\${rk}" \${rk===u.rank?'selected':''}>\${rk}</option>\`).join("")}</select></td><td>\${u.username!==me.username?\`<button class="danger" onclick="delUser(\${u.id})">حذف</button>\`:'—'}</td></tr>\`).join("");
    }
    async function addUser() { await api("/api/users","POST",{ username:newUser.value, password:newPass.value, rank:newRank.value }); loadUsers(); }
    async function delUser(id) { await api("/api/users/"+id,"DELETE"); loadUsers(); }

    async function loadLogs() { const r = await api("/api/logs"); document.getElementById("logsTable").innerHTML = (r.data||[]).map(l => \`<tr><td>\${new Date(l.created_at).toLocaleString('ar-SA')}</td><td>\${l.actor}</td><td>\${l.action}</td><td>\${l.details}</td></tr>\`).join(""); }
    async function loadInbox() { const r = await api("/api/messages"); document.getElementById("inboxList").innerHTML = (r.data||[]).map(m => \`<div class="panel" style="margin-bottom:8px;"><b>\${m.title}</b><div>\${m.body}</div></div>\`).join(""); }

    async function loadDutyList() { const r = await api("/api/duty-list"); const rows = r.ok ? r.data : []; kpiDuty.innerText = rows.length; dutyList.innerHTML = rows.map(u => \`<div class="duty-row"><div><b>\${u.full_name||u.username}</b><br><small style="color:var(--muted);">\${u.rank}</small></div><span class="freq-tag">\${u.radio_freq}</span></div>\`).join(""); }
    async function quickSetFreq(f) { await api("/api/my-prefs","POST",{ radio_freq:f, on_duty:true }); fillFreqs(f); loadDutyList(); }
    async function setRadioFreqFromMain() { await quickSetFreq(radioFreqSelectMain.value); }
    function flipDutySide() { dutyWidget.classList.toggle("right-side"); }

    function initAudio() { if (!audioCtx) audioCtx = new (AudioContext||webkitAudioContext)(); }
    function toggleRadioAudio() { radioOn = !radioOn; if (radioOn) initAudio(); radioPowerBtn.innerText = radioOn?"إيقاف الصوت":"تشغيل الصوت"; quickAudioBtn.innerText = radioOn?"ON":"OFF"; radioStatusBadge.innerText = radioOn?"RX":"STANDBY"; }
    function pttDown() { if (!radioOn) toggleRadioAudio(); radioStatusBadge.innerText = "TX LIVE"; }
    function pttUp() { radioStatusBadge.innerText = radioOn?"RX":"STANDBY"; }

    async function pollAlert() { const r = await api("/api/alert"); const a = r.ok && r.data && r.data.active ? r.data : null; emergencyBar.classList.toggle("hidden", !a); if (a) { alertSectorTag.innerText = a.sector; alertText.innerText = a.message; clearAlertBtn.classList.toggle("hidden", !["OWNER","FBI_DIRECTOR","DEPUTY_DIRECTOR"].includes(me.rank)); } }
    async function sendEmergency() { const r = await api("/api/alert","POST",{ level:emLevel.value, sector:emSector.value||"HQ", title:"SOS", message:emMsg.value }); emStatus.innerText = r.ok ? "تم البث" : (r.data.error||"مرفوض"); pollAlert(); }
    async function clearAlert() { await api("/api/alert/clear","POST"); pollAlert(); }

    async function loadPings() { const r = await api("/api/radar"); radarPings = r.ok ? r.data : []; pingsTable.innerHTML = radarPings.map(p => \`<tr><td>\${p.label}</td><td>\${p.sector}</td><td>\${p.threat}</td></tr>\`).join(""); }
    async function addPing() { await api("/api/radar","POST",{ label:pingLabel.value, sector:pingSector.value||"S-1", threat:pingThreat.value, angle:Math.random()*6.28, radius:0.3+Math.random()*0.6 }); loadPings(); }

    (function radarLoop() {
      const c = document.getElementById("radarCanvas");
      if (c) {
        const ctx = c.getContext("2d"); ctx.clearRect(0,0,300,300); ctx.strokeStyle = "rgba(220,38,38,0.3)";
        for (const rad of [45,95,140]) { ctx.beginPath(); ctx.arc(150,150,rad,0,6.28); ctx.stroke(); }
        ctx.save(); ctx.translate(150,150); ctx.rotate(radarSweep); ctx.strokeStyle="#f87171"; ctx.beginPath(); ctx.moveTo(0,0); ctx.lineTo(142,0); ctx.stroke(); ctx.restore();
        for (const p of radarPings) { ctx.fillStyle="#ef4444"; ctx.beginPath(); ctx.arc(150+Math.cos(p.angle)*p.radius*120,150+Math.sin(p.angle)*p.radius*120,5,0,6.28); ctx.fill(); }
        radarSweep = (radarSweep + 0.035) % 6.28;
      }
      requestAnimationFrame(radarLoop);
    })();

    async function saveMyPrefs() { await api("/api/my-prefs","POST",{ lang:prefLang.value, panel_side:prefSide.value, on_duty:prefDuty.value==="true", radio_freq:prefFreq.value }); location.reload(); }
    boot();
  </script>
</body>
</html>`;

const server = http.createServer(async (req, res) => {
  const url = req.url.split("?")[0];
  if (url === "/" && req.method === "GET") { res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" }); return res.end(HTML_PAGE); }
  try {
    if (url === "/api/login" && req.method === "POST") {
      const { username, password } = await parseBody(req);
      const q = await pool.query("SELECT * FROM fbi_users WHERE username=$1", [username]);
      if (!q.rows.length || q.rows[0].password_hash !== hashPass(password || "")) return sendJson(res, 401, { error: "بيانات الدخول غير صحيحة" });
      const u = q.rows[0], token = crypto.randomBytes(24).toString("hex");
      sessions.set(token, { id: u.id, username: u.username, rank: u.rank });
      await pool.query("UPDATE fbi_users SET on_duty=TRUE, duty_started_at=COALESCE(duty_started_at,CURRENT_TIMESTAMP) WHERE id=$1", [u.id]);
      await logAudit(u.username, "LOGIN", u.rank);
      res.writeHead(200, { "Content-Type": "application/json", "Set-Cookie": `fbi_token=${token}; HttpOnly; Path=/; SameSite=Lax` });
      return res.end(JSON.stringify({ ok: true }));
    }
    if (url === "/api/logout" && req.method === "POST") {
      const s = getSession(req);
      if (s) { await settleDutyTime(s.id); await pool.query("UPDATE fbi_users SET on_duty=FALSE, duty_started_at=NULL WHERE id=$1", [s.id]); }
      res.writeHead(200, { "Set-Cookie": "fbi_token=; HttpOnly; Path=/; Max-Age=0" });
      return res.end(JSON.stringify({ ok: true }));
    }
    const s = getSession(req);
    if (!s) return sendJson(res, 401, { error: "Unauthorized" });
    const meQ = await pool.query("SELECT id,username,rank,full_name,badge_number,division,radio_freq,on_duty,lang,panel_side,duty_seconds FROM fbi_users WHERE id=$1", [s.id]);
    if (!meQ.rows.length) return sendJson(res, 401, { error: "Unauthorized" });
    const me = meQ.rows[0];
    if (url === "/api/me") return sendJson(res, 200, me);

    if (url === "/api/my-prefs" && req.method === "POST") {
      const b = await parseBody(req);
      await settleDutyTime(me.id);
      const nextDuty = typeof b.on_duty === "boolean" ? b.on_duty : me.on_duty;
      await pool.query("UPDATE fbi_users SET lang=$1,panel_side=$2,on_duty=$3,duty_started_at=CASE WHEN $3 THEN COALESCE(duty_started_at,CURRENT_TIMESTAMP) ELSE NULL END,radio_freq=$4 WHERE id=$5", [b.lang||me.lang, b.panel_side||me.panel_side, nextDuty, b.radio_freq||me.radio_freq, me.id]);
      return sendJson(res, 200, { ok: true });
    }
    if (url === "/api/duty-list") { const q = await pool.query("SELECT username,full_name,rank,radio_freq FROM fbi_users WHERE on_duty=TRUE ORDER BY radio_freq ASC"); return sendJson(res, 200, q.rows); }

    // 1. التقارير
    if (url === "/api/reports") {
      if (!canAccessSector(me.rank, "reports")) return sendJson(res, 403, { error: "Forbidden" });
      if (req.method === "GET") { const q = await pool.query("SELECT * FROM fbi_reports ORDER BY id DESC"); return sendJson(res, 200, q.rows); }
      if (req.method === "POST") { const b = await parseBody(req); await pool.query("INSERT INTO fbi_reports (report_code,report_type,summary,created_by) VALUES ($1,$2,$3,$4)", [b.report_code,b.report_type,b.summary,me.username]); return sendJson(res, 201, { ok: true }); }
    }
    if (url.startsWith("/api/reports/") && req.method === "PATCH") { const b = await parseBody(req); await pool.query("UPDATE fbi_reports SET status=$1 WHERE id=$2", [b.status, url.split("/").pop()]); return sendJson(res, 200, { ok: true }); }

    // 2. التحقيقات
    if (url === "/api/investigations") {
      if (!canAccessSector(me.rank, "investigations")) return sendJson(res, 403, { error: "Forbidden" });
      if (req.method === "GET") { const q = await pool.query("SELECT * FROM fbi_investigations ORDER BY id DESC"); return sendJson(res, 200, q.rows); }
      if (req.method === "POST") { const b = await parseBody(req); await pool.query("INSERT INTO fbi_investigations (case_code,title,suspect,evidence,lead_investigator,created_by) VALUES ($1,$2,$3,$4,$5,$6)", [b.case_code,b.title,b.suspect,b.evidence,b.lead_investigator,me.username]); return sendJson(res, 201, { ok: true }); }
    }
    if (url.startsWith("/api/investigations/") && req.method === "PATCH") { const b = await parseBody(req); await pool.query("UPDATE fbi_investigations SET status=$1 WHERE id=$2", [b.status, url.split("/").pop()]); return sendJson(res, 200, { ok: true }); }

    // 3. HR للمواطنين
    if (url === "/api/hr-citizens") {
      if (!canAccessSector(me.rank, "hr_citizens")) return sendJson(res, 403, { error: "Forbidden" });
      if (req.method === "GET") { const q = await pool.query("SELECT * FROM fbi_hr_citizens ORDER BY id DESC"); return sendJson(res, 200, q.rows); }
      if (req.method === "POST") { const b = await parseBody(req); await pool.query("INSERT INTO fbi_hr_citizens (citizen_name,national_id,request_type,notes,created_by) VALUES ($1,$2,$3,$4,$5)", [b.citizen_name,b.national_id,b.request_type,b.notes,me.username]); return sendJson(res, 201, { ok: true }); }
    }
    if (url.startsWith("/api/hr-citizens/") && req.method === "PATCH") { const b = await parseBody(req); await pool.query("UPDATE fbi_hr_citizens SET status=$1 WHERE id=$2", [b.status, url.split("/").pop()]); return sendJson(res, 200, { ok: true }); }

    // 4. المحققين
    if (url === "/api/investigators") {
      if (!canAccessSector(me.rank, "investigators")) return sendJson(res, 403, { error: "Forbidden" });
      if (req.method === "GET") { const q = await pool.query("SELECT * FROM fbi_investigators_roster ORDER BY id DESC"); return sendJson(res, 200, q.rows); }
      if (req.method === "POST") { const b = await parseBody(req); await pool.query("INSERT INTO fbi_investigators_roster (agent_username,clearance_level,assigned_case,created_by) VALUES ($1,$2,$3,$4)", [b.agent_username,b.clearance_level,b.assigned_case,me.username]); return sendJson(res, 201, { ok: true }); }
    }

    // 5. الوزارات (LSPD, SWAT, CIA, JD, ESM)
    if (url.startsWith("/api/ministries/")) {
      const min = url.split("/").pop().toLowerCase();
      if (!canAccessSector(me.rank, min)) return sendJson(res, 403, { error: "Forbidden" });
      if (req.method === "GET") { const q = await pool.query("SELECT * FROM fbi_ministry_records WHERE ministry=$1 ORDER BY id DESC", [min]); return sendJson(res, 200, q.rows); }
      if (req.method === "POST") { const b = await parseBody(req); await pool.query("INSERT INTO fbi_ministry_records (ministry,ref_code,subject,directive,created_by) VALUES ($1,$2,$3,$4,$5)", [min,b.ref_code,b.subject,b.directive,me.username]); return sendJson(res, 201, { ok: true }); }
    }

    // الطوارئ والرادار والخاص والأعضاء
    if (url === "/api/alert" && req.method === "GET") { const q = await pool.query("SELECT * FROM fbi_alerts WHERE active=TRUE ORDER BY id DESC LIMIT 1"); return sendJson(res, 200, q.rows[0]||null); }
    if (url === "/api/alert" && req.method === "POST") { if (!EMERGENCY_SENDERS.has(me.rank)) return sendJson(res, 403, { error: "غير مصرح" }); const b = await parseBody(req); await pool.query("UPDATE fbi_alerts SET active=FALSE"); await pool.query("INSERT INTO fbi_alerts (level,title,message,sector,active,created_by) VALUES ($1,$2,$3,$4,TRUE,$5)", [b.level,b.title,b.message,b.sector,me.username]); return sendJson(res, 201, { ok: true }); }
    if (url === "/api/alert/clear" && req.method === "POST") { await pool.query("UPDATE fbi_alerts SET active=FALSE"); return sendJson(res, 200, { ok: true }); }
    if (url === "/api/radar" && req.method === "GET") { const q = await pool.query("SELECT * FROM fbi_radar_pings ORDER BY id DESC LIMIT 25"); return sendJson(res, 200, q.rows); }
    if (url === "/api/radar" && req.method === "POST") { const b = await parseBody(req); await pool.query("INSERT INTO fbi_radar_pings (label,sector,angle,radius,threat,created_by) VALUES ($1,$2,$3,$4,$5,$6)", [b.label,b.sector,b.angle,b.radius,b.threat,me.username]); return sendJson(res, 201, { ok: true }); }
    if (url === "/api/messages") { const q = await pool.query("SELECT * FROM fbi_messages WHERE to_username=$1 ORDER BY id DESC", [me.username]); return sendJson(res, 200, q.rows); }
    if (url === "/api/logs") { if (me.rank !== "OWNER") return sendJson(res, 403, { error: "Owner only" }); const q = await pool.query("SELECT * FROM fbi_audit_logs ORDER BY id DESC LIMIT 200"); return sendJson(res, 200, q.rows); }

    if (url.startsWith("/api/users")) {
      if (!HIGH_LEADERSHIP.has(me.rank)) return sendJson(res, 403, { error: "Leadership only" });
      if (url === "/api/users" && req.method === "GET") { const q = await pool.query("SELECT id,username,rank,radio_freq,duty_seconds FROM fbi_users ORDER BY id ASC"); return sendJson(res, 200, q.rows); }
      if (url === "/api/users" && req.method === "POST") { const b = await parseBody(req); await pool.query("INSERT INTO fbi_users (username,password_hash,rank,onboarded) VALUES ($1,$2,$3,FALSE)", [b.username,hashPass(b.password),b.rank]); return sendJson(res, 201, { ok: true }); }
      if (url.startsWith("/api/users/") && req.method === "PATCH") { const b = await parseBody(req); await pool.query("UPDATE fbi_users SET rank=$1 WHERE id=$2", [b.rank, url.split("/").pop()]); return sendJson(res, 200, { ok: true }); }
      if (url.startsWith("/api/users/") && req.method === "DELETE") { await pool.query("DELETE FROM fbi_users WHERE id=$1", [url.split("/").pop()]); return sendJson(res, 200, { ok: true }); }
    }

    sendJson(res, 404, { error: "Not found" });
  } catch (e) { console.error(e); sendJson(res, 500, { error: "Server error" }); }
});

initDB().then(() => server.listen(PORT, () => console.log("FBI Terminal v4.3 running on port", PORT)));
