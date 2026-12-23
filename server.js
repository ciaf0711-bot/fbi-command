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
  mdt: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "COMMANDER", "SUPERVISOR", "SENIOR", "AGENT", "INVESTIGATOR", "LSPD_CHIEF", "LSPD_OFFICER", "SWAT_CMD", "SWAT_OP"],
  investigations: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "COMMANDER", "SUPERVISOR", "INVESTIGATOR", "SENIOR"],
  evidence: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "COMMANDER", "SUPERVISOR", "INVESTIGATOR", "AGENT"],
  tracker: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "COMMANDER", "SUPERVISOR", "AGENT", "CIA_AGENT", "CIA_DIR"],
  agent_radar: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "COMMANDER", "SUPERVISOR", "AGENT", "SENIOR", "INVESTIGATOR"],
  reports: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "COMMANDER", "SUPERVISOR", "SENIOR", "AGENT", "CADET"],
  hr_citizens: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "HR_MANAGER", "HR_OFFICER", "SUPERVISOR"],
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
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS radio_freq VARCHAR(10) DEFAULT '1.0';",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS hide_freq BOOLEAN DEFAULT FALSE;",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS on_duty BOOLEAN DEFAULT FALSE;",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS current_sector VARCHAR(40) DEFAULT 'HQ-CENTRAL';",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS coords VARCHAR(40) DEFAULT '34.0522, -118.2437';",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS lang VARCHAR(5) DEFAULT 'ar';",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS panel_side VARCHAR(10) DEFAULT 'right';",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS duty_seconds INTEGER DEFAULT 0;",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS duty_started_at TIMESTAMP NULL;"
  ]) await pool.query(col);

  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_mdt_records (id SERIAL PRIMARY KEY, plate_or_id VARCHAR(50) NOT NULL, subject_name TEXT NOT NULL, warrant_status VARCHAR(25) DEFAULT 'CLEAR', bolo_notes TEXT DEFAULT '', created_by VARCHAR(50), created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_investigations (id SERIAL PRIMARY KEY, case_code VARCHAR(30) NOT NULL, title TEXT NOT NULL, suspect TEXT DEFAULT 'غير محدد', lead_investigator VARCHAR(60) DEFAULT '', status VARCHAR(20) DEFAULT 'OPEN', created_by VARCHAR(50), created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_evidence (id SERIAL PRIMARY KEY, tag_code VARCHAR(40) NOT NULL, item_name TEXT NOT NULL, case_ref VARCHAR(40) DEFAULT '', custody_chain TEXT DEFAULT '', status VARCHAR(25) DEFAULT 'VAULTED', created_by VARCHAR(50), created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_gps_trackers (id SERIAL PRIMARY KEY, tracker_code VARCHAR(40) NOT NULL, target_label TEXT NOT NULL, sector VARCHAR(40) NOT NULL, coords VARCHAR(50) NOT NULL, status VARCHAR(20) DEFAULT 'LOCKED', updated_by VARCHAR(50), updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_reports (id SERIAL PRIMARY KEY, report_code VARCHAR(30) NOT NULL, report_type VARCHAR(40) DEFAULT 'FIELD', summary TEXT NOT NULL, status VARCHAR(20) DEFAULT 'PENDING', created_by VARCHAR(50), created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_hr_citizens (id SERIAL PRIMARY KEY, citizen_name TEXT NOT NULL, national_id VARCHAR(40) NOT NULL, request_type VARCHAR(40) DEFAULT 'APPLICATION', notes TEXT DEFAULT '', status VARCHAR(20) DEFAULT 'REVIEW', created_by VARCHAR(50), created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_ministry_records (id SERIAL PRIMARY KEY, ministry VARCHAR(20) NOT NULL, ref_code VARCHAR(40) NOT NULL, subject TEXT NOT NULL, directive TEXT DEFAULT '', status VARCHAR(20) DEFAULT 'ACTIVE', created_by VARCHAR(50), created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_audit_logs (id SERIAL PRIMARY KEY, actor VARCHAR(50) NOT NULL, action VARCHAR(80) NOT NULL, details TEXT DEFAULT '', created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_alerts (id SERIAL PRIMARY KEY, level VARCHAR(20) DEFAULT 'CRITICAL', title TEXT NOT NULL, message TEXT NOT NULL, sector VARCHAR(60) DEFAULT 'SECTOR-01', active BOOLEAN DEFAULT TRUE, created_by VARCHAR(50), created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);

  const existing = await pool.query("SELECT id FROM fbi_users WHERE username = $1", [OWNER_USER]);
  if (existing.rows.length === 0) {
    await pool.query(
      "INSERT INTO fbi_users (username, password_hash, rank, full_name, badge_number, division, on_duty, current_sector, duty_started_at) VALUES ($1, $2, 'OWNER', 'Edward Mark', 'FBI-0001', 'HIGH COMMAND', TRUE, 'HQ-FEDERAL', CURRENT_TIMESTAMP)",
      [OWNER_USER, hashPass(OWNER_PASS)]
    );
  }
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
    :root { --accent: #dc2626; --bg: #050609; --panel: #0c0e14; --panel-2: #080a0e; --border: #202634; --text: #f1f5f9; --muted: #94a3b8; }
    * { box-sizing: border-box; font-family: system-ui, -apple-system, 'Segoe UI', sans-serif; }
    body { margin: 0; background: var(--bg); color: var(--text); min-height: 100vh; overflow-x: hidden; }
    .hidden { display: none !important; }
    input, select, textarea, button, a.btn-link { padding: 9px 12px; border-radius: 6px; border: 1px solid #2b3242; background: #090b10; color: #fff; font-size: 13px; outline: none; text-decoration: none; }
    input:focus, select:focus, textarea:focus { border-color: var(--accent); box-shadow: 0 0 0 2px rgba(220,38,38,0.25); }
    button, a.btn-link { background: var(--accent); border: none; cursor: pointer; font-weight: 700; transition: 0.18s; display: inline-flex; align-items: center; justify-content: center; gap: 6px; }
    button:hover, a.btn-link:hover { filter: brightness(1.14); transform: translateY(-1px); }
    button.secondary, a.btn-link.secondary { background: #141822; border: 1px solid #2b3242; color: #e2e8f0; }
    button.danger { background: #991b1b; }

    .emergency-bar { position: sticky; top: 0; z-index: 60; background: linear-gradient(90deg, #7f1d1d, #dc2626, #7f1d1d); color: #fff; padding: 8px 16px; display: flex; justify-content: space-between; align-items: center; gap: 10px; font-size: 12.5px; font-weight: 700; }

    .login-wrap { min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px; background: radial-gradient(circle at 50% 15%, rgba(220,38,38,0.26), #050609 62%); }
    .login-box { width: 100%; max-width: 440px; background: rgba(12,14,20,0.96); border: 1px solid rgba(220,38,38,0.55); border-radius: 14px; padding: 28px; box-shadow: 0 25px 75px rgba(0,0,0,0.88); }
    .fbi-emblem { width: 108px; height: 108px; margin: 0 auto 14px; border-radius: 50%; border: 2px solid #dc2626; background: radial-gradient(circle, #1f080c 0%, #07080c 72%); display: flex; align-items: center; justify-content: center; box-shadow: 0 0 32px rgba(220,38,38,0.42); }
    .fbi-emblem svg { width: 84px; height: 84px; }

    .topbar { height: 58px; background: #090b10; border-bottom: 1px solid var(--border); padding: 0 18px; display: flex; align-items: center; justify-content: space-between; gap: 10px; position: sticky; top: 0; z-index: 25; }
    .topbar-left, .topbar-right { display: flex; align-items: center; gap: 10px; font-weight: 700; }
    .menu-btn { background: #141822; border: 1px solid #2b3242; color: #fff; width: 40px; height: 40px; border-radius: 8px; font-size: 21px; }
    .online-pill { display: inline-flex; align-items: center; gap: 7px; padding: 4px 12px; border-radius: 999px; border: 1px solid rgba(34,197,94,0.45); background: rgba(22,163,74,0.12); color: #4ade80; font-size: 12px; }
    .online-pill i { width: 8px; height: 8px; border-radius: 50%; background: #22c55e; }

    .sidebar-backdrop { position: fixed; inset: 0; background: rgba(0,0,0,0.68); z-index: 95; display: none; }
    .sidebar-backdrop.open { display: block; }
    .sidebar { position: fixed; top: 0; bottom: 0; right: 0; width: 320px; max-width: 90vw; background: var(--panel-2); border-left: 1px solid var(--border); padding: 16px 12px; overflow-y: auto; z-index: 100; transform: translateX(105%); transition: transform 0.25s ease; }
    html[dir="ltr"] .sidebar { right: auto; left: 0; border-left: none; border-right: 1px solid var(--border); transform: translateX(-105%); }
    .sidebar.open { transform: translateX(0); }

    .content { padding: 18px 20px; }
    .kpi-grid { display: grid; grid-template-columns: repeat(5, minmax(140px, 1fr)); gap: 10px; margin-bottom: 16px; }
    @media (max-width: 1100px) { .kpi-grid { grid-template-columns: repeat(2, 1fr); } }
    .kpi-card { background: var(--panel); border: 1px solid var(--border); border-top: 2px solid var(--accent); border-radius: 10px; padding: 14px; }
    .kpi-card .val { font-size: 26px; font-weight: 800; margin-top: 4px; }

    .panel { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px; margin-bottom: 14px; }
    .panel-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; font-weight: 700; }
    .grid-form { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 12px; }
    .grid-form > * { flex: 1; min-width: 145px; }

    table { width: 100%; border-collapse: collapse; }
    th, td { padding: 9px 8px; text-align: start; border-bottom: 1px solid #1a202c; font-size: 12.5px; }
    th { color: var(--muted); font-size: 11px; }
    .tag { padding: 2px 8px; border-radius: 5px; font-size: 11px; font-weight: 700; background: #1a202c; color: #e2e8f0; border: 1px solid #2e3749; }
    .st-alert { background: rgba(220,38,38,0.2); color: #fca5a5; border-color: rgba(248,113,113,0.45); }
    .st-ok { background: rgba(22,163,74,0.18); color: #4ade80; border-color: rgba(34,197,94,0.35); }

    .cat-title { font-size: 11.5px; color: #f87171; padding: 10px 8px 4px; font-weight: 800; }
    .nav-item { width: 100%; background: transparent; color: #e2e8f0; border: 1px solid transparent; border-radius: 7px; padding: 9px 12px; margin-bottom: 3px; display: flex; justify-content: space-between; align-items: center; font-size: 13px; text-align: start; }
    .nav-item:hover { background: #141822; }
    .nav-item.active { background: rgba(220,38,38,0.2); border-color: rgba(220,38,38,0.7); }
    .nav-item.locked { opacity: 0.45; }

    .radar-grid { display: grid; grid-template-columns: 330px 1fr; gap: 16px; align-items: start; }
    @media (max-width: 920px) { .radar-grid { grid-template-columns: 1fr; } }
    #agentRadarCanvas { width: 310px; height: 310px; border-radius: 50%; border: 2px solid rgba(220,38,38,0.75); background: #06080d; display: block; margin: 0 auto; box-shadow: 0 0 30px rgba(220,38,38,0.25); }

    .duty-widget { position: fixed; bottom: 16px; left: 16px; width: 278px; z-index: 90; background: rgba(10,12,18,0.96); border: 1px solid rgba(220,38,38,0.65); border-radius: 10px; overflow: hidden; }
    .duty-widget.right-side { left: auto; right: 16px; }
    .duty-head { background: #141822; padding: 8px 10px; display: flex; justify-content: space-between; align-items: center; gap: 6px; font-size: 12px; font-weight: 700; }
    .duty-body { padding: 10px; max-height: 260px; overflow-y: auto; }
    .duty-row { display: flex; justify-content: space-between; align-items: center; background: #07090e; border: 1px solid #1e2432; border-radius: 6px; padding: 6px 8px; margin-bottom: 5px; font-size: 11.5px; }
    .freq-tag { font-family: ui-monospace, monospace; background: rgba(220,38,38,0.2); color: #fca5a5; padding: 1px 6px; border-radius: 4px; font-size: 11px; }
    .err { color: #f87171; font-size: 12.5px; margin-top: 8px; text-align: center; }
  </style>
</head>
<body>
  <div id="emergencyBar" class="emergency-bar hidden">
    <div><span id="alertSectorTag" class="tag st-alert" style="background:#000;">HQ</span> <span id="alertText"></span></div>
    <button id="clearAlertBtn" class="secondary hidden" style="padding:3px 9px;font-size:11px;" onclick="clearAlert()">إيقاف</button>
  </div>

  <div id="loginView" class="login-wrap">
    <div class="login-box">
      <div class="fbi-emblem" aria-label="FBI Seal">
        <svg viewBox="0 0 100 100" fill="none">
          <circle cx="50" cy="50" r="46" stroke="#dc2626" stroke-width="2.5"/>
          <circle cx="50" cy="50" r="37" stroke="#94a3b8" stroke-width="1.2" stroke-dasharray="3 3"/>
          <path d="M50 18L76 29V51C76 68 65 80 50 86C35 80 24 68 24 51V29L50 18Z" fill="#14080b" stroke="#f8fafc" stroke-width="2"/>
          <text x="50" y="57" text-anchor="middle" fill="#ffffff" font-size="18" font-weight="900" letter-spacing="1.5">FBI</text>
        </svg>
      </div>
      <h2 style="margin:0;text-align:center;letter-spacing:1.5px;">FBI COMMAND</h2>
      <div style="text-align:center;color:var(--muted);font-size:11.5px;margin:4px 0 18px;">FEDERAL BUREAU OF INVESTIGATION — RP</div>
      <div class="grid-form" style="flex-direction:column;">
        <input id="loginUser" placeholder="اسم المستخدم / Agent ID" />
        <input id="loginPass" type="password" placeholder="كلمة المرور" />
        <button onclick="login()">AUTHENTICATE // دخول</button>
      </div>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:10px;">
        <a class="btn-link secondary" href="https://discord.gg/hm4x5drWU" target="_blank" rel="noopener noreferrer">Discord</a>
        <a class="btn-link secondary" href="https://www.tiktok.com/@fbi.hq1?_r=1&_t=ZS-9CQAADDoBW8" target="_blank" rel="noopener noreferrer">TikTok</a>
      </div>
      <div id="loginErr" class="err"></div>
    </div>
  </div>

  <div id="menuBackdrop" class="sidebar-backdrop" onclick="toggleMenu(false)"></div>

  <div id="appView" class="hidden">
    <header class="topbar">
      <div class="topbar-left">
        <button class="menu-btn" onclick="toggleMenu()">≡</button>
        <span>FBI COMMAND</span>
        <span class="online-pill"><i></i> ONLINE</span>
      </div>
      <div class="topbar-right">
        <b id="topUserName">Agent</b>
        <span class="tag" id="topUserRank">RANK</span>
        <button class="secondary" style="padding:5px 10px;" onclick="logout()">⎋</button>
      </div>
    </header>

    <main class="content">
      <section id="tab-dash">
        <div class="kpi-grid">
          <div class="kpi-card"><div style="color:var(--muted);font-size:12px;">Active Agents</div><div class="val" id="kpiAgents">0</div></div>
          <div class="kpi-card"><div style="color:var(--muted);font-size:12px;">MDT Records</div><div class="val" id="kpiMdt">0</div></div>
          <div class="kpi-card"><div style="color:var(--muted);font-size:12px;">Investigations</div><div class="val" id="kpiInv">0</div></div>
          <div class="kpi-card"><div style="color:var(--muted);font-size:12px;">Evidence Items</div><div class="val" id="kpiEv">0</div></div>
          <div class="kpi-card"><div style="color:var(--muted);font-size:12px;">GPS Trackers</div><div class="val" id="kpiGps">0</div></div>
        </div>
        <div class="panel">
          <div class="panel-head"><span>بث طوارئ فوري</span></div>
          <div class="grid-form">
            <input id="emSector" placeholder="القطاع" />
            <input id="emMsg" placeholder="نص البلاغ الطارئ" />
            <button class="danger" onclick="sendEmergency()">بث</button>
          </div>
        </div>
      </section>

      <section id="tab-mdt" class="hidden">
        <div class="panel">
          <div class="panel-head"><span>MDT — Mobile Data Terminal</span><span class="tag st-alert">DISPATCH</span></div>
          <div class="grid-form">
            <input id="mdtPlate" placeholder="اللوحة / الهوية" />
            <input id="mdtName" placeholder="اسم الشخص" />
            <select id="mdtWarrant"><option value="CLEAR">CLEAR</option><option value="WANTED">WANTED</option><option value="BOLO">BOLO</option></select>
            <input id="mdtNotes" placeholder="ملاحظات" />
            <button onclick="addMdt()">+ حفظ استعلام</button>
          </div>
          <table><thead><tr><th>اللوحة/الهوية</th><th>الاسم</th><th>الحالة</th><th>ملاحظات</th><th>بواسطة</th></tr></thead><tbody id="mdtTable"></tbody></table>
        </div>
      </section>

      <section id="tab-investigations" class="hidden">
        <div class="panel">
          <div class="panel-head"><span>سجلات التحقيق</span><span class="tag st-alert">DOSSIERS</span></div>
          <div class="grid-form">
            <input id="invCode" placeholder="رمز التحقيق (INV-01)" />
            <input id="invTitle" placeholder="عنوان الملف" />
            <input id="invSuspect" placeholder="المشتبه به" />
            <input id="invLead" placeholder="المحقق المسؤول" />
            <button onclick="addInv()">+ فتح سجل</button>
          </div>
          <table><thead><tr><th>الكود</th><th>العنوان</th><th>المشتبه به</th><th>المحقق</th><th>الحالة</th></tr></thead><tbody id="invTable"></tbody></table>
        </div>
      </section>

      <section id="tab-evidence" class="hidden">
        <div class="panel">
          <div class="panel-head"><span>خزنة الأدلة (Evidence Vault)</span><span class="tag">CHAIN OF CUSTODY</span></div>
          <div class="grid-form">
            <input id="evTag" placeholder="رقم الحرز (EV-90)" />
            <input id="evItem" placeholder="وصف الدليل" />
            <input id="evCase" placeholder="رقم القضية" />
            <input id="evCustody" placeholder="سلسلة الحيازة" />
            <button onclick="addEvidence()">+ إيداع دليل</button>
          </div>
          <table><thead><tr><th>الحرز</th><th>الدليل</th><th>القضية</th><th>الحيازة</th><th>الحالة</th></tr></thead><tbody id="evTable"></tbody></table>
        </div>
      </section>

      <section id="tab-tracker" class="hidden">
        <div class="panel">
          <div class="panel-head"><span>جهاز تتبع بالموقع (GPS Tracker)</span><span class="tag st-alert">LIVE LOCK</span></div>
          <div class="grid-form">
            <input id="gpsCode" placeholder="كود الجهاز (GPS-12)" />
            <input id="gpsLabel" placeholder="الهدف / المركبة" />
            <input id="gpsSector" placeholder="القطاع" />
            <input id="gpsCoords" placeholder="الإحداثيات (X, Y)" />
            <button onclick="addGps()">+ قفل تتبع</button>
          </div>
          <table><thead><tr><th>الكود</th><th>الهدف</th><th>القطاع</th><th>الإحداثيات</th><th>الحالة</th></tr></thead><tbody id="gpsTable"></tbody></table>
        </div>
      </section>

      <section id="tab-agent_radar" class="hidden">
        <div class="panel">
          <div class="panel-head"><span>رادار جميع الـ Agents المباشرين</span><span class="tag st-ok">SWEEP ACTIVE</span></div>
          <div class="radar-grid">
            <canvas id="agentRadarCanvas" width="310" height="310"></canvas>
            <div>
              <div class="grid-form">
                <input id="mySectorInput" placeholder="تحديث قطاعي الحالي (مثال: DOWNTOWN)" />
                <input id="myCoordsInput" placeholder="إحداثياتي (مثال: 112, -840)" />
                <button onclick="updateMyLocation()">تحديث موقعي</button>
                <button class="secondary" id="radarHideFreqBtn" onclick="toggleMyFreqVisibility()">إخفاء/إظهار موجتي</button>
              </div>
              <table><thead><tr><th>العميل</th><th>الرتبة</th><th>الموجة</th><th>القطاع</th><th>الإحداثيات</th></tr></thead><tbody id="agentRadarTable"></tbody></table>
            </div>
          </div>
        </div>
      </section>

      <section id="tab-reports" class="hidden">
        <div class="panel">
          <div class="panel-head"><span>قسم التقارير</span></div>
          <div class="grid-form">
            <input id="repCode" placeholder="رمز التقرير" />
            <input id="repType" placeholder="النوع" />
            <input id="repSummary" placeholder="الملخص" />
            <button onclick="addReport()">+ رفع</button>
          </div>
          <table><thead><tr><th>الكود</th><th>النوع</th><th>الملخص</th><th>الحالة</th></tr></thead><tbody id="repTable"></tbody></table>
        </div>
      </section>

      <section id="tab-hr_citizens" class="hidden">
        <div class="panel">
          <div class="panel-head"><span>قسم HR للمواطنين</span></div>
          <div class="grid-form">
            <input id="hrName" placeholder="اسم المواطن" />
            <input id="hrId" placeholder="رقم الهوية" />
            <input id="hrNotes" placeholder="ملاحظات" />
            <button onclick="addHr()">+ إضافة</button>
          </div>
          <table><thead><tr><th>الاسم</th><th>الهوية</th><th>ملاحظات</th><th>الحالة</th></tr></thead><tbody id="hrTable"></tbody></table>
        </div>
      </section>

      <section id="tab-ministry" class="hidden">
        <div class="panel">
          <div class="panel-head"><span id="minTitle">الوزارة</span></div>
          <div class="grid-form">
            <input id="minRef" placeholder="المرجع" />
            <input id="minSubject" placeholder="الموضوع" />
            <input id="minDirective" placeholder="التوجيه" />
            <button onclick="addMinistry()">+ إضافة</button>
          </div>
          <table><thead><tr><th>المرجع</th><th>الموضوع</th><th>التوجيه</th><th>بواسطة</th></tr></thead><tbody id="minTable"></tbody></table>
        </div>
      </section>

      <section id="tab-users" class="hidden">
        <div class="panel">
          <div class="panel-head"><span>إدارة الأعضاء والرتب</span></div>
          <div class="grid-form">
            <input id="newUser" placeholder="اسم المستخدم" />
            <input id="newPass" type="password" placeholder="كلمة المرور" />
            <select id="newRank"></select>
            <button onclick="addUser()">+ إنشاء</button>
          </div>
          <table><thead><tr><th>المستخدم</th><th>الرتبة</th><th>الموجة</th><th>القطاع</th><th>تغيير الرتبة</th></tr></thead><tbody id="usersTable"></tbody></table>
        </div>
      </section>
    </main>
  </div>

  <aside class="sidebar" id="drawerSidebar">
    <div style="text-align:center;padding-bottom:10px;border-bottom:1px solid var(--border);"><b>FBI COMMAND</b></div>
    <div id="menuTree"></div>
  </aside>

  <div id="dutyWidget" class="duty-widget hidden right-side">
    <div class="duty-head">
      <span>AGENTS & RADIO</span>
      <div style="display:flex;gap:4px;">
        <button class="secondary" id="widgetHideFreqBtn" style="padding:2px 6px;font-size:10px;" onclick="toggleMyFreqVisibility()">موجتي</button>
        <button class="secondary" style="padding:2px 6px;font-size:10px;" onclick="dutyWidget.classList.toggle('right-side')">⇄</button>
      </div>
    </div>
    <div class="duty-body">
      <div style="display:flex;gap:5px;margin-bottom:8px;">
        <span class="freq-tag" id="myFreqPill">1.0</span>
        <select id="quickFreq" style="flex:1;padding:4px;" onchange="quickSetFreq(this.value)"></select>
      </div>
      <div id="dutyList"></div>
    </div>
  </div>

  <script>
    const ALL_RANKS = ${JSON.stringify(ALL_RANKS)};
    const SECTOR_RANKS = ${JSON.stringify(SECTOR_RANKS)};
    let me = null, currentTab = "dash", currentMinistry = "lspd", agentsList = [], sweep = 0;

    const MENU = [
      { title: "العمليات الأساسية", items: [
        ["dash", "الرئيسية", null],
        ["mdt", "MDT", "mdt"],
        ["investigations", "سجلات التحقيق", "investigations"],
        ["evidence", "الأدلة", "evidence"],
        ["tracker", "جهاز تتبع بالموقع", "tracker"],
        ["agent_radar", "رادار جميع الـ Agents", "agent_radar"]
      ]},
      { title: "الأقسام", items: [
        ["reports", "قسم التقارير", "reports"],
        ["hr_citizens", "قسم HR للمواطنين", "hr_citizens"]
      ]},
      { title: "الوزارات والقطاعات", items: [
        ["min:lspd", "LSPD", "lspd"],
        ["min:swat", "SWAT", "swat"],
        ["min:cia", "CIA", "cia"],
        ["min:jd", "JD العدل", "jd"],
        ["min:esm", "ESM", "esm"]
      ]},
      { title: "الإدارة", items: [["users", "الأعضاء والرتب", null]] }
    ];

    function canAccess(sec) {
      if (!sec || !me) return true;
      if (me.rank === "OWNER") return true;
      return (SECTOR_RANKS[sec] || []).includes(me.rank);
    }

    function renderMenu() {
      menuTree.innerHTML = MENU.map(g => \`
        <div class="cat-title">\${g.title}</div>
        \${g.items.map(([key, label, sec]) => {
          const ok = key === "users" ? ["OWNER","FBI_DIRECTOR","DEPUTY_DIRECTOR"].includes(me.rank) : canAccess(sec);
          return \`<button class="nav-item \${ok?'':'locked'}" onclick="\${ok?\`selectMenu('\${key}')\`:'alert(\\'رتبتك لا تملك صلاحية هذا القسم\\')'}"><span>\${label}</span><span>\${ok?'›':'🔒'}</span></button>\`;
        }).join("")}
      \`).join("");
    }

    function toggleMenu(force) {
      const open = typeof force === "boolean" ? force : !drawerSidebar.classList.contains("open");
      drawerSidebar.classList.toggle("open", open); menuBackdrop.classList.toggle("open", open);
    }
    function selectMenu(key) { toggleMenu(false); if (key.startsWith("min:")) { currentMinistry = key.split(":")[1]; openTab("ministry"); } else openTab(key); }

    function openTab(tab) {
      currentTab = tab;
      document.querySelectorAll("main section").forEach(s => s.classList.add("hidden"));
      document.getElementById("tab-" + tab).classList.remove("hidden");
      if (tab === "mdt") loadMdt();
      if (tab === "investigations") loadInv();
      if (tab === "evidence") loadEvidence();
      if (tab === "tracker") loadGps();
      if (tab === "agent_radar") loadAgentsRadar();
      if (tab === "reports") loadReports();
      if (tab === "hr_citizens") loadHr();
      if (tab === "ministry") loadMinistry();
      if (tab === "users") loadUsers();
    }

    async function api(url, method="GET", body=null) {
      const res = await fetch(url, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : null });
      let data = {}; try { data = await res.json(); } catch {}
      return { ok: res.ok, data };
    }

    function syncFreqVisibilityButtons() {
      const hiddenFlag = Boolean(me && me.hide_freq);
      myFreqPill.innerText = hiddenFlag ? "HIDDEN" : (me?.radio_freq || "1.0");
      widgetHideFreqBtn.innerText = hiddenFlag ? "إظهار" : "إخفاء";
      if (radarHideFreqBtn) radarHideFreqBtn.innerText = hiddenFlag ? "إظهار موجتي" : "إخفاء موجتي";
    }

    function fillFreqs(cur) {
      const opts = []; for (let i=10;i<=55;i++) { const f=(i/10).toFixed(1); opts.push(\`<option value="\${f}" \${f===cur?'selected':''}>\${f} MHz</option>\`); }
      quickFreq.innerHTML = opts.join("");
      syncFreqVisibilityButtons();
    }

    async function boot() {
      const m = await api("/api/me");
      if (!m.ok) { loginView.classList.remove("hidden"); return; }
      me = m.data; loginView.classList.add("hidden"); appView.classList.remove("hidden"); dutyWidget.classList.remove("hidden");
      topUserName.innerText = me.full_name || me.username; topUserRank.innerText = me.rank;
      newRank.innerHTML = ALL_RANKS.map(r => \`<option value="\${r}">\${r}</option>\`).join("");
      fillFreqs(me.radio_freq || "1.0"); renderMenu();
      await Promise.all([loadStats(), loadAgentsRadar(), pollAlert()]);
      setInterval(() => { loadAgentsRadar(); pollAlert(); }, 8000);
    }

    async function login() { const r = await api("/api/login","POST",{ username:loginUser.value.trim(), password:loginPass.value }); if (!r.ok) return loginErr.innerText = r.data.error || "فشل الدخول"; location.reload(); }
    async function logout() { await api("/api/logout","POST"); location.reload(); }

    async function loadStats() {
      const [mdt, inv, ev, gps] = await Promise.all([api("/api/mdt"), api("/api/investigations"), api("/api/evidence"), api("/api/gps")]);
      kpiMdt.innerText = (mdt.data||[]).length; kpiInv.innerText = (inv.data||[]).length; kpiEv.innerText = (ev.data||[]).length; kpiGps.innerText = (gps.data||[]).length;
    }

    async function loadMdt() { const r = await api("/api/mdt"); mdtTable.innerHTML = (r.data||[]).map(x=>\`<tr><td><b>\${x.plate_or_id}</b></td><td>\${x.subject_name}</td><td><span class="tag \${x.warrant_status==='WANTED'?'st-alert':'st-ok'}">\${x.warrant_status}</span></td><td>\${x.bolo_notes}</td><td>\${x.created_by}</td></tr>\`).join(""); }
    async function addMdt() { await api("/api/mdt","POST",{ plate_or_id:mdtPlate.value, subject_name:mdtName.value, warrant_status:mdtWarrant.value, bolo_notes:mdtNotes.value }); loadMdt(); loadStats(); }

    async function loadInv() { const r = await api("/api/investigations"); invTable.innerHTML = (r.data||[]).map(x=>\`<tr><td><b>\${x.case_code}</b></td><td>\${x.title}</td><td>\${x.suspect}</td><td>\${x.lead_investigator}</td><td><span class="tag st-alert">\${x.status}</span></td></tr>\`).join(""); }
    async function addInv() { await api("/api/investigations","POST",{ case_code:invCode.value, title:invTitle.value, suspect:invSuspect.value, lead_investigator:invLead.value }); loadInv(); loadStats(); }

    async function loadEvidence() { const r = await api("/api/evidence"); evTable.innerHTML = (r.data||[]).map(x=>\`<tr><td><b>\${x.tag_code}</b></td><td>\${x.item_name}</td><td>\${x.case_ref}</td><td>\${x.custody_chain}</td><td><span class="tag st-ok">\${x.status}</span></td></tr>\`).join(""); }
    async function addEvidence() { await api("/api/evidence","POST",{ tag_code:evTag.value, item_name:evItem.value, case_ref:evCase.value, custody_chain:evCustody.value }); loadEvidence(); loadStats(); }

    async function loadGps() { const r = await api("/api/gps"); gpsTable.innerHTML = (r.data||[]).map(x=>\`<tr><td><b>\${x.tracker_code}</b></td><td>\${x.target_label}</td><td>\${x.sector}</td><td>\${x.coords}</td><td><span class="tag st-alert">\${x.status}</span></td></tr>\`).join(""); }
    async function addGps() { await api("/api/gps","POST",{ tracker_code:gpsCode.value, target_label:gpsLabel.value, sector:gpsSector.value, coords:gpsCoords.value }); loadGps(); loadStats(); }

    async function loadAgentsRadar() {
      const r = await api("/api/agents-radar"); agentsList = r.ok ? r.data : [];
      kpiAgents.innerText = agentsList.length;
      dutyList.innerHTML = agentsList.map(u=>\`<div class="duty-row"><div><b>\${u.full_name||u.username}</b><br><small style="color:var(--muted);">\${u.current_sector||'HQ'}</small></div><span class="freq-tag">\${u.radio_freq}</span></div>\`).join("");
      agentRadarTable.innerHTML = agentsList.map(u=>\`<tr><td><b>\${u.full_name||u.username}</b></td><td><span class="tag">\${u.rank}</span></td><td><span class="freq-tag">\${u.radio_freq}</span></td><td>\${u.current_sector||'HQ'}</td><td>\${u.coords||'-'}</td></tr>\`).join("");
    }
    async function updateMyLocation() { await api("/api/my-location","POST",{ current_sector:mySectorInput.value, coords:myCoordsInput.value }); loadAgentsRadar(); }

    async function toggleMyFreqVisibility() {
      const nextHide = !Boolean(me && me.hide_freq);
      const r = await api("/api/my-freq","POST",{ radio_freq: me?.radio_freq || "1.0", hide_freq: nextHide });
      if (r.ok) {
        me.hide_freq = nextHide;
        syncFreqVisibilityButtons();
        loadAgentsRadar();
      }
    }

    (function radarSweepLoop() {
      const c = document.getElementById("agentRadarCanvas");
      if (c) {
        const ctx = c.getContext("2d"); ctx.clearRect(0,0,310,310); ctx.strokeStyle = "rgba(220,38,38,0.32)";
        for (const rad of [48,98,146]) { ctx.beginPath(); ctx.arc(155,155,rad,0,Math.PI*2); ctx.stroke(); }
        ctx.save(); ctx.translate(155,155); ctx.rotate(sweep); ctx.strokeStyle = "#f87171"; ctx.lineWidth = 2; ctx.beginPath(); ctx.moveTo(0,0); ctx.lineTo(148,0); ctx.stroke(); ctx.restore();
        agentsList.forEach((u, i) => {
          const ang = (i * 2.1) + 0.5, dist = 35 + ((i * 29) % 95);
          const x = 155 + Math.cos(ang)*dist, y = 155 + Math.sin(ang)*dist;
          ctx.fillStyle = "#ef4444"; ctx.beginPath(); ctx.arc(x,y,5,0,Math.PI*2); ctx.fill();
          ctx.fillStyle = "#f1f5f9"; ctx.font = "10px system-ui"; ctx.fillText(u.username, x+7, y+3);
        });
        sweep = (sweep + 0.03) % (Math.PI*2);
      }
      requestAnimationFrame(radarSweepLoop);
    })();

    async function loadReports() { const r = await api("/api/reports"); repTable.innerHTML = (r.data||[]).map(x=>\`<tr><td>\${x.report_code}</td><td>\${x.report_type}</td><td>\${x.summary}</td><td>\${x.status}</td></tr>\`).join(""); }
    async function addReport() { await api("/api/reports","POST",{ report_code:repCode.value, report_type:repType.value, summary:repSummary.value }); loadReports(); }

    async function loadHr() { const r = await api("/api/hr-citizens"); hrTable.innerHTML = (r.data||[]).map(x=>\`<tr><td>\${x.citizen_name}</td><td>\${x.national_id}</td><td>\${x.notes}</td><td>\${x.status}</td></tr>\`).join(""); }
    async function addHr() { await api("/api/hr-citizens","POST",{ citizen_name:hrName.value, national_id:hrId.value, notes:hrNotes.value }); loadHr(); }

    async function loadMinistry() { minTitle.innerText = "الوزارة — " + currentMinistry.toUpperCase(); const r = await api("/api/ministries/"+currentMinistry); minTable.innerHTML = (r.data||[]).map(x=>\`<tr><td>\${x.ref_code}</td><td>\${x.subject}</td><td>\${x.directive}</td><td>\${x.created_by}</td></tr>\`).join(""); }
    async function addMinistry() { await api("/api/ministries/"+currentMinistry,"POST",{ ref_code:minRef.value, subject:minSubject.value, directive:minDirective.value }); loadMinistry(); }

    async function loadUsers() { const r = await api("/api/users"); if (!r.ok) return; usersTable.innerHTML = r.data.map(u=>\`<tr><td><b>\${u.username}</b></td><td><span class="tag">\${u.rank}</span></td><td><span class="freq-tag">\${u.radio_freq}</span></td><td>\${u.current_sector||'HQ'}</td><td><select onchange="setRank(\${u.id},this.value)">\${ALL_RANKS.map(rk=>\`<option value="\${rk}" \${rk===u.rank?'selected':''}>\${rk}</option>\`).join("")}</select></td></tr>\`).join(""); }
    async function addUser() { await api("/api/users","POST",{ username:newUser.value, password:newPass.value, rank:newRank.value }); loadUsers(); }
    async function setRank(id, rank) { await api("/api/users/"+id,"PATCH",{ rank }); loadUsers(); }

    async function quickSetFreq(radio_freq) {
      const r = await api("/api/my-freq","POST",{ radio_freq, hide_freq: Boolean(me && me.hide_freq) });
      if (r.ok) { me.radio_freq = radio_freq; syncFreqVisibilityButtons(); loadAgentsRadar(); }
    }
    async function pollAlert() { const r = await api("/api/alert"); const a = r.ok && r.data && r.data.active ? r.data : null; emergencyBar.classList.toggle("hidden", !a); if (a) { alertSectorTag.innerText = a.sector; alertText.innerText = a.message; clearAlertBtn.classList.toggle("hidden", !["OWNER","FBI_DIRECTOR","DEPUTY_DIRECTOR"].includes(me.rank)); } }
    async function sendEmergency() { await api("/api/alert","POST",{ sector:emSector.value||"HQ", message:emMsg.value }); pollAlert(); }
    async function clearAlert() { await api("/api/alert/clear","POST"); pollAlert(); }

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
    const meQ = await pool.query("SELECT id,username,rank,full_name,badge_number,division,radio_freq,hide_freq,on_duty,current_sector,coords FROM fbi_users WHERE id=$1", [s.id]);
    if (!meQ.rows.length) return sendJson(res, 401, { error: "Unauthorized" });
    const me = meQ.rows[0];
    if (url === "/api/me") return sendJson(res, 200, me);

    if (url === "/api/my-freq" && req.method === "POST") {
      const b = await parseBody(req);
      const nextFreq = b.radio_freq || me.radio_freq || "1.0";
      const nextHide = typeof b.hide_freq === "boolean" ? b.hide_freq : Boolean(me.hide_freq);
      await pool.query("UPDATE fbi_users SET radio_freq=$1,hide_freq=$2,on_duty=TRUE WHERE id=$3", [nextFreq, nextHide, me.id]);
      return sendJson(res, 200, { ok: true, radio_freq: nextFreq, hide_freq: nextHide });
    }
    if (url === "/api/my-location" && req.method === "POST") { const b = await parseBody(req); await pool.query("UPDATE fbi_users SET current_sector=$1,coords=$2 WHERE id=$3", [b.current_sector||me.current_sector, b.coords||me.coords, me.id]); return sendJson(res, 200, { ok: true }); }
    if (url === "/api/agents-radar") {
      if (!canAccessSector(me.rank,"agent_radar")) return sendJson(res, 403, { error: "Forbidden" });
      const q = await pool.query("SELECT username,full_name,rank,radio_freq,hide_freq,current_sector,coords FROM fbi_users WHERE on_duty=TRUE ORDER BY username ASC");
      const isLead = HIGH_LEADERSHIP.has(me.rank);
      const rows = q.rows.map(u => ({ ...u, radio_freq: u.hide_freq && !isLead ? "HIDDEN" : u.radio_freq }));
      return sendJson(res, 200, rows);
    }

    if (url === "/api/mdt") { if (!canAccessSector(me.rank,"mdt")) return sendJson(res, 403, { error: "Forbidden" }); if (req.method==="GET") return sendJson(res,200,(await pool.query("SELECT * FROM fbi_mdt_records ORDER BY id DESC")).rows); const b=await parseBody(req); await pool.query("INSERT INTO fbi_mdt_records (plate_or_id,subject_name,warrant_status,bolo_notes,created_by) VALUES ($1,$2,$3,$4,$5)",[b.plate_or_id,b.subject_name,b.warrant_status,b.bolo_notes,me.username]); return sendJson(res,201,{ok:true}); }
    if (url === "/api/investigations") { if (!canAccessSector(me.rank,"investigations")) return sendJson(res, 403, { error: "Forbidden" }); if (req.method==="GET") return sendJson(res,200,(await pool.query("SELECT * FROM fbi_investigations ORDER BY id DESC")).rows); const b=await parseBody(req); await pool.query("INSERT INTO fbi_investigations (case_code,title,suspect,lead_investigator,created_by) VALUES ($1,$2,$3,$4,$5)",[b.case_code,b.title,b.suspect,b.lead_investigator,me.username]); return sendJson(res,201,{ok:true}); }
    if (url === "/api/evidence") { if (!canAccessSector(me.rank,"evidence")) return sendJson(res, 403, { error: "Forbidden" }); if (req.method==="GET") return sendJson(res,200,(await pool.query("SELECT * FROM fbi_evidence ORDER BY id DESC")).rows); const b=await parseBody(req); await pool.query("INSERT INTO fbi_evidence (tag_code,item_name,case_ref,custody_chain,created_by) VALUES ($1,$2,$3,$4,$5)",[b.tag_code,b.item_name,b.case_ref,b.custody_chain,me.username]); return sendJson(res,201,{ok:true}); }
    if (url === "/api/gps") { if (!canAccessSector(me.rank,"tracker")) return sendJson(res, 403, { error: "Forbidden" }); if (req.method==="GET") return sendJson(res,200,(await pool.query("SELECT * FROM fbi_gps_trackers ORDER BY id DESC")).rows); const b=await parseBody(req); await pool.query("INSERT INTO fbi_gps_trackers (tracker_code,target_label,sector,coords,updated_by) VALUES ($1,$2,$3,$4,$5)",[b.tracker_code,b.target_label,b.sector,b.coords,me.username]); return sendJson(res,201,{ok:true}); }
    if (url === "/api/reports") { if (!canAccessSector(me.rank,"reports")) return sendJson(res, 403, { error: "Forbidden" }); if (req.method==="GET") return sendJson(res,200,(await pool.query("SELECT * FROM fbi_reports ORDER BY id DESC")).rows); const b=await parseBody(req); await pool.query("INSERT INTO fbi_reports (report_code,report_type,summary,created_by) VALUES ($1,$2,$3,$4)",[b.report_code,b.report_type,b.summary,me.username]); return sendJson(res,201,{ok:true}); }
    if (url === "/api/hr-citizens") { if (!canAccessSector(me.rank,"hr_citizens")) return sendJson(res, 403, { error: "Forbidden" }); if (req.method==="GET") return sendJson(res,200,(await pool.query("SELECT * FROM fbi_hr_citizens ORDER BY id DESC")).rows); const b=await parseBody(req); await pool.query("INSERT INTO fbi_hr_citizens (citizen_name,national_id,notes,created_by) VALUES ($1,$2,$3,$4)",[b.citizen_name,b.national_id,b.notes,me.username]); return sendJson(res,201,{ok:true}); }
    if (url.startsWith("/api/ministries/")) { const min=url.split("/").pop().toLowerCase(); if (!canAccessSector(me.rank,min)) return sendJson(res,403,{error:"Forbidden"}); if (req.method==="GET") return sendJson(res,200,(await pool.query("SELECT * FROM fbi_ministry_records WHERE ministry=$1 ORDER BY id DESC",[min])).rows); const b=await parseBody(req); await pool.query("INSERT INTO fbi_ministry_records (ministry,ref_code,subject,directive,created_by) VALUES ($1,$2,$3,$4,$5)",[min,b.ref_code,b.subject,b.directive,me.username]); return sendJson(res,201,{ok:true}); }

    if (url === "/api/alert" && req.method === "GET") return sendJson(res,200,(await pool.query("SELECT * FROM fbi_alerts WHERE active=TRUE ORDER BY id DESC LIMIT 1")).rows[0]||null);
    if (url === "/api/alert" && req.method === "POST") { if (!EMERGENCY_SENDERS.has(me.rank)) return sendJson(res,403,{error:"Forbidden"}); const b=await parseBody(req); await pool.query("UPDATE fbi_alerts SET active=FALSE"); await pool.query("INSERT INTO fbi_alerts (level,title,message,sector,active,created_by) VALUES ('CRITICAL','SOS',$1,$2,TRUE,$3)",[b.message,b.sector,me.username]); return sendJson(res,201,{ok:true}); }
    if (url === "/api/alert/clear" && req.method === "POST") { await pool.query("UPDATE fbi_alerts SET active=FALSE"); return sendJson(res,200,{ok:true}); }

    if (url.startsWith("/api/users")) {
      if (!HIGH_LEADERSHIP.has(me.rank)) return sendJson(res,403,{error:"Leadership only"});
      if (url === "/api/users" && req.method === "GET") return sendJson(res,200,(await pool.query("SELECT id,username,rank,radio_freq,current_sector FROM fbi_users ORDER BY id ASC")).rows);
      if (url === "/api/users" && req.method === "POST") { const b=await parseBody(req); await pool.query("INSERT INTO fbi_users (username,password_hash,rank) VALUES ($1,$2,$3)",[b.username,hashPass(b.password),b.rank]); return sendJson(res,201,{ok:true}); }
      if (url.startsWith("/api/users/") && req.method === "PATCH") { const b=await parseBody(req); await pool.query("UPDATE fbi_users SET rank=$1 WHERE id=$2",[b.rank,url.split("/").pop()]); return sendJson(res,200,{ok:true}); }
    }
    sendJson(res,404,{error:"Not found"});
  } catch (e) { console.error(e); sendJson(res,500,{error:"Server error"}); }
});

initDB().then(() => server.listen(PORT, () => console.log("FBI Terminal v4.5 running on port", PORT)));
