const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { Pool } = require("pg");

const PORT = process.env.PORT || 3000;
const DATABASE_URL = process.env.DATABASE_URL;
const OWNER_USER = process.env.OWNER_USER || "owner";
const OWNER_PASS = process.env.OWNER_PASS || "FBI@2026";
const LOGIN_BG_URL = process.env.LOGIN_BG_URL || "";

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

function parseBody(req, maxBytes = 15 * 1024 * 1024) {
  return new Promise((resolve) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        req.destroy();
        resolve({});
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        const raw = Buffer.concat(chunks).toString("utf8");
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        resolve({});
      }
    });
    req.on("error", () => resolve({}));
  });
}

function getSession(req) {
  const cookie = req.headers.cookie || "";
  const match = cookie.match(/fbi_token=([a-f0-9]+)/);
  return match ? sessions.get(match[1]) || null : null;
}

const EMERGENCY_SENDERS = new Set(["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "MINISTER", "DEPUTY_MINISTER"]);

const DEPT_QUESTIONNAIRES = [
  {
    id: "leadership",
    title_ar: "مكتب القيادة العليا",
    room_key: "leadership_room",
    fields: [
      { key: "name", label: "الاسم" },
      { key: "decision_type", label: "نوع القرار" },
      { key: "decision_details", label: "تفاصيل القرار" }
    ]
  },
  {
    id: "cases",
    title_ar: "مكتب القضايا والتحقيق",
    room_key: "investigators_room",
    fields: [
      { key: "case_number", label: "رقم القضية" },
      { key: "case_title", label: "عنوان القضية" },
      { key: "summary", label: "ملخص التحقيق" }
    ]
  },
  {
    id: "hr",
    title_ar: "مكتب الموارد البشرية",
    room_key: "leadership_room",
    fields: [
      { key: "name", label: "اسم العضو" },
      { key: "request_type", label: "نوع الطلب" },
      { key: "reason", label: "السبب" }
    ]
  }
];

async function logAudit(actor, action, details = "") {
  try {
    await pool.query("INSERT INTO fbi_audit_logs (actor, action, details) VALUES ($1,$2,$3)", [actor, action, details]);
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

  for (const sql of [
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS full_name TEXT DEFAULT '';",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS badge_number VARCHAR(30) DEFAULT '';",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS division VARCHAR(50) DEFAULT 'FIELD OPS';",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS radio_freq VARCHAR(10) DEFAULT '1.0';",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS hide_freq BOOLEAN DEFAULT FALSE;",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS on_duty BOOLEAN DEFAULT FALSE;",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS current_sector VARCHAR(40) DEFAULT 'HQ-CENTRAL';",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS coords VARCHAR(40) DEFAULT '34.0522, -118.2437';",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS duty_seconds INTEGER DEFAULT 0;",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS duty_started_at TIMESTAMP NULL;",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS points INTEGER DEFAULT 0;"
  ]) {
    await pool.query(sql);
  }

  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_mdt_records (id SERIAL PRIMARY KEY, plate_or_id VARCHAR(50) NOT NULL, subject_name TEXT NOT NULL, warrant_status VARCHAR(25) DEFAULT 'CLEAR', bolo_notes TEXT DEFAULT '', created_by VARCHAR(50), created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_investigations (id SERIAL PRIMARY KEY, case_code VARCHAR(30) NOT NULL, title TEXT NOT NULL, suspect TEXT DEFAULT 'UNSPECIFIED', lead_investigator VARCHAR(60) DEFAULT '', status VARCHAR(20) DEFAULT 'OPEN', priority VARCHAR(20) DEFAULT 'HIGH', created_by VARCHAR(50), created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_reports_v2 (id SERIAL PRIMARY KEY, report_code VARCHAR(40) NOT NULL, report_type VARCHAR(25) NOT NULL DEFAULT 'FIELD', room_key VARCHAR(30) NOT NULL DEFAULT 'field_room', title TEXT NOT NULL, summary TEXT NOT NULL, image_data_url TEXT DEFAULT '', status VARCHAR(20) DEFAULT 'ARCHIVED', created_by VARCHAR(50), created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_units_tracker (id SERIAL PRIMARY KEY, callsign VARCHAR(30) UNIQUE NOT NULL, unit_type VARCHAR(30) DEFAULT 'PATROL', status VARCHAR(20) DEFAULT 'MOVING', sector VARCHAR(40) DEFAULT 'DOWNTOWN', x_pct REAL DEFAULT 50, y_pct REAL DEFAULT 50, speed_mph INTEGER DEFAULT 0, notes TEXT DEFAULT '', updated_by VARCHAR(50), updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_requests (id SERIAL PRIMARY KEY, req_code VARCHAR(30) NOT NULL, req_type VARCHAR(30) NOT NULL, details TEXT NOT NULL, status VARCHAR(20) DEFAULT 'PENDING', reviewed_by VARCHAR(50) DEFAULT '', created_by VARCHAR(50), created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_audit_logs (id SERIAL PRIMARY KEY, actor VARCHAR(50) NOT NULL, action VARCHAR(80) NOT NULL, details TEXT DEFAULT '', created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_alerts (id SERIAL PRIMARY KEY, level VARCHAR(20) DEFAULT 'CRITICAL', title TEXT NOT NULL, message TEXT NOT NULL, sector VARCHAR(60) DEFAULT 'SECTOR-01', active BOOLEAN DEFAULT TRUE, created_by VARCHAR(50), created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_badges (id SERIAL PRIMARY KEY, badge_code VARCHAR(40) NOT NULL, full_name TEXT NOT NULL, rank_title VARCHAR(60) NOT NULL, unit_name VARCHAR(60) NOT NULL, clearance_level VARCHAR(40) DEFAULT 'FEDERAL-ACTIVE', issued_date VARCHAR(30) DEFAULT '', photo_data_url TEXT DEFAULT '', badge_image_url TEXT DEFAULT '', created_by VARCHAR(50), created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_questionnaires (id SERIAL PRIMARY KEY, dept_key VARCHAR(40) NOT NULL, dept_title TEXT NOT NULL, room_key VARCHAR(30) NOT NULL DEFAULT 'field_room', payload_json JSONB NOT NULL, created_by VARCHAR(50) NOT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_custom_sections (
      id SERIAL PRIMARY KEY,
      title TEXT NOT NULL,
      kind VARCHAR(20) NOT NULL DEFAULT 'board',
      description TEXT DEFAULT '',
      config_json JSONB NOT NULL DEFAULT '{}'::jsonb,
      created_by VARCHAR(50) NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_section_submissions (
      id SERIAL PRIMARY KEY,
      section_id INTEGER NOT NULL REFERENCES fbi_custom_sections(id) ON DELETE CASCADE,
      payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
      created_by VARCHAR(50) NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);

  const existing = await pool.query("SELECT id FROM fbi_users WHERE username=$1", [OWNER_USER]);
  if (!existing.rows.length) {
    await pool.query(
      "INSERT INTO fbi_users (username, password_hash, rank, full_name, badge_number, division, on_duty, current_sector, duty_started_at) VALUES ($1,$2,'OWNER','David Mark','FBI-6697260','FIB COMMAND',TRUE,'HQ-BLACK',CURRENT_TIMESTAMP)",
      [OWNER_USER, hashPass(OWNER_PASS)]
    );
  }
}

const BG_SVG = `<svg xmlns="http://www.w3.org/2000/svg" width="1600" height="900" viewBox="0 0 1600 900">
  <rect width="1600" height="900" fill="#030303"/>
  <rect x="120" y="540" width="1360" height="360" fill="#0c0c0c"/>
  <text x="800" y="450" text-anchor="middle" fill="#ffffff" fill-opacity="0.06" font-size="220" font-weight="900" font-family="system-ui,sans-serif" letter-spacing="36">FIB</text>
</svg>`;

function serveImageFile(res, names, remoteUrl = "", fallbackSvg = "") {
  if (remoteUrl && /^https?:\/\//i.test(remoteUrl)) {
    res.writeHead(302, { Location: remoteUrl });
    return res.end();
  }
  const dirs = [__dirname, path.join(__dirname, "public"), path.join(__dirname, "public/assets")];
  for (const name of names) {
    for (const dir of dirs) {
      const full = path.join(dir, name);
      if (fs.existsSync(full) && fs.statSync(full).isFile()) {
        const ext = path.extname(full).toLowerCase();
        const mime = ext === ".webp" ? "image/webp" : (ext === ".jpg" || ext === ".jpeg" ? "image/jpeg" : "image/png");
        res.writeHead(200, { "Content-Type": mime, "Cache-Control": "public, max-age=3600" });
        return fs.createReadStream(full).pipe(res);
      }
    }
  }
  if (fallbackSvg) {
    res.writeHead(200, { "Content-Type": "image/svg+xml; charset=utf-8", "Cache-Control": "public, max-age=3600" });
    return res.end(fallbackSvg);
  }
  return sendJson(res, 404, { error: "Image not found" });
}

const DEPT_JSON = JSON.stringify(DEPT_QUESTIONNAIRES);

const HTML_PAGE = `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>FIB COMMAND — BLACK OPS</title>
  <style>
    :root {
      --bg: #000000;
      --panel: #070707;
      --panel-2: #0d0d0d;
      --border: #222222;
      --border-hi: #444444;
      --text: #f5f5f5;
      --muted: #8e8e93;
    }
    * { box-sizing: border-box; font-family: system-ui, -apple-system, "Segoe UI", sans-serif; }
    body { margin: 0; background: #000000; color: var(--text); min-height: 100vh; overflow-x: hidden; }
    .hidden { display: none !important; }

    /* PURE BLACK HQ MOTION */
    .ambient-bg {
      position: fixed; inset: 0; pointer-events: none; z-index: 0;
      background:
        linear-gradient(180deg, rgba(0,0,0,0.72) 0%, rgba(0,0,0,0.88) 55%, #000000 100%),
        url("/login-bg.png") center 22% / cover no-repeat;
      animation: bgSlowZoom 28s ease-in-out infinite alternate;
      opacity: 0.42;
    }
    @keyframes bgSlowZoom {
      0% { transform: scale(1); }
      100% { transform: scale(1.05); }
    }
    @keyframes fadeSlide {
      from { opacity: 0; transform: translateY(8px); }
      to { opacity: 1; transform: translateY(0); }
    }

    input, select, textarea, button {
      padding: 10px 12px; border-radius: 8px; border: 1px solid var(--border);
      background: #050505; color: #ffffff; font-size: 13px; outline: none;
    }
    input:focus, select:focus, textarea:focus { border-color: #ffffff; }
    button {
      background: #141414; color: #ffffff;
      border: 1px solid #3a3a3a; cursor: pointer; font-weight: 800;
      display: inline-flex; align-items: center; justify-content: center; gap: 6px;
      transition: background 0.15s ease, border-color 0.15s ease, transform 0.15s ease;
    }
    button:hover { background: #1f1f1f; border-color: #737373; transform: translateY(-1px); }
    button.primary { background: #ffffff; color: #000000; border-color: #ffffff; }
    button.primary:hover { background: #e5e5e5; }
    button.danger { background: #0d0507; border-color: #4a1c24; color: #fca5a5; }

    .fib-emblem { width: 34px; height: 34px; flex: 0 0 auto; }

    .portal-shell {
      position: relative; z-index: 1; min-height: 100vh; display: flex; flex-direction: column; justify-content: space-between;
      background:
        linear-gradient(180deg, rgba(0,0,0,0.68) 0%, rgba(0,0,0,0.85) 58%, #000000 100%),
        url("/login-bg.png") center 25% / cover no-repeat, #000000;
    }
    .portal-main { max-width: 420px; width: 100%; margin: auto; padding: 20px; text-align: center; }
    .portal-card { background: rgba(6,6,6,0.92); border: 1px solid #2b2b2b; border-radius: 14px; padding: 26px; margin-top: 16px; }
    .portal-input { width: 100%; margin-bottom: 12px; padding: 12px 14px; }

    .topbar {
      position: sticky; top: 0; z-index: 40; height: 58px; background: rgba(0,0,0,0.94);
      backdrop-filter: blur(8px); border-bottom: 1px solid #1d1d1d;
      padding: 0 16px; display: flex; align-items: center; justify-content: space-between;
    }
    .topbar-left, .topbar-right { display: flex; align-items: center; gap: 10px; font-weight: 800; font-size: 13px; }
    .layout { position: relative; z-index: 1; display: grid; grid-template-columns: 250px 1fr; min-height: calc(100vh - 58px); }
    .sidebar { background: rgba(4,4,4,0.96); border-left: 1px solid #181818; padding: 12px 10px; }
    @media (max-width: 960px) {
      .layout { grid-template-columns: 1fr; }
      .sidebar { position: fixed; top: 58px; bottom: 0; right: 0; width: 265px; z-index: 90; transform: translateX(105%); transition: .2s; }
      .sidebar.open { transform: translateX(0); }
    }
    .nav-btn { width: 100%; background: transparent; border: 1px solid transparent; color: #9a9a9a; justify-content: space-between; margin-bottom: 4px; font-size: 12.5px; }
    .nav-btn:hover, .nav-btn.active { background: #121212; color: #ffffff; border-color: #333333; }
    .nav-cat { font-size: 10px; color: #737373; padding: 12px 10px 5px; font-weight: 800; letter-spacing: 1.4px; }
    .content { padding: 18px; }
    section { animation: fadeSlide 0.22s ease; }

    .offices-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin-bottom: 14px; }
    .office-card {
      background: linear-gradient(160deg, #0c0c0c, #040404);
      border: 1px solid #222222; border-radius: 12px; padding: 14px;
      cursor: pointer; transition: transform 0.2s ease, border-color 0.2s ease;
    }
    .office-card:hover { transform: translateY(-2px); border-color: #666666; }
    .office-status { display: inline-flex; align-items: center; gap: 6px; font-size: 10px; color: #b3b3b3; margin-top: 8px; }
    .dot { width: 7px; height: 7px; border-radius: 50%; background: #ffffff; opacity: 0.85; }

    .panel { background: rgba(7,7,7,0.94); border: 1px solid #202020; border-radius: 12px; padding: 16px; margin-bottom: 14px; }
    .panel-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; font-weight: 800; font-size: 12px; letter-spacing: 1px; }
    .grid-2 { display: grid; grid-template-columns: 1.15fr 1fr; gap: 14px; }
    @media (max-width: 1020px) { .grid-2 { grid-template-columns: 1fr; } }
    .form-row { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 10px; }
    .form-row > * { flex: 1; min-width: 140px; }
    .kpi-grid { display: grid; grid-template-columns: repeat(6, minmax(110px, 1fr)); gap: 10px; margin-bottom: 14px; }
    @media (max-width: 1100px) { .kpi-grid { grid-template-columns: repeat(2, 1fr); } }
    .kpi { background: #070707; border: 1px solid #202020; border-radius: 10px; padding: 12px; }
    .kpi .lbl { font-size: 10px; color: var(--muted); }
    .kpi .val { font-size: 22px; font-weight: 900; margin-top: 4px; }
    .tag { padding: 3px 8px; border-radius: 999px; font-size: 10px; font-weight: 800; background: #111111; border: 1px solid #333333; color: #e5e5e5; }
    table { width: 100%; border-collapse: collapse; }
    th, td { padding: 8px; border-bottom: 1px solid #161616; font-size: 12px; text-align: right; }
    th { color: var(--muted); font-size: 10px; }

    /* BLACK OPS ID CARD */
    .id-card-shell {
      border-radius: 16px; overflow: hidden; border: 1px solid #333333;
      background: linear-gradient(180deg, #111111 0%, #050505 42%, #000000 100%);
      box-shadow: 0 18px 40px rgba(0,0,0,0.85);
    }
    .id-card-header {
      background: linear-gradient(90deg, #090909 0%, #1a1a1a 60%, #050505 100%);
      padding: 14px 18px; display: flex; justify-content: space-between; align-items: center;
      border-bottom: 1px solid #2b2b2b;
    }
    .id-card-body { padding: 18px; }
    .id-top-row { display: grid; grid-template-columns: 1fr 150px; gap: 16px; align-items: center; }
    @media (max-width: 560px) { .id-top-row { grid-template-columns: 1fr; } }
    .barcode {
      height: 44px; margin: 10px 0;
      background: repeating-linear-gradient(90deg, #e5e5e5 0 2px, transparent 2px 4px, #737373 4px 5px, transparent 5px 8px);
      opacity: 0.7; border-radius: 4px;
    }
    .photo-box {
      position: relative; width: 150px; height: 180px; border-radius: 12px;
      border: 1px solid #444444; overflow: hidden; background: #090909;
      display: flex; align-items: center; justify-content: center;
    }
    .photo-box img { width: 100%; height: 100%; object-fit: cover; }
    .photo-badge {
      position: absolute; bottom: 0; inset-inline: 0; background: #000000;
      border-top: 1px solid #333333; color: #ffffff; font-size: 10px; font-weight: 900; text-align: center; padding: 3px 0;
    }
    .pills { display: flex; flex-wrap: wrap; gap: 6px; margin: 10px 0 14px; }
    .pill { background: #101010; border: 1px solid #2f2f2f; color: #e5e5e5; padding: 4px 10px; border-radius: 999px; font-size: 11px; font-weight: 700; }
    .info-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
    .info-cell { background: #0a0a0a; border: 1px solid #222222; border-radius: 10px; padding: 10px 12px; }
    .info-cell small { display: block; color: #8e8e93; font-size: 10px; font-weight: 800; }
    .info-cell b { font-size: 14px; }
    .mrz { margin-top: 12px; font-family: ui-monospace, monospace; font-size: 10.5px; color: #666666; letter-spacing: 1px; word-break: break-all; direction: ltr; text-align: left; }

    .poll-bar-wrap { background: #111; border: 1px solid #262626; border-radius: 8px; overflow: hidden; height: 28px; position: relative; margin-bottom: 8px; }
    .poll-bar-fill { background: #2b2b2b; height: 100%; transition: width 0.25s ease; }
    .poll-bar-label { position: absolute; inset: 0 10px; display: flex; justify-content: space-between; align-items: center; font-size: 12px; }

    .modal-backdrop { position: fixed; inset: 0; background: rgba(0,0,0,0.9); z-index: 150; display: flex; align-items: center; justify-content: center; padding: 16px; }
    .modal-box { max-width: 640px; width: 100%; background: #070707; border: 1px solid #3a3a3a; border-radius: 14px; padding: 16px; max-height: 92vh; overflow-y: auto; }
  </style>
</head>
<body>
  <div class="ambient-bg"></div>

  <div id="loginView" class="portal-shell hidden">
    <div style="padding:14px 18px;display:flex;align-items:center;gap:10px;">
      <svg class="fib-emblem" viewBox="0 0 120 120">
        <circle cx="60" cy="60" r="54" fill="#090909" stroke="#525252" stroke-width="3"/>
        <path d="M60 24L88 36V61C88 80 76 92 60 100C44 92 32 80 32 61V36L60 24Z" fill="#141414" stroke="#ffffff" stroke-width="2"/>
        <text x="60" y="68" text-anchor="middle" fill="#fff" font-size="24" font-weight="900">FIB</text>
      </svg>
      <span style="font-weight:900;letter-spacing:2px;font-size:13px;">FIB COMMAND</span>
    </div>
    <main class="portal-main">
      <div class="portal-card">
        <div style="font-size:24px;font-weight:900;letter-spacing:2px;">FIB COMMAND</div>
        <div style="font-size:11px;color:#8e8e93;letter-spacing:3px;margin-bottom:18px;">BLACK OPS PORTAL</div>
        <input id="loginUser" class="portal-input" placeholder="اسم المستخدم" />
        <input id="loginPass" class="portal-input" type="password" placeholder="كلمة المرور" />
        <button class="primary" style="width:100%;padding:12px;" onclick="login()">دخول</button>
        <div id="loginErr" style="color:#fca5a5;font-size:12px;margin-top:10px;"></div>
      </div>
    </main>
    <footer style="padding:12px 18px;font-size:11px;color:#666666;display:flex;justify-content:space-between;">
      <span>FIB COMMAND</span><span>BLACK THEME</span>
    </footer>
  </div>

  <div id="appView" class="hidden">
    <header class="topbar">
      <div class="topbar-left">
        <button style="padding:6px 10px;" onclick="sidebar.classList.toggle('open')">≡</button>
        <svg class="fib-emblem" viewBox="0 0 120 120">
          <circle cx="60" cy="60" r="54" fill="#090909" stroke="#525252" stroke-width="3"/>
          <path d="M60 24L88 36V61C88 80 76 92 60 100C44 92 32 80 32 61V36L60 24Z" fill="#141414" stroke="#ffffff" stroke-width="2"/>
          <text x="60" y="68" text-anchor="middle" fill="#fff" font-size="24" font-weight="900">FIB</text>
        </svg>
        <span>FIB COMMAND</span>
        <span class="tag">BLACK OPS</span>
      </div>
      <div class="topbar-right">
        <button onclick="openTab('federal_badge')">الباج</button>
        <button onclick="openTab('command_center')">المكاتب</button>
        <span id="topUserName">Agent</span>
        <button class="danger" onclick="logout()">خروج</button>
      </div>
    </header>

    <div class="layout">
      <aside class="sidebar" id="sidebar"></aside>
      <main class="content">
        <section id="tab-command_center">
          <div class="offices-grid">
            <div class="office-card" onclick="openTab('command_center')">
              <b>مكتب القيادة العليا</b>
              <div style="font-size:11px;color:#8e8e93;margin-top:4px;">قرارات وسجل العمليات</div>
              <div class="office-status"><span class="dot"></span>نشط</div>
            </div>
            <div class="office-card" onclick="openTab('federal_badge')">
              <b>مكتب الهويات والباجات</b>
              <div style="font-size:11px;color:#8e8e93;margin-top:4px;">إصدار بطاقات الهوية بالصور</div>
              <div class="office-status"><span class="dot"></span>جاهز</div>
            </div>
            <div class="office-card" onclick="openTab('questionnaires')">
              <b>مكتب النماذج والتعبئة</b>
              <div style="font-size:11px;color:#8e8e93;margin-top:4px;">نماذج الأقسام الرسمية</div>
              <div class="office-status"><span class="dot"></span>مباشر</div>
            </div>
            <div class="office-card" onclick="openTab('mdt')">
              <b>مكتب MDT والسجلات</b>
              <div style="font-size:11px;color:#8e8e93;margin-top:4px;">لوحات وتعاميم</div>
              <div class="office-status"><span class="dot"></span>متصل</div>
            </div>
          </div>

          <div class="kpi-grid">
            <div class="kpi"><div class="lbl">نشطون</div><div class="val" id="kpiAgents">0</div></div>
            <div class="kpi"><div class="lbl">سجلات MDT</div><div class="val" id="kpiMdt">0</div></div>
            <div class="kpi"><div class="lbl">تقارير</div><div class="val" id="kpiReports">0</div></div>
            <div class="kpi"><div class="lbl">قضايا</div><div class="val" id="kpiCases">0</div></div>
            <div class="kpi"><div class="lbl">وحدات</div><div class="val" id="kpiUnits">0</div></div>
            <div class="kpi"><div class="lbl">طلبات</div><div class="val" id="kpiRequests">0</div></div>
          </div>
          <div class="panel"><div class="panel-head"><span>سجل التدقيق</span></div><table><thead><tr><th>العضو</th><th>الإجراء</th><th>التفاصيل</th></tr></thead><tbody id="cmdLogsTable"></tbody></table></div>
        </section>

        <section id="tab-owner_settings" class="hidden">
          <div class="grid-2">
            <div class="panel">
              <div class="panel-head"><span>إعدادات الأونر — إنشاء قسم جديد</span><span class="tag">OWNER ONLY</span></div>
              <div class="form-row">
                <input id="secTitle" placeholder="اسم القسم (مثال: استبيان الأعضاء / تعليمات)" />
                <select id="secKind" onchange="toggleSectionBuilderFields()">
                  <option value="poll">استبيان (تصويت)</option>
                  <option value="board">لوحة إعلانات / تعليمات (بدون تعبئة)</option>
                  <option value="form">نموذج تعبئة مخصص</option>
                  <option value="log">سجل / أرشيف قيود</option>
                </select>
              </div>
              <div class="form-row">
                <textarea id="secDesc" rows="2" placeholder="وصف القسم أو السؤال الرئيسي للاستبيان"></textarea>
              </div>
              <div id="secPollBox" class="form-row">
                <input id="secOptions" placeholder="خيارات الاستبيان مفصولة بفاصلة (مثال: موافق, مرفوض, مؤجل)" />
              </div>
              <div id="secFieldsBox" class="form-row hidden">
                <input id="secFields" placeholder="حقول النموذج مفصولة بفاصلة (مثال: الاسم, الرتبة, الملاحظة)" />
              </div>
              <button class="primary" onclick="createCustomSection()">إنشاء القسم</button>
            </div>

            <div class="panel">
              <div class="panel-head"><span>الأقسام المخصصة الحالية</span></div>
              <table><thead><tr><th>القسم</th><th>النوع</th><th>إجراء</th></tr></thead><tbody id="ownerSectionsTable"></tbody></table>
            </div>
          </div>
        </section>

        <section id="tab-custom_section" class="hidden">
          <div class="panel">
            <div class="panel-head">
              <div><span id="activeSecTitle">قسم</span> <span class="tag" id="activeSecKind">BOARD</span></div>
              <button class="danger" id="deleteSecBtn" onclick="deleteActiveSection()">حذف القسم</button>
            </div>
            <div id="activeSecDesc" style="color:#b3b3b3;font-size:13px;margin-bottom:14px;"></div>
            <div id="activeSecBody"></div>
          </div>
          <div class="panel">
            <div class="panel-head"><span>المحتوى / الإرسالات المسجلة</span></div>
            <div id="activeSecSubmissions"></div>
          </div>
        </section>

        <section id="tab-federal_badge" class="hidden">
          <div class="grid-2">
            <div class="panel">
              <div class="panel-head"><span>مصمم بطاقة الهوية (BLACK OPS)</span></div>
              <div class="form-row">
                <input id="bdgFirst" placeholder="First Name" value="David" oninput="syncBadgePreview()" />
                <input id="bdgLast" placeholder="Last Name" value="Mark" oninput="syncBadgePreview()" />
              </div>
              <div class="form-row">
                <input id="bdgIdNo" placeholder="Identity No." value="6697260" oninput="syncBadgePreview()" />
                <input id="bdgRank" placeholder="Rank" value="SPECIAL AGENT" oninput="syncBadgePreview()" />
              </div>
              <div class="form-row">
                <input id="bdgUnit" placeholder="Division / City" value="Los Santos HQ" oninput="syncBadgePreview()" />
                <input id="bdgDob" placeholder="DOB / Issued" value="02/07/1978" oninput="syncBadgePreview()" />
              </div>
              <div class="form-row">
                <input id="bdgClearance" placeholder="Clearance" value="BLACK-OPS" oninput="syncBadgePreview()" />
                <input id="bdgBalance" placeholder="Radio / Code" value="CH-4.2" oninput="syncBadgePreview()" />
              </div>
              <div class="form-row" style="align-items:center;">
                <input id="bdgPhotoInput" type="file" accept="image/*" />
                <button type="button" onclick="clearBadgePhoto()">مسح الصورة</button>
              </div>
              <div class="form-row">
                <button type="button" class="primary" onclick="saveFederalBadge()">إصدار وعرض الباج</button>
                <button type="button" onclick="downloadBadgePng()">تحميل PNG</button>
              </div>

              <div id="badgeCardPreview" class="id-card-shell" style="margin-top:12px;">
                <div class="id-card-header">
                  <div style="display:flex;align-items:center;gap:10px;">
                    <svg class="fib-emblem" viewBox="0 0 120 120">
                      <circle cx="60" cy="60" r="54" fill="#090909" stroke="#737373" stroke-width="3"/>
                      <path d="M60 24L88 36V61C88 80 76 92 60 100C44 92 32 80 32 61V36L60 24Z" fill="#181818" stroke="#fff" stroke-width="2"/>
                      <text x="60" y="68" text-anchor="middle" fill="#fff" font-size="24" font-weight="900">FIB</text>
                    </svg>
                    <div>
                      <div style="font-size:11px;letter-spacing:2px;color:#a3a3a3;">BLACK OPS PORTAL</div>
                      <div style="font-size:16px;font-weight:900;">بطاقة هوية FIB</div>
                    </div>
                  </div>
                  <span class="tag" id="pvBadgeTag">6697260</span>
                </div>
                <div class="id-card-body">
                  <div class="id-top-row">
                    <div>
                      <div style="font-size:10px;color:#8e8e93;letter-spacing:1.5px;">IDENTITY NO.</div>
                      <div id="pvIdNo" style="font-size:28px;font-weight:900;letter-spacing:2px;">6697260</div>
                      <div class="barcode"></div>
                      <div id="pvFullName" style="font-size:22px;font-weight:900;">David Mark</div>
                    </div>
                    <div class="photo-box">
                      <img id="pvPhotoImg" class="hidden" alt="Agent" />
                      <span id="pvPhotoPlaceholder" style="font-size:11px;color:#666;">NO PHOTO</span>
                      <div class="photo-badge" id="pvPhotoRank">SPECIAL AGENT</div>
                    </div>
                  </div>
                  <div class="pills">
                    <span class="pill">● ON DUTY</span>
                    <span class="pill" id="pvClearancePill">BLACK-OPS</span>
                    <span class="pill">✓ VERIFIED</span>
                  </div>
                  <div class="info-grid">
                    <div class="info-cell"><small>LAST NAME</small><b id="pvLast">Mark</b></div>
                    <div class="info-cell"><small>FIRST NAME</small><b id="pvFirst">David</b></div>
                    <div class="info-cell"><small>DIVISION</small><b id="pvUnit">Los Santos HQ</b></div>
                    <div class="info-cell"><small>DATE / DOB</small><b id="pvDob">02/07/1978</b></div>
                    <div class="info-cell"><small>RADIO FREQ</small><b id="pvFreq">CH-4.2</b></div>
                    <div class="info-cell"><small>RANK</small><b id="pvRank">SPECIAL AGENT</b></div>
                  </div>
                  <div class="mrz" id="pvMrz">FIB&lt;US&lt;MARK&lt;&lt;DAVID&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;</div>
                </div>
              </div>
              <canvas id="badgeExportCanvas" width="920" height="1180" class="hidden"></canvas>
            </div>

            <div class="panel">
              <div class="panel-head"><span>الباجات الصادرة</span></div>
              <table><thead><tr><th>الرمز</th><th>الاسم</th><th>الرتبة</th><th>عرض</th></tr></thead><tbody id="badgesArchiveTable"></tbody></table>
            </div>
          </div>
        </section>

        <section id="tab-questionnaires" class="hidden">
          <div class="panel">
            <div class="form-row"><select id="qDeptSelect" onchange="renderQuestionnairesTab()"></select><button class="primary" onclick="submitQuestionnaire()">حفظ</button></div>
            <div id="qFormFields" class="form-row"></div>
          </div>
        </section>

        <section id="tab-mdt" class="hidden">
          <div class="panel">
            <div class="form-row"><input id="mdtPlate" placeholder="اللوحة / المعرف" /><input id="mdtName" placeholder="الاسم" /><button class="primary" onclick="addMdt()">حفظ</button></div>
            <table><thead><tr><th>المعرف</th><th>الاسم</th><th>بواسطة</th></tr></thead><tbody id="mdtTable"></tbody></table>
          </div>
        </section>
      </main>
    </div>
  </div>

  <div id="badgeModal" class="modal-backdrop hidden" onclick="if(event.target===this)this.classList.add('hidden')">
    <div class="modal-box">
      <div class="panel-head"><span id="modalTitle">BADGE</span><button onclick="badgeModal.classList.add('hidden')">إغلاق</button></div>
      <img id="modalImg" style="width:100%;border-radius:12px;" />
    </div>
  </div>

  <script>
    const DEPT_QUESTIONNAIRES = ${DEPT_JSON};
    let me = null, loadedBadgePhotoUrl = "", cachedBadges = {}, activeTab = "command_center";
    let customSections = [], activeSectionId = null, activeSectionSubmissions = [];

    async function api(url, method = "GET", body = null) {
      const res = await fetch(url, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : null });
      let data = {}; try { data = await res.json(); } catch {}
      return { ok: res.ok, data };
    }

    function openTab(tab, sectionId = null) {
      activeTab = tab;
      if (sectionId) activeSectionId = sectionId;
      document.querySelectorAll("main section").forEach((s) => s.classList.add("hidden"));
      document.getElementById("tab-" + tab)?.classList.remove("hidden");
      renderNav();
      if (tab === "command_center") loadCommandCenter();
      if (tab === "owner_settings") loadOwnerSections();
      if (tab === "custom_section") loadCustomSectionView();
      if (tab === "federal_badge") loadBadges();
      if (tab === "questionnaires") renderQuestionnairesTab();
      if (tab === "mdt") loadMdt();
    }

    function renderNav() {
      const base = [
        ["command_center", "مكتب القيادة العليا"],
        ["federal_badge", "مكتب الهويات والباجات"],
        ["questionnaires", "مكتب النماذج والتعبئة"],
        ["mdt", "مكتب MDT والسجلات"]
      ];
      let html = "<div class=\\"nav-cat\\">المكاتب</div>" + base.map(([k, l]) =>
        "<button class=\\"nav-btn " + (activeTab === k ? "active" : "") + "\\" onclick=\\"openTab('" + k + "');sidebar.classList.remove('open')\\"><span>" + l + "</span><span>‹</span></button>"
      ).join("");

      if (customSections.length) {
        html += "<div class=\\"nav-cat\\">أقسام مخصصة</div>" + customSections.map((s) =>
          "<button class=\\"nav-btn " + (activeTab === "custom_section" && activeSectionId === s.id ? "active" : "") + "\\" onclick=\\"openTab('custom_section'," + s.id + ");sidebar.classList.remove('open')\\"><span>" + s.title + "</span><span>" + s.kind + "</span></button>"
        ).join("");
      }

      if (me && me.rank === "OWNER") {
        html += "<div class=\\"nav-cat\\">OWNER</div><button class=\\"nav-btn " + (activeTab === "owner_settings" ? "active" : "") + "\\" onclick=\\"openTab('owner_settings');sidebar.classList.remove('open')\\"><span>إعدادات الأونر (الأقسام)</span><span>⚙</span></button>";
      }
      sidebar.innerHTML = html;
    }

    async function boot() {
      const m = await api("/api/me");
      if (!m.ok) { loginView.classList.remove("hidden"); return; }
      me = m.data;
      loginView.classList.add("hidden");
      appView.classList.remove("hidden");
      topUserName.innerText = me.full_name || me.username;
      await loadCustomSectionsList();
      renderNav();
      syncBadgePreview();
      loadCommandCenter();
    }

    async function login() {
      const r = await api("/api/login", "POST", { username: loginUser.value.trim(), password: loginPass.value });
      if (!r.ok) { loginErr.innerText = r.data.error || "فشل الدخول"; return; }
      location.reload();
    }
    async function logout() { await api("/api/logout", "POST"); location.reload(); }

    function toggleSectionBuilderFields() {
      const kind = secKind.value;
      secPollBox.classList.toggle("hidden", kind !== "poll");
      secFieldsBox.classList.toggle("hidden", kind !== "form");
    }

    async function loadCustomSectionsList() {
      const r = await api("/api/sections");
      customSections = r.ok && Array.isArray(r.data) ? r.data : [];
    }

    async function loadOwnerSections() {
      await loadCustomSectionsList();
      renderNav();
      ownerSectionsTable.innerHTML = customSections.map((s) =>
        "<tr><td><b>" + s.title + "</b></td><td><span class=\\"tag\\">" + s.kind + "</span></td><td><button onclick=\\"openTab('custom_section'," + s.id + ")\\">فتح</button></td></tr>"
      ).join("") || "<tr><td colspan=\\"3\\">لا توجد أقسام مخصصة بعد</td></tr>";
    }

    async function createCustomSection() {
      const title = secTitle.value.trim();
      if (!title) return alert("اكتب اسم القسم");
      const kind = secKind.value;
      const description = secDesc.value.trim();
      const options = secOptions.value.split(",").map((x) => x.trim()).filter(Boolean);
      const fields = secFields.value.split(",").map((x) => x.trim()).filter(Boolean);
      const r = await api("/api/owner/sections", "POST", { title, kind, description, options, fields });
      if (!r.ok) return alert(r.data.error || "فشل الإنشاء");
      secTitle.value = ""; secDesc.value = ""; secOptions.value = ""; secFields.value = "";
      await loadOwnerSections();
      openTab("custom_section", r.data.id);
    }

    async function deleteActiveSection() {
      if (!activeSectionId) return;
      const r = await api("/api/owner/sections/" + activeSectionId, "DELETE");
      if (!r.ok) return alert(r.data.error || "فشل الحذف");
      activeSectionId = null;
      await loadCustomSectionsList();
      openTab("owner_settings");
    }

    async function loadCustomSectionView() {
      if (!activeSectionId) return;
      const r = await api("/api/sections/" + activeSectionId);
      if (!r.ok) return;
      const sec = r.data.section;
      activeSectionSubmissions = r.data.submissions || [];
      activeSecTitle.innerText = sec.title;
      activeSecKind.innerText = sec.kind.toUpperCase();
      activeSecDesc.innerText = sec.description || "";
      deleteSecBtn.classList.toggle("hidden", !(me && me.rank === "OWNER"));

      if (sec.kind === "poll") {
        const opts = (sec.config_json && sec.config_json.options) || ["نعم", "لا"];
        activeSecBody.innerHTML = "<div class=\\"form-row\\">" + opts.map((o) =>
          "<button class=\\"primary\\" onclick=\\"submitSectionVote('" + o.replace(/'/g, "") + "')\\">تصويت: " + o + "</button>"
        ).join("") + "</div>";
        const total = activeSectionSubmissions.length || 1;
        activeSecSubmissions.innerHTML = opts.map((o) => {
          const cnt = activeSectionSubmissions.filter((x) => x.payload_json && x.payload_json.option === o).length;
          const pct = Math.round((cnt / total) * 100);
          return "<div class=\\"poll-bar-wrap\\"><div class=\\"poll-bar-fill\\" style=\\"width:" + pct + "%\\"></div><div class=\\"poll-bar-label\\"><span>" + o + "</span><span>" + cnt + " (" + pct + "%)</span></div></div>";
        }).join("");
        return;
      }

      if (sec.kind === "form") {
        const fields = (sec.config_json && sec.config_json.fields) || ["المحتوى"];
        activeSecBody.innerHTML = "<div class=\\"form-row\\">" + fields.map((f, i) =>
          "<input data-sfield=\\"" + i + "\\" placeholder=\\"" + f + "\\" />"
        ).join("") + "<button class=\\"primary\\" onclick=\\"submitSectionForm()\\">إرسال</button></div>";
      } else if (sec.kind === "log") {
        activeSecBody.innerHTML = "<div class=\\"form-row\\"><input id=\\"secLogRef\\" placeholder=\\"المرجع / الرقم\\" /><input id=\\"secLogNote\\" placeholder=\\"القيد المختصر\\" /><button class=\\"primary\\" onclick=\\"submitSectionLog()\\">إضافة قيد</button></div>";
      } else {
        activeSecBody.innerHTML = "<div class=\\"form-row\\"><textarea id=\\"secBoardText\\" rows=\\"2\\" placeholder=\\"اكتب تعميماً أو ملاحظة للقسم (اختياري)\\"></textarea><button class=\\"primary\\" onclick=\\"submitSectionBoard()\\">نشر</button></div>";
      }

      activeSecSubmissions.innerHTML = "<table><thead><tr><th>العضو</th><th>المحتوى</th></tr></thead><tbody>" +
        (activeSectionSubmissions.map((x) => "<tr><td>" + x.created_by + "</td><td>" + JSON.stringify(x.payload_json) + "</td></tr>").join("") || "<tr><td colspan=\\"2\\">لا توجد إدخالات</td></tr>") +
        "</tbody></table>";
    }

    async function submitSectionVote(option) {
      await api("/api/sections/" + activeSectionId + "/submissions", "POST", { option });
      loadCustomSectionView();
    }
    async function submitSectionForm() {
      const payload = {};
      document.querySelectorAll("#activeSecBody [data-sfield]").forEach((el) => { payload["field_" + el.dataset.sfield] = el.value.trim(); });
      await api("/api/sections/" + activeSectionId + "/submissions", "POST", payload);
      loadCustomSectionView();
    }
    async function submitSectionLog() {
      await api("/api/sections/" + activeSectionId + "/submissions", "POST", { ref: secLogRef.value.trim(), note: secLogNote.value.trim() });
      loadCustomSectionView();
    }
    async function submitSectionBoard() {
      const note = secBoardText.value.trim();
      if (!note) return;
      await api("/api/sections/" + activeSectionId + "/submissions", "POST", { note });
      loadCustomSectionView();
    }

    function syncBadgePreview() {
      const first = (bdgFirst.value || "David").trim();
      const last = (bdgLast.value || "Mark").trim();
      const idNo = (bdgIdNo.value || "6697260").trim();
      const rank = (bdgRank.value || "SPECIAL AGENT").trim();
      const unit = (bdgUnit.value || "Los Santos HQ").trim();
      const dob = (bdgDob.value || "02/07/1978").trim();
      const clr = (bdgClearance.value || "BLACK-OPS").trim();
      const freq = (bdgBalance.value || "CH-4.2").trim();

      pvIdNo.innerText = idNo;
      pvFullName.innerText = first + " " + last;
      pvFirst.innerText = first;
      pvLast.innerText = last;
      pvUnit.innerText = unit;
      pvDob.innerText = dob;
      pvFreq.innerText = freq;
      pvRank.innerText = rank;
      pvPhotoRank.innerText = rank;
      pvClearancePill.innerText = clr;
      pvBadgeTag.innerText = idNo;
      pvMrz.innerText = "FIB<US<" + last.toUpperCase() + "<<" + first.toUpperCase() + "<<<<<<<<<<<<<<<<<<<<<" + idNo;

      if (loadedBadgePhotoUrl) {
        pvPhotoImg.src = loadedBadgePhotoUrl;
        pvPhotoImg.classList.remove("hidden");
        pvPhotoPlaceholder.classList.add("hidden");
      } else {
        pvPhotoImg.classList.add("hidden");
        pvPhotoPlaceholder.classList.remove("hidden");
      }
    }

    document.addEventListener("change", (e) => {
      if (e.target && e.target.id === "bdgPhotoInput") {
        const file = e.target.files && e.target.files[0];
        if (!file) return;
        const reader = new FileReader();
        reader.onload = () => {
          const img = new Image();
          img.onload = () => {
            const max = 460;
            const scale = Math.min(1, max / Math.max(img.width, img.height));
            const tmp = document.createElement("canvas");
            tmp.width = Math.max(1, Math.round(img.width * scale));
            tmp.height = Math.max(1, Math.round(img.height * scale));
            tmp.getContext("2d").drawImage(img, 0, 0, tmp.width, tmp.height);
            loadedBadgePhotoUrl = tmp.toDataURL("image/jpeg", 0.88);
            syncBadgePreview();
          };
          img.src = reader.result;
        };
        reader.readAsDataURL(file);
      }
    });

    function clearBadgePhoto() { loadedBadgePhotoUrl = ""; bdgPhotoInput.value = ""; syncBadgePreview(); }

    function exportBadgeCanvas() {
      return new Promise((resolve) => {
        syncBadgePreview();
        const c = badgeExportCanvas, ctx = c.getContext("2d");
        const grad = ctx.createLinearGradient(0, 0, 0, c.height);
        grad.addColorStop(0, "#141414"); grad.addColorStop(0.5, "#070707"); grad.addColorStop(1, "#000000");
        ctx.fillStyle = grad; ctx.fillRect(0, 0, c.width, c.height);

        ctx.fillStyle = "#0d0d0d"; ctx.fillRect(0, 0, c.width, 130);
        ctx.fillStyle = "#ffffff"; ctx.font = "900 38px system-ui"; ctx.fillText("بطاقة هوية FIB", 38, 76);

        ctx.fillStyle = "#8e8e93"; ctx.font = "700 22px monospace"; ctx.fillText("IDENTITY NO.", 42, 200);
        ctx.fillStyle = "#ffffff"; ctx.font = "900 58px monospace"; ctx.fillText(pvIdNo.innerText, 42, 265);
        ctx.fillStyle = "#ffffff"; ctx.font = "900 44px system-ui"; ctx.fillText(pvFullName.innerText, 42, 390);

        const drawRest = () => {
          const cells = [
            ["LAST NAME", pvLast.innerText, 42, 470], ["FIRST NAME", pvFirst.innerText, 476, 470],
            ["DIVISION", pvUnit.innerText, 42, 610], ["DATE / DOB", pvDob.innerText, 476, 610],
            ["RADIO FREQ", pvFreq.innerText, 42, 750], ["RANK", pvRank.innerText, 476, 750]
          ];
          cells.forEach(([k, v, x, y]) => {
            ctx.fillStyle = "#0a0a0a"; ctx.fillRect(x, y, 402, 112);
            ctx.strokeStyle = "#333333"; ctx.lineWidth = 2; ctx.strokeRect(x, y, 402, 112);
            ctx.fillStyle = "#8e8e93"; ctx.font = "700 18px monospace"; ctx.fillText(k, x + 20, y + 36);
            ctx.fillStyle = "#ffffff"; ctx.font = "800 30px system-ui"; ctx.fillText(v, x + 20, y + 84);
          });
          ctx.fillStyle = "#666666"; ctx.font = "600 20px monospace"; ctx.fillText(pvMrz.innerText, 42, 960);
          resolve(c.toDataURL("image/png"));
        };

        ctx.strokeStyle = "#525252"; ctx.lineWidth = 4; ctx.strokeRect(640, 175, 238, 286);
        if (loadedBadgePhotoUrl) {
          const img = new Image();
          img.onload = () => { ctx.drawImage(img, 642, 177, 234, 282); drawRest(); };
          img.onerror = drawRest;
          img.src = loadedBadgePhotoUrl;
        } else {
          ctx.fillStyle = "#090909"; ctx.fillRect(642, 177, 234, 282);
          drawRest();
        }
      });
    }

    async function saveFederalBadge() {
      const fullName = (bdgFirst.value.trim() + " " + bdgLast.value.trim()).trim() || "David Mark";
      const badgeImageUrl = await exportBadgeCanvas();
      const r = await api("/api/badges", "POST", {
        badge_code: bdgIdNo.value.trim() || "FIB-ID",
        full_name: fullName,
        rank_title: bdgRank.value.trim() || "SPECIAL AGENT",
        unit_name: bdgUnit.value.trim() || "HQ",
        clearance_level: bdgClearance.value.trim() || "BLACK-OPS",
        issued_date: bdgDob.value.trim() || new Date().toISOString().slice(0, 10),
        photo_data_url: loadedBadgePhotoUrl,
        badge_image_url: badgeImageUrl
      });
      if (!r.ok) return alert(r.data.error || "فشل الإصدار");
      await loadBadges();
      modalTitle.innerText = "FIB ID — " + r.data.badge_code;
      modalImg.src = badgeImageUrl;
      badgeModal.classList.remove("hidden");
    }

    async function downloadBadgePng() {
      const url = await exportBadgeCanvas();
      const a = document.createElement("a");
      a.href = url;
      a.download = (bdgIdNo.value || "fib-id") + ".png";
      a.click();
    }

    async function loadBadges() {
      const r = await api("/api/badges");
      if (!r.ok) return;
      cachedBadges = {};
      (r.data || []).forEach((b) => { cachedBadges[b.id] = b; });
      badgesArchiveTable.innerHTML = (r.data || []).map((b) =>
        "<tr><td><b>" + b.badge_code + "</b></td><td>" + b.full_name + "</td><td>" + b.rank_title + "</td><td><button onclick=\\"viewBadge(" + b.id + ")\\">عرض</button></td></tr>"
      ).join("");
    }
    function viewBadge(id) {
      const b = cachedBadges[id];
      if (!b || !b.badge_image_url) return;
      modalTitle.innerText = "FIB ID — " + b.badge_code;
      modalImg.src = b.badge_image_url;
      badgeModal.classList.remove("hidden");
    }

    async function loadCommandCenter() {
      const r = await api("/api/command-summary"); if (!r.ok) return; const d = r.data;
      kpiAgents.innerText = d.active_agents; kpiMdt.innerText = d.mdt_count; kpiReports.innerText = d.reports_count;
      kpiCases.innerText = d.open_cases; kpiUnits.innerText = d.units_count; kpiRequests.innerText = d.pending_requests;
      cmdLogsTable.innerHTML = (d.logs || []).map((x) => "<tr><td>" + x.actor + "</td><td>" + x.action + "</td><td>" + (x.details || "") + "</td></tr>").join("");
    }
    function renderQuestionnairesTab() {
      if (!qDeptSelect.options.length) qDeptSelect.innerHTML = DEPT_QUESTIONNAIRES.map((d) => "<option value=\\"" + d.id + "\\">" + d.title_ar + "</option>").join("");
      const spec = DEPT_QUESTIONNAIRES.find((d) => d.id === qDeptSelect.value) || DEPT_QUESTIONNAIRES[0];
      qFormFields.innerHTML = spec.fields.map((f) => "<input data-qkey=\\"" + f.key + "\\" placeholder=\\"" + f.label + "\\" />").join("");
    }
    async function submitQuestionnaire() {
      const answers = {};
      document.querySelectorAll("#qFormFields [data-qkey]").forEach((el) => { answers[el.dataset.qkey] = el.value.trim(); });
      const r = await api("/api/questionnaires", "POST", { dept_key: qDeptSelect.value, answers });
      if (r.ok) alert("تم الحفظ");
    }
    async function loadMdt() {
      const r = await api("/api/mdt");
      mdtTable.innerHTML = (r.data || []).map((x) => "<tr><td>" + x.plate_or_id + "</td><td>" + x.subject_name + "</td><td>" + x.created_by + "</td></tr>").join("");
    }
    async function addMdt() { await api("/api/mdt", "POST", { plate_or_id: mdtPlate.value, subject_name: mdtName.value, warrant_status: "CLEAR", bolo_notes: "" }); loadMdt(); }

    boot();
  </script>
</body>
</html>`;

function parseNumericId(pathname) {
  const id = Number(pathname.split("/").pop());
  return Number.isInteger(id) && id > 0 ? id : null;
}

const server = http.createServer(async (req, res) => {
  const urlObj = new URL(req.url, `http://${req.headers.host || "localhost"}`);
  const url = urlObj.pathname;

  if (url === "/login-bg.png" && req.method === "GET") {
    return serveImageFile(res, ["fbi-bg.jpg", "fbi-bg.png", "login-bg.jpg", "login-bg.png"], LOGIN_BG_URL, BG_SVG);
  }
  if (url === "/" && req.method === "GET") {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    return res.end(HTML_PAGE);
  }

  try {
    if (url === "/api/login" && req.method === "POST") {
      const { username, password } = await parseBody(req);
      const q = await pool.query("SELECT * FROM fbi_users WHERE username=$1", [username]);
      if (!q.rows.length || q.rows[0].password_hash !== hashPass(password || "")) return sendJson(res, 401, { error: "بيانات الدخول غير صحيحة" });
      const u = q.rows[0], token = crypto.randomBytes(24).toString("hex");
      sessions.set(token, { id: u.id, username: u.username, rank: u.rank });
      await logAudit(u.username, "LOGIN", u.rank);
      res.writeHead(200, { "Content-Type": "application/json", "Set-Cookie": `fbi_token=${token}; HttpOnly; Path=/; SameSite=Lax` });
      return res.end(JSON.stringify({ ok: true }));
    }

    if (url === "/api/logout" && req.method === "POST") {
      const s = getSession(req);
      if (s) sessions.delete((req.headers.cookie || "").match(/fbi_token=([a-f0-9]+)/)?.[1] || "");
      res.writeHead(200, { "Set-Cookie": "fbi_token=; HttpOnly; Path=/; Max-Age=0" });
      return res.end(JSON.stringify({ ok: true }));
    }

    const s = getSession(req);
    if (!s) return sendJson(res, 401, { error: "Unauthorized" });
    const meQ = await pool.query("SELECT id,username,rank,full_name,badge_number,division,radio_freq,hide_freq,on_duty,current_sector,coords FROM fbi_users WHERE id=$1", [s.id]);
    if (!meQ.rows.length) return sendJson(res, 401, { error: "Unauthorized" });
    const me = meQ.rows[0];
    if (url === "/api/me") return sendJson(res, 200, me);

    if (url === "/api/sections" && req.method === "GET") {
      const rows = (await pool.query("SELECT id,title,kind,description,config_json,created_by,created_at FROM fbi_custom_sections ORDER BY id ASC")).rows;
      return sendJson(res, 200, rows);
    }

    if (url === "/api/owner/sections" && req.method === "POST") {
      if (me.rank !== "OWNER") return sendJson(res, 403, { error: "Owner only" });
      const b = await parseBody(req);
      const title = String(b.title || "").trim();
      const kind = ["poll", "board", "form", "log"].includes(b.kind) ? b.kind : "board";
      if (!title) return sendJson(res, 400, { error: "Missing title" });
      const cfg = {
        options: Array.isArray(b.options) && b.options.length ? b.options.slice(0, 10) : ["موافق", "مرفوض"],
        fields: Array.isArray(b.fields) && b.fields.length ? b.fields.slice(0, 12) : ["المحتوى"]
      };
      const ins = await pool.query(
        "INSERT INTO fbi_custom_sections (title,kind,description,config_json,created_by) VALUES ($1,$2,$3,$4,$5) RETURNING id",
        [title, kind, String(b.description || "").trim(), JSON.stringify(cfg), me.username]
      );
      await logAudit(me.username, "OWNER_CREATE_SECTION", `${title} (${kind})`);
      return sendJson(res, 201, { ok: true, id: ins.rows[0].id });
    }

    if (url.startsWith("/api/owner/sections/") && req.method === "DELETE") {
      if (me.rank !== "OWNER") return sendJson(res, 403, { error: "Owner only" });
      const id = parseNumericId(url);
      if (!id) return sendJson(res, 400, { error: "Invalid id" });
      await pool.query("DELETE FROM fbi_custom_sections WHERE id=$1", [id]);
      await logAudit(me.username, "OWNER_DELETE_SECTION", `id=${id}`);
      return sendJson(res, 200, { ok: true });
    }

    if (/^\/api\/sections\/\d+$/.test(url) && req.method === "GET") {
      const id = parseNumericId(url);
      const secQ = await pool.query("SELECT * FROM fbi_custom_sections WHERE id=$1", [id]);
      if (!secQ.rows.length) return sendJson(res, 404, { error: "Not found" });
      const subs = (await pool.query("SELECT * FROM fbi_section_submissions WHERE section_id=$1 ORDER BY id DESC LIMIT 100", [id])).rows;
      return sendJson(res, 200, { section: secQ.rows[0], submissions: subs });
    }

    if (/^\/api\/sections\/\d+\/submissions$/.test(url) && req.method === "POST") {
      const id = Number(url.split("/")[3]);
      const secQ = await pool.query("SELECT id FROM fbi_custom_sections WHERE id=$1", [id]);
      if (!secQ.rows.length) return sendJson(res, 404, { error: "Not found" });
      const b = await parseBody(req);
      await pool.query("INSERT INTO fbi_section_submissions (section_id,payload_json,created_by) VALUES ($1,$2,$3)", [id, JSON.stringify(b || {}), me.username]);
      return sendJson(res, 201, { ok: true });
    }

    if (url === "/api/badges") {
      if (req.method === "GET") return sendJson(res, 200, (await pool.query("SELECT * FROM fbi_badges ORDER BY id DESC LIMIT 100")).rows);
      const b = await parseBody(req);
      if (!b.full_name || !b.rank_title || !b.unit_name) return sendJson(res, 400, { error: "Missing badge fields" });
      const code = b.badge_code || `FIB-BDG-${Date.now().toString().slice(-5)}`;
      const ins = await pool.query("INSERT INTO fbi_badges (badge_code,full_name,rank_title,unit_name,clearance_level,issued_date,photo_data_url,badge_image_url,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id", [code, b.full_name.trim(), b.rank_title.trim(), b.unit_name.trim(), b.clearance_level || "BLACK-OPS", b.issued_date || "", b.photo_data_url || "", b.badge_image_url || "", me.username]);
      await logAudit(me.username, "FEDERAL_BADGE_CREATE", `${code} - ${b.full_name}`);
      return sendJson(res, 201, { ok: true, id: ins.rows[0].id, badge_code: code });
    }

    if (url === "/api/command-summary") {
      const [ag, mdt, rep, cases, units, reqs, logs] = await Promise.all([
        pool.query("SELECT COUNT(*)::int c FROM fbi_users WHERE on_duty=TRUE"),
        pool.query("SELECT COUNT(*)::int c FROM fbi_mdt_records"),
        pool.query("SELECT COUNT(*)::int c FROM fbi_reports_v2"),
        pool.query("SELECT COUNT(*)::int c FROM fbi_investigations WHERE status!='CLOSED'"),
        pool.query("SELECT callsign,status,sector FROM fbi_units_tracker ORDER BY callsign ASC LIMIT 8"),
        pool.query("SELECT COUNT(*)::int c FROM fbi_requests WHERE status='PENDING'"),
        pool.query("SELECT actor,action,details FROM fbi_audit_logs ORDER BY id DESC LIMIT 8")
      ]);
      return sendJson(res, 200, { active_agents: ag.rows[0].c, mdt_count: mdt.rows[0].c, reports_count: rep.rows[0].c, open_cases: cases.rows[0].c, units_count: units.rows.length, pending_requests: reqs.rows[0].c, units: units.rows, logs: logs.rows });
    }

    if (url === "/api/questionnaires") {
      if (req.method === "GET") return sendJson(res, 200, (await pool.query("SELECT * FROM fbi_questionnaires ORDER BY id DESC LIMIT 50")).rows);
      const b = await parseBody(req);
      const spec = DEPT_QUESTIONNAIRES.find((d) => d.id === b.dept_key) || DEPT_QUESTIONNAIRES[0];
      await pool.query("INSERT INTO fbi_questionnaires (dept_key,dept_title,room_key,payload_json,created_by) VALUES ($1,$2,$3,$4,$5)", [spec.id, spec.title_ar, spec.room_key, JSON.stringify(b.answers || {}), me.username]);
      return sendJson(res, 201, { ok: true });
    }

    if (url === "/api/mdt") {
      if (req.method === "GET") return sendJson(res, 200, (await pool.query("SELECT * FROM fbi_mdt_records ORDER BY id DESC")).rows);
      const b = await parseBody(req);
      await pool.query("INSERT INTO fbi_mdt_records (plate_or_id,subject_name,warrant_status,bolo_notes,created_by) VALUES ($1,$2,$3,$4,$5)", [b.plate_or_id, b.subject_name, b.warrant_status || "CLEAR", b.bolo_notes || "", me.username]);
      return sendJson(res, 201, { ok: true });
    }

    if (url === "/api/alert" && req.method === "GET") return sendJson(res, 200, (await pool.query("SELECT * FROM fbi_alerts WHERE active=TRUE ORDER BY id DESC LIMIT 1")).rows[0] || null);
    if (url === "/api/alert" && req.method === "POST") {
      if (!EMERGENCY_SENDERS.has(me.rank)) return sendJson(res, 403, { error: "Forbidden" });
      const b = await parseBody(req);
      await pool.query("INSERT INTO fbi_alerts (level,title,message,sector,active,created_by) VALUES ('CRITICAL','EMERGENCY',$1,$2,TRUE,$3)", [b.message || "ALERT", b.sector || "HQ", me.username]);
      return sendJson(res, 201, { ok: true });
    }
    if (url.startsWith("/api/users/") && req.method === "PATCH") {
      const id = parseNumericId(url);
      if (!id) return sendJson(res, 400, { error: "Invalid id" });
      const b = await parseBody(req);
      await pool.query("UPDATE fbi_users SET rank=$1 WHERE id=$2", [b.rank, id]);
      return sendJson(res, 200, { ok: true });
    }

    sendJson(res, 404, { error: "Not found" });
  } catch (e) { console.error(e); sendJson(res, 500, { error: "Server error" }); }
});

initDB().then(() => server.listen(PORT, () => console.log("FIB Command Portal running on port", PORT)));
