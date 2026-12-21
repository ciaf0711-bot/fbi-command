const http = require("http");
const { Pool } = require("pg");
const crypto = require("crypto");

const PORT = process.env.PORT || 3000;
const DATABASE_URL = process.env.DATABASE_URL;
const OWNER_USER = process.env.OWNER_USER || "owner";
const OWNER_PASS = process.env.OWNER_PASS || "FBI@2026";

const DEFAULT_DISCORD_URL = "https://discord.gg/hm4x5drWU";
const DEFAULT_TIKTOK_URL = "https://www.tiktok.com/@fbi.hq1?_r=1&_t=ZS-9CQAADDoBW8";

console.log("ENV_CHECK:", {
  hasDatabaseUrl: Boolean(DATABASE_URL),
  hasOwnerUser: Boolean(process.env.OWNER_USER),
  hasOwnerPass: Boolean(process.env.OWNER_PASS),
  port: PORT
});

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
  if (!match) return null;
  return sessions.get(match[1]) || null;
}

const HIGH_LEADERSHIP = new Set(["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR"]);

async function logAudit(actor, action, details = "") {
  try {
    await pool.query(
      "INSERT INTO fbi_audit_logs (actor, action, details) VALUES ($1, $2, $3)",
      [actor, action, details]
    );
  } catch (e) {
    console.error("Audit log error:", e.message);
  }
}

async function sendPrivateMsg(toUser, title, body) {
  try {
    await pool.query(
      "INSERT INTO fbi_messages (to_username, title, body) VALUES ($1, $2, $3)",
      [toUser, title, body]
    );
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

  await pool.query(`ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS full_name TEXT DEFAULT '';`);
  await pool.query(`ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS badge_number VARCHAR(30) DEFAULT '';`);
  await pool.query(`ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS division VARCHAR(50) DEFAULT 'FIELD OPS';`);
  await pool.query(`ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS id_photo TEXT DEFAULT '';`);
  await pool.query(`ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS onboarded BOOLEAN DEFAULT FALSE;`);
  await pool.query(`ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS radio_freq VARCHAR(10) DEFAULT '1.0';`);
  await pool.query(`ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS on_duty BOOLEAN DEFAULT FALSE;`);
  await pool.query(`ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS lang VARCHAR(5) DEFAULT 'ar';`);
  await pool.query(`ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS panel_side VARCHAR(10) DEFAULT 'right';`);
  await pool.query(`ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP;`);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_cases (
      id SERIAL PRIMARY KEY,
      case_code VARCHAR(30) NOT NULL,
      title TEXT NOT NULL,
      suspect TEXT DEFAULT 'غير محدد',
      status VARCHAR(20) NOT NULL DEFAULT 'OPEN',
      created_by VARCHAR(50),
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_division_records (
      id SERIAL PRIMARY KEY,
      section_key VARCHAR(60) NOT NULL,
      title TEXT NOT NULL,
      ref_code VARCHAR(40) DEFAULT '',
      status VARCHAR(25) DEFAULT 'ACTIVE',
      notes TEXT DEFAULT '',
      created_by VARCHAR(50),
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_audit_logs (
      id SERIAL PRIMARY KEY,
      actor VARCHAR(50) NOT NULL,
      action VARCHAR(80) NOT NULL,
      details TEXT DEFAULT '',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_settings (
      key VARCHAR(50) PRIMARY KEY,
      value TEXT NOT NULL
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_undercover (
      id SERIAL PRIMARY KEY,
      agent_username VARCHAR(50) NOT NULL,
      cover_name VARCHAR(80) NOT NULL,
      target_org VARCHAR(100) NOT NULL,
      status VARCHAR(25) NOT NULL DEFAULT 'ACTIVE',
      notes TEXT DEFAULT '',
      created_by VARCHAR(50),
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_messages (
      id SERIAL PRIMARY KEY,
      to_username VARCHAR(50) NOT NULL,
      title TEXT NOT NULL,
      body TEXT NOT NULL,
      is_read BOOLEAN DEFAULT FALSE,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);

  const defaults = [
    ["app_name", "FBI COMMAND TERMINAL"],
    ["theme_color", "#2563eb"],
    ["training_media_url", ""],
    ["training_notes", "مرحباً بك في الوكالة. شاهد التعليمات ثم أنشئ هويتك الفدرالية الرسمية."],
    ["discord_url", DEFAULT_DISCORD_URL],
    ["tiktok_url", DEFAULT_TIKTOK_URL]
  ];
  for (const [k, v] of defaults) {
    await pool.query(
      "INSERT INTO fbi_settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING",
      [k, v]
    );
  }

  const existing = await pool.query("SELECT id FROM fbi_users WHERE username = $1", [OWNER_USER]);
  if (existing.rows.length === 0) {
    await pool.query(
      "INSERT INTO fbi_users (username, password_hash, rank, full_name, badge_number, division, onboarded, on_duty) VALUES ($1, $2, 'OWNER', 'Director', 'FBI-0001', 'HIGH COMMAND', TRUE, TRUE)",
      [OWNER_USER, hashPass(OWNER_PASS)]
    );
    console.log("Default OWNER account created:", OWNER_USER);
  } else {
    await pool.query("UPDATE fbi_users SET onboarded = TRUE WHERE username = $1 AND onboarded IS NULL", [OWNER_USER]);
  }
}

async function getSettings() {
  const q = await pool.query("SELECT key, value FROM fbi_settings");
  const obj = {
    app_name: "FBI COMMAND TERMINAL",
    theme_color: "#2563eb",
    training_media_url: "",
    training_notes: "",
    discord_url: DEFAULT_DISCORD_URL,
    tiktok_url: DEFAULT_TIKTOK_URL
  };
  for (const r of q.rows) obj[r.key] = r.value;
  return obj;
}

function sanitizeExternalUrl(raw, fallback) {
  if (typeof raw !== "string") return fallback;
  const trimmed = raw.trim();
  if (!trimmed) return fallback;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed.toString();
    }
  } catch {}
  return fallback;
}

const HTML_PAGE = `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>FBI COMMAND TERMINAL</title>
  <style>
    :root {
      --accent: #2563eb;
      --bg: #050810;
      --panel: #0b1120;
      --panel-2: #0e1629;
      --border: #1e293b;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --danger: #dc2626;
      --ok: #10b981;
    }
    * { box-sizing: border-box; font-family: system-ui, -apple-system, 'Segoe UI', sans-serif; }
    body { margin: 0; background: var(--bg); color: var(--text); min-height: 100vh; overflow-x: hidden; }
    .hidden { display: none !important; }
    input, select, textarea, button, a.btn-link {
      padding: 9px 12px; border-radius: 6px; border: 1px solid #334155;
      background: #070d1a; color: #fff; font-size: 13px; outline: none; text-decoration: none;
    }
    input:focus, select:focus, textarea:focus { border-color: var(--accent); box-shadow: 0 0 0 2px color-mix(in srgb, var(--accent) 25%, transparent); }
    button, a.btn-link { background: var(--accent); border: none; cursor: pointer; font-weight: 700; transition: 0.15s; display: inline-flex; align-items: center; justify-content: center; gap: 6px; }
    button:hover, a.btn-link:hover { filter: brightness(1.12); }
    button.secondary, a.btn-link.secondary { background: #1e293b; color: #e2e8f0; border: 1px solid #334155; }
    button.danger { background: var(--danger); }

    .intel-login-wrap {
      position: relative; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px; overflow: hidden;
      background:
        radial-gradient(circle at 50% 15%, color-mix(in srgb, var(--accent) 20%, transparent), transparent 52%),
        linear-gradient(rgba(30, 41, 59, 0.28) 1px, transparent 1px),
        linear-gradient(90deg, rgba(30, 41, 59, 0.28) 1px, transparent 1px),
        var(--bg);
      background-size: 100% 100%, 34px 34px, 34px 34px, 100% 100%;
    }
    .intel-scanline {
      position: fixed; inset: 0; pointer-events: none; height: 110px; width: 100%;
      background: linear-gradient(to bottom, transparent 0%, color-mix(in srgb, var(--accent) 14%, transparent) 50%, transparent 100%);
      animation: scan 5.5s linear infinite; opacity: 0.7;
    }
    @keyframes scan { 0% { transform: translateY(-130px); } 100% { transform: translateY(105vh); } }
    .intel-card {
      position: relative; width: 100%; max-width: 440px; background: rgba(9, 14, 26, 0.94);
      border: 1px solid color-mix(in srgb, var(--accent) 45%, #1e293b); border-radius: 6px; padding: 26px;
      box-shadow: 0 25px 60px rgba(0, 0, 0, 0.72), inset 0 0 24px color-mix(in srgb, var(--accent) 8%, transparent);
    }
    .intel-card::before, .intel-card::after { content: ""; position: absolute; width: 14px; height: 14px; border-color: var(--accent); border-style: solid; }
    .intel-card::before { top: -1px; right: -1px; border-width: 2px 2px 0 0; }
    .intel-card::after { bottom: -1px; left: -1px; border-width: 0 0 2px 2px; }
    .intel-top-banner {
      display: flex; justify-content: space-between; align-items: center;
      font-family: ui-monospace, monospace; font-size: 11px; letter-spacing: 1.2px; color: #f87171;
      border-bottom: 1px solid #1e293b; padding-bottom: 10px; margin-bottom: 16px;
    }
    .intel-status-dot { display: inline-flex; align-items: center; gap: 6px; color: #34d399; }
    .intel-status-dot i { width: 7px; height: 7px; border-radius: 50%; background: #10b981; box-shadow: 0 0 8px #10b981; display: inline-block; animation: pulse 1.8s infinite; }
    @keyframes pulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.35; } }
    .intel-emblem {
      width: 66px; height: 66px; margin: 0 auto 12px; border-radius: 50%;
      border: 2px solid color-mix(in srgb, var(--accent) 75%, #fff 15%);
      display: flex; align-items: center; justify-content: center; font-size: 28px;
      background: radial-gradient(circle, color-mix(in srgb, var(--accent) 25%, transparent), #050810);
    }
    .intel-title { margin: 0; text-align: center; font-size: 19px; letter-spacing: 1px; font-weight: 800; }
    .intel-sub { text-align: center; color: var(--muted); font-size: 11px; font-family: ui-monospace, monospace; margin: 6px 0 18px; }
    .intel-field { margin-bottom: 13px; }
    .intel-field label { display: block; font-size: 11px; color: var(--muted); margin-bottom: 5px; font-family: ui-monospace, monospace; }
    .intel-field input { width: 100%; font-family: ui-monospace, monospace; border-right: 3px solid var(--accent); }
    .intel-btn { width: 100%; padding: 11px; letter-spacing: 0.8px; }
    .social-row { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-top: 12px; }
    .social-btn.discord { background: #374151; border: 1px solid #5865f2; }
    .social-btn.tiktok { background: #111827; border: 1px solid #fe2c55; }
    .intel-footer { margin-top: 16px; padding-top: 10px; border-top: 1px solid #1e293b; display: flex; justify-content: space-between; font-size: 10px; color: #64748b; font-family: ui-monospace, monospace; }

    .layout { display: grid; grid-template-columns: 280px 1fr; min-height: 100vh; direction: ltr; }
    .sidebar {
      grid-column: 1; direction: rtl; background: var(--panel-2); border-right: 1px solid var(--border);
      padding: 14px; display: flex; flex-direction: column; height: 100vh; position: sticky; top: 0; overflow-y: auto;
    }
    .main { grid-column: 2; direction: rtl; padding: 20px; overflow-y: auto; }
    html[dir="ltr"] .sidebar { direction: ltr; }
    html[dir="ltr"] .main { direction: ltr; }
    @media (max-width: 860px) {
      .layout { grid-template-columns: 1fr; }
      .sidebar { height: auto; position: static; border-right: none; border-bottom: 1px solid var(--border); }
    }

    .brand { padding: 10px 12px; border-radius: 8px; background: #070d1a; border: 1px solid var(--border); border-left: 4px solid var(--accent); margin-bottom: 10px; }
    .brand h2 { margin: 0; font-size: 14px; letter-spacing: 0.4px; }
    .brand small { color: var(--muted); font-size: 11px; }
    .sec-search { width: 100%; margin-bottom: 10px; font-size: 12px; padding: 8px 10px; }
    .cat-box { margin-bottom: 6px; border: 1px solid #1a2438; border-radius: 6px; background: #091020; overflow: hidden; }
    .cat-head {
      width: 100%; background: transparent; color: #cbd5e1; border: none; padding: 8px 10px;
      display: flex; justify-content: space-between; align-items: center; font-size: 12px; font-weight: 700; cursor: pointer;
    }
    .cat-head:hover { background: #141f36; }
    .cat-items { display: flex; flex-direction: column; gap: 2px; padding: 4px; }
    .cat-items.collapsed { display: none; }
    .nav-btn {
      width: 100%; text-align: start; background: transparent; color: #94a3b8; border: 1px solid transparent;
      padding: 7px 10px; border-radius: 5px; font-size: 12px; font-weight: 500;
      display: flex; justify-content: space-between; align-items: center;
    }
    .nav-btn:hover { background: #17233b; color: #fff; }
    .nav-btn.active { background: var(--accent); color: #fff; font-weight: 700; }
    .side-links { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; margin-top: 10px; }

    .card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 18px; margin-bottom: 16px; }
    .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; margin-bottom: 16px; }
    .kpi { background: #070d1a; border: 1px solid var(--border); border-top: 3px solid var(--accent); border-radius: 8px; padding: 12px; }
    .kpi .num { font-size: 22px; font-weight: 800; margin-top: 4px; }
    .kpi .lbl { font-size: 11px; color: var(--muted); }
    .grid-form { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 12px; }
    .grid-form > * { flex: 1; min-width: 140px; }
    table { width: 100%; border-collapse: collapse; margin-top: 6px; }
    th, td { padding: 9px; text-align: start; border-bottom: 1px solid var(--border); font-size: 12.5px; }
    th { color: var(--muted); font-size: 11px; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 10.5px; font-weight: 700; background: var(--accent); color: #fff; }
    .badge-owner { background: #b91c1c; }
    .badge-min { background: #7c3aed; }
    .badge-open, .badge-active { background: #059669; }
    .badge-closed, .badge-extracted { background: #475569; }
    .badge-compromised { background: #dc2626; }

    .id-card {
      max-width: 440px; border-radius: 12px; padding: 18px; color: #fff;
      background: linear-gradient(135deg, #070d1a 0%, #172554 60%, var(--accent) 160%);
      border: 1px solid color-mix(in srgb, var(--accent) 60%, #fff 15%);
    }
    .id-card-top { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid rgba(255,255,255,0.2); padding-bottom: 8px; margin-bottom: 12px; }
    .id-card-body { display: flex; gap: 12px; align-items: center; }
    .id-photo { width: 72px; height: 88px; border-radius: 6px; object-fit: cover; border: 2px solid rgba(255,255,255,0.35); background: #0f172a; display: flex; align-items: center; justify-content: center; font-size: 28px; flex-shrink: 0; }
    .msg-item { background: #070d1a; border: 1px solid var(--border); border-inline-start: 4px solid var(--accent); border-radius: 6px; padding: 12px; margin-bottom: 8px; }
    .msg-item.unread { border-inline-start-color: #f59e0b; }
    .msg-body { white-space: pre-wrap; color: #cbd5e1; font-size: 12.5px; margin-top: 5px; line-height: 1.6; }

    .duty-widget {
      position: fixed; bottom: 18px; right: 18px; width: 270px; z-index: 999;
      background: rgba(9, 14, 26, 0.96); border: 1px solid color-mix(in srgb, var(--accent) 55%, #334155);
      border-radius: 10px; box-shadow: 0 14px 36px rgba(0,0,0,0.65); overflow: hidden; backdrop-filter: blur(8px);
    }
    .duty-widget.left-side { left: 296px; right: auto; }
    @media (max-width: 860px) { .duty-widget.left-side { left: 14px; } }
    .duty-head {
      background: #0f172a; padding: 8px 10px; display: flex; justify-content: space-between; align-items: center;
      cursor: move; border-bottom: 1px solid var(--border); font-size: 12px; font-weight: 700; user-select: none;
    }
    .duty-body { padding: 10px; max-height: 300px; overflow-y: auto; }
    .duty-item {
      display: flex; justify-content: space-between; align-items: center;
      padding: 6px 8px; border-radius: 6px; background: #070d1a; border: 1px solid #1e293b; margin-bottom: 5px; font-size: 11.5px;
    }
    .freq-pill { font-family: ui-monospace, monospace; background: color-mix(in srgb, var(--accent) 25%, #000); color: #93c5fd; border: 1px solid var(--accent); padding: 1px 6px; border-radius: 4px; font-size: 11px; }
    .radio-box { background: #070d1a; border: 1px solid var(--border); border-radius: 8px; padding: 10px; margin-bottom: 10px; }
    .err { color: #f87171; font-size: 12.5px; margin-top: 8px; text-align: center; }
    .ok { color: #34d399; font-size: 12.5px; margin-top: 8px; }
  </style>
</head>
<body>

  <div id="loginView" class="intel-login-wrap">
    <div class="intel-scanline"></div>
    <div class="intel-card">
      <div class="intel-top-banner">
        <span>⚠ TOP SECRET // SCI</span>
        <span class="intel-status-dot"><i></i> SECURE LINK</span>
      </div>
      <div class="intel-emblem">🛡️</div>
      <h2 id="loginTitle" class="intel-title">FBI COMMAND TERMINAL</h2>
      <div class="intel-sub">RESTRICTED ACCESS — AUTHORIZED PERSONNEL ONLY</div>
      <div class="intel-field">
        <label>AGENT IDENTIFIER / اسم المستخدم</label>
        <input id="loginUser" autocomplete="username" placeholder="أدخل رمز العميل..." />
      </div>
      <div class="intel-field">
        <label>CLEARANCE PASSKEY / كلمة المرور</label>
        <input id="loginPass" type="password" autocomplete="current-password" placeholder="••••••••" />
      </div>
      <button class="intel-btn" onclick="login()">AUTHENTICATE // دخول للنظام</button>
      <div class="social-row">
        <a id="loginDiscordLink" class="btn-link social-btn discord" href="https://discord.gg/hm4x5drWU" target="_blank" rel="noopener noreferrer" onclick="return launchApp(event, 'discord')">💬 Discord</a>
        <a id="loginTiktokLink" class="btn-link social-btn tiktok" href="https://www.tiktok.com/@fbi.hq1?_r=1&_t=ZS-9CQAADDoBW8" target="_blank" rel="noopener noreferrer" onclick="return launchApp(event, 'tiktok')">🎵 TikTok</a>
      </div>
      <div id="loginErr" class="err"></div>
      <div class="intel-footer">
        <span>72 FBI DIVISIONS</span>
        <span>RADIO: 1.0 → 5.5</span>
      </div>
    </div>
  </div>

  <div id="onboardView" class="intel-login-wrap hidden">
    <div class="intel-card" style="max-width:600px;">
      <div class="intel-top-banner">
        <span>ONBOARDING PROTOCOL</span>
        <span class="intel-status-dot"><i></i> CLEARANCE PENDING</span>
      </div>
      <h2 style="margin-top:0;">🎓 التهيئة الفدرالية وإصدار الهوية الرسمية</h2>
      <p id="onboardNotes" style="color:var(--muted); font-size:13px; line-height:1.6;"></p>
      <div id="onboardMedia" style="margin:12px 0;"></div>
      <hr style="border-color:var(--border); margin:14px 0;" />
      <div class="grid-form">
        <input id="obFullName" placeholder="الاسم الكامل / اسم العميل" />
        <select id="obDivision">
          <option value="FIELD OPS">FIELD OPS</option>
          <option value="INTELLIGENCE">INTELLIGENCE</option>
          <option value="UNDERCOVER">UNDERCOVER</option>
          <option value="CYBER UNIT">CYBER UNIT</option>
          <option value="MINISTRY LIAISON">MINISTRY LIAISON</option>
        </select>
      </div>
      <input id="obPhoto" style="width:100%; margin-bottom:10px;" placeholder="رابط صورة الهوية (اختياري URL)" />
      <button class="intel-btn" onclick="completeOnboarding()">✅ إتمام التدريب وإصدار الهوية</button>
      <div id="obErr" class="err"></div>
    </div>
  </div>

  <div id="appView" class="layout hidden">
    <aside class="sidebar">
      <div class="brand">
        <h2 id="brandName">🛡️ FBI COMMAND</h2>
        <small id="meSummary">...</small>
      </div>
      <input id="secSearch" class="sec-search" placeholder="🔍 ابحث في 72 قسماً..." oninput="renderSidebar()" />
      <div id="sidebarTree"></div>
      <div class="side-links">
        <a id="sideDiscordLink" class="btn-link social-btn discord" href="https://discord.gg/hm4x5drWU" target="_blank" rel="noopener noreferrer" onclick="return launchApp(event, 'discord')">💬 Discord</a>
        <a id="sideTiktokLink" class="btn-link social-btn tiktok" href="https://www.tiktok.com/@fbi.hq1?_r=1&_t=ZS-9CQAADDoBW8" target="_blank" rel="noopener noreferrer" onclick="return launchApp(event, 'tiktok')">🎵 TikTok</a>
      </div>
      <button class="secondary" style="margin-top:8px;" onclick="logout()" id="btnLogout">🚪 تسجيل خروج</button>
    </aside>

    <main class="main">
      <section id="tab-dash">
        <h2 id="tDashTitle" style="margin-top:0;">لوحة القيادة المركزية</h2>
        <div class="kpis">
          <div class="kpi"><div class="lbl" id="tKpiCases">إجمالي القضايا</div><div class="num" id="kpiCases">0</div></div>
          <div class="kpi"><div class="lbl" id="tKpiDuty">المباشرون الآن</div><div class="num" id="kpiDuty">0</div></div>
          <div class="kpi"><div class="lbl" id="tKpiUC">مهام الأندركفر</div><div class="num" id="kpiUC">0</div></div>
          <div class="kpi"><div class="lbl" id="tKpiMsg">رسائل غير مقروءة</div><div class="num" id="kpiMsg">0</div></div>
        </div>
        <div class="card">
          <h3 style="margin-top:0;" id="tMyCard">بطاقتك الفدرالية</h3>
          <div id="dashCardPreview"></div>
        </div>
      </section>

      <section id="tab-cases" class="hidden">
        <div class="card">
          <h3 style="margin-top:0;">📁 القضايا الفدرالية (Cases)</h3>
          <div class="grid-form">
            <input id="caseCode" placeholder="رمز القضية (FBI-101)" />
            <input id="caseTitle" placeholder="عنوان القضية" />
            <input id="caseSuspect" placeholder="المشتبه به" />
            <button onclick="addCase()">+ فتح قضية</button>
          </div>
          <table>
            <thead><tr><th>الرمز</th><th>العنوان</th><th>المشتبه به</th><th>الحالة</th><th>بواسطة</th><th>إجراء</th></tr></thead>
            <tbody id="casesTable"></tbody>
          </table>
        </div>
      </section>

      <section id="tab-division" class="hidden">
        <div class="card">
          <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">
            <h3 style="margin:0;" id="divTitle">قسم</h3>
            <span class="badge" id="divKeyBadge">DIV</span>
          </div>
          <div class="grid-form" style="margin-top:12px;">
            <input id="divRecTitle" placeholder="عنوان التقرير / السجل" />
            <input id="divRecCode" placeholder="رمز مرجعي (اختياري)" />
            <select id="divRecStatus">
              <option value="ACTIVE">ACTIVE</option>
              <option value="OPEN">OPEN</option>
              <option value="CLASSIFIED">CLASSIFIED</option>
              <option value="CLOSED">CLOSED</option>
            </select>
            <input id="divRecNotes" placeholder="ملاحظات وتفاصيل" />
            <button onclick="addDivRecord()">+ إضافة سجل</button>
          </div>
          <table>
            <thead><tr><th>المرجع</th><th>العنوان</th><th>الحالة</th><th>ملاحظات</th><th>بواسطة</th><th>إجراء</th></tr></thead>
            <tbody id="divTable"></tbody>
          </table>
        </div>
      </section>

      <section id="tab-undercover" class="hidden">
        <div class="card">
          <h3 style="margin-top:0;">🕵️ العمليات السرية (Undercover)</h3>
          <div class="grid-form">
            <input id="ucAgent" placeholder="اسم العميل" />
            <input id="ucCover" placeholder="الاسم الحركي" />
            <input id="ucTarget" placeholder="الهدف / المنظمة" />
            <input id="ucNotes" placeholder="ملاحظات" />
            <button onclick="addUC()">+ تفعيل أندركفر</button>
          </div>
          <table>
            <thead><tr><th>العميل</th><th>الاسم الحركي</th><th>الهدف</th><th>الحالة</th><th>ملاحظات</th><th>إجراء</th></tr></thead>
            <tbody id="ucTable"></tbody>
          </table>
        </div>
      </section>

      <section id="tab-idcard" class="hidden">
        <div class="card">
          <h3 style="margin-top:0;">🪪 بطاقتك الفدرالية الرسمية</h3>
          <div id="myIdCard"></div>
        </div>
      </section>

      <section id="tab-inbox" class="hidden">
        <div class="card">
          <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px;">
            <h3 style="margin:0;">✉️ الخاص (الرسائل)</h3>
            <button class="secondary" onclick="markAllRead()">تعليم الكل كمقروء</button>
          </div>
          <div id="inboxList"></div>
        </div>
      </section>

      <section id="tab-radio" class="hidden">
        <div class="card" style="max-width:640px;">
          <h3 style="margin-top:0;">📻 الراديو الفدرالي الحقيقي (1.0 — 5.5)</h3>
          <div class="grid-form">
            <select id="radioFreqSelectMain"></select>
            <button onclick="setRadioFreqFromMain()">ضبط الموجة</button>
            <button class="secondary" id="radioPowerBtn" onclick="toggleRadioAudio()">🔇 تشغيل صوت الراديو</button>
          </div>
          <div style="display:flex; gap:10px; align-items:center; flex-wrap:wrap; margin-top:10px;">
            <button id="pttBtn" onmousedown="pttDown()" onmouseup="pttUp()" ontouchstart="pttDown()" ontouchend="pttUp()">🎙️ اضغط مطولاً للتحدث (PTT)</button>
            <span class="badge" id="radioStatusBadge">STANDBY</span>
          </div>
          <p style="color:var(--muted); font-size:12px; margin-top:12px;">
            الصوت يستخدم Web Audio API لتوليد نغمة فتح القناة وتشويش الراديو الواقعي وإشارة الإغلاق.
          </p>
        </div>
      </section>

      <section id="tab-users" class="hidden">
        <div class="card">
          <h3 style="margin-top:0;">👥 لوحة الأعضاء (الأونر / رئيس FBI / نائب الرئيس فقط)</h3>
          <div class="grid-form">
            <input id="newUser" placeholder="اسم المستخدم" />
            <input id="newPass" type="password" placeholder="كلمة المرور" />
            <select id="newRank">
              <option value="CADET">CADET</option>
              <option value="AGENT">AGENT</option>
              <option value="SENIOR">SENIOR</option>
              <option value="SUPERVISOR">SUPERVISOR</option>
              <option value="COMMANDER">COMMANDER</option>
              <option value="DEPUTY_DIRECTOR">DEPUTY_DIRECTOR (نائب رئيس FBI)</option>
              <option value="FBI_DIRECTOR">FBI_DIRECTOR (رئيس FBI)</option>
              <option value="DEPUTY_MINISTER">DEPUTY_MINISTER (نائب وزير)</option>
              <option value="MINISTER">MINISTER (وزير)</option>
              <option value="OWNER">OWNER</option>
            </select>
            <button onclick="addUser()">+ إنشاء حساب</button>
          </div>
          <table>
            <thead><tr><th>المستخدم</th><th>الاسم / الشارة</th><th>الرتبة</th><th>الموجة</th><th>تغيير الرتبة</th><th>حذف</th></tr></thead>
            <tbody id="usersTable"></tbody>
          </table>
        </div>
      </section>

      <section id="tab-logs" class="hidden">
        <div class="card">
          <h3 style="margin-top:0;">📜 سجل التدقيق السري (الأونر فقط)</h3>
          <table>
            <thead><tr><th>الوقت</th><th>المنفّذ</th><th>الإجراء</th><th>التفاصيل</th></tr></thead>
            <tbody id="logsTable"></tbody>
          </table>
        </div>
      </section>

      <section id="tab-settings" class="hidden">
        <div class="card" style="max-width:650px;">
          <h3 style="margin-top:0;" id="tSetTitle">⚙️ الإعدادات الشخصية (متاحة للجميع)</h3>
          <div class="grid-form">
            <div>
              <label style="font-size:12px; color:var(--muted);">لغة الموقع / Language</label>
              <select id="prefLang" style="width:100%; margin-top:4px;">
                <option value="ar">العربية (RTL)</option>
                <option value="en">English (LTR)</option>
              </select>
            </div>
            <div>
              <label style="font-size:12px; color:var(--muted);">مكان قائمة المباشرين</label>
              <select id="prefSide" style="width:100%; margin-top:4px;">
                <option value="right">يمين الشاشة (Right)</option>
                <option value="left">يسار الشاشة (Left)</option>
              </select>
            </div>
          </div>
          <div class="grid-form">
            <div>
              <label style="font-size:12px; color:var(--muted);">حالة المباشرة</label>
              <select id="prefDuty" style="width:100%; margin-top:4px;">
                <option value="true">🟢 مباشر (On Duty)</option>
                <option value="false">⚫ خارج الخدمة (Off Duty)</option>
              </select>
            </div>
            <div>
              <label style="font-size:12px; color:var(--muted);">الموجة الحالية (1.0 - 5.5)</label>
              <select id="prefFreq" style="width:100%; margin-top:4px;"></select>
            </div>
          </div>
          <button onclick="saveMyPrefs()">💾 حفظ إعداداتي الشخصية</button>
          <div id="prefMsg" class="ok"></div>
        </div>

        <div id="ownerSettingsCard" class="card hidden" style="max-width:650px;">
          <h3 style="margin-top:0;">👑 جميع إعدادات النظام (الأونر فقط)</h3>
          <label style="font-size:12px; color:var(--muted);">اسم التطبيق / الوكالة</label>
          <input id="setAppName" style="width:100%; margin:5px 0 12px;" />
          <label style="font-size:12px; color:var(--muted);">اللون الرئيسي (Theme Color)</label>
          <div style="display:flex; gap:8px; margin:5px 0 12px; align-items:center; flex-wrap:wrap;">
            <input id="setThemeColor" type="color" style="width:56px; height:38px; padding:2px;" />
            <button class="secondary" onclick="document.getElementById('setThemeColor').value='#2563eb'">أزرق FBI</button>
            <button class="secondary" onclick="document.getElementById('setThemeColor').value='#b91c1c'">أحمر طوارئ</button>
            <button class="secondary" onclick="document.getElementById('setThemeColor').value='#d97706'">ذهبي قيادة</button>
            <button class="secondary" onclick="document.getElementById('setThemeColor').value='#059669'">أخضر تكتيكي</button>
          </div>
          <label style="font-size:12px; color:var(--muted);">رابط الديسكورد (Discord Invite)</label>
          <input id="setDiscordUrl" style="width:100%; margin:5px 0 12px;" placeholder="https://discord.gg/..." />
          <label style="font-size:12px; color:var(--muted);">رابط التيك توك (TikTok Profile)</label>
          <input id="setTiktokUrl" style="width:100%; margin:5px 0 12px;" placeholder="https://www.tiktok.com/@..." />
          <label style="font-size:12px; color:var(--muted);">رابط مقطع الفيديو أو صورة التدريب للعملاء الجدد</label>
          <input id="setMediaUrl" style="width:100%; margin:5px 0 12px;" placeholder="https://..." />
          <label style="font-size:12px; color:var(--muted);">رسالة التدريب قبل إصدار الهوية</label>
          <textarea id="setMediaNotes" rows="3" style="width:100%; margin:5px 0 12px;"></textarea>
          <button onclick="saveOwnerSettings()">💾 حفظ إعدادات النظام للجميع</button>
          <div id="setMsg" class="ok"></div>
        </div>
      </section>
    </main>
  </div>

  <div id="dutyWidget" class="duty-widget hidden">
    <div class="duty-head" id="dutyDragHandle">
      <span>📻 المباشرون والموجات</span>
      <div style="display:flex; gap:4px;">
        <button class="secondary" style="padding:2px 6px; font-size:10px;" onclick="flipDutySide()" title="نقل يمين / يسار">⇄</button>
        <button class="secondary" style="padding:2px 6px; font-size:10px;" onclick="toggleDutyBody()">−</button>
      </div>
    </div>
    <div class="duty-body" id="dutyBody">
      <div class="radio-box">
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px; font-size:11px;">
          <span>موجتك الحالية:</span>
          <span class="freq-pill" id="myFreqPill">1.0</span>
        </div>
        <div style="display:flex; gap:4px;">
          <select id="quickFreq" style="flex:1; padding:5px; font-size:11.5px;" onchange="quickSetFreq(this.value)"></select>
          <button class="secondary" style="padding:5px 8px; font-size:11px;" id="quickAudioBtn" onclick="toggleRadioAudio()">🔇</button>
        </div>
      </div>
      <div id="dutyList"></div>
    </div>
  </div>

  <script>
    let me = null;
    let settings = {
      discord_url: "https://discord.gg/hm4x5drWU",
      tiktok_url: "https://www.tiktok.com/@fbi.hq1?_r=1&_t=ZS-9CQAADDoBW8"
    };
    let currentSection = "dash";
    let audioCtx = null;
    let radioOn = false;
    let noiseNode = null;

    const FBI_GROUPS = [
      { id: "core", ar: "العمليات الأساسية", en: "Core Ops", open: true, items: [
        ["dash", "لوحة القيادة", "Dashboard", "core"], ["cases", "القضايا الفدرالية", "Federal Cases", "core"],
        ["undercover", "الأندركفر (السرية)", "Undercover Ops", "core"], ["radio", "الراديو والموجات", "Radio (1.0-5.5)", "core"],
        ["idcard", "هويتي الفدرالية", "Federal ID", "core"], ["inbox", "الخاص (الرسائل)", "Private Inbox", "core"]
      ]},
      { id: "cmd", ar: "القيادة العليا (HQ)", en: "High Command", open: false, items: [
        ["dir_office", "مكتب المدير العام", "Director Office", "div"], ["dep_office", "مكتب نائب المدير", "Deputy Director Office", "div"],
        ["hq_orders", "الأوامر والتعاميم", "HQ Directives", "div"], ["hq_briefing", "الإيجاز اليومي", "Daily Briefing", "div"],
        ["hq_strategy", "التخطيط الاستراتيجي", "Strategic Planning", "div"], ["hq_budget", "الميزانية والتجهيزات", "Budget & Assets", "div"],
        ["hq_insp", "التفتيش الداخلي", "Inspection Div", "div"], ["hq_ia", "الشؤون الداخلية", "Internal Affairs", "div"]
      ]},
      { id: "intel", ar: "الاستخبارات والمكافحة", en: "Intelligence", open: false, items: [
        ["int_dir", "مديرية الاستخبارات", "Intel Directorate", "div"], ["int_humint", "الاستخبارات البشرية", "HUMINT", "div"],
        ["int_sigint", "استخبارات الإشارة", "SIGINT", "div"], ["int_osint", "المصادر المفتوحة", "OSINT", "div"],
        ["int_ct", "مكافحة الإرهاب", "Counterterrorism", "div"], ["int_ci", "مكافحة التجسس", "Counterintelligence", "div"],
        ["int_wmd", "أسلحة الدمار الشامل", "WMD Directorate", "div"], ["int_threat", "تحليل التهديدات", "Threat Analysis", "div"],
        ["int_watch", "قائمة المراقبة", "Watchlist", "div"]
      ]},
      { id: "cyber", ar: "الوحدة السيبرانية", en: "Cyber Division", open: false, items: [
        ["cy_ops", "العمليات السيبرانية", "Cyber Ops", "div"], ["cy_forensics", "الأدلة الرقمية", "Digital Forensics", "div"],
        ["cy_malware", "تحليل البرمجيات", "Malware Lab", "div"], ["cy_darkweb", "رصد الدارك ويب", "Dark Web Unit", "div"],
        ["cy_crypto", "تتبع العملات الرقمية", "Crypto Tracing", "div"], ["cy_network", "أمن الشبكات", "Network Defense", "div"],
        ["cy_intrusion", "تحقيقات الاختراق", "Intrusion Cases", "div"], ["cy_signal", "فك التشفير", "Decryption Cell", "div"]
      ]},
      { id: "cid", ar: "التحقيقات الجنائية (CID)", en: "Criminal Inv.", open: false, items: [
        ["cid_major", "الجرائم الكبرى", "Major Crimes", "div"], ["cid_org", "الجريمة المنظمة", "Organized Crime", "div"],
        ["cid_narco", "مكافحة المخدرات", "Narcotics", "div"], ["cid_arms", "تهريب الأسلحة", "Arms Trafficking", "div"],
        ["cid_fin", "الجرائم المالية", "Financial Crimes", "div"], ["cid_fraud", "الاحتيال والفساد", "Fraud & Corruption", "div"],
        ["cid_gang", "وحدة العصابات", "Gang Task Force", "div"], ["cid_kidnap", "الخطف والفدية", "Kidnapping", "div"],
        ["cid_homicide", "جرائم القتل", "Homicide Support", "div"]
      ]},
      { id: "tac", ar: "العمليات التكتيكية (CIRG)", en: "Tactical / CIRG", open: false, items: [
        ["tac_hrt", "فريق إنقاذ الرهائن", "HRT Team", "div"], ["tac_swat", "الفرق الخاصة SWAT", "SWAT Units", "div"],
        ["tac_cnt", "فريق التفاوض", "Crisis Negotiation", "div"], ["tac_air", "الدعم الجوي", "Aviation Unit", "div"],
        ["tac_k9", "وحدة K9", "K9 Unit", "div"], ["tac_eod", "تفكيك المتفجرات", "Bomb Squad / EOD", "div"],
        ["tac_snipe", "الدعم الدقيق", "Precision Support", "div"], ["tac_raid", "ملفات المداهمات", "Raid Planning", "div"],
        ["tac_armory", "مستودع الأسلحة", "Armory & Gear", "div"]
      ]},
      { id: "lab", ar: "المختبر والأدلة والدعم", en: "Lab & Support", open: false, items: [
        ["lab_dna", "مختبر DNA", "DNA Lab", "div"], ["lab_ball", "فحص المقذوفات", "Ballistics", "div"],
        ["lab_fp", "البصمات", "Fingerprints", "div"], ["lab_evid", "خزنة الأدلة", "Evidence Vault", "div"],
        ["lab_acad", "أكاديمية كوانتيكو", "Quantico Academy", "div"], ["lab_train", "التدريب والتأهيل", "Training Records", "div"],
        ["lab_med", "الوحدة الطبية", "Medical Support", "div"], ["lab_fleet", "أسطول المركبات", "Fleet Management", "div"],
        ["lab_comms", "هندسة الاتصالات", "Comms Engineering", "div"]
      ]},
      { id: "min", ar: "الوزارات والتنسيق الحكومي", en: "Ministries Liaison", open: false, items: [
        ["min_portal", "بوابة الوزارات", "Ministries Portal", "div"], ["min_interior", "تنسيق الداخلية", "Interior Liaison", "div"],
        ["min_justice", "تنسيق العدل", "Justice / DOJ", "div"], ["min_defense", "تنسيق الدفاع", "Defense Liaison", "div"],
        ["min_foreign", "تنسيق الخارجية", "Foreign Affairs", "div"], ["min_finance", "تنسيق المالية", "Finance Liaison", "div"],
        ["min_joint", "العمليات المشتركة", "Joint Operations", "div"], ["min_treaty", "الاتفاقيات والمحاضر", "Joint Agreements", "div"],
        ["min_brief", "إيجاز الوزراء", "Ministerial Briefs", "div"]
      ]},
      { id: "admin", ar: "الإدارة والصلاحيات", en: "Administration", open: true, items: [
        ["users", "لوحة الأعضاء", "Members Panel", "lead"], ["logs", "سجل التدقيق (Logs)", "Audit Logs", "owner"],
        ["settings", "الإعدادات", "Settings", "core"]
      ]}
    ];

    function launchApp(event, platform) {
      const targetUrl = platform === "discord" ? settings.discord_url : settings.tiktok_url;
      if (!targetUrl) return true;
      if (platform === "discord") {
        const inviteCode = targetUrl.split("/").pop();
        if (inviteCode && /Mobi|Android|iPhone|iPad/i.test(navigator.userAgent)) {
          event.preventDefault();
          const appScheme = "discord://-/invite/" + inviteCode;
          const startedAt = Date.now();
          window.location.href = appScheme;
          setTimeout(() => {
            if (Date.now() - startedAt < 1800) {
              window.open(targetUrl, "_blank", "noopener,noreferrer");
            }
          }, 900);
          return false;
        }
      }
      return true;
    }

    function applySocialLinks() {
      const d = settings.discord_url || "https://discord.gg/hm4x5drWU";
      const t = settings.tiktok_url || "https://www.tiktok.com/@fbi.hq1?_r=1&_t=ZS-9CQAADDoBW8";
      for (const id of ["loginDiscordLink", "sideDiscordLink"]) {
        const el = document.getElementById(id);
        if (el) el.href = d;
      }
      for (const id of ["loginTiktokLink", "sideTiktokLink"]) {
        const el = document.getElementById(id);
        if (el) el.href = t;
      }
    }

    function getFreqList() {
      const arr = [];
      for (let i = 10; i <= 55; i++) arr.push((i / 10).toFixed(1));
      return arr;
    }

    function fillFreqSelects(current) {
      const opts = getFreqList().map(f => '<option value="' + f + '"' + (f === current ? ' selected' : '') + '>' + f + ' MHz</option>').join("");
      for (const id of ["quickFreq", "prefFreq", "radioFreqSelectMain"]) {
        const el = document.getElementById(id);
        if (el) el.innerHTML = opts;
      }
      document.getElementById("myFreqPill").innerText = current || "1.0";
    }

    async function api(url, method = "GET", body = null) {
      const opts = { method, headers: { "Content-Type": "application/json" } };
      if (body) opts.body = JSON.stringify(body);
      const res = await fetch(url, opts);
      let data = {};
      try { data = await res.json(); } catch {}
      return { ok: res.ok, status: res.status, data };
    }

    function applySettings(s) {
      settings = { ...settings, ...(s || {}) };
      if (settings.theme_color) document.documentElement.style.setProperty("--accent", settings.theme_color);
      if (settings.app_name) {
        document.title = settings.app_name;
        document.getElementById("loginTitle").innerText = settings.app_name;
        document.getElementById("brandName").innerText = "🛡️ " + settings.app_name;
      }
      applySocialLinks();
    }

    function applyLanguage(lang) {
      const isEn = lang === "en";
      document.documentElement.lang = isEn ? "en" : "ar";
      document.documentElement.dir = isEn ? "ltr" : "rtl";
      document.getElementById("secSearch").placeholder = isEn ? "🔍 Search 72 divisions..." : "🔍 ابحث في 72 قسماً...";
      document.getElementById("btnLogout").innerText = isEn ? "🚪 Logout" : "🚪 تسجيل خروج";
      document.getElementById("tDashTitle").innerText = isEn ? "Central Command Dashboard" : "لوحة القيادة المركزية";
      document.getElementById("tKpiCases").innerText = isEn ? "Total Cases" : "إجمالي القضايا";
      document.getElementById("tKpiDuty").innerText = isEn ? "On Duty Now" : "المباشرون الآن";
      document.getElementById("tKpiUC").innerText = isEn ? "Active Undercover" : "مهام الأندركفر";
      document.getElementById("tKpiMsg").innerText = isEn ? "Unread Messages" : "رسائل غير مقروءة";
      document.getElementById("tMyCard").innerText = isEn ? "Your Federal ID" : "بطاقتك الفدرالية";
      document.getElementById("tSetTitle").innerText = isEn ? "⚙️ Personal Settings (All Ranks)" : "⚙️ الإعدادات الشخصية (متاحة للجميع)";
      renderSidebar();
    }

    function canSeeItem(perm) {
      if (perm === "owner") return me && me.rank === "OWNER";
      if (perm === "lead") return me && ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR"].includes(me.rank);
      return true;
    }

    function renderSidebar() {
      const q = (document.getElementById("secSearch").value || "").trim().toLowerCase();
      const isEn = me && me.lang === "en";
      const html = FBI_GROUPS.map(g => {
        const visibleItems = g.items.filter(it => {
          if (!canSeeItem(it[3])) return false;
          if (!q) return true;
          return it[1].toLowerCase().includes(q) || it[2].toLowerCase().includes(q) || it[0].toLowerCase().includes(q);
        });
        if (!visibleItems.length) return "";
        const isOpen = q ? true : g.open;
        return \`
          <div class="cat-box">
            <button class="cat-head" onclick="toggleCat('\${g.id}')">
              <span>\${isEn ? g.en : g.ar} (\${visibleItems.length})</span>
              <span>\${isOpen ? '▾' : '▸'}</span>
            </button>
            <div class="cat-items \${isOpen ? '' : 'collapsed'}" id="cat-\${g.id}">
              \${visibleItems.map(it => \`
                <button class="nav-btn \${currentSection === it[0] ? 'active' : ''}" onclick="openSection('\${it[0]}', '\${it[3]}', '\${isEn ? it[2] : it[1]}')">
                  <span>\${isEn ? it[2] : it[1]}</span>
                </button>
              \`).join("")}
            </div>
          </div>
        \`;
      }).join("");
      document.getElementById("sidebarTree").innerHTML = html;
    }

    function toggleCat(id) {
      const g = FBI_GROUPS.find(x => x.id === id);
      if (g) g.open = !g.open;
      renderSidebar();
    }

    function openSection(key, type, label) {
      currentSection = key;
      document.querySelectorAll("main section").forEach(s => s.classList.add("hidden"));
      if (type === "div") {
        document.getElementById("tab-division").classList.remove("hidden");
        document.getElementById("divTitle").innerText = "📂 " + label;
        document.getElementById("divKeyBadge").innerText = key.toUpperCase();
        loadDivRecords(key);
      } else {
        const el = document.getElementById("tab-" + key);
        if (el) el.classList.remove("hidden");
        if (key === "cases") loadCases();
        if (key === "undercover") loadUC();
        if (key === "inbox") loadInbox();
        if (key === "users") loadUsers();
        if (key === "logs") loadLogs();
        if (key === "settings") loadSettingsForm();
      }
      renderSidebar();
    }

    function initAudio() {
      if (!audioCtx) audioCtx = new (window.AudioContext || window.webkitAudioContext)();
      if (audioCtx.state === "suspended") audioCtx.resume();
    }

    function playBeep(freq, dur) {
      if (!radioOn) return;
      initAudio();
      const osc = audioCtx.createOscillator();
      const gain = audioCtx.createGain();
      osc.type = "sine";
      osc.frequency.value = freq;
      gain.gain.value = 0.08;
      osc.connect(gain);
      gain.connect(audioCtx.destination);
      osc.start();
      setTimeout(() => osc.stop(), dur);
    }

    function toggleRadioAudio() {
      radioOn = !radioOn;
      if (radioOn) {
        initAudio();
        playBeep(1180, 90);
      } else if (noiseNode) {
        noiseNode.stop(); noiseNode = null;
      }
      document.getElementById("radioPowerBtn").innerText = radioOn ? "🔊 إيقاف صوت الراديو" : "🔇 تشغيل صوت الراديو";
      document.getElementById("quickAudioBtn").innerText = radioOn ? "🔊" : "🔇";
      document.getElementById("radioStatusBadge").innerText = radioOn ? "RX ACTIVE" : "STANDBY";
    }

    function pttDown() {
      if (!radioOn) toggleRadioAudio();
      initAudio();
      playBeep(920, 70);
      const bufferSize = audioCtx.sampleRate * 2;
      const buffer = audioCtx.createBuffer(1, bufferSize, audioCtx.sampleRate);
      const data = buffer.getChannelData(0);
      for (let i = 0; i < bufferSize; i++) data[i] = (Math.random() * 2 - 1) * 0.04;
      noiseNode = audioCtx.createBufferSource();
      noiseNode.buffer = buffer;
      noiseNode.loop = true;
      noiseNode.connect(audioCtx.destination);
      noiseNode.start();
      document.getElementById("radioStatusBadge").innerText = "TX LIVE";
    }

    function pttUp() {
      if (noiseNode) { noiseNode.stop(); noiseNode = null; }
      playBeep(680, 90);
      document.getElementById("radioStatusBadge").innerText = radioOn ? "RX ACTIVE" : "STANDBY";
    }

    async function quickSetFreq(freq) {
      await api("/api/my-prefs", "POST", { radio_freq: freq, on_duty: true });
      me.radio_freq = freq;
      me.on_duty = true;
      fillFreqSelects(freq);
      if (radioOn) playBeep(1320, 65);
      loadDutyList();
    }

    async function setRadioFreqFromMain() {
      await quickSetFreq(document.getElementById("radioFreqSelectMain").value);
    }

    function flipDutySide() {
      const w = document.getElementById("dutyWidget");
      w.classList.toggle("left-side");
      w.style.top = ""; w.style.bottom = "18px"; w.style.left = ""; w.style.right = "";
      const side = w.classList.contains("left-side") ? "left" : "right";
      api("/api/my-prefs", "POST", { panel_side: side });
    }

    function toggleDutyBody() {
      document.getElementById("dutyBody").classList.toggle("hidden");
    }

    (function makeDraggable() {
      const w = document.getElementById("dutyWidget");
      const h = document.getElementById("dutyDragHandle");
      let dragging = false, sx = 0, sy = 0, lx = 0, ly = 0;
      h.addEventListener("mousedown", (e) => {
        if (e.target.tagName === "BUTTON") return;
        dragging = true;
        const rect = w.getBoundingClientRect();
        sx = e.clientX; sy = e.clientY; lx = rect.left; ly = rect.top;
        w.classList.remove("left-side");
        w.style.bottom = "auto"; w.style.right = "auto";
        w.style.left = lx + "px"; w.style.top = ly + "px";
      });
      document.addEventListener("mousemove", (e) => {
        if (!dragging) return;
        w.style.left = (lx + e.clientX - sx) + "px";
        w.style.top = (ly + e.clientY - sy) + "px";
      });
      document.addEventListener("mouseup", () => { dragging = false; });
    })();

    async function loadDutyList() {
      const res = await api("/api/duty-list");
      const rows = res.ok ? res.data : [];
      document.getElementById("kpiDuty").innerText = rows.length;
      document.getElementById("dutyList").innerHTML = rows.length
        ? rows.map(u => \`
          <div class="duty-item">
            <div>
              <div><b>\${u.full_name || u.username}</b></div>
              <small style="color:var(--muted);">\${u.rank}</small>
            </div>
            <span class="freq-pill">\${u.radio_freq || '1.0'}</span>
          </div>
        \`).join("")
        : '<small style="color:var(--muted);">لا يوجد مباشرون حالياً</small>';
    }

    function buildIdCardHtml(u) {
      const photo = u.id_photo
        ? '<img class="id-photo" src="' + u.id_photo + '" onerror="this.style.display=\\'none\\'" />'
        : '<div class="id-photo">🕵️</div>';
      const bCls = u.rank === "OWNER" ? "badge-owner" : (["MINISTER","DEPUTY_MINISTER"].includes(u.rank) ? "badge-min" : "");
      return \`
        <div class="id-card">
          <div class="id-card-top">
            <div>
              <div style="font-size:10px; opacity:0.8; letter-spacing:1px;">OFFICIAL FEDERAL ID</div>
              <div style="font-weight:800; font-size:14px;">\${settings.app_name || 'FBI COMMAND'}</div>
            </div>
            <span class="badge \${bCls}">\${u.rank}</span>
          </div>
          <div class="id-card-body">
            \${photo}
            <div style="line-height:1.7; font-size:12.5px;">
              <div><span style="opacity:0.75;">الاسم:</span> <b>\${u.full_name || u.username}</b></div>
              <div><span style="opacity:0.75;">الدخول:</span> \${u.username}</div>
              <div><span style="opacity:0.75;">الشارة:</span> <b>\${u.badge_number || 'PENDING'}</b></div>
              <div><span style="opacity:0.75;">الموجة:</span> \${u.radio_freq || '1.0'} MHz</div>
            </div>
          </div>
        </div>
      \`;
    }

    function renderMediaHtml(url) {
      if (!url) return "";
      if (url.match(/\\.(png|jpe?g|webp|gif)(\\?.*)?$/i)) return '<img src="' + url + '" style="width:100%; border-radius:8px; max-height:240px; object-fit:cover;" />';
      if (url.match(/\\.mp4(\\?.*)?$/i)) return '<video src="' + url + '" controls style="width:100%; border-radius:8px; max-height:240px;"></video>';
      if (url.includes("youtube.com/watch?v=")) {
        const vid = url.split("v=")[1].split("&")[0];
        return '<iframe style="width:100%; height:240px; border:0; border-radius:8px;" src="https://www.youtube.com/embed/' + vid + '" allowfullscreen></iframe>';
      }
      return '<a href="' + url + '" target="_blank" style="color:var(--accent);">🔗 فتح رابط التدريب</a>';
    }

    async function boot() {
      const sRes = await api("/api/public-settings");
      if (sRes.ok) applySettings(sRes.data);
      const mRes = await api("/api/me");
      if (!mRes.ok) {
        document.getElementById("loginView").classList.remove("hidden");
        return;
      }
      me = mRes.data;
      document.getElementById("loginView").classList.add("hidden");

      if (!me.onboarded && me.rank !== "OWNER") {
        document.getElementById("onboardView").classList.remove("hidden");
        document.getElementById("onboardNotes").innerText = settings.training_notes || "";
        document.getElementById("onboardMedia").innerHTML = renderMediaHtml(settings.training_media_url);
        return;
      }

      document.getElementById("appView").classList.remove("hidden");
      document.getElementById("dutyWidget").classList.remove("hidden");
      if (me.panel_side === "left") document.getElementById("dutyWidget").classList.add("left-side");
      document.getElementById("meSummary").innerText = me.username + " • " + me.rank;
      fillFreqSelects(me.radio_freq || "1.0");
      applyLanguage(me.lang || "ar");
      document.getElementById("myIdCard").innerHTML = buildIdCardHtml(me);
      document.getElementById("dashCardPreview").innerHTML = buildIdCardHtml(me);
      await Promise.all([loadCases(), loadUC(), loadInbox(), loadDutyList()]);
      setInterval(loadDutyList, 12000);
    }

    document.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !document.getElementById("loginView").classList.contains("hidden")) login();
    });

    async function login() {
      const username = document.getElementById("loginUser").value.trim();
      const password = document.getElementById("loginPass").value;
      const res = await api("/api/login", "POST", { username, password });
      if (!res.ok) {
        document.getElementById("loginErr").innerText = "ACCESS DENIED — " + (res.data.error || "خطأ في الدخول");
        return;
      }
      location.reload();
    }

    async function logout() {
      await api("/api/logout", "POST");
      location.reload();
    }

    async function completeOnboarding() {
      const full_name = document.getElementById("obFullName").value.trim();
      const division = document.getElementById("obDivision").value;
      const id_photo = document.getElementById("obPhoto").value.trim();
      if (!full_name) { document.getElementById("obErr").innerText = "اكتب اسمك الكامل"; return; }
      const res = await api("/api/onboarding", "POST", { full_name, division, id_photo });
      if (!res.ok) { document.getElementById("obErr").innerText = res.data.error || "خطأ"; return; }
      location.reload();
    }

    async function loadCases() {
      const res = await api("/api/cases");
      const rows = res.ok ? res.data : [];
      document.getElementById("kpiCases").innerText = rows.length;
      document.getElementById("casesTable").innerHTML = rows.map(c => \`
        <tr>
          <td><b>\${c.case_code}</b></td><td>\${c.title}</td><td>\${c.suspect}</td>
          <td><span class="badge \${c.status === 'OPEN' ? 'badge-open' : 'badge-closed'}">\${c.status}</span></td>
          <td>\${c.created_by || '-'}</td>
          <td>
            <button class="secondary" onclick="toggleCase(\${c.id}, '\${c.status === 'OPEN' ? 'CLOSED' : 'OPEN'}')">\${c.status === 'OPEN' ? 'إغلاق' : 'فتح'}</button>
            \${me.rank === 'OWNER' ? \`<button class="danger" onclick="deleteCase(\${c.id})">حذف</button>\` : ''}
          </td>
        </tr>
      \`).join("");
    }
    async function addCase() {
      const case_code = document.getElementById("caseCode").value.trim();
      const title = document.getElementById("caseTitle").value.trim();
      const suspect = document.getElementById("caseSuspect").value.trim() || "غير محدد";
      if (!case_code || !title) return alert("اكتب رمز القضية وعنوانها");
      await api("/api/cases", "POST", { case_code, title, suspect });
      loadCases();
    }
    async function toggleCase(id, status) { await api("/api/cases/" + id, "PATCH", { status }); loadCases(); }
    async function deleteCase(id) { if (!confirm("حذف؟")) return; await api("/api/cases/" + id, "DELETE"); loadCases(); }

    async function loadDivRecords(key) {
      const res = await api("/api/divisions/" + encodeURIComponent(key));
      const rows = res.ok ? res.data : [];
      document.getElementById("divTable").innerHTML = rows.map(r => \`
        <tr>
          <td><b>\${r.ref_code || '-'}</b></td><td>\${r.title}</td>
          <td><span class="badge">\${r.status}</span></td><td>\${r.notes || '-'}</td><td>\${r.created_by || '-'}</td>
          <td>\${me.rank === 'OWNER' ? \`<button class="danger" onclick="delDivRecord('\${key}', \${r.id})">حذف</button>\` : '—'}</td>
        </tr>
      \`).join("");
    }
    async function addDivRecord() {
      const title = document.getElementById("divRecTitle").value.trim();
      if (!title) return alert("اكتب عنوان السجل");
      await api("/api/divisions/" + encodeURIComponent(currentSection), "POST", {
        title,
        ref_code: document.getElementById("divRecCode").value.trim(),
        status: document.getElementById("divRecStatus").value,
        notes: document.getElementById("divRecNotes").value.trim()
      });
      document.getElementById("divRecTitle").value = "";
      document.getElementById("divRecCode").value = "";
      document.getElementById("divRecNotes").value = "";
      loadDivRecords(currentSection);
    }
    async function delDivRecord(key, id) { await api("/api/divisions/" + encodeURIComponent(key) + "/" + id, "DELETE"); loadDivRecords(key); }

    async function loadUC() {
      const res = await api("/api/undercover");
      const rows = res.ok ? res.data : [];
      document.getElementById("kpiUC").innerText = rows.filter(r => r.status === "ACTIVE").length;
      document.getElementById("ucTable").innerHTML = rows.map(u => \`
        <tr>
          <td><b>\${u.agent_username}</b></td><td>\${u.cover_name}</td><td>\${u.target_org}</td>
          <td><span class="badge badge-\${u.status.toLowerCase()}">\${u.status}</span></td><td>\${u.notes || '-'}</td>
          <td>
            <select onchange="updateUC(\${u.id}, this.value)">
              <option value="ACTIVE" \${u.status === 'ACTIVE' ? 'selected' : ''}>ACTIVE</option>
              <option value="COMPROMISED" \${u.status === 'COMPROMISED' ? 'selected' : ''}>COMPROMISED</option>
              <option value="EXTRACTED" \${u.status === 'EXTRACTED' ? 'selected' : ''}>EXTRACTED</option>
            </select>
          </td>
        </tr>
      \`).join("");
    }
    async function addUC() {
      await api("/api/undercover", "POST", {
        agent_username: document.getElementById("ucAgent").value.trim(),
        cover_name: document.getElementById("ucCover").value.trim(),
        target_org: document.getElementById("ucTarget").value.trim(),
        notes: document.getElementById("ucNotes").value.trim()
      });
      loadUC();
    }
    async function updateUC(id, status) { await api("/api/undercover/" + id, "PATCH", { status }); loadUC(); }

    async function loadInbox() {
      const res = await api("/api/messages");
      const rows = res.ok ? res.data : [];
      document.getElementById("kpiMsg").innerText = rows.filter(m => !m.is_read).length;
      document.getElementById("inboxList").innerHTML = rows.length
        ? rows.map(m => \`
          <div class="msg-item \${m.is_read ? '' : 'unread'}">
            <div style="display:flex; justify-content:space-between;"><b>\${m.title}</b><small style="color:var(--muted);">\${new Date(m.created_at).toLocaleString('ar-SA')}</small></div>
            <div class="msg-body">\${m.body}</div>
          </div>
        \`).join("")
        : '<p style="color:var(--muted);">لا توجد رسائل.</p>';
    }
    async function markAllRead() { await api("/api/messages/read", "POST"); loadInbox(); }

    async function loadUsers() {
      const res = await api("/api/users");
      if (!res.ok) return;
      const rows = res.data;
      const ranks = ["CADET","AGENT","SENIOR","SUPERVISOR","COMMANDER","DEPUTY_DIRECTOR","FBI_DIRECTOR","DEPUTY_MINISTER","MINISTER","OWNER"];
      document.getElementById("usersTable").innerHTML = rows.map(u => \`
        <tr>
          <td><b>\${u.username}</b></td>
          <td>\${u.full_name || '-'}<br><small style="color:var(--muted);">\${u.badge_number || 'PENDING'}</small></td>
          <td><span class="badge \${u.rank === 'OWNER' ? 'badge-owner' : (['MINISTER','DEPUTY_MINISTER'].includes(u.rank) ? 'badge-min' : '')}">\${u.rank}</span></td>
          <td><span class="freq-pill">\${u.radio_freq || '1.0'}</span></td>
          <td><select onchange="updateRank(\${u.id}, this.value)">\${ranks.map(r => '<option value="' + r + '"' + (u.rank === r ? ' selected' : '') + '>' + r + '</option>').join("")}</select></td>
          <td>\${u.username !== me.username ? \`<button class="danger" onclick="deleteUser(\${u.id})">حذف</button>\` : '—'}</td>
        </tr>
      \`).join("");
    }
    async function addUser() {
      const res = await api("/api/users", "POST", {
        username: document.getElementById("newUser").value.trim(),
        password: document.getElementById("newPass").value,
        rank: document.getElementById("newRank").value
      });
      if (!res.ok) return alert(res.data.error);
      document.getElementById("newUser").value = "";
      document.getElementById("newPass").value = "";
      loadUsers();
    }
    async function updateRank(id, rank) { await api("/api/users/" + id, "PATCH", { rank }); loadUsers(); }
    async function deleteUser(id) { if (!confirm("حذف؟")) return; await api("/api/users/" + id, "DELETE"); loadUsers(); }

    async function loadLogs() {
      const res = await api("/api/logs");
      const rows = res.ok ? res.data : [];
      document.getElementById("logsTable").innerHTML = rows.map(l => \`
        <tr>
          <td style="color:var(--muted); white-space:nowrap;">\${new Date(l.created_at).toLocaleString('ar-SA')}</td>
          <td><b>\${l.actor}</b></td><td><span class="badge">\${l.action}</span></td><td>\${l.details || '-'}</td>
        </tr>
      \`).join("");
    }

    function loadSettingsForm() {
      document.getElementById("prefLang").value = me.lang || "ar";
      document.getElementById("prefSide").value = me.panel_side || "right";
      document.getElementById("prefDuty").value = String(Boolean(me.on_duty));
      fillFreqSelects(me.radio_freq || "1.0");
      if (me.rank === "OWNER") {
        document.getElementById("ownerSettingsCard").classList.remove("hidden");
        document.getElementById("setAppName").value = settings.app_name || "";
        document.getElementById("setThemeColor").value = settings.theme_color || "#2563eb";
        document.getElementById("setDiscordUrl").value = settings.discord_url || "";
        document.getElementById("setTiktokUrl").value = settings.tiktok_url || "";
        document.getElementById("setMediaUrl").value = settings.training_media_url || "";
        document.getElementById("setMediaNotes").value = settings.training_notes || "";
      }
    }

    async function saveMyPrefs() {
      const payload = {
        lang: document.getElementById("prefLang").value,
        panel_side: document.getElementById("prefSide").value,
        on_duty: document.getElementById("prefDuty").value === "true",
        radio_freq: document.getElementById("prefFreq").value
      };
      const res = await api("/api/my-prefs", "POST", payload);
      if (res.ok) {
        me = { ...me, ...payload };
        applyLanguage(me.lang);
        fillFreqSelects(me.radio_freq);
        const w = document.getElementById("dutyWidget");
        w.classList.toggle("left-side", me.panel_side === "left");
        loadDutyList();
        document.getElementById("prefMsg").innerText = "✅ تم حفظ إعداداتك";
      }
    }

    async function saveOwnerSettings() {
      const payload = {
        app_name: document.getElementById("setAppName").value.trim() || "FBI COMMAND TERMINAL",
        theme_color: document.getElementById("setThemeColor").value,
        discord_url: sanitizeExternalUrl(document.getElementById("setDiscordUrl").value, DEFAULT_DISCORD_URL),
        tiktok_url: sanitizeExternalUrl(document.getElementById("setTiktokUrl").value, DEFAULT_TIKTOK_URL),
        training_media_url: document.getElementById("setMediaUrl").value.trim(),
        training_notes: document.getElementById("setMediaNotes").value.trim()
      };
      const res = await api("/api/settings", "POST", payload);
      if (res.ok) {
        applySettings(payload);
        document.getElementById("setMsg").innerText = "✅ تم تحديث إعدادات النظام والروابط";
      }
    }

    boot();
  </script>
</body>
</html>`;

const server = http.createServer(async (req, res) => {
  const url = req.url.split("?")[0];

  if (url === "/" && req.method === "GET") {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    return res.end(HTML_PAGE);
  }

  try {
    if (url === "/api/public-settings" && req.method === "GET") {
      return sendJson(res, 200, await getSettings());
    }

    if (url === "/api/login" && req.method === "POST") {
      const { username, password } = await parseBody(req);
      const q = await pool.query("SELECT * FROM fbi_users WHERE username = $1", [username]);
      if (q.rows.length === 0 || q.rows[0].password_hash !== hashPass(password || "")) {
        return sendJson(res, 401, { error: "اسم المستخدم أو كلمة المرور غير صحيحة" });
      }
      const u = q.rows[0];
      const token = crypto.randomBytes(24).toString("hex");
      sessions.set(token, { id: u.id, username: u.username, rank: u.rank });
      await pool.query("UPDATE fbi_users SET on_duty = TRUE, last_seen = CURRENT_TIMESTAMP WHERE id = $1", [u.id]);
      await logAudit(u.username, "LOGIN", "دخول للطرفية (" + u.rank + ")");
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Set-Cookie": `fbi_token=${token}; HttpOnly; Path=/; SameSite=Lax`
      });
      return res.end(JSON.stringify({ ok: true }));
    }

    if (url === "/api/logout" && req.method === "POST") {
      const s = getSession(req);
      if (s) {
        await pool.query("UPDATE fbi_users SET on_duty = FALSE WHERE id = $1", [s.id]);
        await logAudit(s.username, "LOGOUT", "تسجيل خروج");
      }
      res.writeHead(200, { "Set-Cookie": "fbi_token=; HttpOnly; Path=/; Max-Age=0" });
      return res.end(JSON.stringify({ ok: true }));
    }

    const session = getSession(req);
    if (!session) return sendJson(res, 401, { error: "Unauthorized" });

    const meQ = await pool.query(
      "SELECT id, username, rank, full_name, badge_number, division, id_photo, onboarded, radio_freq, on_duty, lang, panel_side FROM fbi_users WHERE id = $1",
      [session.id]
    );
    if (meQ.rows.length === 0) return sendJson(res, 401, { error: "Unauthorized" });
    const me = meQ.rows[0];

    if (url === "/api/me" && req.method === "GET") return sendJson(res, 200, me);

    if (url === "/api/my-prefs" && req.method === "POST") {
      const b = await parseBody(req);
      const lang = b.lang === "en" ? "en" : (b.lang === "ar" ? "ar" : me.lang);
      const panel_side = b.panel_side === "left" ? "left" : (b.panel_side === "right" ? "right" : me.panel_side);
      const on_duty = typeof b.on_duty === "boolean" ? b.on_duty : me.on_duty;
      const radio_freq = typeof b.radio_freq === "string" ? b.radio_freq : me.radio_freq;
      await pool.query(
        "UPDATE fbi_users SET lang=$1, panel_side=$2, on_duty=$3, radio_freq=$4, last_seen=CURRENT_TIMESTAMP WHERE id=$5",
        [lang, panel_side, on_duty, radio_freq, me.id]
      );
      return sendJson(res, 200, { ok: true });
    }

    if (url === "/api/duty-list" && req.method === "GET") {
      const q = await pool.query(
        "SELECT username, full_name, rank, radio_freq FROM fbi_users WHERE on_duty = TRUE ORDER BY radio_freq ASC, username ASC"
      );
      return sendJson(res, 200, q.rows);
    }

    if (url === "/api/onboarding" && req.method === "POST") {
      const { full_name, division, id_photo } = await parseBody(req);
      const badge_number = "FBI-" + String(1000 + me.id) + "-" + crypto.randomBytes(1).toString("hex").toUpperCase();
      await pool.query(
        "UPDATE fbi_users SET full_name=$1, division=$2, id_photo=$3, badge_number=$4, onboarded=TRUE WHERE id=$5",
        [full_name, division || "FIELD OPS", id_photo || "", badge_number, me.id]
      );
      await sendPrivateMsg(
        me.username,
        "🪪 هويتك الفدرالية الرسمية",
        `الاسم: ${full_name}\nاسم الدخول: ${me.username}\nالرتبة: ${me.rank}\nرقم الشارة: ${badge_number}`
      );
      await logAudit(me.username, "ONBOARDING_ID", badge_number);
      return sendJson(res, 200, { ok: true });
    }

    if (url === "/api/messages" && req.method === "GET") {
      const q = await pool.query("SELECT * FROM fbi_messages WHERE to_username=$1 ORDER BY id DESC", [me.username]);
      return sendJson(res, 200, q.rows);
    }
    if (url === "/api/messages/read" && req.method === "POST") {
      await pool.query("UPDATE fbi_messages SET is_read=TRUE WHERE to_username=$1", [me.username]);
      return sendJson(res, 200, { ok: true });
    }

    if (url === "/api/cases" && req.method === "GET") {
      const q = await pool.query("SELECT * FROM fbi_cases ORDER BY id DESC");
      return sendJson(res, 200, q.rows);
    }
    if (url === "/api/cases" && req.method === "POST") {
      const { case_code, title, suspect } = await parseBody(req);
      await pool.query("INSERT INTO fbi_cases (case_code, title, suspect, created_by) VALUES ($1,$2,$3,$4)", [case_code, title, suspect, me.username]);
      await logAudit(me.username, "CASE_OPEN", case_code);
      return sendJson(res, 201, { ok: true });
    }
    if (url.startsWith("/api/cases/") && req.method === "PATCH") {
      const id = url.split("/").pop();
      const { status } = await parseBody(req);
      await pool.query("UPDATE fbi_cases SET status=$1 WHERE id=$2", [status, id]);
      return sendJson(res, 200, { ok: true });
    }
    if (url.startsWith("/api/cases/") && req.method === "DELETE") {
      if (me.rank !== "OWNER") return sendJson(res, 403, { error: "Forbidden" });
      await pool.query("DELETE FROM fbi_cases WHERE id=$1", [url.split("/").pop()]);
      return sendJson(res, 200, { ok: true });
    }

    if (url.startsWith("/api/divisions/")) {
      const parts = url.split("/").filter(Boolean);
      const sectionKey = decodeURIComponent(parts[2] || "");
      if (req.method === "GET") {
        const q = await pool.query("SELECT * FROM fbi_division_records WHERE section_key=$1 ORDER BY id DESC", [sectionKey]);
        return sendJson(res, 200, q.rows);
      }
      if (req.method === "POST") {
        const { title, ref_code, status, notes } = await parseBody(req);
        await pool.query(
          "INSERT INTO fbi_division_records (section_key, title, ref_code, status, notes, created_by) VALUES ($1,$2,$3,$4,$5,$6)",
          [sectionKey, title, ref_code || "", status || "ACTIVE", notes || "", me.username]
        );
        await logAudit(me.username, "DIV_RECORD", sectionKey + ": " + title);
        return sendJson(res, 201, { ok: true });
      }
      if (req.method === "DELETE" && parts[3]) {
        if (me.rank !== "OWNER") return sendJson(res, 403, { error: "Forbidden" });
        await pool.query("DELETE FROM fbi_division_records WHERE id=$1", [parts[3]]);
        return sendJson(res, 200, { ok: true });
      }
    }

    if (url === "/api/undercover" && req.method === "GET") {
      const q = await pool.query("SELECT * FROM fbi_undercover ORDER BY id DESC");
      return sendJson(res, 200, q.rows);
    }
    if (url === "/api/undercover" && req.method === "POST") {
      const { agent_username, cover_name, target_org, notes } = await parseBody(req);
      await pool.query("INSERT INTO fbi_undercover (agent_username, cover_name, target_org, notes, created_by) VALUES ($1,$2,$3,$4,$5)", [agent_username, cover_name, target_org, notes || "", me.username]);
      await sendPrivateMsg(agent_username, "🕵️ تكليف أندركفر", `الاسم الحركي: ${cover_name}\nالهدف: ${target_org}`);
      return sendJson(res, 201, { ok: true });
    }
    if (url.startsWith("/api/undercover/") && req.method === "PATCH") {
      const { status } = await parseBody(req);
      await pool.query("UPDATE fbi_undercover SET status=$1 WHERE id=$2", [status, url.split("/").pop()]);
      return sendJson(res, 200, { ok: true });
    }

    if (url === "/api/logs" && req.method === "GET") {
      if (me.rank !== "OWNER") return sendJson(res, 403, { error: "Owner only" });
      const q = await pool.query("SELECT * FROM fbi_audit_logs ORDER BY id DESC LIMIT 200");
      return sendJson(res, 200, q.rows);
    }
    if (url === "/api/settings" && req.method === "POST") {
      if (me.rank !== "OWNER") return sendJson(res, 403, { error: "Owner only" });
      const body = await parseBody(req);
      const cleanBody = {
        ...body,
        discord_url: typeof body.discord_url === "string" ? sanitizeExternalUrl(body.discord_url, DEFAULT_DISCORD_URL) : undefined,
        tiktok_url: typeof body.tiktok_url === "string" ? sanitizeExternalUrl(body.tiktok_url, DEFAULT_TIKTOK_URL) : undefined
      };
      for (const key of ["app_name", "theme_color", "discord_url", "tiktok_url", "training_media_url", "training_notes"]) {
        if (typeof cleanBody[key] === "string") {
          await pool.query("INSERT INTO fbi_settings (key, value) VALUES ($1,$2) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value", [key, cleanBody[key]]);
        }
      }
      await logAudit(me.username, "SETTINGS_UPDATE", "تحديث إعدادات النظام والروابط");
      return sendJson(res, 200, { ok: true });
    }

    if (url.startsWith("/api/users")) {
      if (!HIGH_LEADERSHIP.has(me.rank)) return sendJson(res, 403, { error: "Leadership only" });
      if (url === "/api/users" && req.method === "GET") {
        const q = await pool.query("SELECT id, username, rank, full_name, badge_number, radio_freq, created_at FROM fbi_users ORDER BY id ASC");
        return sendJson(res, 200, q.rows);
      }
      if (url === "/api/users" && req.method === "POST") {
        const { username, password, rank } = await parseBody(req);
        try {
          await pool.query("INSERT INTO fbi_users (username, password_hash, rank, onboarded) VALUES ($1,$2,$3,FALSE)", [username, hashPass(password), rank || "CADET"]);
          await logAudit(me.username, "USER_CREATE", username + " (" + (rank || "CADET") + ")");
          return sendJson(res, 201, { ok: true });
        } catch {
          return sendJson(res, 400, { error: "اسم المستخدم موجود مسبقاً" });
        }
      }
      if (url.startsWith("/api/users/") && req.method === "PATCH") {
        const { rank } = await parseBody(req);
        await pool.query("UPDATE fbi_users SET rank=$1 WHERE id=$2", [rank, url.split("/").pop()]);
        return sendJson(res, 200, { ok: true });
      }
      if (url.startsWith("/api/users/") && req.method === "DELETE") {
        await pool.query("DELETE FROM fbi_users WHERE id=$1", [url.split("/").pop()]);
        return sendJson(res, 200, { ok: true });
      }
    }

    sendJson(res, 404, { error: "Not found" });
  } catch (err) {
    console.error("Server error:", err);
    sendJson(res, 500, { error: "Internal server error" });
  }
});

initDB()
  .then(() => {
    server.listen(PORT, () => {
      console.log(`FBI Terminal v3.1 (72 divisions + Radio 1.0-5.5 + Social Links) running on port ${PORT}`);
    });
  })
  .catch((err) => {
    console.error("Database connection failed:", err.message);
    process.exit(1);
  });
