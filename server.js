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
const EMERGENCY_SENDERS = new Set(["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "MINISTER", "DEPUTY_MINISTER"]);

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
  await pool.query(`ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS duty_seconds INTEGER DEFAULT 0;`);
  await pool.query(`ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS duty_started_at TIMESTAMP NULL;`);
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

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_alerts (
      id SERIAL PRIMARY KEY,
      level VARCHAR(20) NOT NULL DEFAULT 'CRITICAL',
      title TEXT NOT NULL,
      message TEXT NOT NULL,
      sector VARCHAR(60) DEFAULT 'SECTOR-01',
      active BOOLEAN DEFAULT TRUE,
      created_by VARCHAR(50),
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_radar_pings (
      id SERIAL PRIMARY KEY,
      label TEXT NOT NULL,
      sector VARCHAR(40) NOT NULL,
      angle REAL NOT NULL,
      radius REAL NOT NULL,
      threat VARCHAR(20) NOT NULL DEFAULT 'ALERT',
      created_by VARCHAR(50),
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);

  const defaults = [
    ["app_name", "FBI COMMAND"],
    ["theme_color", "#dc2626"],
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
      "INSERT INTO fbi_users (username, password_hash, rank, full_name, badge_number, division, onboarded, on_duty, duty_started_at) VALUES ($1, $2, 'OWNER', 'Edward Mark', 'FBI-0001', 'HIGH COMMAND', TRUE, TRUE, CURRENT_TIMESTAMP)",
      [OWNER_USER, hashPass(OWNER_PASS)]
    );
  } else {
    await pool.query("UPDATE fbi_users SET onboarded = TRUE WHERE username = $1 AND onboarded IS NULL", [OWNER_USER]);
  }
}

async function getSettings() {
  const q = await pool.query("SELECT key, value FROM fbi_settings");
  const obj = {
    app_name: "FBI COMMAND",
    theme_color: "#dc2626",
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
    :root {
      --accent: #dc2626;
      --silver: #cbd5e1;
      --bg: #06070a;
      --panel: #0d0f15;
      --panel-2: #090a0e;
      --border: #222733;
      --text: #f1f5f9;
      --muted: #94a3b8;
    }
    * { box-sizing: border-box; font-family: system-ui, -apple-system, 'Segoe UI', sans-serif; }
    body { margin: 0; background: var(--bg); color: var(--text); min-height: 100vh; overflow-x: hidden; }
    .hidden { display: none !important; }
    input, select, textarea, button, a.btn-link {
      padding: 9px 12px; border-radius: 6px; border: 1px solid #2b303c;
      background: #0a0c12; color: #fff; font-size: 13px; outline: none; text-decoration: none;
    }
    input:focus, select:focus, textarea:focus { border-color: var(--accent); box-shadow: 0 0 0 2px color-mix(in srgb, var(--accent) 28%, transparent); }
    button, a.btn-link { background: var(--accent); border: none; cursor: pointer; font-weight: 700; transition: 0.2s; display: inline-flex; align-items: center; justify-content: center; gap: 6px; }
    button:hover, a.btn-link:hover { transform: translateY(-1px); filter: brightness(1.14); }
    button.secondary, a.btn-link.secondary { background: #151923; border: 1px solid #2c3342; color: #e2e8f0; }
    button.danger { background: #991b1b; }

    .svg-ico { width: 16px; height: 16px; flex-shrink: 0; fill: currentColor; }

    /* شريط الطوارئ الفوري */
    .emergency-bar {
      position: sticky; top: 0; z-index: 60;
      background: linear-gradient(90deg, #7f1d1d, #dc2626, #7f1d1d);
      background-size: 200% 100%; animation: alertSlide 3s linear infinite;
      color: #fff; padding: 8px 16px; display: flex; justify-content: space-between; align-items: center; gap: 10px;
      border-bottom: 1px solid rgba(255,255,255,0.22); font-size: 12.5px; font-weight: 700;
    }
    @keyframes alertSlide { 0% { background-position: 0% 50%; } 100% { background-position: 200% 50%; } }

    .login-wrap {
      position: relative; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px; overflow: hidden;
      background: radial-gradient(circle at 50% 10%, rgba(220,38,38,0.25), #06070a 62%);
    }
    #bgCanvas { position: fixed; inset: 0; z-index: 0; pointer-events: none; opacity: 0.5; }
    .login-box {
      position: relative; z-index: 1; width: 100%; max-width: 440px;
      background: rgba(13, 15, 21, 0.95); border: 1px solid rgba(220,38,38,0.5);
      border-radius: 12px; padding: 28px; box-shadow: 0 25px 70px rgba(0,0,0,0.85);
      animation: fadeUp 0.45s ease;
    }
    @keyframes fadeUp { from { opacity: 0; transform: translateY(12px); } to { opacity: 1; transform: translateY(0); } }
    .seal {
      width: 82px; height: 82px; margin: 0 auto 12px; border-radius: 50%;
      border: 2px solid var(--accent); background: radial-gradient(circle, #240b0e, #07080b);
      display: flex; align-items: center; justify-content: center; color: #f8fafc;
      box-shadow: 0 0 26px rgba(220,38,38,0.38); animation: sealPulse 2.8s ease-in-out infinite;
    }
    @keyframes sealPulse { 0%,100% { box-shadow: 0 0 18px rgba(220,38,38,0.28); } 50% { box-shadow: 0 0 36px rgba(220,38,38,0.6); } }

    .shell, .shell.rtl-mode, .shell.ltr-mode { display: flex; flex-direction: column; min-height: 100vh; }
    .menu-btn {
      background: #141822; border: 1px solid #2b3140; color: #fff;
      width: 40px; height: 40px; border-radius: 8px; font-size: 21px; line-height: 1;
      display: inline-flex; align-items: center; justify-content: center; cursor: pointer;
    }
    .menu-btn:hover { border-color: var(--accent); background: rgba(220,38,38,0.2); }

    .sidebar-backdrop { position: fixed; inset: 0; background: rgba(0,0,0,0.68); z-index: 95; backdrop-filter: blur(2px); display: none; }
    .sidebar-backdrop.open { display: block; }
    .sidebar {
      position: fixed; top: 0; bottom: 0; right: 0; width: 312px; max-width: 88vw;
      background: var(--panel-2); border-left: 1px solid var(--border);
      padding: 16px 12px; display: flex; flex-direction: column; overflow-y: auto;
      z-index: 100; transform: translateX(105%); transition: transform 0.25s ease;
    }
    html[dir="ltr"] .sidebar { right: auto; left: 0; border-left: none; border-right: 1px solid var(--border); transform: translateX(-105%); }
    .sidebar.open { transform: translateX(0); }

    .workspace { display: flex; flex-direction: column; min-height: 100vh; min-width: 0; flex: 1; }
    .topbar {
      height: 58px; background: #0a0c12; border-bottom: 1px solid var(--border);
      padding: 0 20px; display: flex; align-items: center; justify-content: space-between; gap: 12px; position: sticky; top: 0; z-index: 25;
    }
    .topbar-left { display: flex; align-items: center; gap: 12px; font-weight: 800; letter-spacing: 0.6px; }
    .bars { display: inline-flex; gap: 3px; }
    .bars i { width: 5px; height: 18px; background: var(--accent); transform: skewX(-18deg); display: block; animation: barGlow 2s infinite; }
    .bars i:nth-child(2) { animation-delay: .2s; }
    .bars i:nth-child(3) { animation-delay: .4s; }
    @keyframes barGlow { 0%,100% { opacity: 1; } 50% { opacity: 0.4; } }
    .online-pill {
      display: inline-flex; align-items: center; gap: 7px; padding: 4px 12px; border-radius: 999px;
      border: 1px solid rgba(34,197,94,0.45); background: rgba(22,163,74,0.12); color: #4ade80; font-size: 12px; font-weight: 700;
    }
    .online-pill i { width: 8px; height: 8px; border-radius: 50%; background: #22c55e; box-shadow: 0 0 10px #22c55e; animation: pulse 1.5s infinite; }
    @keyframes pulse { 0%,100% { transform: scale(1); } 50% { transform: scale(1.35); opacity: .6; } }
    .topbar-right { display: flex; align-items: center; gap: 10px; font-size: 12.5px; }

    .content { padding: 18px 20px; flex: 1; animation: fadeUp 0.35s ease; }

    .hero-banner {
      position: relative; border-radius: 12px; overflow: hidden; border: 1px solid var(--border);
      min-height: 175px; display: flex; align-items: center; justify-content: center; text-align: center;
      background:
        linear-gradient(90deg, rgba(6,7,10,0.95) 0%, rgba(28,8,12,0.72) 50%, rgba(6,7,10,0.95) 100%),
        radial-gradient(circle at 75% 45%, rgba(220,38,38,0.38), transparent 48%),
        #0b0d14;
      margin-bottom: 16px;
    }
    .hero-banner::after {
      content: ""; position: absolute; inset: 0; pointer-events: none;
      background: linear-gradient(110deg, transparent 35%, rgba(220,38,38,0.15) 50%, transparent 65%);
      animation: sweep 5.5s linear infinite;
    }
    @keyframes sweep { 0% { transform: translateX(-100%); } 100% { transform: translateX(100%); } }
    .hero-inner { position: relative; z-index: 1; padding: 20px; }
    .hero-inner h1 { margin: 4px 0; font-size: 32px; font-weight: 800; }
    .hero-inner h1 span { color: var(--accent); }

    .kpi-grid { display: grid; grid-template-columns: repeat(4, minmax(160px, 1fr)); gap: 12px; margin-bottom: 16px; }
    @media (max-width: 1100px) { .kpi-grid { grid-template-columns: repeat(2, 1fr); } }
    .kpi-card {
      background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px;
      border-top: 2px solid rgba(220,38,38,0.55); transition: 0.2s;
    }
    .kpi-card:hover { border-color: var(--accent); transform: translateY(-2px); }
    .kpi-card .val { font-size: 30px; font-weight: 800; margin-top: 6px; font-variant-numeric: tabular-nums; }
    .kpi-card .delta { font-size: 11.5px; margin-top: 4px; color: #f87171; }

    .two-col { display: grid; grid-template-columns: 1fr 1.45fr; gap: 14px; }
    @media (max-width: 1050px) { .two-col { grid-template-columns: 1fr; } }
    .panel { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
    .panel-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; font-weight: 700; }

    .timeline { position: relative; padding-inline-start: 22px; }
    .timeline::before { content: ""; position: absolute; top: 6px; bottom: 6px; inset-inline-start: 6px; width: 2px; background: #262b36; }
    .tl-item { position: relative; margin-bottom: 14px; }
    .tl-item::before { content: ""; position: absolute; inset-inline-start: -20px; top: 5px; width: 9px; height: 9px; border-radius: 50%; background: var(--accent); box-shadow: 0 0 8px var(--accent); }
    .tl-meta { display: flex; justify-content: space-between; font-size: 12px; color: var(--muted); }

    table { width: 100%; border-collapse: collapse; }
    th, td { padding: 9px 8px; text-align: start; border-bottom: 1px solid #1b1f29; font-size: 12.5px; }
    th { color: var(--muted); font-size: 11px; }
    .tag { padding: 2px 8px; border-radius: 5px; font-size: 11px; font-weight: 700; background: #1c202b; color: #e2e8f0; border: 1px solid #2e3545; }
    .st-ok { background: rgba(22,163,74,0.16); color: #4ade80; border-color: rgba(34,197,94,0.35); }
    .st-open { background: rgba(220,38,38,0.18); color: #f87171; border-color: rgba(248,113,113,0.4); }
    .st-pend { background: rgba(148,163,184,0.16); color: #cbd5e1; border-color: rgba(148,163,184,0.35); }

    .radar-wrap { display: grid; grid-template-columns: 320px 1fr; gap: 16px; align-items: start; }
    @media (max-width: 900px) { .radar-wrap { grid-template-columns: 1fr; } }
    #radarCanvas { width: 300px; height: 300px; border-radius: 50%; border: 2px solid rgba(220,38,38,0.65); box-shadow: 0 0 28px rgba(220,38,38,0.28); background: #07090e; margin: 0 auto; display: block; }

    .footer-bar {
      background: #08090c; border-top: 1px solid var(--border); padding: 10px 20px;
      display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; font-size: 12px; color: var(--muted);
    }
    .footer-icons { display: flex; gap: 8px; align-items: center; }

    .sidebar-seal { text-align: center; padding-bottom: 12px; border-bottom: 1px solid var(--border); margin-bottom: 10px; }
    .sidebar-seal .emblem { width: 74px; height: 74px; margin: 0 auto 8px; border-radius: 50%; border: 2px solid var(--accent); display: flex; align-items: center; justify-content: center; background: #16090c; color: #f8fafc; }
    .nav-item {
      width: 100%; background: transparent; color: #cbd5e1; border: 1px solid transparent; border-radius: 7px;
      padding: 10px 12px; margin-bottom: 3px; display: flex; justify-content: space-between; align-items: center; font-size: 13px; text-align: start;
    }
    .nav-item:hover { background: #141822; }
    .nav-item.active { background: rgba(220,38,38,0.2); border-color: rgba(220,38,38,0.7); color: #fff; border-inline-start: 3px solid var(--accent); }
    .cat-title { font-size: 11px; color: var(--muted); padding: 8px 10px 4px; font-weight: 700; cursor: pointer; display: flex; justify-content: space-between; }
    .cat-list.collapsed { display: none; }

    .duty-widget {
      position: fixed; bottom: 54px; left: 16px; width: 270px; z-index: 90;
      background: rgba(11, 13, 19, 0.96); border: 1px solid rgba(220,38,38,0.6); border-radius: 10px; overflow: hidden; box-shadow: 0 14px 36px rgba(0,0,0,0.75);
    }
    .duty-widget.right-side { left: auto; right: 16px; }
    .duty-head { background: #141720; padding: 8px 10px; display: flex; justify-content: space-between; align-items: center; cursor: move; font-size: 12px; font-weight: 700; border-bottom: 1px solid var(--border); }
    .duty-body { padding: 10px; max-height: 295px; overflow-y: auto; }
    .duty-row { display: flex; justify-content: space-between; align-items: center; background: #080a0f; border: 1px solid #1e2330; border-radius: 6px; padding: 6px 8px; margin-bottom: 5px; font-size: 11.5px; }
    .freq-tag { font-family: ui-monospace, monospace; background: rgba(220,38,38,0.2); color: #fca5a5; border: 1px solid rgba(220,38,38,0.55); padding: 1px 6px; border-radius: 4px; font-size: 11px; }
    .grid-form { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 12px; }
    .grid-form > * { flex: 1; min-width: 145px; }

    .id-card {
      max-width: 460px; border-radius: 12px; padding: 20px;
      background: linear-gradient(135deg, #090b10 0%, #24090d 65%, var(--accent) 185%);
      border: 1px solid rgba(248,113,113,0.45); position: relative; overflow: hidden;
    }
    .id-barcode { margin-top: 14px; height: 26px; background: repeating-linear-gradient(90deg, rgba(255,255,255,0.85) 0 2px, transparent 2px 5px, rgba(255,255,255,0.55) 5px 7px, transparent 7px 11px); opacity: 0.7; border-radius: 3px; }
    .err { color: #f87171; font-size: 12.5px; margin-top: 8px; text-align: center; }
    .ok { color: #4ade80; font-size: 12.5px; margin-top: 8px; }
    @media print { .topbar, .sidebar, .duty-widget, .emergency-bar, .footer-bar, button { display: none !important; } .id-card { border: 2px solid #000; } }
  </style>
</head>
<body>
  <canvas id="bgCanvas"></canvas>

  <!-- شريط الطوارئ الفوري -->
  <div id="emergencyBar" class="emergency-bar hidden">
    <div style="display:flex; align-items:center; gap:8px;">
      <span>EMERGENCY ALERT</span>
      <span id="alertSectorTag" class="tag" style="background:#000; color:#fca5a5;">SECTOR-01</span>
      <span id="alertText">...</span>
    </div>
    <button id="clearAlertBtn" class="secondary hidden" style="padding:3px 9px; font-size:11px;" onclick="clearAlert()">إيقاف البلاغ</button>
  </div>

  <!-- تسجيل الدخول -->
  <div id="loginView" class="login-wrap">
    <div class="login-box">
      <div class="seal">
        <svg class="svg-ico" style="width:40px;height:40px;" viewBox="0 0 24 24"><path d="M12 2 4 5.5v6.2c0 5.3 3.4 10.1 8 11.8 4.6-1.7 8-6.5 8-11.8V5.5L12 2zm0 4.2 4.5 2v3.6c0 3.5-2.1 6.7-4.5 7.9-2.4-1.2-4.5-4.4-4.5-7.9V8.2l4.5-2z"/></svg>
      </div>
      <h2 id="loginTitle" style="margin:0; text-align:center; font-size:22px;">FBI COMMAND</h2>
      <div style="text-align:center; color:var(--muted); font-size:11.5px; margin:4px 0 18px;">NATIONAL CONTROL — AUTHORIZED ACCESS</div>
      <div class="grid-form" style="flex-direction:column;">
        <input id="loginUser" autocomplete="username" placeholder="اسم المستخدم / Agent ID" />
        <input id="loginPass" type="password" autocomplete="current-password" placeholder="كلمة المرور / Passkey" />
        <button onclick="login()">AUTHENTICATE // دخول</button>
      </div>
      <div style="display:grid; grid-template-columns:1fr 1fr; gap:8px; margin-top:10px;">
        <a id="loginDiscordLink" class="btn-link secondary" href="https://discord.gg/hm4x5drWU" target="_blank" rel="noopener noreferrer" onclick="return launchApp(event,'discord')">
          <svg class="svg-ico" viewBox="0 0 24 24"><path d="M20.3 4.4A19.6 19.6 0 0 0 15.5 3l-.2.5a18.2 18.2 0 0 1 4.1 1.6 14.5 14.5 0 0 0-14.8 0A18.2 18.2 0 0 1 8.7 3.5L8.5 3a19.6 19.6 0 0 0-4.8 1.4C.7 8.9-.1 13.3.3 17.6a19.8 19.8 0 0 0 6 3l.9-1.2a12.8 12.8 0 0 1-2-.9l.5-.4a14.1 14.1 0 0 0 12.4 0l.5.4a12.8 12.8 0 0 1-2 .9l.9 1.2a19.8 19.8 0 0 0 6-3c.5-5-.8-9.3-3.4-13.2zM8 14.9c-1.2 0-2.1-1.1-2.1-2.4S6.8 10.1 8 10.1s2.1 1.1 2.1 2.4-.9 2.4-2.1 2.4zm8 0c-1.2 0-2.1-1.1-2.1-2.4s.9-2.4 2.1-2.4 2.1 1.1 2.1 2.4-.9 2.4-2.1 2.4z"/></svg>
          Discord
        </a>
        <a id="loginTiktokLink" class="btn-link secondary" href="https://www.tiktok.com/@fbi.hq1?_r=1&_t=ZS-9CQAADDoBW8" target="_blank" rel="noopener noreferrer" onclick="return launchApp(event,'tiktok')">
          <svg class="svg-ico" viewBox="0 0 24 24"><path d="M19.6 6.7a4.8 4.8 0 0 1-3.1-4.5h-3v13.6a2.9 2.9 0 1 1-2-2.8V10a5.9 5.9 0 1 0 5 5.8V9.2a7.8 7.8 0 0 0 4.6 1.5V7.7c-.5 0-1-.3-1.5-1z"/></svg>
          TikTok
        </a>
      </div>
      <div id="loginErr" class="err"></div>
    </div>
  </div>

  <!-- معالج التدريب والهوية -->
  <div id="onboardView" class="login-wrap hidden">
    <div class="login-box" style="max-width:600px;">
      <h2 style="margin-top:0;">التهيئة الفدرالية وإصدار الهوية</h2>
      <p id="onboardNotes" style="color:var(--muted); font-size:13px;"></p>
      <div id="onboardMedia" style="margin:10px 0;"></div>
      <div class="grid-form">
        <input id="obFullName" placeholder="الاسم الكامل" />
        <select id="obDivision">
          <option value="FIELD OPS">FIELD OPS</option>
          <option value="INTELLIGENCE">INTELLIGENCE</option>
          <option value="UNDERCOVER">UNDERCOVER</option>
          <option value="CYBER UNIT">CYBER UNIT</option>
          <option value="MINISTRY LIAISON">MINISTRY LIAISON</option>
        </select>
      </div>
      <input id="obPhoto" style="width:100%; margin-bottom:10px;" placeholder="رابط صورة الهوية (اختياري)" />
      <button style="width:100%;" onclick="completeOnboarding()">إتمام التدريب وإصدار الهوية</button>
      <div id="obErr" class="err"></div>
    </div>
  </div>

  <div id="menuBackdrop" class="sidebar-backdrop" onclick="toggleMenu(false)"></div>

  <!-- التطبيق الرئيسي -->
  <div id="appView" class="shell rtl-mode hidden">
    <div class="workspace">
      <header class="topbar">
        <div class="topbar-left">
          <button class="menu-btn" onclick="toggleMenu()" title="الأقسام (72)">≡</button>
          <span class="bars"><i></i><i></i><i></i></span>
          <span id="topBrand">FBI COMMAND — NATIONAL CONTROL</span>
          <span class="online-pill"><i></i> SYSTEM ONLINE</span>
        </div>
        <div class="topbar-right">
          <button class="secondary" style="padding:5px 10px;" onclick="openSection('emergency','core','الطوارئ')">SOS</button>
          <button class="secondary" style="padding:5px 10px;" onclick="openSection('inbox','core','الخاص')">
            <svg class="svg-ico" viewBox="0 0 24 24"><path d="M12 22a2.5 2.5 0 0 0 2.5-2.5h-5A2.5 2.5 0 0 0 12 22zm6-6v-5a6 6 0 0 0-5-5.9V4a1 1 0 0 0-2 0v1.1A6 6 0 0 0 6 11v5l-2 2v1h16v-1l-2-2z"/></svg>
            <span id="topUnread">0</span>
          </button>
          <div style="text-align:end; line-height:1.25;">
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
              <div style="letter-spacing:4px; font-size:12px; color:#cbd5e1;">FBI COMMAND</div>
              <h1><span id="heroWelcome">Welcome back,</span> <span id="heroName">Agent</span></h1>
              <div style="color:#cbd5e1; font-size:13px; letter-spacing:2px;">Control • Manage • Serve</div>
            </div>
          </div>

          <div class="kpi-grid">
            <div class="kpi-card">
              <div style="color:var(--muted); font-size:12px;">Active Members</div>
              <div class="val" id="kpiMembers" data-count="0">0</div>
              <div class="delta">On Duty Live</div>
            </div>
            <div class="kpi-card">
              <div style="color:var(--muted); font-size:12px;">Open Reports</div>
              <div class="val" id="kpiOpen" data-count="0">0</div>
              <div class="delta">Active Files</div>
            </div>
            <div class="kpi-card">
              <div style="color:var(--muted); font-size:12px;">Unread Inbox</div>
              <div class="val" id="kpiMsg" data-count="0">0</div>
              <div class="delta">Direct Comms</div>
            </div>
            <div class="kpi-card">
              <div style="color:var(--muted); font-size:12px;">FBI Divisions</div>
              <div class="val" id="kpiCases" data-count="72">72</div>
              <div class="delta">Operational Grid</div>
            </div>
          </div>

          <div class="two-col">
            <div class="panel">
              <div class="panel-head">
                <span>Activity Timeline</span>
                <button class="secondary" style="padding:4px 9px; font-size:11px;" onclick="openSection('logs','owner','Logs')">Logs →</button>
              </div>
              <div class="timeline" id="dashTimeline"></div>
            </div>
            <div class="panel">
              <div class="panel-head">
                <span>Recent Updates</span>
                <button class="secondary" style="padding:4px 9px; font-size:11px;" onclick="openSection('cases','core','Cases')">All →</button>
              </div>
              <table>
                <thead><tr><th>#</th><th>Title</th><th>Type</th><th>By</th><th>Status</th></tr></thead>
                <tbody id="dashUpdatesTable"></tbody>
              </table>
            </div>
          </div>
        </section>

        <!-- Radar -->
        <section id="tab-radar" class="hidden">
          <div class="panel">
            <div class="panel-head"><span>Tactical Radar & Sector Pings</span></div>
            <div class="radar-wrap">
              <canvas id="radarCanvas" width="300" height="300"></canvas>
              <div>
                <div class="grid-form">
                  <input id="pingLabel" placeholder="اسم البلاغ / الوحدة" />
                  <input id="pingSector" placeholder="القطاع (مثال: SECTOR-04)" />
                  <select id="pingThreat">
                    <option value="ALERT">ALERT</option>
                    <option value="HOSTILE">HOSTILE</option>
                    <option value="UNIT">UNIT</option>
                  </select>
                  <button onclick="addPing()">+ بث نقطة رادار</button>
                </div>
                <table>
                  <thead><tr><th>النقطة</th><th>القطاع</th><th>التصنيف</th><th>بواسطة</th></tr></thead>
                  <tbody id="pingsTable"></tbody>
                </table>
              </div>
            </div>
          </div>
        </section>

        <!-- Emergency -->
        <section id="tab-emergency" class="hidden">
          <div class="panel" style="max-width:680px;">
            <div class="panel-head"><span>Emergency Broadcast System</span></div>
            <div class="grid-form">
              <input id="emSector" placeholder="القطاع (مثال: DOWNTOWN)" />
              <select id="emLevel">
                <option value="CRITICAL">CRITICAL</option>
                <option value="LOCKDOWN">LOCKDOWN</option>
                <option value="TACTICAL">TACTICAL</option>
              </select>
            </div>
            <textarea id="emMsg" rows="3" style="width:100%; margin-bottom:10px;" placeholder="نص البلاغ الطارئ الذي سيظهر لجميع المتصلين مع صوت إنذار..."></textarea>
            <button class="danger" onclick="sendEmergency()">بث إنذار طوارئ فوري</button>
            <div id="emStatus" class="ok"></div>
          </div>
        </section>

        <!-- Cases -->
        <section id="tab-cases" class="hidden">
          <div class="panel">
            <div class="panel-head"><span>Case Management</span></div>
            <div class="grid-form">
              <input id="caseCode" placeholder="رمز القضية (CA-9158)" />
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

        <!-- 72 Division -->
        <section id="tab-division" class="hidden">
          <div class="panel">
            <div class="panel-head"><span id="divTitle">Department</span><span class="tag" id="divKeyBadge">DIV</span></div>
            <div class="grid-form">
              <input id="divRecTitle" placeholder="عنوان السجل / التقرير" />
              <input id="divRecCode" placeholder="رمز مرجعي" />
              <select id="divRecStatus">
                <option value="Completed">Completed</option>
                <option value="Open">Open</option>
                <option value="Pending">Pending</option>
                <option value="In Progress">In Progress</option>
              </select>
              <input id="divRecNotes" placeholder="ملاحظات" />
              <button onclick="addDivRecord()">+ إضافة</button>
            </div>
            <table>
              <thead><tr><th>المرجع</th><th>العنوان</th><th>الحالة</th><th>ملاحظات</th><th>بواسطة</th><th>إجراء</th></tr></thead>
              <tbody id="divTable"></tbody>
            </table>
          </div>
        </section>

        <!-- Undercover -->
        <section id="tab-undercover" class="hidden">
          <div class="panel">
            <div class="panel-head"><span>Undercover Operations</span></div>
            <div class="grid-form">
              <input id="ucAgent" placeholder="اسم العميل" />
              <input id="ucCover" placeholder="الاسم الحركي" />
              <input id="ucTarget" placeholder="الهدف" />
              <input id="ucNotes" placeholder="ملاحظات" />
              <button onclick="addUC()">+ تفعيل</button>
            </div>
            <table>
              <thead><tr><th>العميل</th><th>الاسم الحركي</th><th>الهدف</th><th>الحالة</th><th>ملاحظات</th><th>إجراء</th></tr></thead>
              <tbody id="ucTable"></tbody>
            </table>
          </div>
        </section>

        <!-- ID Card -->
        <section id="tab-idcard" class="hidden">
          <div class="panel">
            <div class="panel-head">
              <span>Federal ID Card</span>
              <button class="secondary" onclick="window.print()">طباعة البطاقة</button>
            </div>
            <div id="myIdCard"></div>
          </div>
        </section>

        <!-- Inbox -->
        <section id="tab-inbox" class="hidden">
          <div class="panel">
            <div class="panel-head"><span>Inbox</span><button class="secondary" onclick="markAllRead()">تعليم الكل كمقروء</button></div>
            <div id="inboxList"></div>
          </div>
        </section>

        <!-- Radio -->
        <section id="tab-radio" class="hidden">
          <div class="panel" style="max-width:640px;">
            <div class="panel-head"><span>Radio (1.0 — 5.5 MHz)</span><span class="tag" id="radioStatusBadge">STANDBY</span></div>
            <div class="grid-form">
              <select id="radioFreqSelectMain"></select>
              <button onclick="setRadioFreqFromMain()">ضبط الموجة</button>
              <button class="secondary" id="radioPowerBtn" onclick="toggleRadioAudio()">تشغيل الصوت</button>
            </div>
            <button onmousedown="pttDown()" onmouseup="pttUp()" ontouchstart="pttDown()" ontouchend="pttUp()">PTT — اضغط مطولاً للتحدث</button>
          </div>
        </section>

        <!-- Users -->
        <section id="tab-users" class="hidden">
          <div class="panel">
            <div class="panel-head"><span>Members Panel & Duty Hours</span></div>
            <div class="grid-form">
              <input id="newUser" placeholder="اسم المستخدم" />
              <input id="newPass" type="password" placeholder="كلمة المرور" />
              <select id="newRank">
                <option value="CADET">CADET</option>
                <option value="AGENT">AGENT</option>
                <option value="SENIOR">SENIOR</option>
                <option value="SUPERVISOR">SUPERVISOR</option>
                <option value="COMMANDER">COMMANDER</option>
                <option value="DEPUTY_DIRECTOR">DEPUTY_DIRECTOR</option>
                <option value="FBI_DIRECTOR">FBI_DIRECTOR</option>
                <option value="DEPUTY_MINISTER">DEPUTY_MINISTER</option>
                <option value="MINISTER">MINISTER</option>
                <option value="OWNER">OWNER</option>
              </select>
              <button onclick="addUser()">+ إنشاء</button>
            </div>
            <table>
              <thead><tr><th>المستخدم</th><th>الاسم / الشارة</th><th>الرتبة</th><th>الموجة</th><th>ساعات المباشرة</th><th>تغيير الرتبة</th><th>حذف</th></tr></thead>
              <tbody id="usersTable"></tbody>
            </table>
          </div>
        </section>

        <!-- Logs -->
        <section id="tab-logs" class="hidden">
          <div class="panel">
            <div class="panel-head"><span>Activity Logs (Owner Only)</span></div>
            <table>
              <thead><tr><th>الوقت</th><th>المنفّذ</th><th>الإجراء</th><th>التفاصيل</th></tr></thead>
              <tbody id="logsTable"></tbody>
            </table>
          </div>
        </section>

        <!-- Settings -->
        <section id="tab-settings" class="hidden">
          <div class="panel" style="max-width:660px; margin-bottom:14px;">
            <div class="panel-head"><span>Personal Settings</span></div>
            <div class="grid-form">
              <select id="prefLang"><option value="ar">العربية (RTL)</option><option value="en">English (LTR)</option></select>
              <select id="prefSide"><option value="left">يسار الشاشة</option><option value="right">يمين الشاشة</option></select>
              <select id="prefDuty"><option value="true">مباشر (On Duty)</option><option value="false">خارج الخدمة</option></select>
              <select id="prefFreq"></select>
            </div>
            <button onclick="saveMyPrefs()">حفظ إعداداتي</button>
            <div id="prefMsg" class="ok"></div>
          </div>

          <div id="ownerSettingsCard" class="panel hidden" style="max-width:660px;">
            <div class="panel-head"><span>System Settings (Owner Only)</span></div>
            <input id="setAppName" style="width:100%; margin-bottom:10px;" placeholder="اسم الوكالة" />
            <div style="display:flex; gap:8px; margin-bottom:10px; align-items:center;">
              <input id="setThemeColor" type="color" style="width:54px; height:38px; padding:2px;" />
              <button class="secondary" onclick="document.getElementById('setThemeColor').value='#dc2626'">أحمر FBI</button>
              <button class="secondary" onclick="document.getElementById('setThemeColor').value='#991b1b'">قاني داكن</button>
              <button class="secondary" onclick="document.getElementById('setThemeColor').value='#475569'">فولاذي</button>
            </div>
            <input id="setDiscordUrl" style="width:100%; margin-bottom:10px;" placeholder="Discord URL" />
            <input id="setTiktokUrl" style="width:100%; margin-bottom:10px;" placeholder="TikTok URL" />
            <input id="setMediaUrl" style="width:100%; margin-bottom:10px;" placeholder="رابط فيديو/صورة التدريب" />
            <textarea id="setMediaNotes" rows="3" style="width:100%; margin-bottom:10px;" placeholder="رسالة التدريب"></textarea>
            <button onclick="saveOwnerSettings()">حفظ إعدادات النظام</button>
            <div id="setMsg" class="ok"></div>
          </div>
        </section>
      </main>

      <footer class="footer-bar">
        <span id="footBrand">FBI COMMAND — NATIONAL CONTROL</span>
        <span>Fictional roleplay administration platform — not an official government service.</span>
        <div class="footer-icons">
          <a id="footDiscordLink" class="btn-link secondary" style="padding:4px 9px;" href="https://discord.gg/hm4x5drWU" target="_blank" rel="noopener noreferrer" onclick="return launchApp(event,'discord')">Discord</a>
          <a id="footTiktokLink" class="btn-link secondary" style="padding:4px 9px;" href="https://www.tiktok.com/@fbi.hq1?_r=1&_t=ZS-9CQAADDoBW8" target="_blank" rel="noopener noreferrer" onclick="return launchApp(event,'tiktok')">TikTok</a>
        </div>
      </footer>
    </div>

    <!-- القائمة المنزلقة (≡) للـ 72 قسماً -->
    <aside class="sidebar" id="drawerSidebar">
      <div class="sidebar-seal">
        <div class="emblem">
          <svg class="svg-ico" style="width:36px;height:36px;" viewBox="0 0 24 24"><path d="M12 2 4 5.5v6.2c0 5.3 3.4 10.1 8 11.8 4.6-1.7 8-6.5 8-11.8V5.5L12 2zm0 4.2 4.5 2v3.6c0 3.5-2.1 6.7-4.5 7.9-2.4-1.2-4.5-4.4-4.5-7.9V8.2l4.5-2z"/></svg>
        </div>
        <b id="sideBrand">FBI COMMAND</b><br>
        <small style="color:#f87171; letter-spacing:2px;">NATIONAL CONTROL</small>
      </div>
      <input id="secSearch" placeholder="ابحث في 72 قسماً..." oninput="renderSidebar()" style="margin-bottom:8px;" />
      <div id="sidebarTree"></div>
    </aside>
  </div>

  <!-- نافذة المباشرين والراديو العائمة -->
  <div id="dutyWidget" class="duty-widget hidden">
    <div class="duty-head" id="dutyDragHandle">
      <span>DUTY & RADIO</span>
      <div style="display:flex; gap:4px;">
        <button class="secondary" style="padding:2px 6px; font-size:10px;" onclick="flipDutySide()">⇄</button>
        <button class="secondary" style="padding:2px 6px; font-size:10px;" onclick="document.getElementById('dutyBody').classList.toggle('hidden')">−</button>
      </div>
    </div>
    <div class="duty-body" id="dutyBody">
      <div style="display:flex; gap:5px; margin-bottom:8px; align-items:center;">
        <span class="freq-tag" id="myFreqPill">1.0</span>
        <select id="quickFreq" style="flex:1; padding:4px; font-size:11.5px;" onchange="quickSetFreq(this.value)"></select>
        <button class="secondary" style="padding:4px 7px;" id="quickAudioBtn" onclick="toggleRadioAudio()">OFF</button>
      </div>
      <div id="dutyList"></div>
    </div>
  </div>

  <script>
    (function bgAnim() {
      const c = document.getElementById("bgCanvas"), ctx = c.getContext("2d");
      let w, h, pts = [];
      function resize() { w = c.width = innerWidth; h = c.height = innerHeight; }
      resize(); addEventListener("resize", resize);
      for (let i = 0; i < 40; i++) pts.push({ x: Math.random()*w, y: Math.random()*h, vx: (Math.random()-.5)*.4, vy: (Math.random()-.5)*.4 });
      (function loop() {
        ctx.clearRect(0,0,w,h); ctx.fillStyle = "#dc2626";
        for (const p of pts) { p.x=(p.x+p.vx+w)%w; p.y=(p.y+p.vy+h)%h; ctx.beginPath(); ctx.arc(p.x,p.y,1.5,0,Math.PI*2); ctx.fill(); }
        requestAnimationFrame(loop);
      })();
    })();

    let me = null, settings = { discord_url: "https://discord.gg/hm4x5drWU", tiktok_url: "https://www.tiktok.com/@fbi.hq1?_r=1&_t=ZS-9CQAADDoBW8" };
    let currentSection = "dash", audioCtx = null, radioOn = false, noiseNode = null, radarSweep = 0, radarPings = [], lastAlertId = 0;

    const FBI_GROUPS = [
      { id: "main", ar: "الرئيسية", en: "Main", open: true, items: [
        ["dash", "Dashboard", "Dashboard", "core"],
        ["radar", "Tactical Radar", "Tactical Radar", "core"],
        ["emergency", "Emergency Alert", "Emergency Alert", "core"],
        ["cases", "Case Management", "Case Management", "core"],
        ["undercover", "Undercover Ops", "Undercover Ops", "core"],
        ["radio", "Radio (1.0-5.5)", "Radio (1.0-5.5)", "core"],
        ["idcard", "Federal ID", "Federal ID", "core"],
        ["inbox", "Notifications", "Notifications", "core"]
      ]},
      { id: "cmd", ar: "High Command (8)", en: "High Command", open: false, items: [
        ["dir_office","Director Office","Director Office","div"],["dep_office","Deputy Office","Deputy Office","div"],
        ["hq_orders","HQ Directives","HQ Directives","div"],["hq_briefing","Daily Briefing","Daily Briefing","div"],
        ["hq_strategy","Strategy","Strategy","div"],["hq_budget","Budget","Budget","div"],
        ["hq_insp","Inspection","Inspection","div"],["hq_ia","Internal Affairs","Internal Affairs","div"]
      ]},
      { id: "intel", ar: "Intelligence (9)", en: "Intelligence", open: false, items: [
        ["int_dir","Intel Directorate","Intel Directorate","div"],["int_humint","HUMINT","HUMINT","div"],
        ["int_sigint","SIGINT","SIGINT","div"],["int_osint","OSINT","OSINT","div"],
        ["int_ct","Counterterrorism","Counterterrorism","div"],["int_ci","Counterintelligence","Counterintelligence","div"],
        ["int_wmd","WMD Unit","WMD Unit","div"],["int_threat","Threat Analysis","Threat Analysis","div"],
        ["int_watch","Watchlist","Watchlist","div"]
      ]},
      { id: "cyber", ar: "Cyber Division (8)", en: "Cyber Division", open: false, items: [
        ["cy_ops","Cyber Ops","Cyber Ops","div"],["cy_forensics","Digital Forensics","Digital Forensics","div"],
        ["cy_malware","Malware Lab","Malware Lab","div"],["cy_darkweb","Dark Web","Dark Web","div"],
        ["cy_crypto","Crypto Trace","Crypto Trace","div"],["cy_network","Network Defense","Network Defense","div"],
        ["cy_intrusion","Intrusions","Intrusions","div"],["cy_signal","Decryption","Decryption","div"]
      ]},
      { id: "cid", ar: "Criminal Inv. (9)", en: "Criminal Inv.", open: false, items: [
        ["cid_major","Major Crimes","Major Crimes","div"],["cid_org","Organized Crime","Organized Crime","div"],
        ["cid_narco","Narcotics","Narcotics","div"],["cid_arms","Arms Trafficking","Arms Trafficking","div"],
        ["cid_fin","Financial Crimes","Financial Crimes","div"],["cid_fraud","Fraud","Fraud","div"],
        ["cid_gang","Gang Task Force","Gang Task Force","div"],["cid_kidnap","Kidnapping","Kidnapping","div"],
        ["cid_homicide","Homicide","Homicide","div"]
      ]},
      { id: "tac", ar: "Tactical / CIRG (9)", en: "Tactical", open: false, items: [
        ["tac_hrt","HRT Team","HRT Team","div"],["tac_swat","SWAT","SWAT","div"],
        ["tac_cnt","Negotiation","Negotiation","div"],["tac_air","Aviation","Aviation","div"],
        ["tac_k9","K9 Unit","K9 Unit","div"],["tac_eod","EOD / Bomb","EOD / Bomb","div"],
        ["tac_snipe","Precision","Precision","div"],["tac_raid","Raids","Raids","div"],
        ["tac_armory","Equipment Center","Equipment Center","div"]
      ]},
      { id: "lab", ar: "Lab & Support (9)", en: "Lab & Support", open: false, items: [
        ["lab_dna","DNA Lab","DNA Lab","div"],["lab_ball","Ballistics","Ballistics","div"],
        ["lab_fp","Fingerprints","Fingerprints","div"],["lab_evid","Evidence Vault","Evidence Vault","div"],
        ["lab_acad","Quantico","Quantico","div"],["lab_train","Training","Training","div"],
        ["lab_med","Medical","Medical","div"],["lab_fleet","Fleet","Fleet","div"],
        ["lab_comms","Comms","Comms","div"]
      ]},
      { id: "min", ar: "Ministries (9)", en: "Ministries", open: false, items: [
        ["min_portal","Ministries Portal","Ministries Portal","div"],["min_interior","Interior","Interior","div"],
        ["min_justice","Justice / DOJ","Justice / DOJ","div"],["min_defense","Defense","Defense","div"],
        ["min_foreign","Foreign Affairs","Foreign Affairs","div"],["min_finance","Finance","Finance","div"],
        ["min_joint","Joint Ops","Joint Ops","div"],["min_treaty","Agreements","Agreements","div"],
        ["min_brief","Ministerial Briefs","Ministerial Briefs","div"]
      ]},
      { id: "admin", ar: "Admin", en: "Admin", open: true, items: [
        ["users","Members","Members","lead"],
        ["logs","Activity Logs","Activity Logs","owner"],
        ["settings","Settings","Settings","core"]
      ]}
    ];

    function animateCount(el, target) {
      const start = Number(el.dataset.count || 0), end = Number(target || 0), t0 = performance.now();
      el.dataset.count = end;
      (function step(now) {
        const p = Math.min(1, (now - t0) / 550);
        el.textContent = Math.round(start + (end - start) * (1 - Math.pow(1 - p, 3)));
        if (p < 1) requestAnimationFrame(step);
      })(t0);
    }

    function playSiren() {
      try {
        const ctx = new (AudioContext || webkitAudioContext)();
        const o = ctx.createOscillator(), g = ctx.createGain();
        o.type = "sawtooth"; o.frequency.setValueAtTime(520, ctx.currentTime);
        o.frequency.linearRampToValueAtTime(880, ctx.currentTime + 0.35);
        g.gain.value = 0.06; o.connect(g); g.connect(ctx.destination);
        o.start(); setTimeout(() => { o.stop(); ctx.close(); }, 420);
      } catch {}
    }

    (function radarLoop() {
      const c = document.getElementById("radarCanvas");
      if (c) {
        const ctx = c.getContext("2d"), cx = 150, cy = 150, r = 142;
        ctx.clearRect(0, 0, 300, 300);
        ctx.strokeStyle = "rgba(220,38,38,0.28)";
        for (const rad of [45, 95, 140]) { ctx.beginPath(); ctx.arc(cx, cy, rad, 0, Math.PI * 2); ctx.stroke(); }
        ctx.beginPath(); ctx.moveTo(cx - r, cy); ctx.lineTo(cx + r, cy); ctx.moveTo(cx, cy - r); ctx.lineTo(cx, cy + r); ctx.stroke();
        const grad = ctx.createConicalGradient ? null : null;
        ctx.save(); ctx.translate(cx, cy); ctx.rotate(radarSweep);
        ctx.strokeStyle = "rgba(248,113,113,0.9)"; ctx.lineWidth = 2;
        ctx.beginPath(); ctx.moveTo(0, 0); ctx.lineTo(r, 0); ctx.stroke(); ctx.restore();
        for (const p of radarPings) {
          const px = cx + Math.cos(p.angle) * (p.radius * 120);
          const py = cy + Math.sin(p.angle) * (p.radius * 120);
          ctx.fillStyle = p.threat === "HOSTILE" ? "#ef4444" : "#f8fafc";
          ctx.beginPath(); ctx.arc(px, py, 5, 0, Math.PI * 2); ctx.fill();
        }
        radarSweep = (radarSweep + 0.035) % (Math.PI * 2);
      }
      requestAnimationFrame(radarLoop);
    })();

    function toggleMenu(forceState) {
      const sb = document.getElementById("drawerSidebar"), bd = document.getElementById("menuBackdrop");
      const open = typeof forceState === "boolean" ? forceState : !sb.classList.contains("open");
      sb.classList.toggle("open", open); bd.classList.toggle("open", open);
    }

    function launchApp(e, platform) {
      const url = platform === "discord" ? settings.discord_url : settings.tiktok_url;
      if (platform === "discord" && url) {
        const code = url.split("/").pop();
        if (code && /Mobi|Android|iPhone|iPad/i.test(navigator.userAgent)) {
          e.preventDefault(); const t = Date.now(); location.href = "discord://-/invite/" + code;
          setTimeout(() => { if (Date.now() - t < 1800) open(url, "_blank", "noopener,noreferrer"); }, 900);
          return false;
        }
      }
      return true;
    }

    function applySocialLinks() {
      for (const id of ["loginDiscordLink","footDiscordLink"]) { const el = document.getElementById(id); if (el) el.href = settings.discord_url; }
      for (const id of ["loginTiktokLink","footTiktokLink"]) { const el = document.getElementById(id); if (el) el.href = settings.tiktok_url; }
    }

    function fillFreqSelects(cur) {
      const arr = []; for (let i=10;i<=55;i++) arr.push((i/10).toFixed(1));
      const html = arr.map(f => '<option value="'+f+'"'+(f===cur?' selected':'')+'>'+f+' MHz</option>').join("");
      for (const id of ["quickFreq","prefFreq","radioFreqSelectMain"]) { const el = document.getElementById(id); if (el) el.innerHTML = html; }
      document.getElementById("myFreqPill").innerText = cur || "1.0";
    }

    async function api(url, method="GET", body=null) {
      const res = await fetch(url, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : null });
      let data = {}; try { data = await res.json(); } catch {}
      return { ok: res.ok, status: res.status, data };
    }

    function applySettings(s) {
      settings = { ...settings, ...(s||{}) };
      if (settings.theme_color) document.documentElement.style.setProperty("--accent", settings.theme_color);
      if (settings.app_name) {
        for (const id of ["loginTitle","sideBrand"]) document.getElementById(id).innerText = settings.app_name;
        for (const id of ["topBrand","footBrand"]) document.getElementById(id).innerText = settings.app_name + " — NATIONAL CONTROL";
      }
      applySocialLinks();
    }

    function canSee(perm) {
      if (perm === "owner") return me && me.rank === "OWNER";
      if (perm === "lead") return me && ["OWNER","FBI_DIRECTOR","DEPUTY_DIRECTOR"].includes(me.rank);
      return true;
    }

    function renderSidebar() {
      const q = (document.getElementById("secSearch").value || "").trim().toLowerCase();
      document.getElementById("sidebarTree").innerHTML = FBI_GROUPS.map(g => {
        const items = g.items.filter(it => canSee(it[3]) && (!q || it[1].toLowerCase().includes(q) || it[0].toLowerCase().includes(q)));
        if (!items.length) return "";
        const open = q ? true : g.open;
        return \`<div class="cat-title" onclick="toggleCat('\${g.id}')"><span>\${g.ar}</span><span>\${open?'▾':'▸'}</span></div><div class="cat-list \${open?'':'collapsed'}">\${items.map(it => \`<button class="nav-item \${currentSection===it[0]?'active':''}" onclick="openSection('\${it[0]}','\${it[3]}','\${it[1]}')"><span>\${it[1]}</span><span>›</span></button>\`).join("")}</div>\`;
      }).join("");
    }
    function toggleCat(id) { const g = FBI_GROUPS.find(x=>x.id===id); if (g) g.open = !g.open; renderSidebar(); }

    function openSection(key, type, label) {
      currentSection = key;
      document.querySelectorAll("main section").forEach(s => s.classList.add("hidden"));
      if (type === "div") {
        document.getElementById("tab-division").classList.remove("hidden");
        document.getElementById("divTitle").innerText = label; document.getElementById("divKeyBadge").innerText = key.toUpperCase();
        loadDivRecords(key);
      } else {
        const el = document.getElementById("tab-" + key); if (el) el.classList.remove("hidden");
        if (key === "radar") loadPings();
        if (key === "cases") loadCases();
        if (key === "undercover") loadUC();
        if (key === "inbox") loadInbox();
        if (key === "users") loadUsers();
        if (key === "logs") loadLogs();
        if (key === "settings") loadSettingsForm();
      }
      renderSidebar(); toggleMenu(false);
    }

    function initAudio() { if (!audioCtx) audioCtx = new (AudioContext||webkitAudioContext)(); if (audioCtx.state==="suspended") audioCtx.resume(); }
    function playBeep(f,d){ if(!radioOn)return; initAudio(); const o=audioCtx.createOscillator(),g=audioCtx.createGain(); o.frequency.value=f; g.gain.value=.07; o.connect(g); g.connect(audioCtx.destination); o.start(); setTimeout(()=>o.stop(),d); }
    function toggleRadioAudio(){ radioOn=!radioOn; if(radioOn){initAudio();playBeep(1180,90);}else if(noiseNode){noiseNode.stop();noiseNode=null;} document.getElementById("radioPowerBtn").innerText=radioOn?"إيقاف الصوت":"تشغيل الصوت"; document.getElementById("quickAudioBtn").innerText=radioOn?"ON":"OFF"; document.getElementById("radioStatusBadge").innerText=radioOn?"RX ACTIVE":"STANDBY"; }
    function pttDown(){ if(!radioOn)toggleRadioAudio(); initAudio(); playBeep(920,70); const b=audioCtx.createBuffer(1,audioCtx.sampleRate*2,audioCtx.sampleRate),d=b.getChannelData(0); for(let i=0;i<d.length;i++)d[i]=(Math.random()*2-1)*.04; noiseNode=audioCtx.createBufferSource(); noiseNode.buffer=b; noiseNode.loop=true; noiseNode.connect(audioCtx.destination); noiseNode.start(); document.getElementById("radioStatusBadge").innerText="TX LIVE"; }
    function pttUp(){ if(noiseNode){noiseNode.stop();noiseNode=null;} playBeep(680,90); document.getElementById("radioStatusBadge").innerText=radioOn?"RX ACTIVE":"STANDBY"; }
    async function quickSetFreq(f){ await api("/api/my-prefs","POST",{radio_freq:f,on_duty:true}); me.radio_freq=f; fillFreqSelects(f); if(radioOn)playBeep(1320,65); loadDutyList(); }
    async function setRadioFreqFromMain(){ await quickSetFreq(document.getElementById("radioFreqSelectMain").value); }
    function flipDutySide(){ const w=document.getElementById("dutyWidget"); w.classList.toggle("right-side"); api("/api/my-prefs","POST",{panel_side:w.classList.contains("right-side")?"right":"left"}); }

    (function dragDuty(){
      const w=document.getElementById("dutyWidget"), h=document.getElementById("dutyDragHandle");
      let d=false,sx=0,sy=0,lx=0,ly=0;
      h.addEventListener("mousedown",e=>{ if(e.target.tagName==="BUTTON")return; d=true; const r=w.getBoundingClientRect(); sx=e.clientX; sy=e.clientY; lx=r.left; ly=r.top; w.classList.remove("right-side"); w.style.bottom="auto"; w.style.left=lx+"px"; w.style.top=ly+"px"; });
      addEventListener("mousemove",e=>{ if(!d)return; w.style.left=(lx+e.clientX-sx)+"px"; w.style.top=(ly+e.clientY-sy)+"px"; });
      addEventListener("mouseup",()=>d=false);
    })();

    async function pollAlert() {
      const res = await api("/api/alert");
      const bar = document.getElementById("emergencyBar");
      if (!res.ok || !res.data || !res.data.active) { bar.classList.add("hidden"); return; }
      const a = res.data;
      bar.classList.remove("hidden");
      document.getElementById("alertSectorTag").innerText = (a.level || "CRITICAL") + " • " + (a.sector || "HQ");
      document.getElementById("alertText").innerText = a.title + ": " + a.message;
      if (me && ["OWNER","FBI_DIRECTOR","DEPUTY_DIRECTOR"].includes(me.rank)) document.getElementById("clearAlertBtn").classList.remove("hidden");
      if (a.id !== lastAlertId) { lastAlertId = a.id; playSiren(); }
    }
    async function sendEmergency() {
      const res = await api("/api/alert", "POST", { level: document.getElementById("emLevel").value, sector: document.getElementById("emSector").value.trim() || "SECTOR-01", title: "EMERGENCY", message: document.getElementById("emMsg").value.trim() });
      document.getElementById("emStatus").innerText = res.ok ? "تم بث الإنذار للجميع" : (res.data.error || "غير مصرح");
      pollAlert();
    }
    async function clearAlert() { await api("/api/alert/clear", "POST"); pollAlert(); }

    async function loadPings() {
      const res = await api("/api/radar");
      radarPings = res.ok ? res.data : [];
      document.getElementById("pingsTable").innerHTML = radarPings.map(p => \`<tr><td><b>\${p.label}</b></td><td>\${p.sector}</td><td><span class="tag st-open">\${p.threat}</span></td><td>\${p.created_by||'-'}</td></tr>\`).join("");
    }
    async function addPing() {
      const label = document.getElementById("pingLabel").value.trim(); if (!label) return;
      await api("/api/radar", "POST", { label, sector: document.getElementById("pingSector").value.trim() || "SECTOR-01", threat: document.getElementById("pingThreat").value, angle: Math.random()*Math.PI*2, radius: 0.25 + Math.random()*0.65 });
      document.getElementById("pingLabel").value = ""; loadPings();
    }

    async function loadDutyList() {
      const res = await api("/api/duty-list"); const rows = res.ok ? res.data : [];
      animateCount(document.getElementById("kpiMembers"), rows.length);
      document.getElementById("dutyList").innerHTML = rows.length
        ? rows.map(u => \`<div class="duty-row"><div><b>\${u.full_name||u.username}</b><br><small style="color:var(--muted);">\${u.rank}</small></div><span class="freq-tag">\${u.radio_freq||'1.0'}</span></div>\`).join("")
        : '<small style="color:var(--muted);">لا يوجد مباشرون</small>';
    }

    async function boot() {
      const sRes = await api("/api/public-settings"); if (sRes.ok) applySettings(sRes.data);
      const mRes = await api("/api/me");
      if (!mRes.ok) { document.getElementById("loginView").classList.remove("hidden"); return; }
      me = mRes.data; document.getElementById("loginView").classList.add("hidden");
      if (!me.onboarded && me.rank !== "OWNER") { document.getElementById("onboardView").classList.remove("hidden"); document.getElementById("onboardNotes").innerText = settings.training_notes || ""; return; }
      document.getElementById("appView").classList.remove("hidden"); document.getElementById("dutyWidget").classList.remove("hidden");
      if (me.panel_side === "right") document.getElementById("dutyWidget").classList.add("right-side");
      document.getElementById("topUserName").innerText = me.full_name || me.username;
      document.getElementById("topUserRank").innerText = me.rank;
      document.getElementById("heroName").innerText = me.full_name || me.username;
      document.documentElement.lang = me.lang === "en" ? "en" : "ar";
      document.documentElement.dir = me.lang === "en" ? "ltr" : "rtl";
      fillFreqSelects(me.radio_freq || "1.0"); renderSidebar();
      animateCount(document.getElementById("kpiCases"), 72);
      document.getElementById("myIdCard").innerHTML = \`<div class="id-card"><div style="display:flex;justify-content:space-between;"><b>FBI FEDERAL CREDENTIAL</b><span class="tag st-open">\${me.rank}</span></div><div style="margin-top:12px;"><b>\${me.full_name||me.username}</b> • \${me.badge_number||'FBI-0001'}<br><small>Division: \${me.division||'FIELD OPS'} | Freq: \${me.radio_freq||'1.0'} MHz</small></div><div class="id-barcode"></div></div>\`;
      await Promise.all([loadCases(), loadInbox(), loadDutyList(), loadPings(), pollAlert()]);
      setInterval(() => { loadDutyList(); pollAlert(); }, 10000);
    }

    async function login() { const res = await api("/api/login","POST",{ username:document.getElementById("loginUser").value.trim(), password:document.getElementById("loginPass").value }); if (!res.ok) { document.getElementById("loginErr").innerText = res.data.error || "ACCESS DENIED"; return; } location.reload(); }
    async function logout() { await api("/api/logout","POST"); location.reload(); }
    async function completeOnboarding() { const full_name = document.getElementById("obFullName").value.trim(); if (!full_name) return; await api("/api/onboarding","POST",{ full_name, division:document.getElementById("obDivision").value, id_photo:document.getElementById("obPhoto").value.trim() }); location.reload(); }

    async function loadCases() {
      const res = await api("/api/cases"); const rows = res.ok ? res.data : [];
      animateCount(document.getElementById("kpiOpen"), rows.filter(r=>r.status==="OPEN").length);
      document.getElementById("dashUpdatesTable").innerHTML = rows.slice(0,5).map(c => \`<tr><td>\${c.case_code}</td><td>\${c.title}</td><td><span class="tag">Case</span></td><td>\${c.created_by||'-'}</td><td><span class="tag \${c.status==='OPEN'?'st-open':'st-ok'}">\${c.status}</span></td></tr>\`).join("") || '<tr><td colspan="5" style="color:var(--muted);">لا توجد قضايا بعد</td></tr>';
      document.getElementById("dashTimeline").innerHTML = rows.slice(0,4).map(c => \`<div class="tl-item"><div class="tl-meta"><b>\${c.case_code}</b><span>\${c.status}</span></div><div style="font-size:12px;color:var(--muted);">\${c.title}</div></div>\`).join("") || '<small style="color:var(--muted);">لا يوجد نشاط حديث</small>';
      document.getElementById("casesTable").innerHTML = rows.map(c => \`<tr><td><b>\${c.case_code}</b></td><td>\${c.title}</td><td>\${c.suspect}</td><td><span class="tag \${c.status==='OPEN'?'st-open':'st-ok'}">\${c.status}</span></td><td>\${c.created_by||'-'}</td><td><button class="secondary" onclick="toggleCase(\${c.id},'\${c.status==='OPEN'?'CLOSED':'OPEN'}')">تبديل</button> \${me.rank==='OWNER'?\`<button class="danger" onclick="deleteCase(\${c.id})">حذف</button>\`:''}</td></tr>\`).join("");
    }
    async function addCase(){ await api("/api/cases","POST",{ case_code:document.getElementById("caseCode").value.trim(), title:document.getElementById("caseTitle").value.trim(), suspect:document.getElementById("caseSuspect").value.trim()||"غير محدد" }); loadCases(); }
    async function toggleCase(id,status){ await api("/api/cases/"+id,"PATCH",{status}); loadCases(); }
    async function deleteCase(id){ await api("/api/cases/"+id,"DELETE"); loadCases(); }

    async function loadDivRecords(key){ const res = await api("/api/divisions/"+encodeURIComponent(key)); const rows = res.ok?res.data:[]; document.getElementById("divTable").innerHTML = rows.map(r=>\`<tr><td><b>\${r.ref_code||'-'}</b></td><td>\${r.title}</td><td><span class="tag st-pend">\${r.status}</span></td><td>\${r.notes||'-'}</td><td>\${r.created_by||'-'}</td><td>\${me.rank==='OWNER'?\`<button class="danger" onclick="delDivRecord('\${key}',\${r.id})">حذف</button>\`:'—'}</td></tr>\`).join(""); }
    async function addDivRecord(){ await api("/api/divisions/"+encodeURIComponent(currentSection),"POST",{ title:document.getElementById("divRecTitle").value.trim(), ref_code:document.getElementById("divRecCode").value.trim(), status:document.getElementById("divRecStatus").value, notes:document.getElementById("divRecNotes").value.trim() }); loadDivRecords(currentSection); }
    async function delDivRecord(key,id){ await api("/api/divisions/"+encodeURIComponent(key)+"/"+id,"DELETE"); loadDivRecords(key); }

    async function loadUC(){ const res = await api("/api/undercover"); const rows = res.ok?res.data:[]; document.getElementById("ucTable").innerHTML = rows.map(u=>\`<tr><td><b>\${u.agent_username}</b></td><td>\${u.cover_name}</td><td>\${u.target_org}</td><td><span class="tag st-ok">\${u.status}</span></td><td>\${u.notes||'-'}</td><td><select onchange="updateUC(\${u.id},this.value)"><option value="ACTIVE">ACTIVE</option><option value="COMPROMISED">COMPROMISED</option><option value="EXTRACTED">EXTRACTED</option></select></td></tr>\`).join(""); }
    async function addUC(){ await api("/api/undercover","POST",{ agent_username:document.getElementById("ucAgent").value.trim(), cover_name:document.getElementById("ucCover").value.trim(), target_org:document.getElementById("ucTarget").value.trim(), notes:document.getElementById("ucNotes").value.trim() }); loadUC(); }
    async function updateUC(id,status){ await api("/api/undercover/"+id,"PATCH",{status}); loadUC(); }

    async function loadInbox(){ const res = await api("/api/messages"); const rows = res.ok?res.data:[]; const u = rows.filter(m=>!m.is_read).length; animateCount(document.getElementById("kpiMsg"), u); document.getElementById("topUnread").innerText = u; document.getElementById("inboxList").innerHTML = rows.map(m=>\`<div class="panel" style="margin-bottom:8px;"><b>\${m.title}</b><div style="white-space:pre-wrap;color:var(--muted);margin-top:4px;">\${m.body}</div></div>\`).join("") || '<small style="color:var(--muted);">لا توجد رسائل</small>'; }
    async function markAllRead(){ await api("/api/messages/read","POST"); loadInbox(); }

    function fmtHours(sec) { const h = ((Number(sec || 0)) / 3600).toFixed(1); return h + "h"; }
    async function loadUsers(){ const res = await api("/api/users"); if(!res.ok)return; const ranks=["CADET","AGENT","SENIOR","SUPERVISOR","COMMANDER","DEPUTY_DIRECTOR","FBI_DIRECTOR","DEPUTY_MINISTER","MINISTER","OWNER"]; document.getElementById("usersTable").innerHTML = res.data.map(u=>\`<tr><td><b>\${u.username}</b></td><td>\${u.full_name||'-'}<br><small style="color:var(--muted);">\${u.badge_number||'PENDING'}</small></td><td><span class="tag">\${u.rank}</span></td><td><span class="freq-tag">\${u.radio_freq||'1.0'}</span></td><td>\${fmtHours(u.duty_seconds)}</td><td><select onchange="updateRank(\${u.id},this.value)">\${ranks.map(r=>'<option value="'+r+'"'+(u.rank===r?' selected':'')+'>'+r+'</option>').join("")}</select></td><td>\${u.username!==me.username?\`<button class="danger" onclick="deleteUser(\${u.id})">حذف</button>\`:'—'}</td></tr>\`).join(""); }
    async function addUser(){ const res=await api("/api/users","POST",{username:document.getElementById("newUser").value.trim(),password:document.getElementById("newPass").value,rank:document.getElementById("newRank").value}); if(!res.ok)return alert(res.data.error); loadUsers(); }
    async function updateRank(id,rank){ await api("/api/users/"+id,"PATCH",{rank}); loadUsers(); }
    async function deleteUser(id){ await api("/api/users/"+id,"DELETE"); loadUsers(); }

    async function loadLogs(){ const res = await api("/api/logs"); const rows = res.ok?res.data:[]; document.getElementById("logsTable").innerHTML = rows.map(l=>\`<tr><td>\${new Date(l.created_at).toLocaleString('ar-SA')}</td><td><b>\${l.actor}</b></td><td><span class="tag">\${l.action}</span></td><td>\${l.details||'-'}</td></tr>\`).join(""); }

    function loadSettingsForm(){
      document.getElementById("prefLang").value = me.lang || "ar"; document.getElementById("prefSide").value = me.panel_side || "left";
      document.getElementById("prefDuty").value = String(Boolean(me.on_duty)); fillFreqSelects(me.radio_freq || "1.0");
      if (me.rank === "OWNER") {
        document.getElementById("ownerSettingsCard").classList.remove("hidden");
        document.getElementById("setAppName").value = settings.app_name || ""; document.getElementById("setThemeColor").value = settings.theme_color || "#dc2626";
        document.getElementById("setDiscordUrl").value = settings.discord_url || ""; document.getElementById("setTiktokUrl").value = settings.tiktok_url || "";
        document.getElementById("setMediaUrl").value = settings.training_media_url || ""; document.getElementById("setMediaNotes").value = settings.training_notes || "";
      }
    }
    async function saveMyPrefs(){ const payload = { lang:document.getElementById("prefLang").value, panel_side:document.getElementById("prefSide").value, on_duty:document.getElementById("prefDuty").value==="true", radio_freq:document.getElementById("prefFreq").value }; await api("/api/my-prefs","POST",payload); location.reload(); }
    async function saveOwnerSettings(){ const payload = { app_name:document.getElementById("setAppName").value.trim()||"FBI COMMAND", theme_color:document.getElementById("setThemeColor").value, discord_url:document.getElementById("setDiscordUrl").value.trim(), tiktok_url:document.getElementById("setTiktokUrl").value.trim(), training_media_url:document.getElementById("setMediaUrl").value.trim(), training_notes:document.getElementById("setMediaNotes").value.trim() }; await api("/api/settings","POST",payload); applySettings(payload); document.getElementById("setMsg").innerText = "تم التحديث"; }

    boot();
  </script>
</body>
</html>`;

const server = http.createServer(async (req, res) => {
  const url = req.url.split("?")[0];
  if (url === "/" && req.method === "GET") { res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" }); return res.end(HTML_PAGE); }
  try {
    if (url === "/api/public-settings" && req.method === "GET") return sendJson(res, 200, await getSettings());
    if (url === "/api/login" && req.method === "POST") {
      const { username, password } = await parseBody(req);
      const q = await pool.query("SELECT * FROM fbi_users WHERE username = $1", [username]);
      if (!q.rows.length || q.rows[0].password_hash !== hashPass(password || "")) return sendJson(res, 401, { error: "بيانات الدخول غير صحيحة" });
      const u = q.rows[0], token = crypto.randomBytes(24).toString("hex");
      sessions.set(token, { id: u.id, username: u.username, rank: u.rank });
      await pool.query("UPDATE fbi_users SET on_duty=TRUE, duty_started_at=COALESCE(duty_started_at, CURRENT_TIMESTAMP), last_seen=CURRENT_TIMESTAMP WHERE id=$1", [u.id]);
      await logAudit(u.username, "LOGIN", u.rank);
      res.writeHead(200, { "Content-Type": "application/json", "Set-Cookie": `fbi_token=${token}; HttpOnly; Path=/; SameSite=Lax` });
      return res.end(JSON.stringify({ ok: true }));
    }
    if (url === "/api/logout" && req.method === "POST") {
      const s = getSession(req);
      if (s) { await settleDutyTime(s.id); await pool.query("UPDATE fbi_users SET on_duty=FALSE, duty_started_at=NULL WHERE id=$1", [s.id]); await logAudit(s.username, "LOGOUT", ""); }
      res.writeHead(200, { "Set-Cookie": "fbi_token=; HttpOnly; Path=/; Max-Age=0" });
      return res.end(JSON.stringify({ ok: true }));
    }
    const session = getSession(req);
    if (!session) return sendJson(res, 401, { error: "Unauthorized" });
    const meQ = await pool.query("SELECT id,username,rank,full_name,badge_number,division,id_photo,onboarded,radio_freq,on_duty,lang,panel_side,duty_seconds FROM fbi_users WHERE id=$1", [session.id]);
    if (!meQ.rows.length) return sendJson(res, 401, { error: "Unauthorized" });
    const me = meQ.rows[0];
    if (url === "/api/me" && req.method === "GET") return sendJson(res, 200, me);

    if (url === "/api/my-prefs" && req.method === "POST") {
      const b = await parseBody(req);
      await settleDutyTime(me.id);
      const nextDuty = typeof b.on_duty === "boolean" ? b.on_duty : me.on_duty;
      await pool.query("UPDATE fbi_users SET lang=$1,panel_side=$2,on_duty=$3,duty_started_at=CASE WHEN $3 THEN COALESCE(duty_started_at, CURRENT_TIMESTAMP) ELSE NULL END,radio_freq=$4,last_seen=CURRENT_TIMESTAMP WHERE id=$5", [
        b.lang === "en" ? "en" : "ar", b.panel_side === "right" ? "right" : "left", nextDuty, b.radio_freq || me.radio_freq, me.id
      ]);
      return sendJson(res, 200, { ok: true });
    }
    if (url === "/api/duty-list" && req.method === "GET") {
      const q = await pool.query("SELECT username,full_name,rank,radio_freq FROM fbi_users WHERE on_duty=TRUE ORDER BY radio_freq ASC,username ASC");
      return sendJson(res, 200, q.rows);
    }
    if (url === "/api/alert" && req.method === "GET") {
      const q = await pool.query("SELECT * FROM fbi_alerts WHERE active=TRUE ORDER BY id DESC LIMIT 1");
      return sendJson(res, 200, q.rows[0] || null);
    }
    if (url === "/api/alert" && req.method === "POST") {
      if (!EMERGENCY_SENDERS.has(me.rank)) return sendJson(res, 403, { error: "غير مصرح" });
      const b = await parseBody(req);
      await pool.query("UPDATE fbi_alerts SET active=FALSE");
      await pool.query("INSERT INTO fbi_alerts (level,title,message,sector,active,created_by) VALUES ($1,$2,$3,$4,TRUE,$5)", [b.level||"CRITICAL", b.title||"EMERGENCY", b.message||"", b.sector||"SECTOR-01", me.username]);
      await logAudit(me.username, "EMERGENCY_ALERT", b.sector || "SECTOR-01");
      return sendJson(res, 201, { ok: true });
    }
    if (url === "/api/alert/clear" && req.method === "POST") {
      if (!HIGH_LEADERSHIP.has(me.rank)) return sendJson(res, 403, { error: "Leadership only" });
      await pool.query("UPDATE fbi_alerts SET active=FALSE");
      return sendJson(res, 200, { ok: true });
    }
    if (url === "/api/radar" && req.method === "GET") {
      const q = await pool.query("SELECT * FROM fbi_radar_pings ORDER BY id DESC LIMIT 25");
      return sendJson(res, 200, q.rows);
    }
    if (url === "/api/radar" && req.method === "POST") {
      const b = await parseBody(req);
      await pool.query("INSERT INTO fbi_radar_pings (label,sector,angle,radius,threat,created_by) VALUES ($1,$2,$3,$4,$5,$6)", [b.label, b.sector||"SECTOR-01", Number(b.angle)||0, Number(b.radius)||0.5, b.threat||"ALERT", me.username]);
      return sendJson(res, 201, { ok: true });
    }
    if (url === "/api/onboarding" && req.method === "POST") {
      const { full_name, division, id_photo } = await parseBody(req);
      const badge = "FBI-" + (1000 + me.id);
      await pool.query("UPDATE fbi_users SET full_name=$1,division=$2,id_photo=$3,badge_number=$4,onboarded=TRUE WHERE id=$5", [full_name, division||"FIELD OPS", id_photo||"", badge, me.id]);
      await sendPrivateMsg(me.username, "هويتك الفدرالية", `الاسم: ${full_name}\nالرتبة: ${me.rank}\nالشارة: ${badge}`);
      return sendJson(res, 200, { ok: true });
    }
    if (url === "/api/messages" && req.method === "GET") { const q = await pool.query("SELECT * FROM fbi_messages WHERE to_username=$1 ORDER BY id DESC", [me.username]); return sendJson(res, 200, q.rows); }
    if (url === "/api/messages/read" && req.method === "POST") { await pool.query("UPDATE fbi_messages SET is_read=TRUE WHERE to_username=$1", [me.username]); return sendJson(res, 200, { ok: true }); }
    if (url === "/api/cases" && req.method === "GET") { const q = await pool.query("SELECT * FROM fbi_cases ORDER BY id DESC"); return sendJson(res, 200, q.rows); }
    if (url === "/api/cases" && req.method === "POST") { const b = await parseBody(req); await pool.query("INSERT INTO fbi_cases (case_code,title,suspect,created_by) VALUES ($1,$2,$3,$4)", [b.case_code,b.title,b.suspect,me.username]); return sendJson(res, 201, { ok: true }); }
    if (url.startsWith("/api/cases/") && req.method === "PATCH") { const b = await parseBody(req); await pool.query("UPDATE fbi_cases SET status=$1 WHERE id=$2", [b.status, url.split("/").pop()]); return sendJson(res, 200, { ok: true }); }
    if (url.startsWith("/api/cases/") && req.method === "DELETE") { if (me.rank !== "OWNER") return sendJson(res, 403, { error: "Forbidden" }); await pool.query("DELETE FROM fbi_cases WHERE id=$1", [url.split("/").pop()]); return sendJson(res, 200, { ok: true }); }
    if (url.startsWith("/api/divisions/")) {
      const p = url.split("/").filter(Boolean), key = decodeURIComponent(p[2]||"");
      if (req.method === "GET") { const q = await pool.query("SELECT * FROM fbi_division_records WHERE section_key=$1 ORDER BY id DESC", [key]); return sendJson(res, 200, q.rows); }
      if (req.method === "POST") { const b = await parseBody(req); await pool.query("INSERT INTO fbi_division_records (section_key,title,ref_code,status,notes,created_by) VALUES ($1,$2,$3,$4,$5,$6)", [key,b.title,b.ref_code||"",b.status||"Open",b.notes||"",me.username]); return sendJson(res, 201, { ok: true }); }
      if (req.method === "DELETE" && p[3]) { if (me.rank !== "OWNER") return sendJson(res, 403, { error: "Forbidden" }); await pool.query("DELETE FROM fbi_division_records WHERE id=$1", [p[3]]); return sendJson(res, 200, { ok: true }); }
    }
    if (url === "/api/undercover" && req.method === "GET") { const q = await pool.query("SELECT * FROM fbi_undercover ORDER BY id DESC"); return sendJson(res, 200, q.rows); }
    if (url === "/api/undercover" && req.method === "POST") { const b = await parseBody(req); await pool.query("INSERT INTO fbi_undercover (agent_username,cover_name,target_org,notes,created_by) VALUES ($1,$2,$3,$4,$5)", [b.agent_username,b.cover_name,b.target_org,b.notes||"",me.username]); return sendJson(res, 201, { ok: true }); }
    if (url.startsWith("/api/undercover/") && req.method === "PATCH") { const b = await parseBody(req); await pool.query("UPDATE fbi_undercover SET status=$1 WHERE id=$2", [b.status, url.split("/").pop()]); return sendJson(res, 200, { ok: true }); }
    if (url === "/api/logs" && req.method === "GET") { if (me.rank !== "OWNER") return sendJson(res, 403, { error: "Owner only" }); const q = await pool.query("SELECT * FROM fbi_audit_logs ORDER BY id DESC LIMIT 200"); return sendJson(res, 200, q.rows); }
    if (url === "/api/settings" && req.method === "POST") {
      if (me.rank !== "OWNER") return sendJson(res, 403, { error: "Owner only" });
      const b = await parseBody(req);
      const clean = { ...b, discord_url: sanitizeExternalUrl(b.discord_url, DEFAULT_DISCORD_URL), tiktok_url: sanitizeExternalUrl(b.tiktok_url, DEFAULT_TIKTOK_URL) };
      for (const k of ["app_name","theme_color","discord_url","tiktok_url","training_media_url","training_notes"]) {
        if (typeof clean[k] === "string") await pool.query("INSERT INTO fbi_settings (key,value) VALUES ($1,$2) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value", [k, clean[k]]);
      }
      return sendJson(res, 200, { ok: true });
    }
    if (url.startsWith("/api/users")) {
      if (!HIGH_LEADERSHIP.has(me.rank)) return sendJson(res, 403, { error: "Leadership only" });
      if (url === "/api/users" && req.method === "GET") { const q = await pool.query("SELECT id,username,rank,full_name,badge_number,radio_freq,duty_seconds FROM fbi_users ORDER BY id ASC"); return sendJson(res, 200, q.rows); }
      if (url === "/api/users" && req.method === "POST") { const b = await parseBody(req); try { await pool.query("INSERT INTO fbi_users (username,password_hash,rank,onboarded) VALUES ($1,$2,$3,FALSE)", [b.username,hashPass(b.password),b.rank||"CADET"]); return sendJson(res, 201, { ok: true }); } catch { return sendJson(res, 400, { error: "موجود مسبقاً" }); } }
      if (url.startsWith("/api/users/") && req.method === "PATCH") { const b = await parseBody(req); await pool.query("UPDATE fbi_users SET rank=$1 WHERE id=$2", [b.rank, url.split("/").pop()]); return sendJson(res, 200, { ok: true }); }
      if (url.startsWith("/api/users/") && req.method === "DELETE") { await pool.query("DELETE FROM fbi_users WHERE id=$1", [url.split("/").pop()]); return sendJson(res, 200, { ok: true }); }
    }
    sendJson(res, 404, { error: "Not found" });
  } catch (err) { console.error(err); sendJson(res, 500, { error: "Server error" }); }
});

initDB().then(() => server.listen(PORT, () => console.log("FBI Terminal v4.2 running on port", PORT))).catch(e => { console.error(e.message); process.exit(1); });
