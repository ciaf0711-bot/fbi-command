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
const BADGE_BG_URL = process.env.BADGE_BG_URL || "";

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

const HIGH_LEADERSHIP = new Set(["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR"]);
const EMERGENCY_SENDERS = new Set(["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "MINISTER", "DEPUTY_MINISTER"]);

const ALL_RANKS = [
  "CADET", "AGENT", "SENIOR", "SUPERVISOR", "COMMANDER",
  "INVESTIGATOR", "HR_OFFICER", "HR_MANAGER",
  "DEPUTY_DIRECTOR", "FBI_DIRECTOR", "DEPUTY_MINISTER", "MINISTER",
  "LSPD_CHIEF", "LSPD_OFFICER", "SWAT_CMD", "SWAT_OP",
  "CIA_DIR", "CIA_AGENT", "JD_JUDGE", "JD_PROSECUTOR",
  "ESM_DIR", "ESM_MEDIC", "OWNER"
];

const DEPT_QUESTIONNAIRES = [
  {
    id: "leadership",
    title_ar: "القيادة والإدارة العليا",
    title_en: "Leadership",
    room_key: "leadership_room",
    fields: [
      { key: "name", label: "الاسم", type: "text", required: true },
      { key: "current_rank", label: "الرتبة الحالية", type: "text", required: true },
      { key: "department", label: "القسم", type: "text", required: true },
      { key: "decision_type", label: "نوع القرار المطلوب", type: "text", required: true },
      { key: "decision_details", label: "تفاصيل القرار", type: "textarea", required: true },
      { key: "reason", label: "سبب القرار", type: "textarea", required: true },
      { key: "priority", label: "مستوى الأولوية", type: "select", options: ["LOW", "NORMAL", "HIGH", "CRITICAL"] }
    ]
  },
  {
    id: "cases",
    title_ar: "إدارة القضايا",
    title_en: "Case Management",
    room_key: "investigators_room",
    fields: [
      { key: "case_number", label: "رقم القضية", type: "text", required: true },
      { key: "case_lead", label: "اسم مسؤول القضية", type: "text", required: true },
      { key: "case_title", label: "عنوان القضية", type: "text", required: true },
      { key: "involved_characters", label: "أسماء الشخصيات المعنية", type: "text" },
      { key: "summary", label: "ملخص القضية", type: "textarea", required: true },
      { key: "status", label: "حالة القضية", type: "select", options: ["OPEN", "INVESTIGATING", "PENDING_COURT", "CLOSED"] }
    ]
  },
  {
    id: "hr",
    title_ar: "الموارد البشرية",
    title_en: "Human Resources",
    room_key: "leadership_room",
    fields: [
      { key: "name", label: "الاسم", type: "text", required: true },
      { key: "username", label: "اسم المستخدم", type: "text", required: true },
      { key: "current_rank", label: "الرتبة الحالية", type: "text", required: true },
      { key: "request_type", label: "نوع الطلب", type: "select", options: ["انضمام", "ترقية", "نقل", "إجازة", "استقالة"] },
      { key: "reason", label: "سبب الطلب", type: "textarea", required: true }
    ]
  }
];

const DEFAULT_PERMISSIONS = {
  command_center: ALL_RANKS,
  mdt: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "COMMANDER", "SUPERVISOR", "SENIOR", "AGENT", "INVESTIGATOR", "LSPD_CHIEF", "LSPD_OFFICER", "SWAT_CMD", "SWAT_OP"],
  reports: ALL_RANKS,
  room_leadership: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR"],
  room_investigators: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "COMMANDER", "SUPERVISOR", "INVESTIGATOR"],
  tracker: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "COMMANDER", "SUPERVISOR", "AGENT", "INVESTIGATOR", "CIA_AGENT", "CIA_DIR"],
  cases: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "COMMANDER", "SUPERVISOR", "INVESTIGATOR", "SENIOR"],
  evidence: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "COMMANDER", "SUPERVISOR", "INVESTIGATOR", "AGENT"],
  requests: ALL_RANKS,
  members: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "HR_MANAGER"],
  permissions: ["OWNER", "FBI_DIRECTOR"],
  logs: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "COMMANDER"],
  agent_radar: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "COMMANDER", "SUPERVISOR", "AGENT", "SENIOR", "INVESTIGATOR"],
  lspd: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "LSPD_CHIEF", "LSPD_OFFICER"],
  swat: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "SWAT_CMD", "SWAT_OP"],
  cia: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "CIA_DIR", "CIA_AGENT"],
  jd: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "MINISTER", "DEPUTY_MINISTER", "JD_JUDGE", "JD_PROSECUTOR"],
  esm: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "ESM_DIR", "ESM_MEDIC"]
};

let runtimePermissions = { ...DEFAULT_PERMISSIONS };

function canAccessSector(rank, sector) {
  if (rank === "OWNER") return true;
  const allowed = runtimePermissions[sector] || DEFAULT_PERMISSIONS[sector];
  return Array.isArray(allowed) && allowed.includes(rank);
}

async function logAudit(actor, action, details = "") {
  try {
    await pool.query("INSERT INTO fbi_audit_logs (actor, action, details) VALUES ($1,$2,$3)", [actor, action, details]);
  } catch (e) {
    console.error("Audit log error:", e.message);
  }
}

async function pushNotification(targetRank, targetUser, title, body, linkTab = "command_center") {
  try {
    await pool.query(
      "INSERT INTO fbi_notifications (target_rank, target_user, title, body, link_tab) VALUES ($1,$2,$3,$4,$5)",
      [targetRank || null, targetUser || null, title, body, linkTab]
    );
  } catch (e) {
    console.error("Notification error:", e.message);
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
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_evidence (id SERIAL PRIMARY KEY, tag_code VARCHAR(40) NOT NULL, item_name TEXT NOT NULL, case_ref VARCHAR(40) DEFAULT '', custody_chain TEXT DEFAULT '', status VARCHAR(25) DEFAULT 'VAULTED', created_by VARCHAR(50), created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_reports_v2 (id SERIAL PRIMARY KEY, report_code VARCHAR(40) NOT NULL, report_type VARCHAR(25) NOT NULL DEFAULT 'FIELD', room_key VARCHAR(30) NOT NULL DEFAULT 'field_room', title TEXT NOT NULL, summary TEXT NOT NULL, image_data_url TEXT DEFAULT '', status VARCHAR(20) DEFAULT 'ARCHIVED', created_by VARCHAR(50), created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_units_tracker (id SERIAL PRIMARY KEY, callsign VARCHAR(30) UNIQUE NOT NULL, unit_type VARCHAR(30) DEFAULT 'PATROL', status VARCHAR(20) DEFAULT 'MOVING', sector VARCHAR(40) DEFAULT 'DOWNTOWN', x_pct REAL DEFAULT 50, y_pct REAL DEFAULT 50, speed_mph INTEGER DEFAULT 0, notes TEXT DEFAULT '', updated_by VARCHAR(50), updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_requests (id SERIAL PRIMARY KEY, req_code VARCHAR(30) NOT NULL, req_type VARCHAR(30) NOT NULL, details TEXT NOT NULL, status VARCHAR(20) DEFAULT 'PENDING', reviewed_by VARCHAR(50) DEFAULT '', created_by VARCHAR(50), created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_notifications (id SERIAL PRIMARY KEY, target_rank VARCHAR(30), target_user VARCHAR(50), title TEXT NOT NULL, body TEXT NOT NULL, link_tab VARCHAR(40) DEFAULT 'command_center', is_read BOOLEAN DEFAULT FALSE, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_permissions (sector_key VARCHAR(40) PRIMARY KEY, allowed_ranks TEXT NOT NULL);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_ministry_records (id SERIAL PRIMARY KEY, ministry VARCHAR(20) NOT NULL, ref_code VARCHAR(40) NOT NULL, subject TEXT NOT NULL, directive TEXT DEFAULT '', status VARCHAR(20) DEFAULT 'ACTIVE', created_by VARCHAR(50), created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_audit_logs (id SERIAL PRIMARY KEY, actor VARCHAR(50) NOT NULL, action VARCHAR(80) NOT NULL, details TEXT DEFAULT '', created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_alerts (id SERIAL PRIMARY KEY, level VARCHAR(20) DEFAULT 'CRITICAL', title TEXT NOT NULL, message TEXT NOT NULL, sector VARCHAR(60) DEFAULT 'SECTOR-01', active BOOLEAN DEFAULT TRUE, created_by VARCHAR(50), created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_points_log (id SERIAL PRIMARY KEY, target_user VARCHAR(50) NOT NULL, delta INTEGER NOT NULL, action_type VARCHAR(20) NOT NULL, reason TEXT DEFAULT '', actor VARCHAR(50) NOT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_badges (id SERIAL PRIMARY KEY, badge_code VARCHAR(40) NOT NULL, full_name TEXT NOT NULL, rank_title VARCHAR(60) NOT NULL, unit_name VARCHAR(60) NOT NULL, clearance_level VARCHAR(40) DEFAULT 'FEDERAL-CLASSIFIED', issued_date VARCHAR(30) DEFAULT '', photo_data_url TEXT DEFAULT '', badge_image_url TEXT DEFAULT '', created_by VARCHAR(50), created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);
  await pool.query(`CREATE TABLE IF NOT EXISTS fbi_questionnaires (id SERIAL PRIMARY KEY, dept_key VARCHAR(40) NOT NULL, dept_title TEXT NOT NULL, room_key VARCHAR(30) NOT NULL DEFAULT 'field_room', payload_json JSONB NOT NULL, created_by VARCHAR(50) NOT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);`);

  const existing = await pool.query("SELECT id FROM fbi_users WHERE username=$1", [OWNER_USER]);
  if (!existing.rows.length) {
    await pool.query(
      "INSERT INTO fbi_users (username, password_hash, rank, full_name, badge_number, division, on_duty, current_sector, duty_started_at) VALUES ($1,$2,'OWNER','David Mark','FBI-6697260','FEDERAL BUREAU',TRUE,'HQ-FEDERAL',CURRENT_TIMESTAMP)",
      [OWNER_USER, hashPass(OWNER_PASS)]
    );
  }

  for (const [sectorKey, ranks] of Object.entries(DEFAULT_PERMISSIONS)) {
    const found = await pool.query("SELECT sector_key FROM fbi_permissions WHERE sector_key=$1", [sectorKey]);
    if (!found.rows.length) {
      await pool.query("INSERT INTO fbi_permissions (sector_key, allowed_ranks) VALUES ($1,$2)", [sectorKey, JSON.stringify(ranks)]);
    }
  }
  const permsQ = await pool.query("SELECT sector_key, allowed_ranks FROM fbi_permissions");
  for (const row of permsQ.rows) {
    try { runtimePermissions[row.sector_key] = JSON.parse(row.allowed_ranks); } catch {}
  }

  const unitsCount = await pool.query("SELECT COUNT(*)::int AS cnt FROM fbi_units_tracker");
  if ((unitsCount.rows[0]?.cnt || 0) === 0) {
    await pool.query(`
      INSERT INTO fbi_units_tracker (callsign, unit_type, status, sector, x_pct, y_pct, speed_mph, notes, updated_by) VALUES
      ('UNIT-100', 'COMMAND', 'MOVING', 'DOWNTOWN', 58, 34, 42, 'Executive escort', 'SYSTEM'),
      ('SWAT-400', 'TACTICAL', 'RESPONDING', 'CENTRAL', 47, 56, 78, 'Code 3 dispatch', 'SYSTEM')
      ON CONFLICT (callsign) DO NOTHING;
    `);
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

function resolveRoomForReportType(reportType) {
  const t = String(reportType || "FIELD").toUpperCase();
  if (t === "LEADER") return "leadership_room";
  if (t === "INVESTIGATION") return "investigators_room";
  return "field_room";
}

function canReadRoom(rank, roomKey) {
  if (rank === "OWNER") return true;
  if (roomKey === "leadership_room") return canAccessSector(rank, "room_leadership");
  if (roomKey === "investigators_room") return canAccessSector(rank, "room_investigators");
  return canAccessSector(rank, "reports");
}

const BG_SVG = `<svg xmlns="http://www.w3.org/2000/svg" width="1600" height="900" viewBox="0 0 1600 900">
  <defs>
    <radialGradient id="bgGlow" cx="50%" cy="38%" r="65%">
      <stop offset="0%" stop-color="#1d4ed8" stop-opacity="0.35"/>
      <stop offset="55%" stop-color="#060913"/>
      <stop offset="100%" stop-color="#000000"/>
    </radialGradient>
  </defs>
  <rect width="1600" height="900" fill="url(#bgGlow)"/>
  <circle cx="800" cy="450" r="300" fill="none" stroke="#3b82f6" stroke-opacity="0.18" stroke-width="2"/>
  <text x="800" y="490" text-anchor="middle" fill="#60a5fa" fill-opacity="0.12" font-size="230" font-weight="900" font-family="system-ui,sans-serif" letter-spacing="28">FBI</text>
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

const HTML_PAGE = `<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>FBI COMMAND — PORTAL</title>
  <style>
    :root {
      --bg: #000000;
      --card: #08090d;
      --border: #1e2433;
      --blue: #1d4ed8;
      --blue-bright: #3b82f6;
      --muted: #8b95a5;
    }
    * { box-sizing: border-box; font-family: system-ui, -apple-system, "Segoe UI", sans-serif; }
    body { margin: 0; background: #000000; color: #ffffff; min-height: 100vh; overflow-x: hidden; }
    .hidden { display: none !important; }
    input, select, textarea, button {
      padding: 10px 12px; border-radius: 8px; border: 1px solid #262c3d;
      background: #05060a; color: #ffffff; font-size: 13px; outline: none;
    }
    input:focus, select:focus, textarea:focus { border-color: var(--blue-bright); }
    button {
      background: linear-gradient(90deg, #1d4ed8, #2563eb); color: #ffffff;
      border: 1px solid #3b82f6; cursor: pointer; font-weight: 800;
      display: inline-flex; align-items: center; justify-content: center; gap: 6px;
    }
    button:hover { filter: brightness(1.1); }
    button.secondary { background: #0c0f17; border: 1px solid #262c3d; color: #e5e7eb; }
    button.danger { background: #1a1116; border: 1px solid #525252; color: #ffffff; }

    .fbi-blue-emblem { width: 34px; height: 34px; flex: 0 0 auto; filter: drop-shadow(0 0 8px rgba(37,99,235,.65)); }

    .portal-shell {
      min-height: 100vh; display: flex; flex-direction: column; justify-content: space-between;
      background:
        linear-gradient(180deg, rgba(0,0,0,0.72) 0%, rgba(5,10,24,0.86) 60%, rgba(0,0,0,0.96) 100%),
        url("/login-bg.png") center center / cover no-repeat, #000000;
    }
    .portal-main { max-width: 430px; width: 100%; margin: auto; padding: 20px; text-align: center; }
    .portal-card { background: rgba(7,9,15,0.94); border: 1px solid #1e3a8a; border-radius: 14px; padding: 26px; margin-top: 16px; }
    .portal-input { width: 100%; margin-bottom: 12px; padding: 12px 14px; }

    .topbar {
      height: 58px; background: #05070d; border-bottom: 1px solid #172554;
      padding: 0 16px; display: flex; align-items: center; justify-content: space-between;
      position: sticky; top: 0; z-index: 40;
    }
    .topbar-left, .topbar-right { display: flex; align-items: center; gap: 10px; font-weight: 800; font-size: 13px; }
    .layout { display: grid; grid-template-columns: 235px 1fr; min-height: calc(100vh - 58px); }
    .sidebar { background: #040509; border-right: 1px solid #161b29; padding: 12px 10px; }
    @media (max-width: 960px) {
      .layout { grid-template-columns: 1fr; }
      .sidebar { position: fixed; top: 58px; bottom: 0; left: 0; width: 255px; z-index: 90; transform: translateX(-105%); transition: .2s; }
      .sidebar.open { transform: translateX(0); }
    }
    .nav-btn { width: 100%; background: transparent; border: 1px solid transparent; color: #9ca3af; justify-content: space-between; margin-bottom: 3px; font-size: 12.5px; }
    .nav-btn:hover { background: #0d1426; color: #fff; border-color: #1e3a8a; }
    .nav-cat { font-size: 10px; color: #60a5fa; padding: 12px 10px 4px; font-weight: 800; letter-spacing: 1.2px; }
    .content { padding: 18px; background: #000000; }

    .panel { background: #06080f; border: 1px solid #1a2234; border-radius: 12px; padding: 16px; margin-bottom: 14px; }
    .panel-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; font-weight: 800; font-size: 12px; letter-spacing: 1px; }
    .grid-2 { display: grid; grid-template-columns: 1.15fr 1fr; gap: 14px; }
    @media (max-width: 1020px) { .grid-2 { grid-template-columns: 1fr; } }
    .form-row { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 10px; }
    .form-row > * { flex: 1; min-width: 140px; }
    .kpi-grid { display: grid; grid-template-columns: repeat(6, minmax(110px, 1fr)); gap: 10px; margin-bottom: 14px; }
    @media (max-width: 1100px) { .kpi-grid { grid-template-columns: repeat(2, 1fr); } }
    .kpi { background: #06080f; border: 1px solid #1a2234; border-radius: 10px; padding: 12px; }
    .kpi .lbl { font-size: 10px; color: var(--muted); text-transform: uppercase; }
    .kpi .val { font-size: 22px; font-weight: 900; margin-top: 4px; }
    .tag { padding: 3px 8px; border-radius: 999px; font-size: 10px; font-weight: 800; background: #0f172a; border: 1px solid #1e3a8a; color: #93c5fd; }
    table { width: 100%; border-collapse: collapse; }
    th, td { padding: 8px; border-bottom: 1px solid #141926; font-size: 12px; text-align: left; }
    th { color: var(--muted); font-size: 10px; text-transform: uppercase; }

    /* LAW-CITY INSPIRED FBI ID CARD PREVIEW */
    .id-card-shell {
      border-radius: 16px; overflow: hidden; border: 1px solid #1e3a8a;
      background: linear-gradient(180deg, #101b38 0%, #07090f 36%, #05060a 100%);
      box-shadow: 0 18px 40px rgba(0,0,0,0.75);
    }
    .id-card-header {
      background: linear-gradient(90deg, #0b1d48 0%, #1d4ed8 65%, #0f172a 100%);
      padding: 14px 18px; display: flex; justify-content: space-between; align-items: center;
      border-bottom: 1px solid rgba(147,197,253,0.35);
    }
    .id-card-body { padding: 18px; }
    .id-top-row { display: grid; grid-template-columns: 1fr 150px; gap: 16px; align-items: center; }
    @media (max-width: 560px) { .id-top-row { grid-template-columns: 1fr; } }
    .barcode {
      height: 44px; margin: 10px 0;
      background: repeating-linear-gradient(90deg, #e5e7eb 0 2px, transparent 2px 4px, #9ca3af 4px 5px, transparent 5px 8px);
      opacity: 0.75; border-radius: 4px;
    }
    .photo-box {
      position: relative; width: 150px; height: 180px; border-radius: 12px;
      border: 2px solid #3b82f6; overflow: hidden; background: #0b0f19;
      display: flex; align-items: center; justify-content: center;
    }
    .photo-box img { width: 100%; height: 100%; object-fit: cover; }
    .photo-badge {
      position: absolute; bottom: 0; inset-inline: 0; background: #1d4ed8;
      color: #fff; font-size: 10px; font-weight: 900; text-align: center; padding: 3px 0;
    }
    .pills { display: flex; flex-wrap: wrap; gap: 6px; margin: 10px 0 14px; }
    .pill { background: #0d162c; border: 1px solid #2563eb; color: #dbeafe; padding: 4px 10px; border-radius: 999px; font-size: 11px; font-weight: 700; }
    .info-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
    .info-cell { background: #0b0e17; border: 1px solid #1e293b; border-radius: 10px; padding: 10px 12px; }
    .info-cell small { display: block; color: #60a5fa; font-size: 10px; font-weight: 800; letter-spacing: 0.8px; }
    .info-cell b { font-size: 14px; }
    .mrz { margin-top: 12px; font-family: ui-monospace, monospace; font-size: 10.5px; color: #64748b; letter-spacing: 1px; word-break: break-all; }

    .modal-backdrop { position: fixed; inset: 0; background: rgba(0,0,0,0.88); z-index: 150; display: flex; align-items: center; justify-content: center; padding: 16px; }
    .modal-box { max-width: 640px; width: 100%; background: #06080f; border: 1px solid #2563eb; border-radius: 14px; padding: 16px; max-height: 92vh; overflow-y: auto; }
  </style>
</head>
<body>
  <div id="loginView" class="portal-shell hidden">
    <div style="padding:14px 18px;display:flex;align-items:center;gap:10px;">
      <svg class="fbi-blue-emblem" viewBox="0 0 120 120">
        <circle cx="60" cy="60" r="54" fill="#0b1d48" stroke="#3b82f6" stroke-width="4"/>
        <path d="M60 24L88 36V61C88 80 76 92 60 100C44 92 32 80 32 61V36L60 24Z" fill="#1d4ed8" stroke="#dbeafe" stroke-width="2.5"/>
        <text x="60" y="68" text-anchor="middle" fill="#fff" font-size="24" font-weight="900">FBI</text>
      </svg>
      <span style="font-weight:900;letter-spacing:2px;font-size:13px;">FBI COMMAND</span>
    </div>
    <main class="portal-main">
      <div class="portal-card">
        <div style="font-size:24px;font-weight:900;letter-spacing:2px;">FBI COMMAND</div>
        <div style="font-size:11px;color:#93c5fd;letter-spacing:3px;margin-bottom:18px;">FEDERAL PORTAL</div>
        <input id="loginUser" class="portal-input" placeholder="Username" />
        <input id="loginPass" class="portal-input" type="password" placeholder="Password" />
        <button style="width:100%;padding:12px;" onclick="login()">Sign In</button>
        <div id="loginErr" style="color:#93c5fd;font-size:12px;margin-top:10px;"></div>
      </div>
    </main>
    <footer style="padding:12px 18px;font-size:11px;color:#64748b;display:flex;justify-content:space-between;">
      <span>FBI COMMAND</span><span>ONLINE</span>
    </footer>
  </div>

  <div id="appView" class="hidden">
    <header class="topbar">
      <div class="topbar-left">
        <button class="secondary" style="padding:6px 10px;" onclick="sidebar.classList.toggle('open')">≡</button>
        <svg class="fbi-blue-emblem" viewBox="0 0 120 120">
          <circle cx="60" cy="60" r="54" fill="#0b1d48" stroke="#3b82f6" stroke-width="4"/>
          <path d="M60 24L88 36V61C88 80 76 92 60 100C44 92 32 80 32 61V36L60 24Z" fill="#1d4ed8" stroke="#dbeafe" stroke-width="2.5"/>
          <text x="60" y="68" text-anchor="middle" fill="#fff" font-size="24" font-weight="900">FBI</text>
        </svg>
        <span>FBI COMMAND</span>
        <span class="tag">ONLINE</span>
      </div>
      <div class="topbar-right">
        <button class="secondary" onclick="openTab('federal_badge')">BADGE</button>
        <button class="secondary" onclick="openTab('command_center')">HQ</button>
        <span id="topUserName">Agent</span>
        <button class="danger" onclick="logout()">EXIT</button>
      </div>
    </header>

    <div class="layout">
      <aside class="sidebar" id="sidebar"></aside>
      <main class="content">
        <section id="tab-command_center">
          <div class="kpi-grid">
            <div class="kpi"><div class="lbl">Active Agents</div><div class="val" id="kpiAgents">0</div></div>
            <div class="kpi"><div class="lbl">MDT Records</div><div class="val" id="kpiMdt">0</div></div>
            <div class="kpi"><div class="lbl">Reports</div><div class="val" id="kpiReports">0</div></div>
            <div class="kpi"><div class="lbl">Open Cases</div><div class="val" id="kpiCases">0</div></div>
            <div class="kpi"><div class="lbl">Units</div><div class="val" id="kpiUnits">0</div></div>
            <div class="kpi"><div class="lbl">Requests</div><div class="val" id="kpiRequests">0</div></div>
          </div>
          <div class="panel"><div class="panel-head"><span>AUDIT LOGS</span></div><table><thead><tr><th>Actor</th><th>Action</th><th>Details</th></tr></thead><tbody id="cmdLogsTable"></tbody></table></div>
        </section>

        <section id="tab-federal_badge" class="hidden">
          <div class="grid-2">
            <div class="panel">
              <div class="panel-head"><span>FBI ID CARD BUILDER</span></div>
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
                <input id="bdgClearance" placeholder="Clearance" value="FEDERAL-ACTIVE" oninput="syncBadgePreview()" />
                <input id="bdgBalance" placeholder="Radio / Clearance Code" value="CH-4.2" oninput="syncBadgePreview()" />
              </div>
              <div class="form-row" style="align-items:center;">
                <input id="bdgPhotoInput" type="file" accept="image/*" />
                <button type="button" class="secondary" onclick="clearBadgePhoto()">مسح الصورة</button>
              </div>
              <div class="form-row">
                <button type="button" onclick="saveFederalBadge()">إصدار وعرض الباج</button>
                <button type="button" class="secondary" onclick="downloadBadgePng()">تحميل PNG</button>
              </div>

              <div id="badgeCardPreview" class="id-card-shell" style="margin-top:12px;">
                <div class="id-card-header">
                  <div style="display:flex;align-items:center;gap:10px;">
                    <svg class="fbi-blue-emblem" viewBox="0 0 120 120">
                      <circle cx="60" cy="60" r="54" fill="#0b1d48" stroke="#93c5fd" stroke-width="4"/>
                      <path d="M60 24L88 36V61C88 80 76 92 60 100C44 92 32 80 32 61V36L60 24Z" fill="#1d4ed8" stroke="#fff" stroke-width="2.5"/>
                      <text x="60" y="68" text-anchor="middle" fill="#fff" font-size="24" font-weight="900">FBI</text>
                    </svg>
                    <div>
                      <div style="font-size:11px;letter-spacing:2px;color:#bfdbfe;">FEDERAL PORTAL</div>
                      <div style="font-size:16px;font-weight:900;">بطاقة هوية عميل FBI</div>
                    </div>
                  </div>
                  <span class="tag" id="pvBadgeTag">FEDERAL</span>
                </div>
                <div class="id-card-body">
                  <div class="id-top-row">
                    <div>
                      <div style="font-size:10px;color:#60a5fa;letter-spacing:1.5px;">IDENTITY NO.</div>
                      <div id="pvIdNo" style="font-size:28px;font-weight:900;letter-spacing:2px;">6697260</div>
                      <div class="barcode"></div>
                      <div id="pvFullName" style="font-size:22px;font-weight:900;">David Mark</div>
                    </div>
                    <div class="photo-box">
                      <img id="pvPhotoImg" class="hidden" alt="Agent" />
                      <span id="pvPhotoPlaceholder" style="font-size:11px;color:#64748b;">NO PHOTO</span>
                      <div class="photo-badge" id="pvPhotoRank">SPECIAL AGENT</div>
                    </div>
                  </div>
                  <div class="pills">
                    <span class="pill">● ON DUTY</span>
                    <span class="pill" id="pvClearancePill">FEDERAL-ACTIVE</span>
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
                  <div class="mrz" id="pvMrz">FBI&lt;US&lt;MARK&lt;&lt;DAVID&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;&lt;</div>
                </div>
              </div>
              <canvas id="badgeExportCanvas" width="920" height="1180" class="hidden"></canvas>
            </div>

            <div class="panel">
              <div class="panel-head"><span>ISSUED BADGES</span></div>
              <table><thead><tr><th>Code</th><th>Name</th><th>Rank</th><th>View</th></tr></thead><tbody id="badgesArchiveTable"></tbody></table>
            </div>
          </div>
        </section>

        <section id="tab-questionnaires" class="hidden">
          <div class="panel">
            <div class="form-row"><select id="qDeptSelect" onchange="renderQuestionnairesTab()"></select><button onclick="submitQuestionnaire()">Save</button></div>
            <div id="qFormFields" class="form-row"></div>
          </div>
        </section>

        <section id="tab-mdt" class="hidden">
          <div class="panel">
            <div class="form-row"><input id="mdtPlate" placeholder="Plate/ID" /><input id="mdtName" placeholder="Subject" /><button onclick="addMdt()">Save</button></div>
            <table><thead><tr><th>ID</th><th>Subject</th><th>By</th></tr></thead><tbody id="mdtTable"></tbody></table>
          </div>
        </section>
      </main>
    </div>
  </div>

  <div id="badgeModal" class="modal-backdrop hidden" onclick="if(event.target===this)this.classList.add('hidden')">
    <div class="modal-box">
      <div class="panel-head"><span id="modalTitle">BADGE</span><button class="secondary" onclick="badgeModal.classList.add('hidden')">CLOSE</button></div>
      <img id="modalImg" style="width:100%;border-radius:12px;" />
    </div>
  </div>

  <script>
    const DEPT_QUESTIONNAIRES = ${JSON.stringify(DEPT_QUESTIONNAIRES)};
    let me = null, loadedBadgePhotoUrl = "", cachedBadges = {};

    async function api(url, method = "GET", body = null) {
      const res = await fetch(url, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : null });
      let data = {}; try { data = await res.json(); } catch {}
      return { ok: res.ok, data };
    }

    function openTab(tab) {
      document.querySelectorAll("main section").forEach((s) => s.classList.add("hidden"));
      document.getElementById("tab-" + tab)?.classList.remove("hidden");
      if (tab === "command_center") loadCommandCenter();
      if (tab === "federal_badge") loadBadges();
      if (tab === "questionnaires") renderQuestionnairesTab();
      if (tab === "mdt") loadMdt();
    }

    function renderNav() {
      const items = [
        ["command_center", "Command Center"],
        ["federal_badge", "FBI ID Badge Builder"],
        ["questionnaires", "Questionnaires"],
        ["mdt", "MDT Records"]
      ];
      sidebar.innerHTML = `<div class="nav-cat">SYSTEM</div>` + items.map(([k, l]) => `<button class="nav-btn" onclick="openTab('${k}');sidebar.classList.remove('open')"><span>${l}</span><span>›</span></button>`).join("");
    }

    async function boot() {
      const m = await api("/api/me");
      if (!m.ok) { loginView.classList.remove("hidden"); return; }
      me = m.data;
      loginView.classList.add("hidden");
      appView.classList.remove("hidden");
      topUserName.innerText = me.full_name || me.username;
      renderNav();
      syncBadgePreview();
      loadCommandCenter();
    }

    async function login() {
      const r = await api("/api/login", "POST", { username: loginUser.value.trim(), password: loginPass.value });
      if (!r.ok) { loginErr.innerText = r.data.error || "Failed"; return; }
      location.reload();
    }
    async function logout() { await api("/api/logout", "POST"); location.reload(); }

    function syncBadgePreview() {
      const first = (bdgFirst.value || "David").trim();
      const last = (bdgLast.value || "Mark").trim();
      const idNo = (bdgIdNo.value || "6697260").trim();
      const rank = (bdgRank.value || "SPECIAL AGENT").trim();
      const unit = (bdgUnit.value || "Los Santos HQ").trim();
      const dob = (bdgDob.value || "02/07/1978").trim();
      const clr = (bdgClearance.value || "FEDERAL-ACTIVE").trim();
      const freq = (bdgBalance.value || "CH-4.2").trim();

      pvIdNo.innerText = idNo;
      pvFullName.innerText = `${first} ${last}`;
      pvFirst.innerText = first;
      pvLast.innerText = last;
      pvUnit.innerText = unit;
      pvDob.innerText = dob;
      pvFreq.innerText = freq;
      pvRank.innerText = rank;
      pvPhotoRank.innerText = rank;
      pvClearancePill.innerText = clr;
      pvBadgeTag.innerText = idNo;
      pvMrz.innerText = `FBI<US<${last.toUpperCase()}<<${first.toUpperCase()}<<<<<<<<<<<<<<<<<<<<<${idNo}`;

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
        grad.addColorStop(0, "#101b38"); grad.addColorStop(0.45, "#07090f"); grad.addColorStop(1, "#000000");
        ctx.fillStyle = grad; ctx.fillRect(0, 0, c.width, c.height);

        const hGrad = ctx.createLinearGradient(0, 0, c.width, 0);
        hGrad.addColorStop(0, "#0b1d48"); hGrad.addColorStop(0.65, "#1d4ed8"); hGrad.addColorStop(1, "#0f172a");
        ctx.fillStyle = hGrad; ctx.fillRect(0, 0, c.width, 130);
        ctx.fillStyle = "#ffffff"; ctx.font = "900 38px system-ui"; ctx.fillText("بطاقة هوية عميل FBI", 38, 76);

        ctx.fillStyle = "#60a5fa"; ctx.font = "700 22px monospace"; ctx.fillText("IDENTITY NO.", 42, 200);
        ctx.fillStyle = "#ffffff"; ctx.font = "900 58px monospace"; ctx.fillText(pvIdNo.innerText, 42, 265);
        ctx.fillStyle = "#ffffff"; ctx.font = "900 44px system-ui"; ctx.fillText(pvFullName.innerText, 42, 390);

        const drawRest = () => {
          const cells = [
            ["LAST NAME", pvLast.innerText, 42, 470], ["FIRST NAME", pvFirst.innerText, 476, 470],
            ["DIVISION", pvUnit.innerText, 42, 610], ["DATE / DOB", pvDob.innerText, 476, 610],
            ["RADIO FREQ", pvFreq.innerText, 42, 750], ["RANK", pvRank.innerText, 476, 750]
          ];
          cells.forEach(([k, v, x, y]) => {
            ctx.fillStyle = "#0b0e17"; ctx.fillRect(x, y, 402, 112);
            ctx.strokeStyle = "#1e3a8a"; ctx.lineWidth = 2; ctx.strokeRect(x, y, 402, 112);
            ctx.fillStyle = "#60a5fa"; ctx.font = "700 18px monospace"; ctx.fillText(k, x + 20, y + 36);
            ctx.fillStyle = "#ffffff"; ctx.font = "800 30px system-ui"; ctx.fillText(v, x + 20, y + 84);
          });
          ctx.fillStyle = "#64748b"; ctx.font = "600 20px monospace"; ctx.fillText(pvMrz.innerText, 42, 960);
          resolve(c.toDataURL("image/png"));
        };

        ctx.strokeStyle = "#3b82f6"; ctx.lineWidth = 4; ctx.strokeRect(640, 175, 238, 286);
        if (loadedBadgePhotoUrl) {
          const img = new Image();
          img.onload = () => { ctx.drawImage(img, 642, 177, 234, 282); drawRest(); };
          img.onerror = drawRest;
          img.src = loadedBadgePhotoUrl;
        } else {
          ctx.fillStyle = "#0b0f19"; ctx.fillRect(642, 177, 234, 282);
          drawRest();
        }
      });
    }

    async function saveFederalBadge() {
      const fullName = `${bdgFirst.value.trim()} ${bdgLast.value.trim()}`.trim() || "David Mark";
      const badgeImageUrl = await exportBadgeCanvas();
      const r = await api("/api/badges", "POST", {
        badge_code: bdgIdNo.value.trim() || "FBI-ID",
        full_name: fullName,
        rank_title: bdgRank.value.trim() || "SPECIAL AGENT",
        unit_name: bdgUnit.value.trim() || "HQ",
        clearance_level: bdgClearance.value.trim() || "FEDERAL-ACTIVE",
        issued_date: bdgDob.value.trim() || new Date().toISOString().slice(0, 10),
        photo_data_url: loadedBadgePhotoUrl,
        badge_image_url: badgeImageUrl
      });
      if (!r.ok) return alert(r.data.error || "Failed");
      await loadBadges();
      modalTitle.innerText = "FBI ID — " + r.data.badge_code;
      modalImg.src = badgeImageUrl;
      badgeModal.classList.remove("hidden");
    }

    async function downloadBadgePng() {
      const url = await exportBadgeCanvas();
      const a = document.createElement("a");
      a.href = url;
      a.download = (bdgIdNo.value || "fbi-id") + ".png";
      a.click();
    }

    async function loadBadges() {
      const r = await api("/api/badges");
      if (!r.ok) return;
      cachedBadges = {};
      (r.data || []).forEach((b) => { cachedBadges[b.id] = b; });
      badgesArchiveTable.innerHTML = (r.data || []).map((b) =>
        `<tr><td><b>${b.badge_code}</b></td><td>${b.full_name}</td><td>${b.rank_title}</td><td><button class="secondary" style="padding:4px 8px;" onclick="viewBadge(${b.id})">View</button></td></tr>`
      ).join("");
    }
    function viewBadge(id) {
      const b = cachedBadges[id];
      if (!b || !b.badge_image_url) return;
      modalTitle.innerText = "FBI ID — " + b.badge_code;
      modalImg.src = b.badge_image_url;
      badgeModal.classList.remove("hidden");
    }

    async function loadCommandCenter() {
      const r = await api("/api/command-summary"); if (!r.ok) return; const d = r.data;
      kpiAgents.innerText = d.active_agents; kpiMdt.innerText = d.mdt_count; kpiReports.innerText = d.reports_count;
      kpiCases.innerText = d.open_cases; kpiUnits.innerText = d.units_count; kpiRequests.innerText = d.pending_requests;
      cmdLogsTable.innerHTML = (d.logs || []).map((x) => `<tr><td>${x.actor}</td><td>${x.action}</td><td>${x.details || ""}</td></tr>`).join("");
    }
    function renderQuestionnairesTab() {
      if (!qDeptSelect.options.length) qDeptSelect.innerHTML = DEPT_QUESTIONNAIRES.map((d) => `<option value="${d.id}">${d.title_ar}</option>`).join("");
      const spec = DEPT_QUESTIONNAIRES.find((d) => d.id === qDeptSelect.value) || DEPT_QUESTIONNAIRES[0];
      qFormFields.innerHTML = spec.fields.map((f) => `<input data-qkey="${f.key}" placeholder="${f.label}" />`).join("");
    }
    async function submitQuestionnaire() {
      const answers = {};
      document.querySelectorAll("#qFormFields [data-qkey]").forEach((el) => { answers[el.dataset.qkey] = el.value.trim(); });
      const r = await api("/api/questionnaires", "POST", { dept_key: qDeptSelect.value, answers });
      if (r.ok) alert("Saved");
    }
    async function loadMdt() {
      const r = await api("/api/mdt");
      mdtTable.innerHTML = (r.data || []).map((x) => `<tr><td>${x.plate_or_id}</td><td>${x.subject_name}</td><td>${x.created_by}</td></tr>`).join("");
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
      if (!q.rows.length || q.rows[0].password_hash !== hashPass(password || "")) return sendJson(res, 401, { error: "Invalid credentials" });
      const u = q.rows[0], token = crypto.randomBytes(24).toString("hex");
      sessions.set(token, { id: u.id, username: u.username, rank: u.rank });
      await logAudit(u.username, "LOGIN", u.rank);
      res.writeHead(200, { "Content-Type": "application/json", "Set-Cookie": `fbi_token=${token}; HttpOnly; Path=/; SameSite=Lax` });
      return res.end(JSON.stringify({ ok: true }));
    }

    if (url === "/api/logout" && req.method === "POST") {
      const s = getSession(req);
      if (s) { sessions.delete((req.headers.cookie || "").match(/fbi_token=([a-f0-9]+)/)?.[1] || ""); await settleDutyTime(s.id); }
      res.writeHead(200, { "Set-Cookie": "fbi_token=; HttpOnly; Path=/; Max-Age=0" });
      return res.end(JSON.stringify({ ok: true }));
    }

    const s = getSession(req);
    if (!s) return sendJson(res, 401, { error: "Unauthorized" });
    const meQ = await pool.query("SELECT id,username,rank,full_name,badge_number,division,radio_freq,hide_freq,on_duty,current_sector,coords FROM fbi_users WHERE id=$1", [s.id]);
    if (!meQ.rows.length) return sendJson(res, 401, { error: "Unauthorized" });
    const me = meQ.rows[0];
    if (url === "/api/me") return sendJson(res, 200, me);

    if (url === "/api/badges") {
      if (req.method === "GET") return sendJson(res, 200, (await pool.query("SELECT * FROM fbi_badges ORDER BY id DESC LIMIT 100")).rows);
      const b = await parseBody(req);
      if (!b.full_name || !b.rank_title || !b.unit_name) return sendJson(res, 400, { error: "Missing badge fields" });
      const code = b.badge_code || `FBI-BDG-${Date.now().toString().slice(-5)}`;
      const ins = await pool.query("INSERT INTO fbi_badges (badge_code,full_name,rank_title,unit_name,clearance_level,issued_date,photo_data_url,badge_image_url,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id", [code, b.full_name.trim(), b.rank_title.trim(), b.unit_name.trim(), b.clearance_level || "FEDERAL-ACTIVE", b.issued_date || "", b.photo_data_url || "", b.badge_image_url || "", me.username]);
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
      if (req.method === "GET") return sendJson(res, 200, (await pool.query("SELECT * FROM fbi_questionnaires ORDER BY id DESC LIMIT 50")).rows.filter((r) => canReadRoom(me.rank, r.room_key)));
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

initDB().then(() => server.listen(PORT, () => console.log("FBI Command Portal running on port", PORT)));
