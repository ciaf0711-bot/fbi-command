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
      { key: "parties", label: "الأطراف المعنية", type: "text" },
      { key: "priority", label: "مستوى الأولوية", type: "select", options: ["LOW", "NORMAL", "HIGH", "CRITICAL"] },
      { key: "attachments", label: "المرفقات", type: "text" },
      { key: "approval", label: "اعتماد المسؤول", type: "text" }
    ]
  },
  {
    id: "intelligence",
    title_ar: "إدارة الاستخبارات",
    title_en: "Intelligence",
    room_key: "investigators_room",
    fields: [
      { key: "requester", label: "اسم مقدم الطلب", type: "text", required: true },
      { key: "file_title", label: "عنوان الملف", type: "text", required: true },
      { key: "info_type", label: "نوع المعلومة", type: "text", required: true },
      { key: "info_desc", label: "وصف المعلومة", type: "textarea", required: true },
      { key: "rp_source", label: "مصدر المعلومة داخل سيناريو RP", type: "text", required: true },
      { key: "classification", label: "درجة التصنيف", type: "select", options: ["UNCLASSIFIED", "CONFIDENTIAL", "SECRET", "TOP-SECRET"] },
      { key: "importance", label: "مستوى الأهمية", type: "select", options: ["LOW", "MEDIUM", "HIGH", "CRITICAL"] },
      { key: "attachments", label: "المرفقات", type: "text" },
      { key: "reviewer_notes", label: "ملاحظات المراجع", type: "textarea" }
    ]
  },
  {
    id: "internal_affairs",
    title_ar: "الشؤون الداخلية",
    title_en: "Internal Affairs",
    room_key: "leadership_room",
    fields: [
      { key: "complainant", label: "اسم مقدم الشكوى", type: "text", required: true },
      { key: "target_member", label: "اسم العضو المعني", type: "text", required: true },
      { key: "department", label: "القسم", type: "text", required: true },
      { key: "complaint_type", label: "نوع الشكوى", type: "text", required: true },
      { key: "rp_date", label: "تاريخ الواقعة داخل RP", type: "date", required: true },
      { key: "description", label: "وصف الشكوى", type: "textarea", required: true },
      { key: "witnesses", label: "أسماء الشهود", type: "text" },
      { key: "evidence", label: "الأدلة والمرفقات", type: "text" },
      { key: "requested_action", label: "الإجراء المطلوب", type: "text" },
      { key: "review_result", label: "نتيجة المراجعة", type: "textarea" }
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
      { key: "case_type", label: "نوع القضية", type: "text", required: true },
      { key: "involved_characters", label: "أسماء الشخصيات المعنية", type: "text" },
      { key: "summary", label: "ملخص القضية", type: "textarea", required: true },
      { key: "rp_actions", label: "تفاصيل الإجراءات داخل RP", type: "textarea" },
      { key: "evidence", label: "الأدلة المرفقة", type: "text" },
      { key: "status", label: "حالة القضية", type: "select", options: ["OPEN", "INVESTIGATING", "PENDING_COURT", "CLOSED"] },
      { key: "final_decision", label: "القرار النهائي", type: "textarea" }
    ]
  },
  {
    id: "training",
    title_ar: "إدارة التدريب",
    title_en: "Training",
    room_key: "field_room",
    fields: [
      { key: "trainee_name", label: "اسم المتدرب", type: "text", required: true },
      { key: "rank", label: "الرتبة", type: "text", required: true },
      { key: "department", label: "القسم", type: "text", required: true },
      { key: "course_name", label: "اسم الدورة", type: "text", required: true },
      { key: "instructor", label: "اسم المدرب", type: "text", required: true },
      { key: "training_date", label: "تاريخ التدريب", type: "date", required: true },
      { key: "attendance_rate", label: "نسبة الحضور", type: "text" },
      { key: "eval_score", label: "نتيجة التقييم", type: "text" },
      { key: "strengths", label: "نقاط القوة", type: "textarea" },
      { key: "notes", label: "الملاحظات", type: "textarea" },
      { key: "pass_status", label: "حالة الاجتياز", type: "select", options: ["PASSED", "FAILED", "RETEST"] }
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
      { key: "current_dept", label: "القسم الحالي", type: "text", required: true },
      { key: "request_type", label: "نوع الطلب", type: "select", options: ["انضمام", "ترقية", "نقل", "إجازة", "استقالة"] },
      { key: "requested_rank", label: "الرتبة المطلوبة", type: "text" },
      { key: "requested_dept", label: "القسم المطلوب", type: "text" },
      { key: "reason", label: "سبب الطلب", type: "textarea", required: true },
      { key: "attachments", label: "المرفقات", type: "text" },
      { key: "approval", label: "موافقة المسؤول", type: "text" }
    ]
  },
  {
    id: "media",
    title_ar: "الإدارة الإعلامية",
    title_en: "Media",
    room_key: "field_room",
    fields: [
      { key: "requester", label: "اسم مقدم الطلب", type: "text", required: true },
      { key: "content_type", label: "نوع المحتوى", type: "text", required: true },
      { key: "headline", label: "عنوان الإعلان", type: "text", required: true },
      { key: "description", label: "وصف المحتوى", type: "textarea", required: true },
      { key: "target_dept", label: "القسم المستهدف", type: "text" },
      { key: "publish_date", label: "تاريخ النشر", type: "date" },
      { key: "media_url", label: "رابط الصورة أو الملف", type: "text" },
      { key: "ad_text", label: "نص الإعلان", type: "textarea" },
      { key: "review_status", label: "حالة المراجعة", type: "select", options: ["DRAFT", "PENDING_REVIEW", "APPROVED", "REJECTED"] },
      { key: "approval", label: "اعتماد النشر", type: "text" }
    ]
  },
  {
    id: "equipment",
    title_ar: "إدارة المعدات",
    title_en: "Equipment",
    room_key: "field_room",
    fields: [
      { key: "recipient", label: "اسم المستلم", type: "text", required: true },
      { key: "department", label: "القسم", type: "text", required: true },
      { key: "item_name", label: "اسم المعدة", type: "text", required: true },
      { key: "custody_code", label: "رقم العهدة", type: "text", required: true },
      { key: "operation_type", label: "نوع العملية", type: "select", options: ["استلام", "تسليم", "صيانة", "جرد"] },
      { key: "quantity", label: "الكمية", type: "number", required: true },
      { key: "item_condition", label: "حالة المعدة", type: "text" },
      { key: "reason", label: "سبب الطلب", type: "textarea" },
      { key: "operation_date", label: "تاريخ العملية", type: "date", required: true },
      { key: "approval", label: "اعتماد المسؤول", type: "text" }
    ]
  },
  {
    id: "operations",
    title_ar: "العمليات الإدارية",
    title_en: "Operations",
    room_key: "investigators_room",
    fields: [
      { key: "requester", label: "اسم مقدم الطلب", type: "text", required: true },
      { key: "department", label: "القسم", type: "text", required: true },
      { key: "task_title", label: "عنوان المهمة", type: "text", required: true },
      { key: "task_type", label: "نوع المهمة", type: "text", required: true },
      { key: "task_desc", label: "وصف المهمة", type: "textarea", required: true },
      { key: "lead_executor", label: "المسؤول عن التنفيذ", type: "text", required: true },
      { key: "participants", label: "الأعضاء المشاركون", type: "text" },
      { key: "start_date", label: "تاريخ البداية", type: "date" },
      { key: "deadline", label: "الموعد النهائي", type: "date" },
      { key: "priority", label: "مستوى الأولوية", type: "select", options: ["LOW", "NORMAL", "HIGH", "CRITICAL"] },
      { key: "completion_status", label: "حالة الإنجاز", type: "select", options: ["PLANNED", "IN_PROGRESS", "COMPLETED", "DELAYED"] },
      { key: "completion_report", label: "تقرير الإنجاز", type: "textarea" },
      { key: "supervisor_notes", label: "ملاحظات المسؤول", type: "textarea" }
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
      "INSERT INTO fbi_users (username, password_hash, rank, full_name, badge_number, division, on_duty, current_sector, duty_started_at) VALUES ($1,$2,'OWNER','Edward Mark','FBI-0001','HIGH COMMAND',TRUE,'HQ-FEDERAL',CURRENT_TIMESTAMP)",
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
      ('UNIT-101', 'PATROL', 'MOVING', 'WESTSIDE', 26, 48, 55, 'Highway corridor', 'SYSTEM'),
      ('SWAT-400', 'TACTICAL', 'RESPONDING', 'CENTRAL', 47, 56, 78, 'Code 3 dispatch', 'SYSTEM'),
      ('INV-02', 'INTEL', 'STATIONARY', 'HARBOR', 62, 66, 0, 'Surveillance lock', 'SYSTEM'),
      ('AIR-01', 'AVIATION', 'MOVING', 'SOUTHPORT', 74, 78, 110, 'Aerial overwatch', 'SYSTEM')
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

function serveImageFile(res, names, remoteUrl = "") {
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
  return sendJson(res, 404, { error: "Image not found" });
}

const HTML_PAGE = `<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>FBI COMMAND — NATIONAL CONTROL SYSTEM</title>
  <style>
    :root { --bg:#050609; --panel:#0c0e14; --panel-2:#080a0e; --border:#202634; --text:#f1f5f9; --muted:#94a3b8; --accent:#dc2626; }
    * { box-sizing:border-box; font-family:system-ui,-apple-system,"Segoe UI",sans-serif; }
    body { margin:0; background:var(--bg); color:var(--text); min-height:100vh; overflow-x:hidden; }
    .hidden { display:none !important; }
    input,select,textarea,button,a.btn-link { padding:9px 12px; border-radius:6px; border:1px solid #2b3242; background:#090b10; color:#fff; font-size:13px; outline:none; text-decoration:none; }
    input:focus,select:focus,textarea:focus { border-color:var(--accent); box-shadow:0 0 0 2px rgba(220,38,38,.25); }
    button,a.btn-link { background:var(--accent); border:none; cursor:pointer; font-weight:700; transition:.16s; display:inline-flex; align-items:center; justify-content:center; gap:6px; }
    button:hover,a.btn-link:hover { filter:brightness(1.14); }
    button.secondary { background:#141822; border:1px solid #2b3242; color:#e2e8f0; }
    button.danger { background:#991b1b; }
    .emergency-bar { position:sticky; top:0; z-index:95; background:linear-gradient(90deg,#7f1d1d,#dc2626,#7f1d1d); color:#fff; padding:8px 16px; display:flex; justify-content:space-between; align-items:center; gap:10px; font-size:12.5px; font-weight:700; flex-wrap:wrap; }
    .portal-shell { position:relative; min-height:100vh; display:flex; flex-direction:column; justify-content:space-between; background:linear-gradient(180deg,rgba(5,6,9,.55) 0%,rgba(7,8,13,.70) 55%,rgba(5,6,9,.92) 100%),url("/login-bg.png") center center / cover no-repeat,#06070a; overflow:hidden; }
    .portal-hud-top { height:34px; display:flex; align-items:flex-start; justify-content:space-between; pointer-events:none; }
    .hud-wing-left,.hud-wing-right { width:34%; height:22px; background:linear-gradient(90deg,#dc2626,#7f1d1d 65%,transparent); clip-path:polygon(0 0,100% 0,calc(100% - 26px) 100%,0 100%); }
    .hud-wing-right { background:linear-gradient(270deg,#dc2626,#7f1d1d 65%,transparent); clip-path:polygon(26px 100%,100% 0,100% 100%,0 100%); }
    .hud-center-rail { flex:1; height:5px; margin-top:4px; background:linear-gradient(90deg,transparent,rgba(220,38,38,.8) 20%,rgba(220,38,38,.8) 80%,transparent); }
    .portal-main { position:relative; z-index:2; display:flex; flex-direction:column; align-items:center; padding:12px 18px 24px; max-width:500px; width:100%; margin:0 auto; }
    .seal-wrap { width:112px; height:112px; border-radius:50%; border:3px solid #eab308; background:radial-gradient(circle,#172554,#090b10 72%); display:flex; align-items:center; justify-content:center; box-shadow:0 0 34px rgba(234,179,8,.35); margin-bottom:10px; }
    .brand-title { font-size:clamp(28px,5vw,42px); font-weight:950; font-style:italic; letter-spacing:2px; text-transform:uppercase; margin:0; text-shadow:0 4px 20px rgba(0,0,0,.95); }
    .brand-title span { color:#ef4444; }
    .brand-sub { color:#e2e8f0; font-size:11px; letter-spacing:4px; margin:6px 0 16px; text-transform:uppercase; }
    .portal-card-frame { width:100%; padding:2px; background:linear-gradient(180deg,#ef4444,#7f1d1d 55%,#ef4444); clip-path:polygon(26px 0,calc(100% - 26px) 0,100% 26px,100% calc(100% - 26px),calc(100% - 26px) 100%,26px 100%,0 calc(100% - 26px),0 26px); }
    .portal-card { background:rgba(10,12,18,.92); backdrop-filter:blur(8px); clip-path:polygon(25px 0,calc(100% - 25px) 0,100% 25px,100% calc(100% - 25px),calc(100% - 25px) 100%,25px 100%,0 calc(100% - 25px),0 25px); padding:24px 28px; }
    .field-wrap { position:relative; margin-bottom:12px; }
    .field-icon { position:absolute; left:12px; top:50%; transform:translateY(-50%); color:#94a3b8; }
    .portal-input { width:100%; padding:12px 40px 12px 38px; border-radius:8px; }
    .eye-btn { position:absolute; right:8px; top:50%; transform:translateY(-50%); background:transparent; border:none; color:#94a3b8; padding:4px; }
    .signin-btn { width:100%; padding:12px; border-radius:8px; background:linear-gradient(180deg,#dc2626,#8f1414); font-size:14px; }
    .socials-row { display:grid; grid-template-columns:repeat(3,1fr); gap:10px; margin-top:14px; }
    .social-pill { background:#0f121b; border:1px solid #2b3242; border-radius:8px; padding:8px; color:#e2e8f0; font-size:12px; font-weight:700; text-align:center; }
    .portal-footer { height:40px; padding:0 20px; border-top:1px solid rgba(220,38,38,.55); background:rgba(5,6,9,.94); display:flex; align-items:center; justify-content:space-between; font-size:11px; color:#94a3b8; flex-wrap:wrap; }
    .status-online { color:#22c55e; font-weight:800; }
    .layout { display:grid; grid-template-columns:255px 1fr; min-height:calc(100vh - 58px); }
    .sidebar { background:var(--panel-2); border-right:1px solid var(--border); padding:14px 10px; }
    .topbar { height:58px; background:#090b10; border-bottom:1px solid var(--border); padding:0 16px; display:flex; align-items:center; justify-content:space-between; gap:10px; position:sticky; top:0; z-index:30; }
    .topbar-left,.topbar-right { display:flex; align-items:center; gap:10px; font-weight:700; }
    .mobile-menu-btn { display:none; width:38px; height:38px; font-size:20px; }
    @media (max-width:960px) { .layout { grid-template-columns:1fr; } .sidebar { position:fixed; top:58px; bottom:0; left:0; width:270px; z-index:80; transform:translateX(-105%); transition:transform .22s ease; } .sidebar.open { transform:translateX(0); } .mobile-menu-btn { display:inline-flex; } }
    .nav-btn { width:100%; background:transparent; color:#e2e8f0; border:1px solid transparent; border-radius:7px; padding:9px 11px; margin-bottom:3px; justify-content:space-between; font-size:12.5px; }
    .nav-btn:hover { background:#141822; }
    .nav-btn.locked { opacity:.42; }
    .nav-cat { font-size:10.5px; color:#f87171; padding:10px 8px 4px; font-weight:800; letter-spacing:.8px; text-transform:uppercase; }
    .content { padding:18px; }
    [data-sector="mdt"] { --accent:#ef4444; }
    [data-sector="questionnaires"] { --accent:#f43f5e; }
    [data-sector="evidence"] { --accent:#eab308; }
    [data-sector="cases"] { --accent:#38bdf8; }
    [data-sector="federal_badge"] { --accent:#f59e0b; }
    [data-sector="lspd"] { --accent:#3b82f6; }
    [data-sector="swat"] { --accent:#f97316; }
    [data-sector="cia"] { --accent:#a855f7; }
    [data-sector="jd"] { --accent:#c084fc; }
    [data-sector="esm"] { --accent:#22c55e; }
    .sector-banner { border-left:4px solid var(--accent); background:linear-gradient(90deg,rgba(255,255,255,.04),transparent); padding:12px 16px; border-radius:8px; margin-bottom:14px; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; }
    .kpi-grid { display:grid; grid-template-columns:repeat(6,minmax(130px,1fr)); gap:10px; margin-bottom:14px; }
    @media (max-width:1200px) { .kpi-grid { grid-template-columns:repeat(2,1fr); } }
    .kpi { background:var(--panel); border:1px solid var(--border); border-top:2px solid var(--accent); border-radius:10px; padding:12px; }
    .kpi .lbl { color:var(--muted); font-size:10.5px; text-transform:uppercase; }
    .kpi .val { font-size:24px; font-weight:800; margin-top:4px; }
    .panel { background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:15px; margin-bottom:14px; }
    .panel-head { display:flex; justify-content:space-between; align-items:center; gap:8px; margin-bottom:12px; font-weight:700; flex-wrap:wrap; }
    .grid-2 { display:grid; grid-template-columns:1.3fr 1fr; gap:14px; }
    @media (max-width:1050px) { .grid-2 { grid-template-columns:1fr; } }
    .form-row { display:flex; gap:8px; flex-wrap:wrap; margin-bottom:12px; }
    .form-row > * { flex:1; min-width:140px; }
    .q-grid { display:grid; grid-template-columns:repeat(2,minmax(220px,1fr)); gap:10px; }
    @media (max-width:780px) { .q-grid { grid-template-columns:1fr; } }
    .evidence-grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(230px,1fr)); gap:12px; }
    .evidence-card { background:#080a0f; border:1px solid rgba(234,179,8,.35); border-radius:10px; padding:12px; }
    .case-board { display:grid; grid-template-columns:repeat(3,1fr); gap:12px; }
    @media (max-width:960px) { .case-board { grid-template-columns:1fr; } }
    .case-col { background:#080a0f; border:1px solid #222938; border-radius:10px; padding:10px; }
    .case-card { background:#0d1018; border-left:3px solid #38bdf8; border-radius:6px; padding:10px; margin-bottom:8px; }
    table { width:100%; border-collapse:collapse; }
    th,td { padding:8px; text-align:left; border-bottom:1px solid #1a202c; font-size:12px; }
    th { color:var(--muted); font-size:10.5px; text-transform:uppercase; }
    .tag { padding:2px 7px; border-radius:5px; font-size:10.5px; font-weight:700; background:#1a202c; color:#e2e8f0; border:1px solid #2e3749; }
    .st-alert { background:rgba(220,38,38,.2); color:#fca5a5; border-color:rgba(248,113,113,.45); }
    .st-ok { background:rgba(22,163,74,.18); color:#4ade80; border-color:rgba(34,197,94,.35); }
    .map-canvas-wrap { position:relative; background:#06080d; border:1px solid rgba(220,38,38,.45); border-radius:10px; overflow:hidden; min-height:330px; }
    #unitMapCanvas { width:100%; height:330px; display:block; cursor:crosshair; }
    .report-card { background:#080a0f; border:1px solid #232a3b; border-radius:10px; padding:12px; margin-bottom:10px; }
    .report-card img { width:100%; max-height:240px; object-fit:contain; border-radius:6px; border:1px solid #262e40; background:#050609; margin-top:8px; }
    .modal-backdrop { position:fixed; inset:0; background:rgba(0,0,0,.78); z-index:120; display:flex; align-items:center; justify-content:center; padding:16px; }
    .modal-box { width:100%; max-width:740px; background:var(--panel); border:1px solid rgba(220,38,38,.65); border-radius:12px; padding:18px; max-height:90vh; overflow-y:auto; }
    .duty-widget { position:fixed; bottom:14px; right:14px; width:265px; z-index:85; background:rgba(10,12,18,.96); border:1px solid rgba(220,38,38,.65); border-radius:10px; overflow:hidden; }
    .duty-head { background:#141822; padding:8px 10px; display:flex; justify-content:space-between; align-items:center; font-size:11.5px; font-weight:700; }
    .duty-body { padding:9px; max-height:220px; overflow-y:auto; }
    .duty-row { display:flex; justify-content:space-between; align-items:center; background:#07090e; border:1px solid #1e2432; border-radius:6px; padding:5px 8px; margin-bottom:5px; font-size:11px; }
    .freq-tag { font-family:ui-monospace,monospace; background:rgba(220,38,38,.2); color:#fca5a5; padding:1px 6px; border-radius:4px; font-size:10.5px; }
    .notif-badge { background:#dc2626; color:#fff; border-radius:999px; padding:1px 6px; font-size:10px; }
  </style>
</head>
<body>
  <div id="emergencyBar" class="emergency-bar hidden">
    <div><span id="alertSectorTag" class="tag st-alert" style="background:#000;">HQ</span> <span id="alertText"></span></div>
    <div style="display:flex;gap:6px;">
      <button id="muteAlertBtn" class="secondary" style="padding:3px 9px;font-size:11px;" onclick="toggleMuteSiren()">MUTE</button>
      <button id="clearAlertBtn" class="secondary hidden" style="padding:3px 9px;font-size:11px;" onclick="clearAlert()">CLEAR</button>
    </div>
  </div>

  <div id="loginView" class="portal-shell hidden">
    <div class="portal-hud-top"><div class="hud-wing-left"></div><div class="hud-center-rail"></div><div class="hud-wing-right"></div></div>
    <main class="portal-main">
      <div class="seal-wrap">
        <svg viewBox="0 0 120 120" width="96" height="96" fill="none">
          <circle cx="60" cy="60" r="52" stroke="#eab308" stroke-width="2.5" stroke-dasharray="3 2"/>
          <path d="M60 28L82 37V58C82 74 72 85 60 92C48 85 38 74 38 58V37L60 28Z" fill="#0f172a" stroke="#eab308" stroke-width="2"/>
          <text x="60" y="65" text-anchor="middle" fill="#facc15" font-size="16" font-weight="900">FBI</text>
        </svg>
      </div>
      <h1 class="brand-title">FBI <span>COMMAND</span></h1>
      <div class="brand-sub">NATIONAL CONTROL SYSTEM</div>
      <div class="portal-card-frame">
        <div class="portal-card">
          <h2 style="text-align:center;margin:0 0 4px;letter-spacing:2px;font-size:16px;">SECURE ACCESS PORTAL</h2>
          <div style="text-align:center;color:#94a3b8;font-size:12px;margin-bottom:16px;">Sign in to continue</div>
          <div class="field-wrap"><span class="field-icon">👤</span><input id="loginUser" class="portal-input" placeholder="Username" autocomplete="username" /></div>
          <div class="field-wrap"><span class="field-icon">🔑</span><input id="loginPass" class="portal-input" type="password" placeholder="Password" autocomplete="current-password" /><button type="button" class="eye-btn" onclick="togglePassVisibility()">👁</button></div>
          <button class="signin-btn" onclick="login()">↪ Sign In</button>
          <div id="loginErr" style="color:#f87171;font-size:12px;text-align:center;margin-top:8px;"></div>
          <div class="socials-row">
            <a class="social-pill" href="https://discord.com" target="_blank" rel="noopener">Discord</a>
            <a class="social-pill" href="https://tiktok.com" target="_blank" rel="noopener">TikTok</a>
            <a class="social-pill" href="https://youtube.com" target="_blank" rel="noopener">YouTube</a>
          </div>
        </div>
      </div>
    </main>
    <footer class="portal-footer">
      <div>FBI COMMAND • NATIONAL CONTROL SYSTEM</div>
      <div>LOYALTY • DISCIPLINE • JUSTICE</div>
      <div class="status-online">● SYSTEM ONLINE</div>
    </footer>
  </div>

  <div id="appView" class="hidden">
    <header class="topbar">
      <div class="topbar-left"><button class="mobile-menu-btn" onclick="toggleSidebar()">≡</button><span>FBI COMMAND</span><span class="tag st-ok">ONLINE</span></div>
      <div class="topbar-right">
        <button class="secondary" style="padding:5px 10px;" onclick="openTab('questionnaires')">FORMS</button>
        <button class="secondary" style="padding:5px 10px;" onclick="openTab('federal_badge')">BADGE</button>
        <button class="secondary" style="padding:5px 10px;" onclick="openTab('notifications')">ALERTS <span id="notifCount" class="notif-badge">0</span></button>
        <span id="topUserName">Agent</span><span class="tag" id="topUserRank">RANK</span>
        <button class="secondary" style="padding:5px 10px;" onclick="logout()">EXIT</button>
      </div>
    </header>

    <div class="layout">
      <aside class="sidebar" id="sidebar"></aside>
      <main class="content" data-sector="command_center">
        <section id="tab-command_center">
          <div class="sector-banner"><b>COMMAND CENTER</b><span class="tag st-ok">FEDERAL HQ</span></div>
          <div class="kpi-grid">
            <div class="kpi"><div class="lbl">Active Agents</div><div class="val" id="kpiAgents">0</div></div>
            <div class="kpi"><div class="lbl">MDT Records</div><div class="val" id="kpiMdt">0</div></div>
            <div class="kpi"><div class="lbl">Reports Archive</div><div class="val" id="kpiReports">0</div></div>
            <div class="kpi"><div class="lbl">Open Cases</div><div class="val" id="kpiCases">0</div></div>
            <div class="kpi"><div class="lbl">Tracked Units</div><div class="val" id="kpiUnits">0</div></div>
            <div class="kpi"><div class="lbl">Pending Requests</div><div class="val" id="kpiRequests">0</div></div>
          </div>
          <div class="grid-2">
            <div class="panel">
              <div class="panel-head"><span>EMERGENCY BROADCAST (10-MIN SIREN)</span></div>
              <div class="form-row"><input id="emSector" placeholder="Sector" /><input id="emMsg" placeholder="Emergency message" /><button class="danger" onclick="sendEmergency()">BROADCAST</button></div>
              <table><thead><tr><th>Actor</th><th>Action</th><th>Details</th></tr></thead><tbody id="cmdLogsTable"></tbody></table>
            </div>
            <div class="panel">
              <div class="panel-head"><span>LIVE UNITS</span></div>
              <table><thead><tr><th>Callsign</th><th>Status</th><th>Sector</th></tr></thead><tbody id="cmdUnitsTable"></tbody></table>
            </div>
          </div>
        </section>

        <section id="tab-questionnaires" class="hidden">
          <div class="sector-banner"><b>DEPARTMENT QUESTIONNAIRES (9 DEPARTMENTS)</b><span class="tag st-ok">AUTO-ROUTE</span></div>
          <div class="panel">
            <div class="form-row">
              <select id="qDeptSelect" onchange="renderQuestionnairesTab()"></select>
              <button onclick="submitQuestionnaire()">Save & Route</button>
              <button class="secondary" onclick="copyQuestionnaireDiscord()">Copy Discord Text</button>
            </div>
            <div id="qFormFields" class="q-grid"></div>
          </div>
          <div class="panel">
            <div class="panel-head"><span>SUBMITTED QUESTIONNAIRES</span></div>
            <div id="qHistoryList"></div>
          </div>
        </section>

        <section id="tab-mdt" class="hidden">
          <div class="sector-banner"><b>MDT — DUTY, POINTS & RECORDS</b><span id="mdtDutyBadge" class="tag st-ok">ON DUTY</span></div>
          <div class="panel">
            <div class="form-row">
              <button onclick="mdtClock('IN')">Clock In</button>
              <button class="danger" onclick="mdtClock('OUT')">Clock Out</button>
              <span class="tag" style="display:flex;align-items:center;justify-content:center;">My Points: <b id="myPointsVal" style="margin-left:5px;">0</b></span>
            </div>
            <div class="form-row">
              <select id="ptTarget"></select>
              <input id="ptAmount" type="number" min="1" placeholder="Points" />
              <input id="ptReason" placeholder="Reason" />
              <button onclick="mdtPoints('AWARD')">Award (+)</button>
              <button class="danger" onclick="mdtPoints('DEDUCT')">Deduct (-)</button>
            </div>
            <div class="grid-2">
              <table><thead><tr><th>Agent</th><th>Duty</th><th>Points</th><th>Hours</th></tr></thead><tbody id="mdtUsersPointsTable"></tbody></table>
              <table><thead><tr><th>Agent</th><th>Delta</th><th>Reason</th><th>By</th></tr></thead><tbody id="mdtPointsLogTable"></tbody></table>
            </div>
          </div>
          <div class="grid-2">
            <div class="panel">
              <div class="panel-head"><span>WARRANTS & BOLO</span></div>
              <div class="form-row">
                <input id="mdtPlate" placeholder="Plate / ID" /><input id="mdtName" placeholder="Subject" />
                <select id="mdtWarrant"><option value="CLEAR">CLEAR</option><option value="WANTED">WANTED</option><option value="BOLO">BOLO</option></select>
                <input id="mdtNotes" placeholder="Notes" /><button onclick="addMdt()">Save</button>
              </div>
              <table><thead><tr><th>ID/Plate</th><th>Subject</th><th>Status</th><th>Notes</th><th>By</th></tr></thead><tbody id="mdtTable"></tbody></table>
            </div>
            <div class="panel">
              <div class="panel-head"><span>REPORT DISPATCH</span></div>
              <div class="form-row" style="flex-direction:column;">
                <select id="repType"><option value="FIELD">FIELD</option><option value="INVESTIGATION">INVESTIGATION</option><option value="LEADER">LEADER</option></select>
                <input id="repCode" placeholder="Report Code" /><input id="repTitle" placeholder="Title" />
                <textarea id="repSummary" rows="3" placeholder="Summary"></textarea>
                <button onclick="submitReportWithImage()">Generate Image & Dispatch</button>
              </div>
              <canvas id="reportCanvas" width="900" height="460" class="hidden"></canvas>
              <div id="repPreviewWrap" class="hidden"><img id="repPreviewImg" style="width:100%;border-radius:8px;" /></div>
            </div>
          </div>
        </section>

        <section id="tab-federal_badge" class="hidden">
          <div class="sector-banner"><b>FEDERAL BADGE BUILDER</b><span class="tag st-ok">OFFICIAL TEMPLATE</span></div>
          <div class="grid-2">
            <div class="panel">
              <div class="form-row"><input id="bdgFullName" placeholder="Full Name" /><input id="bdgRank" placeholder="Rank" /></div>
              <div class="form-row"><input id="bdgUnit" placeholder="Unit / Division" /><input id="bdgCode" placeholder="Serial (e.g. FBI-7741)" /></div>
              <div class="form-row">
                <select id="bdgClearance"><option value="FEDERAL-CLASSIFIED">FEDERAL-CLASSIFIED</option><option value="HIGH-COMMAND">HIGH-COMMAND</option><option value="INVESTIGATIONS">INVESTIGATIONS</option><option value="FIELD-OPS">FIELD-OPS</option></select>
                <input id="bdgDate" type="date" />
              </div>
              <div class="form-row"><input id="bdgPhotoInput" type="file" accept="image/*" /></div>
              <div class="form-row">
                <button onclick="renderFederalBadgePreview()">Preview</button>
                <button onclick="saveFederalBadge()">Issue & Save</button>
                <button class="secondary" onclick="downloadFederalBadge()">Download PNG</button>
              </div>
              <canvas id="federalBadgeCanvas" width="1200" height="780" style="width:100%;border-radius:10px;border:1px solid #2b3242;"></canvas>
            </div>
            <div class="panel">
              <div class="panel-head"><span>ISSUED BADGES</span></div>
              <table><thead><tr><th>Code</th><th>Name</th><th>Rank</th><th>Unit</th><th>View</th></tr></thead><tbody id="badgesArchiveTable"></tbody></table>
            </div>
          </div>
        </section>

        <section id="tab-reports" class="hidden">
          <div class="sector-banner"><b>REPORT ARCHIVE & ROOMS</b></div>
          <div class="panel">
            <div class="form-row">
              <button class="secondary" onclick="loadReportsRoom('all')">All Allowed</button>
              <button class="secondary" onclick="loadReportsRoom('leadership_room')">Leadership</button>
              <button class="secondary" onclick="loadReportsRoom('investigators_room')">Investigators</button>
              <button class="secondary" onclick="loadReportsRoom('field_room')">Field</button>
            </div>
            <div id="reportsFeed"></div>
          </div>
        </section>

        <section id="tab-tracker" class="hidden">
          <div class="sector-banner"><b>UNIT TRACKER MAP</b><span class="tag st-ok">LIVE</span></div>
          <div class="panel">
            <div class="form-row">
              <input id="unitCallsign" placeholder="Callsign" />
              <select id="unitType"><option value="PATROL">PATROL</option><option value="TACTICAL">TACTICAL</option><option value="INTEL">INTEL</option><option value="AVIATION">AVIATION</option></select>
              <select id="unitStatus"><option value="MOVING">MOVING</option><option value="STATIONARY">STATIONARY</option><option value="RESPONDING">RESPONDING</option><option value="OFFLINE">OFFLINE</option></select>
              <input id="unitSector" placeholder="Sector" /><input id="unitSpeed" type="number" placeholder="Speed" /><button onclick="upsertUnit()">Upsert</button>
            </div>
            <div class="grid-2">
              <div class="map-canvas-wrap"><canvas id="unitMapCanvas" width="760" height="330" onclick="handleMapClick(event)"></canvas></div>
              <table><thead><tr><th>Unit</th><th>Status</th><th>Sector</th><th>Speed</th><th>Action</th></tr></thead><tbody id="unitsTable"></tbody></table>
            </div>
          </div>
        </section>

        <section id="tab-cases" class="hidden">
          <div class="sector-banner"><b>CASE BOARD</b></div>
          <div class="panel">
            <div class="form-row"><input id="caseCode" placeholder="Code" /><input id="caseTitle" placeholder="Title" /><input id="caseSuspect" placeholder="Suspect" /><select id="casePriority"><option value="HIGH">HIGH</option><option value="CRITICAL">CRITICAL</option><option value="NORMAL">NORMAL</option></select><button onclick="addCase()">Open Case</button></div>
            <div id="casesBoard" class="case-board"></div>
          </div>
        </section>

        <section id="tab-evidence" class="hidden">
          <div class="sector-banner"><b>EVIDENCE VAULT</b></div>
          <div class="panel">
            <div class="form-row"><input id="evTag" placeholder="Tag" /><input id="evItem" placeholder="Item" /><input id="evCase" placeholder="Case Ref" /><input id="evCustody" placeholder="Custody" /><button onclick="addEvidence()">Deposit</button></div>
            <div id="evidenceCards" class="evidence-grid"></div>
          </div>
        </section>

        <section id="tab-requests" class="hidden">
          <div class="sector-banner"><b>REQUESTS</b></div>
          <div class="panel">
            <div class="form-row"><input id="reqCode" placeholder="REQ-01" /><select id="reqType"><option value="PROMOTION">PROMOTION</option><option value="TRANSFER">TRANSFER</option><option value="WARRANT">WARRANT</option><option value="LEAVE">LEAVE</option></select><input id="reqDetails" placeholder="Details" /><button onclick="addRequest()">Submit</button></div>
            <table><thead><tr><th>Code</th><th>Type</th><th>By</th><th>Details</th><th>Status</th><th>Review</th></tr></thead><tbody id="requestsTable"></tbody></table>
          </div>
        </section>

        <section id="tab-notifications" class="hidden">
          <div class="sector-banner"><b>NOTIFICATIONS</b><button class="secondary" onclick="markAllRead()">Mark All Read</button></div>
          <div class="panel"><table><thead><tr><th>Title</th><th>Message</th><th>Status</th><th>Open</th></tr></thead><tbody id="notifTable"></tbody></table></div>
        </section>

        <section id="tab-members" class="hidden">
          <div class="sector-banner"><b>MEMBERS</b></div>
          <div class="panel">
            <div class="form-row"><input id="newUser" placeholder="Username" /><input id="newPass" type="password" placeholder="Password" /><input id="newFullName" placeholder="Full Name" /><select id="newRank"></select><button onclick="addUser()">Create</button></div>
            <table><thead><tr><th>Agent</th><th>Rank</th><th>Radio</th><th>Sector</th><th>Change Rank</th></tr></thead><tbody id="usersTable"></tbody></table>
          </div>
        </section>

        <section id="tab-permissions" class="hidden">
          <div class="sector-banner"><b>PERMISSIONS MATRIX</b><button onclick="savePermissions()">Save</button></div>
          <div class="panel"><div id="permsEditor"></div></div>
        </section>

        <section id="tab-logs" class="hidden">
          <div class="sector-banner"><b>AUDIT LOGS</b></div>
          <div class="panel"><table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Details</th></tr></thead><tbody id="logsTable"></tbody></table></div>
        </section>

        <section id="tab-agent_radar" class="hidden">
          <div class="sector-banner"><b>AGENT RADAR</b><button class="secondary" onclick="toggleMyFreqVisibility()">Toggle Freq</button></div>
          <div class="panel">
            <div class="form-row"><input id="mySectorInput" placeholder="Sector" /><input id="myCoordsInput" placeholder="Coords" /><button onclick="updateMyLocation()">Update</button></div>
            <table><thead><tr><th>Agent</th><th>Rank</th><th>Freq</th><th>Sector</th><th>Coords</th></tr></thead><tbody id="agentRadarTable"></tbody></table>
          </div>
        </section>

        <section id="tab-ministry" class="hidden">
          <div class="sector-banner"><b id="minTitle">SECTOR</b></div>
          <div class="panel">
            <div class="form-row"><input id="minRef" placeholder="Ref" /><input id="minSubject" placeholder="Subject" /><input id="minDirective" placeholder="Directive" /><button onclick="addMinistry()">Add</button></div>
            <table><thead><tr><th>Ref</th><th>Subject</th><th>Directive</th><th>By</th></tr></thead><tbody id="minTable"></tbody></table>
          </div>
        </section>
      </main>
    </div>
  </div>

  <div id="reportModal" class="modal-backdrop hidden" onclick="if(event.target===this)this.classList.add('hidden')">
    <div class="modal-box">
      <div class="panel-head"><span id="modalRepTitle">REPORT</span><button class="secondary" onclick="reportModal.classList.add('hidden')">CLOSE</button></div>
      <div id="modalRepMeta" style="font-size:12px;color:#94a3b8;margin-bottom:8px;"></div>
      <p id="modalRepSummary" style="white-space:pre-wrap;"></p>
      <img id="modalRepImg" style="width:100%;border-radius:8px;" />
    </div>
  </div>

  <div id="dutyWidget" class="duty-widget hidden">
    <div class="duty-head"><span>AGENTS & RADIO</span><button class="secondary" style="padding:2px 6px;font-size:10px;" onclick="toggleMyFreqVisibility()">FREQ</button></div>
    <div class="duty-body">
      <div style="display:flex;gap:5px;margin-bottom:7px;"><span class="freq-tag" id="myFreqPill">1.0</span><select id="quickFreq" style="flex:1;padding:3px;" onchange="quickSetFreq(this.value)"></select></div>
      <div id="dutyList"></div>
    </div>
  </div>

  <script>
    const ALL_RANKS = ${JSON.stringify(ALL_RANKS)};
    const DEPT_QUESTIONNAIRES = ${JSON.stringify(DEPT_QUESTIONNAIRES)};
    let me = null, permissions = {}, unitsData = [], agentsList = [], currentMinistry = "lspd", currentRoom = "all";
    let sirenTimer = null, sirenInterval = null, audioCtx = null, sirenMuted = false, activeAlertId = null;
    let loadedBadgePhotoUrl = "";

    const NAV = [
      ["CORE", [
        ["command_center", "Command Center", "command_center"],
        ["questionnaires", "Dept Questionnaires", "reports"],
        ["mdt", "MDT System", "mdt"],
        ["federal_badge", "Federal Badge Builder", "reports"],
        ["reports", "Report Rooms & Archive", "reports"],
        ["tracker", "Unit Tracker Map", "tracker"],
        ["cases", "Case Management", "cases"],
        ["evidence", "Evidence Vault", "evidence"],
        ["agent_radar", "Agent Radar", "agent_radar"]
      ]],
      ["OPERATIONS", [
        ["requests", "Requests System", "requests"],
        ["notifications", "Notifications", null],
        ["logs", "Activity Logs", "logs"]
      ]],
      ["SECTORS", [
        ["min:lspd", "LSPD", "lspd"],
        ["min:swat", "SWAT", "swat"],
        ["min:cia", "CIA", "cia"],
        ["min:jd", "JD Justice", "jd"],
        ["min:esm", "ESM", "esm"]
      ]],
      ["ADMIN", [
        ["members", "Member Management", "members"],
        ["permissions", "Permissions System", "permissions"]
      ]]
    ];

    async function api(url, method = "GET", body = null) {
      const res = await fetch(url, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : null });
      let data = {}; try { data = await res.json(); } catch {}
      return { ok: res.ok, status: res.status, data };
    }
    function canAccess(sec) { if (!sec || !me) return true; if (me.rank === "OWNER") return true; return (permissions[sec] || []).includes(me.rank); }
    function renderNav() { sidebar.innerHTML = NAV.map(([cat, items]) => \`<div class="nav-cat">\${cat}</div>\${items.map(([key, label, sec]) => { const ok = canAccess(sec); return \`<button class="nav-btn \${ok ? "" : "locked"}" onclick="\${ok ? \`selectNav('\${key}')\` : "alert('Access Denied')"}"><span>\${label}</span><span>\${ok ? "›" : "🔒"}</span></button>\`; }).join("")}\`).join(""); }
    function toggleSidebar() { sidebar.classList.toggle("open"); }
    function togglePassVisibility() { loginPass.type = loginPass.type === "password" ? "text" : "password"; }
    function selectNav(key) { sidebar.classList.remove("open"); if (key.startsWith("min:")) { currentMinistry = key.split(":")[1]; openTab("ministry"); } else openTab(key); }

    function openTab(tab) {
      document.querySelectorAll("main section").forEach((s) => s.classList.add("hidden"));
      document.getElementById("tab-" + tab)?.classList.remove("hidden");
      document.querySelector("main.content").dataset.sector = tab === "ministry" ? currentMinistry : tab;
      if (tab === "command_center") loadCommandCenter();
      if (tab === "questionnaires") renderQuestionnairesTab();
      if (tab === "mdt") { loadMdt(); loadMdtOverview(); }
      if (tab === "federal_badge") loadBadges();
      if (tab === "reports") loadReportsRoom(currentRoom);
      if (tab === "tracker") loadUnits();
      if (tab === "cases") loadCases();
      if (tab === "evidence") loadEvidence();
      if (tab === "requests") loadRequests();
      if (tab === "notifications") loadNotifications();
      if (tab === "members") loadUsers();
      if (tab === "permissions") renderPermissionsEditor();
      if (tab === "logs") loadLogs();
      if (tab === "agent_radar") loadAgentsRadar();
      if (tab === "ministry") loadMinistry();
    }

    function renderQuestionnairesTab() {
      const sel = document.getElementById("qDeptSelect");
      if (!sel.options.length) sel.innerHTML = DEPT_QUESTIONNAIRES.map((d) => \`<option value="\${d.id}">\${d.title_ar} | \${d.title_en}</option>\`).join("");
      const spec = DEPT_QUESTIONNAIRES.find((d) => d.id === sel.value) || DEPT_QUESTIONNAIRES[0];
      const formEl = document.getElementById("qFormFields");
      formEl.setAttribute("dir", "rtl");
      formEl.innerHTML = spec.fields.map((f) => {
        const base = \`data-qkey="\${f.key}" data-qlabel="\${f.label}"\`;
        if (f.type === "textarea") return \`<div style="grid-column:1/-1;"><label style="display:block;font-size:12px;color:#cbd5e1;margin-bottom:4px;">\${f.label}</label><textarea rows="2" \${base} style="width:100%;"></textarea></div>\`;
        if (f.type === "select") return \`<div><label style="display:block;font-size:12px;color:#cbd5e1;margin-bottom:4px;">\${f.label}</label><select \${base} style="width:100%;">\${(f.options || []).map((o) => \`<option value="\${o}">\${o}</option>\`).join("")}</select></div>\`;
        return \`<div><label style="display:block;font-size:12px;color:#cbd5e1;margin-bottom:4px;">\${f.label}</label><input type="\${f.type}" \${base} style="width:100%;" /></div>\`;
      }).join("");
      loadQuestionnairesHistory(spec.id);
    }

    function buildDiscordText() {
      const sel = document.getElementById("qDeptSelect");
      const spec = DEPT_QUESTIONNAIRES.find((d) => d.id === sel.value) || DEPT_QUESTIONNAIRES[0];
      const lines = [\`**FBI COMMAND — \${spec.title_ar} | \${spec.title_en}**\`];
      document.querySelectorAll("#qFormFields [data-qkey]").forEach((el) => lines.push(\`- \${el.dataset.qlabel}: \${el.value.trim() || "-"}\`));
      return lines.join("\\n");
    }

    async function copyQuestionnaireDiscord() {
      const text = buildDiscordText();
      try { await navigator.clipboard.writeText(text); alert("تم نسخ النموذج لديسكورد."); }
      catch { prompt("انسخ النص:", text); }
    }

    async function submitQuestionnaire() {
      const dept_key = document.getElementById("qDeptSelect").value;
      const answers = {};
      document.querySelectorAll("#qFormFields [data-qkey]").forEach((el) => { answers[el.dataset.qkey] = el.value.trim(); });
      const r = await api("/api/questionnaires", "POST", { dept_key, answers });
      if (!r.ok) return alert(r.data.error || "Failed");
      alert("تم حفظ النموذج وتوجيهه بنجاح.");
      loadQuestionnairesHistory(dept_key);
      loadCommandCenter();
    }

    async function loadQuestionnairesHistory(deptKey) {
      const r = await api("/api/questionnaires?dept=" + encodeURIComponent(deptKey || "all"));
      const wrap = document.getElementById("qHistoryList");
      if (!r.ok) { wrap.innerHTML = \`<div class="tag st-alert">ACCESS DENIED</div>\`; return; }
      wrap.innerHTML = (r.data || []).map((row) => {
        const spec = DEPT_QUESTIONNAIRES.find((d) => d.id === row.dept_key);
        const labelMap = Object.fromEntries((spec?.fields || []).map((f) => [f.key, f.label]));
        const entries = Object.entries(row.payload_json || {}).map(([k, v]) => \`<div><b>\${labelMap[k] || k}:</b> \${v || "-"}</div>\`).join("");
        return \`<div class="report-card" dir="rtl"><div style="display:flex;justify-content:space-between;gap:8px;"><b>#\${row.id} — \${row.dept_title}</b><span class="tag">\${row.created_by}</span></div><div style="margin-top:8px;font-size:12px;display:grid;gap:3px;">\${entries}</div></div>\`;
      }).join("") || "<div style='color:#94a3b8;'>لا توجد نماذج محفوظة لهذا القسم.</div>";
    }

    function syncFreqUI() { const h = Boolean(me && me.hide_freq); myFreqPill.innerText = h ? "HIDDEN" : (me?.radio_freq || "1.0"); }

    async function boot() {
      const m = await api("/api/me");
      if (!m.ok) { loginView.classList.remove("hidden"); return; }
      me = m.data; loginView.classList.add("hidden"); appView.classList.remove("hidden"); dutyWidget.classList.remove("hidden");
      topUserName.innerText = me.full_name || me.username; topUserRank.innerText = me.rank;
      newRank.innerHTML = ALL_RANKS.map((r) => \`<option value="\${r}">\${r}</option>\`).join("");
      const opts = []; for (let i = 10; i <= 55; i++) { const f = (i / 10).toFixed(1); opts.push(\`<option value="\${f}" \${f === me.radio_freq ? "selected" : ""}>\${f} MHz</option>\`); }
      quickFreq.innerHTML = opts.join(""); syncFreqUI();
      const p = await api("/api/permissions"); if (p.ok) permissions = p.data;
      renderNav();
      await Promise.all([loadCommandCenter(), loadAgentsRadar(), pollAlert(), loadNotifications()]);
      setInterval(() => { loadAgentsRadar(); pollAlert(); loadNotifications(); if (!document.getElementById("tab-tracker").classList.contains("hidden")) loadUnits(); }, 5000);
    }

    async function login() { const r = await api("/api/login", "POST", { username: loginUser.value.trim(), password: loginPass.value }); if (!r.ok) { loginErr.innerText = r.data.error || "Login failed"; return; } location.reload(); }
    async function logout() { stopEmergencySiren(); await api("/api/logout", "POST"); location.reload(); }

    function startEmergencySiren(remainingMs) {
      if (sirenMuted || sirenTimer) return;
      try {
        audioCtx = audioCtx || new (window.AudioContext || window.webkitAudioContext)();
        const playBeep = () => {
          if (!audioCtx || sirenMuted) return;
          const osc = audioCtx.createOscillator(); const gain = audioCtx.createGain();
          osc.type = "sawtooth"; osc.frequency.setValueAtTime(680, audioCtx.currentTime); osc.frequency.linearRampToValueAtTime(980, audioCtx.currentTime + 0.35); osc.frequency.linearRampToValueAtTime(680, audioCtx.currentTime + 0.7);
          gain.gain.setValueAtTime(0.08, audioCtx.currentTime); osc.connect(gain); gain.connect(audioCtx.destination);
          osc.start(); osc.stop(audioCtx.currentTime + 0.75);
        };
        playBeep(); sirenInterval = setInterval(playBeep, 900); sirenTimer = setTimeout(stopEmergencySiren, Math.max(1000, remainingMs));
      } catch {}
    }
    function stopEmergencySiren() { if (sirenInterval) clearInterval(sirenInterval); if (sirenTimer) clearTimeout(sirenTimer); sirenInterval = null; sirenTimer = null; }
    function toggleMuteSiren() { sirenMuted = !sirenMuted; muteAlertBtn.innerText = sirenMuted ? "UNMUTE" : "MUTE"; if (sirenMuted) stopEmergencySiren(); else pollAlert(); }
    async function pollAlert() {
      const r = await api("/api/alert"); const a = r.ok && r.data && r.data.active ? r.data : null;
      emergencyBar.classList.toggle("hidden", !a);
      if (!a) { activeAlertId = null; stopEmergencySiren(); return; }
      if (activeAlertId !== a.id) { activeAlertId = a.id; sirenMuted = false; muteAlertBtn.innerText = "MUTE"; }
      const remainMs = (new Date(a.created_at).getTime() + 10 * 60 * 1000) - Date.now();
      if (remainMs > 0) {
        const mins = Math.floor(remainMs / 60000), secs = Math.floor((remainMs % 60000) / 1000);
        alertSectorTag.innerText = a.sector; alertText.innerText = \`\${a.message} (\${mins}:\${String(secs).padStart(2, "0")})\`;
        clearAlertBtn.classList.toggle("hidden", !["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR"].includes(me.rank));
        startEmergencySiren(remainMs);
      } else { stopEmergencySiren(); emergencyBar.classList.add("hidden"); }
    }
    async function sendEmergency() { await api("/api/alert", "POST", { sector: emSector.value || "HQ", message: emMsg.value || "EMERGENCY ALERT" }); sirenMuted = false; pollAlert(); loadNotifications(); }
    async function clearAlert() { await api("/api/alert/clear", "POST"); activeAlertId = null; stopEmergencySiren(); pollAlert(); }

    async function loadMdtOverview() {
      const r = await api("/api/mdt/overview"); if (!r.ok) return;
      const users = r.data.users || [], logs = r.data.logs || [];
      const mine = users.find((u) => u.username === me.username);
      if (mine) { myPointsVal.innerText = mine.points; mdtDutyBadge.innerText = mine.on_duty ? "ON DUTY" : "OFF DUTY"; mdtDutyBadge.className = "tag " + (mine.on_duty ? "st-ok" : "st-alert"); }
      ptTarget.innerHTML = users.map((u) => \`<option value="\${u.username}">\${u.full_name || u.username} (\${u.rank})</option>\`).join("");
      mdtUsersPointsTable.innerHTML = users.map((u) => \`<tr><td><b>\${u.full_name || u.username}</b></td><td><span class="tag \${u.on_duty ? "st-ok" : "st-alert"}">\${u.on_duty ? "IN" : "OUT"}</span></td><td><b>\${u.points}</b></td><td>\${(u.duty_seconds / 3600).toFixed(1)}h</td></tr>\`).join("");
      mdtPointsLogTable.innerHTML = logs.map((l) => \`<tr><td>\${l.target_user}</td><td><span class="tag \${l.delta >= 0 ? "st-ok" : "st-alert"}">\${l.delta >= 0 ? "+" : ""}\${l.delta}</span></td><td>\${l.reason || "-"}</td><td>\${l.actor}</td></tr>\`).join("");
    }
    async function mdtClock(action) { await api("/api/mdt/duty", "POST", { action }); await loadMdtOverview(); loadCommandCenter(); loadAgentsRadar(); }
    async function mdtPoints(action) { const r = await api("/api/mdt/points", "POST", { target_user: ptTarget.value, amount: Number(ptAmount.value || 0), reason: ptReason.value.trim(), action }); if (!r.ok) return alert(r.data.error || "Forbidden"); ptAmount.value = ""; ptReason.value = ""; loadMdtOverview(); loadNotifications(); }
    async function loadMdt() { const r = await api("/api/mdt"); mdtTable.innerHTML = (r.data || []).map((x) => \`<tr><td><b>\${x.plate_or_id}</b></td><td>\${x.subject_name}</td><td><span class="tag \${x.warrant_status === "WANTED" ? "st-alert" : "st-ok"}">\${x.warrant_status}</span></td><td>\${x.bolo_notes}</td><td>\${x.created_by}</td></tr>\`).join(""); }
    async function addMdt() { await api("/api/mdt", "POST", { plate_or_id: mdtPlate.value, subject_name: mdtName.value, warrant_status: mdtWarrant.value, bolo_notes: mdtNotes.value }); loadMdt(); loadCommandCenter(); }

    function generateReportImage(code, type, title, summary) {
      const c = reportCanvas, ctx = c.getContext("2d");
      ctx.fillStyle = "#06070c"; ctx.fillRect(0, 0, c.width, c.height); ctx.strokeStyle = "#dc2626"; ctx.lineWidth = 4; ctx.strokeRect(14, 14, c.width - 28, c.height - 28);
      ctx.fillStyle = "#dc2626"; ctx.fillRect(14, 14, c.width - 28, 68); ctx.fillStyle = "#ffffff"; ctx.font = "800 28px system-ui"; ctx.fillText("FBI COMMAND — OFFICIAL REPORT", 36, 58);
      ctx.fillStyle = "#fca5a5"; ctx.font = "700 18px monospace"; ctx.fillText(\`TYPE: \${type}  |  CODE: \${code || "AUTO"}\`, 36, 122);
      ctx.fillStyle = "#f8fafc"; ctx.font = "700 24px system-ui"; ctx.fillText(\`TITLE: \${title || "Untitled Report"}\`, 36, 168);
      ctx.fillStyle = "#cbd5e1"; ctx.font = "500 18px system-ui";
      const words = (summary || "").split(" "); let line = "", y = 218;
      for (const w of words) { const test = line + w + " "; if (ctx.measureText(test).width > c.width - 72) { ctx.fillText(line, 36, y); line = w + " "; y += 28; if (y > 370) break; } else line = test; }
      ctx.fillText(line, 36, y); const url = c.toDataURL("image/png"); repPreviewWrap.classList.remove("hidden"); repPreviewImg.src = url; return url;
    }
    async function submitReportWithImage() {
      const type = repType.value, code = repCode.value || ("REP-" + Date.now().toString().slice(-4)), title = repTitle.value || "MDT Dispatch Report", summary = repSummary.value || "";
      const imgUrl = generateReportImage(code, type, title, summary);
      const r = await api("/api/reports-v2", "POST", { report_code: code, report_type: type, title, summary, image_data_url: imgUrl });
      if (!r.ok) return alert(r.data.error || "Failed"); alert("Routed to " + r.data.room_key); loadCommandCenter();
    }

    document.addEventListener("change", (e) => {
      if (e.target && e.target.id === "bdgPhotoInput" && e.target.files?.[0]) {
        const reader = new FileReader(); reader.onload = () => { loadedBadgePhotoUrl = reader.result; renderFederalBadgePreview(); }; reader.readAsDataURL(e.target.files[0]);
      }
    });
    function drawImageCover(ctx, img, x, y, w, h) {
      const ir = img.width / img.height, br = w / h;
      let sx = 0, sy = 0, sw = img.width, sh = img.height;
      if (ir > br) { sw = img.height * br; sx = (img.width - sw) / 2; } else { sh = img.width / br; sy = (img.height - sh) / 2; }
      ctx.drawImage(img, sx, sy, sw, sh, x, y, w, h);
    }
    function renderFederalBadgePreview() {
      return new Promise((resolve) => {
        const canvas = document.getElementById("federalBadgeCanvas"), ctx = canvas.getContext("2d"), bg = new Image();
        const drawFields = () => {
          ctx.fillStyle = "#090d16"; ctx.font = "900 32px system-ui, sans-serif"; ctx.textBaseline = "middle";
          ctx.fillText((bdgFullName.value || me?.full_name || me?.username || "AGENT").toUpperCase(), 265, 488);
          ctx.fillText((bdgRank.value || me?.rank || "SPECIAL AGENT").toUpperCase(), 265, 546);
          ctx.fillText((bdgUnit.value || me?.division || "FIELD OPS").toUpperCase(), 265, 604);
          const codeVal = (bdgCode.value || "FBI-0001").toUpperCase(), clearanceVal = (bdgClearance.value || "FEDERAL-CLASSIFIED").toUpperCase(), dateVal = bdgDate.value || new Date().toISOString().slice(0, 10);
          ctx.fillStyle = "rgba(5,6,9,0.88)"; ctx.fillRect(24, 18, canvas.width - 48, 42); ctx.strokeStyle = "#dc2626"; ctx.lineWidth = 2; ctx.strokeRect(24, 18, canvas.width - 48, 42);
          ctx.fillStyle = "#f8fafc"; ctx.font = "700 18px ui-monospace, monospace"; ctx.fillText(\`SERIAL: \${codeVal}   |   CLEARANCE: \${clearanceVal}   |   ISSUED: \${dateVal}\`, 42, 40);
          if (loadedBadgePhotoUrl) {
            const photo = new Image();
            photo.onload = () => { ctx.save(); ctx.beginPath(); ctx.roundRect(74, 456, 118, 152, 10); ctx.clip(); drawImageCover(ctx, photo, 74, 456, 118, 152); ctx.restore(); resolve(canvas.toDataURL("image/png")); };
            photo.src = loadedBadgePhotoUrl;
          } else resolve(canvas.toDataURL("image/png"));
        };
        bg.onload = () => { ctx.clearRect(0, 0, canvas.width, canvas.height); ctx.drawImage(bg, 0, 0, canvas.width, canvas.height); drawFields(); };
        bg.onerror = () => { ctx.fillStyle = "#090b10"; ctx.fillRect(0, 0, canvas.width, canvas.height); drawFields(); };
        bg.src = "/badge.png?v=" + Date.now();
      });
    }
    async function saveFederalBadge() {
      const badgeImageUrl = await renderFederalBadgePreview();
      const r = await api("/api/badges", "POST", { badge_code: bdgCode.value.trim(), full_name: bdgFullName.value.trim(), rank_title: bdgRank.value.trim(), unit_name: bdgUnit.value.trim(), clearance_level: bdgClearance.value, issued_date: bdgDate.value, photo_data_url: loadedBadgePhotoUrl, badge_image_url: badgeImageUrl });
      if (!r.ok) return alert(r.data.error || "Failed to save badge"); alert("Badge issued: " + r.data.badge_code); loadBadges();
    }
    async function downloadFederalBadge() { const url = await renderFederalBadgePreview(); const a = document.createElement("a"); a.href = url; a.download = (bdgCode.value || "federal-badge") + ".png"; a.click(); }
    async function loadBadges() {
      if (!bdgDate.value) bdgDate.value = new Date().toISOString().slice(0, 10);
      renderFederalBadgePreview();
      const r = await api("/api/badges"); if (!r.ok) return;
      badgesArchiveTable.innerHTML = (r.data || []).map((b) => \`<tr><td><b>\${b.badge_code}</b></td><td>\${b.full_name}</td><td>\${b.rank_title}</td><td>\${b.unit_name}</td><td><button class="secondary" style="padding:3px 8px;font-size:10px;" onclick='showArchivedBadge(\${JSON.stringify(b.badge_image_url || "")},\${JSON.stringify(b.badge_code)})'>View</button></td></tr>\`).join("");
    }
    function showArchivedBadge(imgUrl, code) { if (!imgUrl) return alert("No image"); modalRepTitle.innerText = "FEDERAL BADGE — " + code; modalRepMeta.innerText = "Archived Federal Credentials"; modalRepSummary.innerText = ""; modalRepImg.src = imgUrl; reportModal.classList.remove("hidden"); }

    async function loadCommandCenter() {
      const r = await api("/api/command-summary"); if (!r.ok) return; const d = r.data;
      kpiAgents.innerText = d.active_agents; kpiMdt.innerText = d.mdt_count; kpiReports.innerText = d.reports_count; kpiCases.innerText = d.open_cases; kpiUnits.innerText = d.units_count; kpiRequests.innerText = d.pending_requests;
      cmdLogsTable.innerHTML = (d.logs || []).map((x) => \`<tr><td>\${x.actor}</td><td><span class="tag">\${x.action}</span></td><td>\${x.details || ""}</td></tr>\`).join("");
      cmdUnitsTable.innerHTML = (d.units || []).map((u) => \`<tr><td><b>\${u.callsign}</b></td><td><span class="tag \${u.status === "RESPONDING" ? "st-alert" : "st-ok"}">\${u.status}</span></td><td>\${u.sector}</td></tr>\`).join("");
    }
    async function loadReportsRoom(room) {
      currentRoom = room; const r = await api("/api/reports-v2?room=" + encodeURIComponent(room));
      if (!r.ok) { reportsFeed.innerHTML = \`<div class="tag st-alert">ACCESS DENIED</div>\`; return; }
      reportsFeed.innerHTML = (r.data || []).map((x) => \`<div class="report-card"><div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:6px;"><div><b>\${x.report_code}</b> — \${x.title} <span class="tag st-alert">\${x.report_type}</span> <span class="tag">\${x.room_key}</span></div><button class="secondary" style="padding:4px 10px;font-size:11px;" onclick="openReportModal(\${x.id})">Open</button></div><div style="font-size:11.5px;color:#94a3b8;margin-top:4px;">By: \${x.created_by} | \${new Date(x.created_at).toLocaleString()}</div>\${x.image_data_url ? \`<img src="\${x.image_data_url}" alt="Report" />\` : ""}</div>\`).join("") || "<div style='color:#94a3b8'>No reports.</div>";
    }
    async function openReportModal(id) { const r = await api("/api/reports-v2/" + id); if (!r.ok) return alert(r.data.error || "Denied"); const x = r.data; modalRepTitle.innerText = \`\${x.report_code} — \${x.title}\`; modalRepMeta.innerText = \`Type: \${x.report_type} | Room: \${x.room_key} | Author: \${x.created_by}\`; modalRepSummary.innerText = x.summary; modalRepImg.src = x.image_data_url || ""; reportModal.classList.remove("hidden"); }
    async function loadUnits() { const r = await api("/api/units"); unitsData = r.ok ? r.data : []; unitsTable.innerHTML = unitsData.map((u) => \`<tr><td><b>\${u.callsign}</b></td><td><span class="tag \${u.status === "RESPONDING" ? "st-alert" : "st-ok"}">\${u.status}</span></td><td>\${u.sector}</td><td>\${u.speed_mph}</td><td><button class="secondary" style="padding:3px 7px;font-size:10px;" onclick="cycleUnitStatus('\${u.callsign}','\${u.status}')">Cycle</button></td></tr>\`).join(""); drawUnitsMap(); }
    function drawUnitsMap() { const c = unitMapCanvas, ctx = c.getContext("2d"); ctx.fillStyle = "#06080d"; ctx.fillRect(0, 0, c.width, c.height); ctx.strokeStyle = "rgba(220,38,38,.18)"; for (let x = 0; x < c.width; x += 60) { ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, c.height); ctx.stroke(); } for (let y = 0; y < c.height; y += 55) { ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(c.width, y); ctx.stroke(); } unitsData.forEach((u) => { const px = (u.x_pct / 100) * c.width, py = (u.y_pct / 100) * c.height; ctx.fillStyle = u.status === "RESPONDING" ? "#ef4444" : (u.status === "MOVING" ? "#f97316" : "#64748b"); ctx.beginPath(); ctx.arc(px, py, 7, 0, Math.PI * 2); ctx.fill(); ctx.fillStyle = "#f1f5f9"; ctx.font = "11px monospace"; ctx.fillText(\`\${u.callsign} [\${u.status}]\`, px + 10, py + 4); }); }
    async function handleMapClick(e) { const callsign = unitCallsign.value.trim() || unitsData[0]?.callsign; if (!callsign) return; const rect = unitMapCanvas.getBoundingClientRect(); await api("/api/units", "POST", { callsign, unit_type: unitType.value, status: unitStatus.value, sector: unitSector.value || "LIVE-PIN", speed_mph: Number(unitSpeed.value || 35), x_pct: Math.max(4, Math.min(96, ((e.clientX - rect.left) / rect.width) * 100)), y_pct: Math.max(6, Math.min(94, ((e.clientY - rect.top) / rect.height) * 100)) }); loadUnits(); loadCommandCenter(); }
    async function upsertUnit() { await api("/api/units", "POST", { callsign: unitCallsign.value, unit_type: unitType.value, status: unitStatus.value, sector: unitSector.value || "HQ", speed_mph: Number(unitSpeed.value || 0), x_pct: 50, y_pct: 50 }); loadUnits(); }
    async function cycleUnitStatus(callsign, cur) { await api("/api/units", "POST", { callsign, status: cur === "MOVING" ? "RESPONDING" : (cur === "RESPONDING" ? "STATIONARY" : "MOVING") }); loadUnits(); }
    async function loadCases() { const r = await api("/api/cases"); const rows = r.data || []; const cols = { OPEN: [], INVESTIGATING: [], CLOSED: [] }; rows.forEach((c) => (cols[c.status] || cols.OPEN).push(c)); casesBoard.innerHTML = Object.entries(cols).map(([status, list]) => \`<div class="case-col"><div class="panel-head"><span>\${status}</span><span class="tag">\${list.length}</span></div>\${list.map((c) => \`<div class="case-card"><b>\${c.case_code}</b> — \${c.title}<div style="font-size:11px;color:#94a3b8;margin:4px 0;">Suspect: \${c.suspect} | \${c.priority}</div><select onchange="setCaseStatus(\${c.id},this.value)"><option \${c.status === "OPEN" ? "selected" : ""}>OPEN</option><option \${c.status === "INVESTIGATING" ? "selected" : ""}>INVESTIGATING</option><option \${c.status === "CLOSED" ? "selected" : ""}>CLOSED</option></select></div>\`).join("")}</div>\`).join(""); }
    async function addCase() { await api("/api/cases", "POST", { case_code: caseCode.value, title: caseTitle.value, suspect: caseSuspect.value, priority: casePriority.value }); loadCases(); loadCommandCenter(); }
    async function setCaseStatus(id, status) { await api("/api/cases/" + id, "PATCH", { status }); loadCases(); }
    async function loadEvidence() { const r = await api("/api/evidence"); evidenceCards.innerHTML = (r.data || []).map((e) => \`<div class="evidence-card"><div style="display:flex;justify-content:space-between;"><b>\${e.tag_code}</b><span class="tag st-ok">\${e.status}</span></div><div style="margin-top:6px;">\${e.item_name}</div><div style="font-size:11px;color:#94a3b8;margin-top:4px;">Case: \${e.case_ref || "-"}<br>Custody: \${e.custody_chain || "-"}</div></div>\`).join("") || "<div style='color:#94a3b8'>Vault empty.</div>"; }
    async function addEvidence() { await api("/api/evidence", "POST", { tag_code: evTag.value, item_name: evItem.value, case_ref: evCase.value, custody_chain: evCustody.value }); loadEvidence(); }
    async function loadRequests() { const r = await api("/api/requests"); requestsTable.innerHTML = (r.data || []).map((x) => \`<tr><td><b>\${x.req_code}</b></td><td>\${x.req_type}</td><td>\${x.created_by}</td><td>\${x.details}</td><td><span class="tag \${x.status === "APPROVED" ? "st-ok" : "st-alert"}">\${x.status}</span></td><td><button class="secondary" style="padding:2px 6px;font-size:10px;" onclick="reviewReq(\${x.id},'APPROVED')">Approve</button> <button class="danger" style="padding:2px 6px;font-size:10px;" onclick="reviewReq(\${x.id},'DENIED')">Deny</button></td></tr>\`).join(""); }
    async function addRequest() { await api("/api/requests", "POST", { req_code: reqCode.value, req_type: reqType.value, details: reqDetails.value }); loadRequests(); loadCommandCenter(); }
    async function reviewReq(id, status) { await api("/api/requests/" + id, "PATCH", { status }); loadRequests(); loadCommandCenter(); }
    async function loadNotifications() { const r = await api("/api/notifications"); if (!r.ok) return; const list = r.data || []; notifCount.innerText = list.filter((x) => !x.is_read).length; if (document.getElementById("notifTable")) notifTable.innerHTML = list.map((x) => \`<tr><td><b>\${x.title}</b></td><td>\${x.body}</td><td><span class="tag \${x.is_read ? "" : "st-alert"}">\${x.is_read ? "READ" : "UNREAD"}</span></td><td><button class="secondary" style="padding:2px 7px;font-size:10px;" onclick="openTab('\${x.link_tab || "command_center"}')">Open</button></td></tr>\`).join(""); }
    async function markAllRead() { await api("/api/notifications/read", "POST"); loadNotifications(); }
    async function loadUsers() { const r = await api("/api/users"); if (!r.ok) return; usersTable.innerHTML = r.data.map((u) => \`<tr><td><b>\${u.username}</b></td><td><span class="tag">\${u.rank}</span></td><td><span class="freq-tag">\${u.radio_freq}</span></td><td>\${u.current_sector || "HQ"}</td><td><select onchange="setRank(\${u.id},this.value)">\${ALL_RANKS.map((rk) => \`<option value="\${rk}" \${rk === u.rank ? "selected" : ""}>\${rk}</option>\`).join("")}</select></td></tr>\`).join(""); }
    async function addUser() { await api("/api/users", "POST", { username: newUser.value, password: newPass.value, full_name: newFullName.value, rank: newRank.value }); loadUsers(); }
    async function setRank(id, rank) { await api("/api/users/" + id, "PATCH", { rank }); loadUsers(); }
    function renderPermissionsEditor() { permsEditor.innerHTML = Object.keys(permissions).map((k) => \`<div class="report-card"><b>\${k}</b><div style="display:flex;flex-wrap:wrap;gap:6px;margin-top:6px;">\${ALL_RANKS.map((rk) => \`<label style="font-size:11px;display:inline-flex;align-items:center;gap:3px;"><input type="checkbox" data-sec="\${k}" value="\${rk}" \${(permissions[k] || []).includes(rk) ? "checked" : ""}/> \${rk}</label>\`).join("")}</div></div>\`).join(""); }
    async function savePermissions() { const next = {}; document.querySelectorAll("#permsEditor input[type=checkbox]").forEach((cb) => { const s = cb.dataset.sec; if (!next[s]) next[s] = []; if (cb.checked) next[s].push(cb.value); }); const r = await api("/api/permissions", "POST", { permissions: next }); if (r.ok) { permissions = next; renderNav(); alert("Permissions saved."); } }
    async function loadLogs() { const r = await api("/api/logs"); logsTable.innerHTML = (r.data || []).map((x) => \`<tr><td>\${new Date(x.created_at).toLocaleTimeString()}</td><td>\${x.actor}</td><td><span class="tag">\${x.action}</span></td><td>\${x.details || ""}</td></tr>\`).join(""); }
    async function loadAgentsRadar() { const r = await api("/api/agents-radar"); agentsList = r.ok ? r.data : []; dutyList.innerHTML = agentsList.map((u) => \`<div class="duty-row"><div><b>\${u.full_name || u.username}</b><br><small style="color:#94a3b8;">\${u.current_sector || "HQ"}</small></div><span class="freq-tag">\${u.radio_freq}</span></div>\`).join(""); if (document.getElementById("agentRadarTable")) agentRadarTable.innerHTML = agentsList.map((u) => \`<tr><td><b>\${u.full_name || u.username}</b></td><td><span class="tag">\${u.rank}</span></td><td><span class="freq-tag">\${u.radio_freq}</span></td><td>\${u.current_sector || "HQ"}</td><td>\${u.coords || "-"}</td></tr>\`).join(""); }
    async function updateMyLocation() { await api("/api/my-location", "POST", { current_sector: mySectorInput.value, coords: myCoordsInput.value }); loadAgentsRadar(); }
    async function toggleMyFreqVisibility() { const nextHide = !Boolean(me && me.hide_freq); const r = await api("/api/my-freq", "POST", { radio_freq: me?.radio_freq || "1.0", hide_freq: nextHide }); if (r.ok) { me.hide_freq = nextHide; syncFreqUI(); loadAgentsRadar(); } }
    async function quickSetFreq(radio_freq) { const r = await api("/api/my-freq", "POST", { radio_freq, hide_freq: Boolean(me && me.hide_freq) }); if (r.ok) { me.radio_freq = radio_freq; syncFreqUI(); loadAgentsRadar(); } }
    async function loadMinistry() { minTitle.innerText = "SECTOR — " + currentMinistry.toUpperCase(); const r = await api("/api/ministries/" + currentMinistry); minTable.innerHTML = (r.data || []).map((x) => \`<tr><td>\${x.ref_code}</td><td>\${x.subject}</td><td>\${x.directive}</td><td>\${x.created_by}</td></tr>\`).join(""); }
    async function addMinistry() { await api("/api/ministries/" + currentMinistry, "POST", { ref_code: minRef.value, subject: minSubject.value, directive: minDirective.value }); loadMinistry(); }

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
    return serveImageFile(res, ["login-bg.jpeg", "login-bg.jpg", "login-bg.png", "rn_image_picker_lib_temp_8e9c85c0d-8135-425e-b264-cd832c023c0d.jpeg"], LOGIN_BG_URL);
  }
  if (url === "/badge.png" && req.method === "GET") {
    return serveImageFile(res, ["fbi-badge.webp", "badge.webp", "fbi-badge.png", "badge.png", "D048196D-C2CD-4B37-9DA1-8FBC6B69904E.webp"], BADGE_BG_URL);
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
      await pool.query("UPDATE fbi_users SET on_duty=TRUE, duty_started_at=COALESCE(duty_started_at,CURRENT_TIMESTAMP) WHERE id=$1", [u.id]);
      await logAudit(u.username, "LOGIN", u.rank);
      res.writeHead(200, { "Content-Type": "application/json", "Set-Cookie": `fbi_token=${token}; HttpOnly; Path=/; SameSite=Lax` });
      return res.end(JSON.stringify({ ok: true }));
    }

    if (url === "/api/logout" && req.method === "POST") {
      const s = getSession(req);
      if (s) {
        sessions.delete((req.headers.cookie || "").match(/fbi_token=([a-f0-9]+)/)?.[1] || "");
        await settleDutyTime(s.id);
        await pool.query("UPDATE fbi_users SET on_duty=FALSE, duty_started_at=NULL WHERE id=$1", [s.id]);
      }
      res.writeHead(200, { "Set-Cookie": "fbi_token=; HttpOnly; Path=/; Max-Age=0" });
      return res.end(JSON.stringify({ ok: true }));
    }

    const s = getSession(req);
    if (!s) return sendJson(res, 401, { error: "Unauthorized" });
    const meQ = await pool.query("SELECT id,username,rank,full_name,badge_number,division,radio_freq,hide_freq,on_duty,current_sector,coords FROM fbi_users WHERE id=$1", [s.id]);
    if (!meQ.rows.length) return sendJson(res, 401, { error: "Unauthorized" });
    const me = meQ.rows[0];
    if (url === "/api/me") return sendJson(res, 200, me);

    if (url === "/api/questionnaires") {
      if (req.method === "GET") {
        const dept = urlObj.searchParams.get("dept") || "all";
        const q = dept === "all"
          ? await pool.query("SELECT * FROM fbi_questionnaires ORDER BY id DESC LIMIT 150")
          : await pool.query("SELECT * FROM fbi_questionnaires WHERE dept_key=$1 ORDER BY id DESC LIMIT 150", [dept]);
        return sendJson(res, 200, q.rows.filter((r) => canReadRoom(me.rank, r.room_key)));
      }
      if (req.method === "POST") {
        const b = await parseBody(req);
        const spec = DEPT_QUESTIONNAIRES.find((d) => d.id === b.dept_key);
        if (!spec) return sendJson(res, 400, { error: "Invalid department questionnaire" });
        const ans = b.answers || {};
        const ins = await pool.query(
          "INSERT INTO fbi_questionnaires (dept_key, dept_title, room_key, payload_json, created_by) VALUES ($1,$2,$3,$4,$5) RETURNING id",
          [spec.id, `${spec.title_ar} | ${spec.title_en}`, spec.room_key, JSON.stringify(ans), me.username]
        );
        if (spec.id === "cases") {
          await pool.query(
            "INSERT INTO fbi_investigations (case_code,title,suspect,lead_investigator,status,priority,created_by) VALUES ($1,$2,$3,$4,$5,'HIGH',$6)",
            [ans.case_number || "CASE-AUTO", ans.case_title || "Case Form", ans.involved_characters || "UNSPECIFIED", ans.case_lead || me.username, ans.status || "OPEN", me.username]
          );
        }
        if (spec.id === "hr") {
          await pool.query(
            "INSERT INTO fbi_requests (req_code,req_type,details,created_by) VALUES ($1,$2,$3,$4)",
            ["HR-" + Date.now().toString().slice(-4), ans.request_type || "HR", ans.reason || "", me.username]
          );
        }
        await logAudit(me.username, "QUESTIONNAIRE_SUBMIT", `${spec.id} -> ${spec.room_key}`);
        return sendJson(res, 201, { ok: true, id: ins.rows[0].id });
      }
    }

    if (url === "/api/mdt/duty" && req.method === "POST") {
      const b = await parseBody(req); const goOn = b.action === "IN";
      if (!goOn) await settleDutyTime(me.id);
      await pool.query("UPDATE fbi_users SET on_duty=$1, duty_started_at=CASE WHEN $1 THEN CURRENT_TIMESTAMP ELSE NULL END WHERE id=$2", [goOn, me.id]);
      await logAudit(me.username, goOn ? "MDT_CLOCK_IN" : "MDT_CLOCK_OUT", me.current_sector || "HQ");
      return sendJson(res, 200, { ok: true, on_duty: goOn });
    }
    if (url === "/api/mdt/points" && req.method === "POST") {
      if (!HIGH_LEADERSHIP.has(me.rank) && !["COMMANDER", "SUPERVISOR", "HR_MANAGER"].includes(me.rank)) return sendJson(res, 403, { error: "Forbidden" });
      const b = await parseBody(req); const amt = Math.abs(parseInt(b.amount, 10) || 0);
      if (!b.target_user || amt <= 0) return sendJson(res, 400, { error: "Invalid data" });
      const isAdd = b.action === "AWARD", delta = isAdd ? amt : -amt;
      await pool.query("UPDATE fbi_users SET points = GREATEST(0, COALESCE(points,0) + $1) WHERE username=$2", [delta, b.target_user]);
      await pool.query("INSERT INTO fbi_points_log (target_user,delta,action_type,reason,actor) VALUES ($1,$2,$3,$4,$5)", [b.target_user, delta, isAdd ? "AWARD" : "DEDUCT", b.reason || "", me.username]);
      await pushNotification(null, b.target_user, isAdd ? "Points Awarded" : "Points Deducted", `${delta >= 0 ? "+" : ""}${delta} pts — ${b.reason || "N/A"}`, "mdt");
      await logAudit(me.username, isAdd ? "POINTS_AWARD" : "POINTS_DEDUCT", `${b.target_user} (${delta})`);
      return sendJson(res, 200, { ok: true });
    }
    if (url === "/api/mdt/overview" && req.method === "GET") {
      const [usersQ, logQ] = await Promise.all([
        pool.query("SELECT username,full_name,rank,on_duty,COALESCE(points,0) AS points,COALESCE(duty_seconds,0) AS duty_seconds FROM fbi_users ORDER BY points DESC, username ASC"),
        pool.query("SELECT * FROM fbi_points_log ORDER BY id DESC LIMIT 40")
      ]);
      return sendJson(res, 200, { users: usersQ.rows, logs: logQ.rows });
    }
    if (url === "/api/badges") {
      if (req.method === "GET") return sendJson(res, 200, (await pool.query("SELECT * FROM fbi_badges ORDER BY id DESC LIMIT 100")).rows);
      const b = await parseBody(req);
      if (!b.full_name || !b.rank_title || !b.unit_name) return sendJson(res, 400, { error: "Missing badge fields" });
      const code = b.badge_code || `FBI-BDG-${Date.now().toString().slice(-5)}`;
      const ins = await pool.query("INSERT INTO fbi_badges (badge_code,full_name,rank_title,unit_name,clearance_level,issued_date,photo_data_url,badge_image_url,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id", [code, b.full_name.trim(), b.rank_title.trim(), b.unit_name.trim(), b.clearance_level || "FEDERAL-CLASSIFIED", b.issued_date || new Date().toISOString().slice(0, 10), b.photo_data_url || "", b.badge_image_url || "", me.username]);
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
    if (url === "/api/reports-v2") {
      if (req.method === "GET") {
        const room = urlObj.searchParams.get("room") || "all";
        const rows = (await pool.query("SELECT * FROM fbi_reports_v2 ORDER BY id DESC")).rows.filter((r) => canReadRoom(me.rank, r.room_key));
        return sendJson(res, 200, room === "all" ? rows : (canReadRoom(me.rank, room) ? rows.filter((r) => r.room_key === room) : []));
      }
      const b = await parseBody(req); const roomKey = resolveRoomForReportType(b.report_type);
      const ins = await pool.query("INSERT INTO fbi_reports_v2 (report_code,report_type,room_key,title,summary,image_data_url,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id", [b.report_code || "REP-AUTO", b.report_type || "FIELD", roomKey, b.title || "Report", b.summary || "", b.image_data_url || "", me.username]);
      await logAudit(me.username, "REPORT_DISPATCH", `${b.report_code} -> ${roomKey}`);
      return sendJson(res, 201, { ok: true, id: ins.rows[0].id, room_key: roomKey });
    }
    if (url.startsWith("/api/reports-v2/") && req.method === "GET") {
      const id = parseNumericId(url);
      if (!id) return sendJson(res, 400, { error: "Invalid id" });
      const q = await pool.query("SELECT * FROM fbi_reports_v2 WHERE id=$1", [id]);
      if (!q.rows.length) return sendJson(res, 404, { error: "Not found" });
      if (!canReadRoom(me.rank, q.rows[0].room_key)) return sendJson(res, 403, { error: "Forbidden room" });
      return sendJson(res, 200, q.rows[0]);
    }
    if (url === "/api/units") {
      if (!canAccessSector(me.rank, "tracker")) return sendJson(res, 403, { error: "Forbidden" });
      if (req.method === "GET") return sendJson(res, 200, (await pool.query("SELECT * FROM fbi_units_tracker ORDER BY callsign ASC")).rows);
      const b = await parseBody(req);
      if (!b.callsign) return sendJson(res, 400, { error: "Callsign required" });
      await pool.query("INSERT INTO fbi_units_tracker (callsign,unit_type,status,sector,x_pct,y_pct,speed_mph,updated_by,updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,CURRENT_TIMESTAMP) ON CONFLICT (callsign) DO UPDATE SET unit_type=COALESCE(NULLIF($2,''),fbi_units_tracker.unit_type),status=COALESCE(NULLIF($3,''),fbi_units_tracker.status),sector=COALESCE(NULLIF($4,''),fbi_units_tracker.sector),x_pct=COALESCE($5,fbi_units_tracker.x_pct),y_pct=COALESCE($6,fbi_units_tracker.y_pct),speed_mph=COALESCE($7,fbi_units_tracker.speed_mph),updated_by=$8,updated_at=CURRENT_TIMESTAMP", [b.callsign, b.unit_type || "PATROL", b.status || "MOVING", b.sector || "HQ", b.x_pct ?? null, b.y_pct ?? null, b.speed_mph ?? null, me.username]);
      return sendJson(res, 201, { ok: true });
    }
    if (url === "/api/cases") {
      if (!canAccessSector(me.rank, "cases")) return sendJson(res, 403, { error: "Forbidden" });
      if (req.method === "GET") return sendJson(res, 200, (await pool.query("SELECT * FROM fbi_investigations ORDER BY id DESC")).rows);
      const b = await parseBody(req);
      await pool.query("INSERT INTO fbi_investigations (case_code,title,suspect,lead_investigator,status,priority,created_by) VALUES ($1,$2,$3,$4,'OPEN',$5,$6)", [b.case_code, b.title, b.suspect, me.username, b.priority || "HIGH", me.username]);
      return sendJson(res, 201, { ok: true });
    }
    if (url.startsWith("/api/cases/") && req.method === "PATCH") {
      if (!canAccessSector(me.rank, "cases")) return sendJson(res, 403, { error: "Forbidden" });
      const id = parseNumericId(url);
      if (!id) return sendJson(res, 400, { error: "Invalid id" });
      const b = await parseBody(req);
      await pool.query("UPDATE fbi_investigations SET status=$1 WHERE id=$2", [b.status, id]);
      return sendJson(res, 200, { ok: true });
    }
    if (url === "/api/requests") {
      if (req.method === "GET") return sendJson(res, 200, (await pool.query("SELECT * FROM fbi_requests ORDER BY id DESC")).rows);
      const b = await parseBody(req);
      await pool.query("INSERT INTO fbi_requests (req_code,req_type,details,created_by) VALUES ($1,$2,$3,$4)", [b.req_code || "REQ-AUTO", b.req_type, b.details, me.username]);
      return sendJson(res, 201, { ok: true });
    }
    if (url.startsWith("/api/requests/") && req.method === "PATCH") {
      if (!HIGH_LEADERSHIP.has(me.rank)) return sendJson(res, 403, { error: "Forbidden" });
      const id = parseNumericId(url);
      if (!id) return sendJson(res, 400, { error: "Invalid id" });
      const b = await parseBody(req);
      await pool.query("UPDATE fbi_requests SET status=$1,reviewed_by=$2 WHERE id=$3", [b.status, me.username, id]);
      return sendJson(res, 200, { ok: true });
    }
    if (url === "/api/notifications" && req.method === "GET") return sendJson(res, 200, (await pool.query("SELECT * FROM fbi_notifications WHERE target_user=$1 OR target_rank=$2 OR (target_user IS NULL AND target_rank IS NULL) ORDER BY id DESC LIMIT 40", [me.username, me.rank])).rows);
    if (url === "/api/notifications/read" && req.method === "POST") { await pool.query("UPDATE fbi_notifications SET is_read=TRUE WHERE target_user=$1 OR target_rank=$2", [me.username, me.rank]); return sendJson(res, 200, { ok: true }); }
    if (url === "/api/permissions") {
      if (req.method === "GET") return sendJson(res, 200, runtimePermissions);
      if (!canAccessSector(me.rank, "permissions")) return sendJson(res, 403, { error: "Forbidden" });
      const b = await parseBody(req);
      runtimePermissions = { ...DEFAULT_PERMISSIONS, ...(b.permissions || {}) };
      for (const [k, v] of Object.entries(runtimePermissions)) await pool.query("INSERT INTO fbi_permissions (sector_key,allowed_ranks) VALUES ($1,$2) ON CONFLICT (sector_key) DO UPDATE SET allowed_ranks=$2", [k, JSON.stringify(v)]);
      return sendJson(res, 200, { ok: true });
    }
    if (url === "/api/logs") { if (!canAccessSector(me.rank, "logs")) return sendJson(res, 403, { error: "Forbidden" }); return sendJson(res, 200, (await pool.query("SELECT * FROM fbi_audit_logs ORDER BY id DESC LIMIT 120")).rows); }
    if (url === "/api/my-freq" && req.method === "POST") { const b = await parseBody(req); await pool.query("UPDATE fbi_users SET radio_freq=$1,hide_freq=$2,on_duty=TRUE WHERE id=$3", [b.radio_freq || me.radio_freq || "1.0", typeof b.hide_freq === "boolean" ? b.hide_freq : Boolean(me.hide_freq), me.id]); return sendJson(res, 200, { ok: true }); }
    if (url === "/api/my-location" && req.method === "POST") { const b = await parseBody(req); await pool.query("UPDATE fbi_users SET current_sector=$1,coords=$2 WHERE id=$3", [b.current_sector || me.current_sector, b.coords || me.coords, me.id]); return sendJson(res, 200, { ok: true }); }
    if (url === "/api/agents-radar") { if (!canAccessSector(me.rank, "agent_radar")) return sendJson(res, 403, { error: "Forbidden" }); const q = await pool.query("SELECT username,full_name,rank,radio_freq,hide_freq,current_sector,coords FROM fbi_users WHERE on_duty=TRUE ORDER BY username ASC"); const isLead = HIGH_LEADERSHIP.has(me.rank); return sendJson(res, 200, q.rows.map((u) => ({ ...u, radio_freq: u.hide_freq && !isLead ? "HIDDEN" : u.radio_freq }))); }
    if (url === "/api/mdt") { if (!canAccessSector(me.rank, "mdt")) return sendJson(res, 403, { error: "Forbidden" }); if (req.method === "GET") return sendJson(res, 200, (await pool.query("SELECT * FROM fbi_mdt_records ORDER BY id DESC")).rows); const b = await parseBody(req); await pool.query("INSERT INTO fbi_mdt_records (plate_or_id,subject_name,warrant_status,bolo_notes,created_by) VALUES ($1,$2,$3,$4,$5)", [b.plate_or_id, b.subject_name, b.warrant_status, b.bolo_notes, me.username]); return sendJson(res, 201, { ok: true }); }
    if (url === "/api/evidence") { if (!canAccessSector(me.rank, "evidence")) return sendJson(res, 403, { error: "Forbidden" }); if (req.method === "GET") return sendJson(res, 200, (await pool.query("SELECT * FROM fbi_evidence ORDER BY id DESC")).rows); const b = await parseBody(req); await pool.query("INSERT INTO fbi_evidence (tag_code,item_name,case_ref,custody_chain,created_by) VALUES ($1,$2,$3,$4,$5)", [b.tag_code, b.item_name, b.case_ref, b.custody_chain, me.username]); return sendJson(res, 201, { ok: true }); }
    if (url.startsWith("/api/ministries/")) { const min = url.split("/").pop().toLowerCase(); if (!canAccessSector(me.rank, min)) return sendJson(res, 403, { error: "Forbidden" }); if (req.method === "GET") return sendJson(res, 200, (await pool.query("SELECT * FROM fbi_ministry_records WHERE ministry=$1 ORDER BY id DESC", [min])).rows); const b = await parseBody(req); await pool.query("INSERT INTO fbi_ministry_records (ministry,ref_code,subject,directive,created_by) VALUES ($1,$2,$3,$4,$5)", [min, b.ref_code, b.subject, b.directive, me.username]); return sendJson(res, 201, { ok: true }); }
    if (url === "/api/alert" && req.method === "GET") return sendJson(res, 200, (await pool.query("SELECT * FROM fbi_alerts WHERE active=TRUE AND (created_at + INTERVAL '10 minutes') > CURRENT_TIMESTAMP ORDER BY id DESC LIMIT 1")).rows[0] || null);
    if (url === "/api/alert" && req.method === "POST") {
      if (!EMERGENCY_SENDERS.has(me.rank)) return sendJson(res, 403, { error: "Forbidden" });
      const b = await parseBody(req);
      await pool.query("UPDATE fbi_alerts SET active=FALSE");
      await pool.query("INSERT INTO fbi_alerts (level,title,message,sector,active,created_by) VALUES ('CRITICAL','EMERGENCY',$1,$2,TRUE,$3)", [b.message || "EMERGENCY ALERT", b.sector || "HQ", me.username]);
      await pushNotification(null, null, "EMERGENCY ALERT", `[${b.sector || "HQ"}] ${b.message || "EMERGENCY ALERT"}`, "command_center");
      return sendJson(res, 201, { ok: true });
    }
    if (url === "/api/alert/clear" && req.method === "POST") {
      if (!HIGH_LEADERSHIP.has(me.rank)) return sendJson(res, 403, { error: "Forbidden" });
      await pool.query("UPDATE fbi_alerts SET active=FALSE");
      return sendJson(res, 200, { ok: true });
    }
    if (url.startsWith("/api/users")) {
      if (!HIGH_LEADERSHIP.has(me.rank) && !canAccessSector(me.rank, "members")) return sendJson(res, 403, { error: "Forbidden" });
      if (url === "/api/users" && req.method === "GET") return sendJson(res, 200, (await pool.query("SELECT id,username,rank,radio_freq,current_sector FROM fbi_users ORDER BY id ASC")).rows);
      if (url === "/api/users" && req.method === "POST") {
        const b = await parseBody(req);
        if (!b.username || !b.password) return sendJson(res, 400, { error: "Username and password required" });
        await pool.query("INSERT INTO fbi_users (username,password_hash,full_name,rank) VALUES ($1,$2,$3,$4)", [b.username, hashPass(b.password), b.full_name || "", b.rank || "CADET"]);
        return sendJson(res, 201, { ok: true });
      }
      if (url.startsWith("/api/users/") && req.method === "PATCH") {
        const id = parseNumericId(url);
        if (!id) return sendJson(res, 400, { error: "Invalid id" });
        const b = await parseBody(req);
        await pool.query("UPDATE fbi_users SET rank=$1 WHERE id=$2", [b.rank, id]);
        return sendJson(res, 200, { ok: true });
      }
    }
    sendJson(res, 404, { error: "Not found" });
  } catch (e) { console.error(e); sendJson(res, 500, { error: "Server error" }); }
});

initDB().then(() => server.listen(PORT, () => console.log("FBI Command v7 bundled + 9 questionnaires running on port", PORT)));
