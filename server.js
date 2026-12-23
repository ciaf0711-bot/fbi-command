const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { Pool } = require("pg");

const PORT = process.env.PORT || 3000;
const DATABASE_URL = process.env.DATABASE_URL;
const OWNER_USER = process.env.OWNER_USER || "owner";
const OWNER_PASS = process.env.OWNER_PASS || "FBI@2026";

if (!DATABASE_URL) {
  console.error("Missing DATABASE_URL environment variable.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: DATABASE_URL.includes("localhost") ? false : { rejectUnauthorized: false }
});

const PUBLIC_DIR = path.join(__dirname, "../public");
const sessions = new Map();

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".svg": "image/svg+xml"
};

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

function serveStatic(res, reqPath) {
  const clean = reqPath === "/" ? "/index.html" : reqPath;
  const fullPath = path.normalize(path.join(PUBLIC_DIR, clean));
  if (!fullPath.startsWith(PUBLIC_DIR)) {
    return sendJson(res, 403, { error: "Forbidden" });
  }
  if (!fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) {
    return sendJson(res, 404, { error: "Not found" });
  }
  const ext = path.extname(fullPath).toLowerCase();
  res.writeHead(200, { "Content-Type": MIME[ext] || "application/octet-stream" });
  fs.createReadStream(fullPath).pipe(res);
}

const server = http.createServer(async (req, res) => {
  const urlObj = new URL(req.url, `http://${req.headers.host || "localhost"}`);
  const url = urlObj.pathname;

  if (!url.startsWith("/api/") && req.method === "GET") {
    return serveStatic(res, url);
  }

  try {
    if (url === "/api/meta" && req.method === "GET") {
      return sendJson(res, 200, { ranks: ALL_RANKS });
    }

    if (url === "/api/login" && req.method === "POST") {
      const { username, password } = await parseBody(req);
      const q = await pool.query("SELECT * FROM fbi_users WHERE username=$1", [username]);
      if (!q.rows.length || q.rows[0].password_hash !== hashPass(password || "")) {
        return sendJson(res, 401, { error: "Invalid credentials" });
      }
      const u = q.rows[0];
      const token = crypto.randomBytes(24).toString("hex");
      sessions.set(token, { id: u.id, username: u.username, rank: u.rank });
      await pool.query("UPDATE fbi_users SET on_duty=TRUE, duty_started_at=COALESCE(duty_started_at,CURRENT_TIMESTAMP) WHERE id=$1", [u.id]);
      await logAudit(u.username, "LOGIN", u.rank);
      res.writeHead(200, { "Content-Type": "application/json", "Set-Cookie": `fbi_token=${token}; HttpOnly; Path=/; SameSite=Lax` });
      return res.end(JSON.stringify({ ok: true }));
    }

    if (url === "/api/logout" && req.method === "POST") {
      const s = getSession(req);
      if (s) {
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

    if (url === "/api/mdt/duty" && req.method === "POST") {
      const b = await parseBody(req);
      const goOn = b.action === "IN";
      if (!goOn) await settleDutyTime(me.id);
      await pool.query("UPDATE fbi_users SET on_duty=$1, duty_started_at=CASE WHEN $1 THEN CURRENT_TIMESTAMP ELSE NULL END WHERE id=$2", [goOn, me.id]);
      await logAudit(me.username, goOn ? "MDT_CLOCK_IN" : "MDT_CLOCK_OUT", me.current_sector || "HQ");
      return sendJson(res, 200, { ok: true, on_duty: goOn });
    }

    if (url === "/api/mdt/points" && req.method === "POST") {
      if (!HIGH_LEADERSHIP.has(me.rank) && !["COMMANDER", "SUPERVISOR", "HR_MANAGER"].includes(me.rank)) {
        return sendJson(res, 403, { error: "Forbidden" });
      }
      const b = await parseBody(req);
      const amt = Math.abs(parseInt(b.amount, 10) || 0);
      if (!b.target_user || amt <= 0) return sendJson(res, 400, { error: "Invalid data" });
      const isAdd = b.action === "AWARD";
      const delta = isAdd ? amt : -amt;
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
      const ins = await pool.query(
        "INSERT INTO fbi_badges (badge_code,full_name,rank_title,unit_name,clearance_level,issued_date,photo_data_url,badge_image_url,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id",
        [code, b.full_name.trim(), b.rank_title.trim(), b.unit_name.trim(), b.clearance_level || "FEDERAL-CLASSIFIED", b.issued_date || new Date().toISOString().slice(0, 10), b.photo_data_url || "", b.badge_image_url || "", me.username]
      );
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
      return sendJson(res, 200, {
        active_agents: ag.rows[0].c, mdt_count: mdt.rows[0].c, reports_count: rep.rows[0].c,
        open_cases: cases.rows[0].c, units_count: units.rows.length, pending_requests: reqs.rows[0].c,
        units: units.rows, logs: logs.rows
      });
    }

    if (url === "/api/reports-v2") {
      if (req.method === "GET") {
        const room = urlObj.searchParams.get("room") || "all";
        const rows = (await pool.query("SELECT * FROM fbi_reports_v2 ORDER BY id DESC")).rows.filter((r) => canReadRoom(me.rank, r.room_key));
        return sendJson(res, 200, room === "all" ? rows : (canReadRoom(me.rank, room) ? rows.filter((r) => r.room_key === room) : []));
      }
      const b = await parseBody(req);
      const roomKey = resolveRoomForReportType(b.report_type);
      const ins = await pool.query(
        "INSERT INTO fbi_reports_v2 (report_code,report_type,room_key,title,summary,image_data_url,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id",
        [b.report_code || "REP-AUTO", b.report_type || "FIELD", roomKey, b.title || "Report", b.summary || "", b.image_data_url || "", me.username]
      );
      await logAudit(me.username, "REPORT_DISPATCH", `${b.report_code} -> ${roomKey}`);
      return sendJson(res, 201, { ok: true, id: ins.rows[0].id, room_key: roomKey });
    }

    if (url.startsWith("/api/reports-v2/") && req.method === "GET") {
      const q = await pool.query("SELECT * FROM fbi_reports_v2 WHERE id=$1", [Number(url.split("/").pop())]);
      if (!q.rows.length) return sendJson(res, 404, { error: "Not found" });
      if (!canReadRoom(me.rank, q.rows[0].room_key)) return sendJson(res, 403, { error: "Forbidden room" });
      return sendJson(res, 200, q.rows[0]);
    }

    if (url === "/api/units") {
      if (!canAccessSector(me.rank, "tracker")) return sendJson(res, 403, { error: "Forbidden" });
      if (req.method === "GET") return sendJson(res, 200, (await pool.query("SELECT * FROM fbi_units_tracker ORDER BY callsign ASC")).rows);
      const b = await parseBody(req);
      await pool.query(
        `INSERT INTO fbi_units_tracker (callsign,unit_type,status,sector,x_pct,y_pct,speed_mph,updated_by,updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,CURRENT_TIMESTAMP)
         ON CONFLICT (callsign) DO UPDATE SET
           unit_type=COALESCE(NULLIF($2,''),fbi_units_tracker.unit_type),
           status=COALESCE(NULLIF($3,''),fbi_units_tracker.status),
           sector=COALESCE(NULLIF($4,''),fbi_units_tracker.sector),
           x_pct=COALESCE($5,fbi_units_tracker.x_pct),
           y_pct=COALESCE($6,fbi_units_tracker.y_pct),
           speed_mph=COALESCE($7,fbi_units_tracker.speed_mph),
           updated_by=$8,updated_at=CURRENT_TIMESTAMP`,
        [b.callsign, b.unit_type || "PATROL", b.status || "MOVING", b.sector || "HQ", b.x_pct ?? null, b.y_pct ?? null, b.speed_mph ?? null, me.username]
      );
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
      const b = await parseBody(req);
      await pool.query("UPDATE fbi_investigations SET status=$1 WHERE id=$2", [b.status, url.split("/").pop()]);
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
      const b = await parseBody(req);
      await pool.query("UPDATE fbi_requests SET status=$1,reviewed_by=$2 WHERE id=$3", [b.status, me.username, url.split("/").pop()]);
      return sendJson(res, 200, { ok: true });
    }

    if (url === "/api/notifications" && req.method === "GET") {
      return sendJson(res, 200, (await pool.query("SELECT * FROM fbi_notifications WHERE target_user=$1 OR target_rank=$2 OR (target_user IS NULL AND target_rank IS NULL) ORDER BY id DESC LIMIT 40", [me.username, me.rank])).rows);
    }

    if (url === "/api/notifications/read" && req.method === "POST") {
      await pool.query("UPDATE fbi_notifications SET is_read=TRUE WHERE target_user=$1 OR target_rank=$2", [me.username, me.rank]);
      return sendJson(res, 200, { ok: true });
    }

    if (url === "/api/permissions") {
      if (req.method === "GET") return sendJson(res, 200, runtimePermissions);
      if (!canAccessSector(me.rank, "permissions")) return sendJson(res, 403, { error: "Forbidden" });
      const b = await parseBody(req);
      runtimePermissions = { ...DEFAULT_PERMISSIONS, ...(b.permissions || {}) };
      for (const [k, v] of Object.entries(runtimePermissions)) {
        await pool.query("INSERT INTO fbi_permissions (sector_key,allowed_ranks) VALUES ($1,$2) ON CONFLICT (sector_key) DO UPDATE SET allowed_ranks=$2", [k, JSON.stringify(v)]);
      }
      return sendJson(res, 200, { ok: true });
    }

    if (url === "/api/logs") {
      if (!canAccessSector(me.rank, "logs")) return sendJson(res, 403, { error: "Forbidden" });
      return sendJson(res, 200, (await pool.query("SELECT * FROM fbi_audit_logs ORDER BY id DESC LIMIT 120")).rows);
    }

    if (url === "/api/my-freq" && req.method === "POST") {
      const b = await parseBody(req);
      await pool.query("UPDATE fbi_users SET radio_freq=$1,hide_freq=$2,on_duty=TRUE WHERE id=$3", [b.radio_freq || me.radio_freq || "1.0", typeof b.hide_freq === "boolean" ? b.hide_freq : Boolean(me.hide_freq), me.id]);
      return sendJson(res, 200, { ok: true });
    }

    if (url === "/api/my-location" && req.method === "POST") {
      const b = await parseBody(req);
      await pool.query("UPDATE fbi_users SET current_sector=$1,coords=$2 WHERE id=$3", [b.current_sector || me.current_sector, b.coords || me.coords, me.id]);
      return sendJson(res, 200, { ok: true });
    }

    if (url === "/api/agents-radar") {
      if (!canAccessSector(me.rank, "agent_radar")) return sendJson(res, 403, { error: "Forbidden" });
      const q = await pool.query("SELECT username,full_name,rank,radio_freq,hide_freq,current_sector,coords FROM fbi_users WHERE on_duty=TRUE ORDER BY username ASC");
      const isLead = HIGH_LEADERSHIP.has(me.rank);
      return sendJson(res, 200, q.rows.map((u) => ({ ...u, radio_freq: u.hide_freq && !isLead ? "HIDDEN" : u.radio_freq })));
    }

    if (url === "/api/mdt") {
      if (!canAccessSector(me.rank, "mdt")) return sendJson(res, 403, { error: "Forbidden" });
      if (req.method === "GET") return sendJson(res, 200, (await pool.query("SELECT * FROM fbi_mdt_records ORDER BY id DESC")).rows);
      const b = await parseBody(req);
      await pool.query("INSERT INTO fbi_mdt_records (plate_or_id,subject_name,warrant_status,bolo_notes,created_by) VALUES ($1,$2,$3,$4,$5)", [b.plate_or_id, b.subject_name, b.warrant_status, b.bolo_notes, me.username]);
      return sendJson(res, 201, { ok: true });
    }

    if (url === "/api/evidence") {
      if (!canAccessSector(me.rank, "evidence")) return sendJson(res, 403, { error: "Forbidden" });
      if (req.method === "GET") return sendJson(res, 200, (await pool.query("SELECT * FROM fbi_evidence ORDER BY id DESC")).rows);
      const b = await parseBody(req);
      await pool.query("INSERT INTO fbi_evidence (tag_code,item_name,case_ref,custody_chain,created_by) VALUES ($1,$2,$3,$4,$5)", [b.tag_code, b.item_name, b.case_ref, b.custody_chain, me.username]);
      return sendJson(res, 201, { ok: true });
    }

    if (url.startsWith("/api/ministries/")) {
      const min = url.split("/").pop().toLowerCase();
      if (!canAccessSector(me.rank, min)) return sendJson(res, 403, { error: "Forbidden" });
      if (req.method === "GET") return sendJson(res, 200, (await pool.query("SELECT * FROM fbi_ministry_records WHERE ministry=$1 ORDER BY id DESC", [min])).rows);
      const b = await parseBody(req);
      await pool.query("INSERT INTO fbi_ministry_records (ministry,ref_code,subject,directive,created_by) VALUES ($1,$2,$3,$4,$5)", [min, b.ref_code, b.subject, b.directive, me.username]);
      return sendJson(res, 201, { ok: true });
    }

    if (url === "/api/alert" && req.method === "GET") {
      return sendJson(res, 200, (await pool.query("SELECT * FROM fbi_alerts WHERE active=TRUE AND (created_at + INTERVAL '10 minutes') > CURRENT_TIMESTAMP ORDER BY id DESC LIMIT 1")).rows[0] || null);
    }

    if (url === "/api/alert" && req.method === "POST") {
      if (!EMERGENCY_SENDERS.has(me.rank)) return sendJson(res, 403, { error: "Forbidden" });
      const b = await parseBody(req);
      await pool.query("UPDATE fbi_alerts SET active=FALSE");
      await pool.query("INSERT INTO fbi_alerts (level,title,message,sector,active,created_by) VALUES ('CRITICAL','EMERGENCY',$1,$2,TRUE,$3)", [b.message || "EMERGENCY ALERT", b.sector || "HQ", me.username]);
      await pushNotification(null, null, "EMERGENCY ALERT", `[${b.sector || "HQ"}] ${b.message || "EMERGENCY ALERT"}`, "command_center");
      return sendJson(res, 201, { ok: true });
    }

    if (url === "/api/alert/clear" && req.method === "POST") {
      await pool.query("UPDATE fbi_alerts SET active=FALSE");
      return sendJson(res, 200, { ok: true });
    }

    if (url.startsWith("/api/users")) {
      if (!HIGH_LEADERSHIP.has(me.rank) && !canAccessSector(me.rank, "members")) return sendJson(res, 403, { error: "Forbidden" });
      if (url === "/api/users" && req.method === "GET") return sendJson(res, 200, (await pool.query("SELECT id,username,rank,radio_freq,current_sector FROM fbi_users ORDER BY id ASC")).rows);
      if (url === "/api/users" && req.method === "POST") {
        const b = await parseBody(req);
        await pool.query("INSERT INTO fbi_users (username,password_hash,full_name,rank) VALUES ($1,$2,$3,$4)", [b.username, hashPass(b.password), b.full_name || "", b.rank]);
        return sendJson(res, 201, { ok: true });
      }
      if (url.startsWith("/api/users/") && req.method === "PATCH") {
        const b = await parseBody(req);
        await pool.query("UPDATE fbi_users SET rank=$1 WHERE id=$2", [b.rank, url.split("/").pop()]);
        return sendJson(res, 200, { ok: true });
      }
    }

    sendJson(res, 404, { error: "Not found" });
  } catch (e) {
    console.error(e);
    sendJson(res, 500, { error: "Server error" });
  }
});

initDB().then(() => server.listen(PORT, () => console.log("FBI Command v7 running on port", PORT)));
