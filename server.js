"use strict";

const http = require("http");
const { Pool } = require("pg");
const crypto = require("crypto");

const PORT = Number(process.env.PORT || 3000);
const DATABASE_URL = process.env.DATABASE_URL;
const OWNER_USER = "edward.mark";
const OWNER_PASS = process.env.OWNER_PASS;
const SESSION_TTL = 12 * 60 * 60 * 1000;
const MAX_BODY = 3 * 1024 * 1024;

if (!DATABASE_URL) {
  console.error("Missing DATABASE_URL");
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: DATABASE_URL.includes("localhost")
    ? false
    : { rejectUnauthorized: false },
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

const sessions = new Map();

const HIGH_LEADERSHIP = new Set([
  "OWNER",
  "FBI_DIRECTOR",
  "DEPUTY_DIRECTOR"
]);

const EMERGENCY_SENDERS = new Set([
  "OWNER",
  "FBI_DIRECTOR",
  "DEPUTY_DIRECTOR",
  "MINISTER",
  "DEPUTY_MINISTER"
]);

const ALL_RANKS = [
  "CADET", "AGENT", "SENIOR", "SUPERVISOR", "COMMANDER",
  "INVESTIGATOR", "HR_OFFICER", "HR_MANAGER",
  "DEPUTY_DIRECTOR", "FBI_DIRECTOR", "DEPUTY_MINISTER",
  "MINISTER", "LSPD_CHIEF", "LSPD_OFFICER", "SWAT_CMD",
  "SWAT_OP", "CIA_DIR", "CIA_AGENT", "JD_JUDGE",
  "JD_PROSECUTOR", "ESM_DIR", "ESM_MEDIC"
];

const DEFAULT_PERMISSIONS = {
  command_center: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "COMMANDER", "SUPERVISOR", "SENIOR", "AGENT", "INVESTIGATOR", "CADET"],
  mdt: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "COMMANDER", "SUPERVISOR", "SENIOR", "AGENT", "INVESTIGATOR", "LSPD_CHIEF", "LSPD_OFFICER", "SWAT_CMD", "SWAT_OP"],
  reports: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "COMMANDER", "SUPERVISOR", "SENIOR", "AGENT", "INVESTIGATOR", "CADET"],
  room_leadership: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR"],
  room_investigators: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "COMMANDER", "SUPERVISOR", "INVESTIGATOR"],
  tracker: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "COMMANDER", "SUPERVISOR", "AGENT", "INVESTIGATOR", "CIA_AGENT", "CIA_DIR"],
  cases: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "COMMANDER", "SUPERVISOR", "INVESTIGATOR", "SENIOR"],
  evidence: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "COMMANDER", "SUPERVISOR", "INVESTIGATOR", "AGENT"],
  requests: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "COMMANDER", "SUPERVISOR", "HR_MANAGER", "HR_OFFICER", "SENIOR", "AGENT", "CADET"],
  members: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "HR_MANAGER"],
  permissions: ["OWNER"],
  logs: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "COMMANDER"],
  agent_radar: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "COMMANDER", "SUPERVISOR", "AGENT", "SENIOR", "INVESTIGATOR"],
  hr_citizens: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "HR_MANAGER", "HR_OFFICER", "SUPERVISOR"],
  lspd: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "LSPD_CHIEF", "LSPD_OFFICER"],
  swat: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "SWAT_CMD", "SWAT_OP"],
  cia: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "CIA_DIR", "CIA_AGENT"],
  jd: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "MINISTER", "DEPUTY_MINISTER", "JD_JUDGE", "JD_PROSECUTOR"],
  esm: ["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR", "ESM_DIR", "ESM_MEDIC"]
};

let runtimePermissions = structuredClone(DEFAULT_PERMISSIONS);

function hashPass(pass) {
  return crypto.createHash("sha256").update(String(pass)).digest("hex");
}

function safeEqual(a, b) {
  const aa = Buffer.from(String(a || ""));
  const bb = Buffer.from(String(b || ""));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}

function sendJson(res, status, data) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff"
  });
  res.end(JSON.stringify(data));
}

function sendError(res, status, message) {
  return sendJson(res, status, { error: message });
}

function parseBody(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    let size = 0;

    req.on("data", chunk => {
      size += chunk.length;
      if (size > MAX_BODY) {
        reject(new Error("Request body too large"));
        req.destroy();
        return;
      }
      body += chunk.toString("utf8");
    });

    req.on("end", () => {
      if (!body) return resolve({});
      try {
        resolve(JSON.parse(body));
      } catch {
        reject(new Error("Invalid JSON"));
      }
    });

    req.on("error", reject);
  });
}

function getToken(req) {
  const cookie = req.headers.cookie || "";
  const match = cookie.match(/(?:^|;\s*)fbi_token=([a-f0-9]+)/);
  return match ? match[1] : null;
}

function getSession(req) {
  const token = getToken(req);
  if (!token) return null;

  const session = sessions.get(token);
  if (!session) return null;

  if (session.expiresAt < Date.now()) {
    sessions.delete(token);
    return null;
  }

  session.expiresAt = Date.now() + SESSION_TTL;
  return session;
}

function cookieOptions(req) {
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
  return `HttpOnly; Path=/; SameSite=Lax${secure}`;
}

function validText(value, max = 300) {
  return typeof value === "string" &&
    value.trim().length > 0 &&
    value.length <= max;
}

function validRank(rank) {
  return ALL_RANKS.includes(rank);
}

function canAccessSector(rank, sector) {
  if (rank === "OWNER") return true;
  const allowed = runtimePermissions[sector] || [];
  return Array.isArray(allowed) && allowed.includes(rank);
}

function canReadRoom(rank, room) {
  if (rank === "OWNER") return true;
  if (room === "leadership_room") return canAccessSector(rank, "room_leadership");
  if (room === "investigators_room") return canAccessSector(rank, "room_investigators");
  if (room === "field_room") return canAccessSector(rank, "reports");
  return false;
}

function resolveRoomForReportType(type) {
  const t = String(type || "FIELD").toUpperCase();
  if (t === "LEADER") return "leadership_room";
  if (t === "INVESTIGATION") return "investigators_room";
  if (t === "FIELD") return "field_room";
  return null;
}

async function logAudit(actor, action, details = "") {
  try {
    await pool.query(
      "INSERT INTO fbi_audit_logs (actor,action,details) VALUES ($1,$2,$3)",
      [actor, action, String(details).slice(0, 1000)]
    );
  } catch (err) {
    console.error("Audit error:", err.message);
  }
}

async function pushNotification(targetRank, targetUser, title, body, linkTab = "command_center") {
  const allowedTabs = [
    "command_center", "mdt", "reports", "tracker", "cases",
    "requests", "notifications", "members", "evidence", "logs"
  ];

  if (!allowedTabs.includes(linkTab)) linkTab = "command_center";

  await pool.query(
    `INSERT INTO fbi_notifications
     (target_rank,target_user,title,body,link_tab)
     VALUES ($1,$2,$3,$4,$5)`,
    [
      targetRank || null,
      targetUser || null,
      String(title).slice(0, 150),
      String(body).slice(0, 1000),
      linkTab
    ]
  );
}

async function initDB() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_users (
      id SERIAL PRIMARY KEY,
      username VARCHAR(50) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      rank VARCHAR(30) NOT NULL DEFAULT 'CADET',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);

  const alterations = [
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS full_name TEXT DEFAULT ''",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS badge_number VARCHAR(30) DEFAULT ''",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS division VARCHAR(50) DEFAULT 'FIELD OPS'",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS radio_freq VARCHAR(10) DEFAULT '1.0'",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS hide_freq BOOLEAN DEFAULT FALSE",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS on_duty BOOLEAN DEFAULT FALSE",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS current_sector VARCHAR(40) DEFAULT 'HQ-CENTRAL'",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS coords VARCHAR(40) DEFAULT 'HQ'",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS duty_seconds INTEGER DEFAULT 0",
    "ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS duty_started_at TIMESTAMP NULL"
  ];

  for (const sql of alterations) await pool.query(sql);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_mdt_records (
      id SERIAL PRIMARY KEY,
      plate_or_id VARCHAR(50) NOT NULL,
      subject_name TEXT NOT NULL,
      warrant_status VARCHAR(25) DEFAULT 'CLEAR',
      bolo_notes TEXT DEFAULT '',
      created_by VARCHAR(50),
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_investigations (
      id SERIAL PRIMARY KEY,
      case_code VARCHAR(30) NOT NULL,
      title TEXT NOT NULL,
      suspect TEXT DEFAULT 'UNSPECIFIED',
      lead_investigator VARCHAR(60) DEFAULT '',
      status VARCHAR(20) DEFAULT 'OPEN',
      priority VARCHAR(20) DEFAULT 'NORMAL',
      created_by VARCHAR(50),
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await pool.query(
    "ALTER TABLE fbi_investigations ADD COLUMN IF NOT EXISTS priority VARCHAR(20) DEFAULT 'NORMAL'"
  );

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_evidence (
      id SERIAL PRIMARY KEY,
      tag_code VARCHAR(40) NOT NULL,
      item_name TEXT NOT NULL,
      case_ref VARCHAR(40) DEFAULT '',
      custody_chain TEXT DEFAULT '',
      status VARCHAR(25) DEFAULT 'VAULTED',
      created_by VARCHAR(50),
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_reports_v2 (
      id SERIAL PRIMARY KEY,
      report_code VARCHAR(40) NOT NULL,
      report_type VARCHAR(25) NOT NULL DEFAULT 'FIELD',
      room_key VARCHAR(30) NOT NULL DEFAULT 'field_room',
      title TEXT NOT NULL,
      summary TEXT NOT NULL,
      image_data_url TEXT DEFAULT '',
      status VARCHAR(20) DEFAULT 'ARCHIVED',
      created_by VARCHAR(50),
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_units_tracker (
      id SERIAL PRIMARY KEY,
      callsign VARCHAR(30) UNIQUE NOT NULL,
      unit_type VARCHAR(30) DEFAULT 'PATROL',
      status VARCHAR(20) DEFAULT 'MOVING',
      sector VARCHAR(40) DEFAULT 'DOWNTOWN',
      x_pct REAL DEFAULT 50,
      y_pct REAL DEFAULT 50,
      speed_mph INTEGER DEFAULT 0,
      notes TEXT DEFAULT '',
      updated_by VARCHAR(50),
      updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_requests (
      id SERIAL PRIMARY KEY,
      req_code VARCHAR(30) NOT NULL,
      req_type VARCHAR(30) NOT NULL,
      details TEXT NOT NULL,
      status VARCHAR(20) DEFAULT 'PENDING',
      reviewed_by VARCHAR(50) DEFAULT '',
      created_by VARCHAR(50),
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_notifications (
      id SERIAL PRIMARY KEY,
      target_rank VARCHAR(30),
      target_user VARCHAR(50),
      title TEXT NOT NULL,
      body TEXT NOT NULL,
      link_tab VARCHAR(40) DEFAULT 'command_center',
      is_read BOOLEAN DEFAULT FALSE,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_permissions (
      sector_key VARCHAR(40) PRIMARY KEY,
      allowed_ranks TEXT NOT NULL
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_ministry_records (
      id SERIAL PRIMARY KEY,
      ministry VARCHAR(20) NOT NULL,
      ref_code VARCHAR(40) NOT NULL,
      subject TEXT NOT NULL,
      directive TEXT DEFAULT '',
      status VARCHAR(20) DEFAULT 'ACTIVE',
      created_by VARCHAR(50),
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_audit_logs (
      id SERIAL PRIMARY KEY,
      actor VARCHAR(50) NOT NULL,
      action VARCHAR(80) NOT NULL,
      details TEXT DEFAULT '',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_alerts (
      id SERIAL PRIMARY KEY,
      level VARCHAR(20) DEFAULT 'CRITICAL',
      title TEXT NOT NULL,
      message TEXT NOT NULL,
      sector VARCHAR(60) DEFAULT 'SECTOR-01',
      active BOOLEAN DEFAULT TRUE,
      created_by VARCHAR(50),
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);

  /*
    لا نعيد تعيين كلمة مرور المالك.
    إذا كان الحساب موجوداً نترك password_hash كما هو.
    إذا لم يكن موجوداً نحتاج OWNER_PASS من إعدادات الاستضافة.
  */
  const owner = await pool.query(
    "SELECT id FROM fbi_users WHERE username=$1",
    [OWNER_USER]
  );

  if (!owner.rows.length) {
    if (!OWNER_PASS || OWNER_PASS.length < 8) {
      throw new Error(
        "Owner account edward.mark is missing. Set OWNER_PASS securely to create it."
      );
    }

    await pool.query(
      `INSERT INTO fbi_users
       (username,password_hash,rank,full_name,badge_number,division)
       VALUES ($1,$2,'OWNER','Edward Mark','FBI-0001','HIGH COMMAND')`,
      [OWNER_USER, hashPass(OWNER_PASS)]
    );
  } else {
    // تصحيح الرتبة فقط. لا نلمس كلمة المرور أو password_hash.
    await pool.query(
      "UPDATE fbi_users SET rank='OWNER', full_name=CASE WHEN full_name='' THEN 'Edward Mark' ELSE full_name END WHERE username=$1",
      [OWNER_USER]
    );
  }

  // منع وجود حسابات أخرى برتبة OWNER.
  await pool.query(
    "UPDATE fbi_users SET rank='FBI_DIRECTOR' WHERE rank='OWNER' AND username<>$1",
    [OWNER_USER]
  );

  for (const [key, ranks] of Object.entries(DEFAULT_PERMISSIONS)) {
    await pool.query(
      `INSERT INTO fbi_permissions (sector_key,allowed_ranks)
       VALUES ($1,$2)
       ON CONFLICT (sector_key) DO NOTHING`,
      [key, JSON.stringify(ranks)]
    );
  }

  const perms = await pool.query(
    "SELECT sector_key,allowed_ranks FROM fbi_permissions"
  );

  runtimePermissions = structuredClone(DEFAULT_PERMISSIONS);

  for (const row of perms.rows) {
    try {
      const parsed = JSON.parse(row.allowed_ranks);
      if (Array.isArray(parsed)) {
        runtimePermissions[row.sector_key] = parsed.filter(validRank);
      }
    } catch {}
  }
}

async function getCurrentUser(req) {
  const session = getSession(req);
  if (!session) return null;

  const result = await pool.query(
    `SELECT id,username,rank,full_name,badge_number,division,
            radio_freq,hide_freq,on_duty,current_sector,coords,duty_seconds
     FROM fbi_users WHERE id=$1`,
    [session.id]
  );

  return result.rows[0] || null;
}

async function requireAccess(res, user, sector) {
  if (!canAccessSector(user.rank, sector)) {
    sendError(res, 403, "Access denied");
    return false;
  }
  return true;
}

const HTML_PAGE = `<!doctype html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>FBI COMMAND — NATIONAL CONTROL</title>
<style>
:root{--red:#dc2626;--bg:#050609;--panel:#0c0e14;--line:#252b39;--muted:#94a3b8}
*{box-sizing:border-box;font-family:Arial,system-ui,sans-serif}
body{margin:0;background:var(--bg);color:#f8fafc}
button,input,select,textarea{padding:10px;border-radius:6px;border:1px solid var(--line);background:#080b11;color:white}
button{background:var(--red);border:0;cursor:pointer;font-weight:bold}
button.secondary{background:#171b25;border:1px solid var(--line)}
.hidden{display:none!important}
header{height:60px;background:#090b10;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;padding:0 18px;position:sticky;top:0;z-index:5}
.layout{display:grid;grid-template-columns:230px 1fr;min-height:calc(100vh - 60px)}
aside{background:#080a0e;border-right:1px solid var(--line);padding:12px}
main{padding:18px;min-width:0}
.nav{display:block;width:100%;text-align:left;margin:4px 0;background:#11151e}
.nav.active{background:#7f1d1d}
.panel,.kpi{background:var(--panel);border:1px solid var(--line);border-radius:9px;padding:15px;margin-bottom:14px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:10px}
.kpi b{display:block;font-size:25px;margin-top:8px}
.muted{color:var(--muted);font-size:12px}
.row{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0}
.row>*{flex:1;min-width:130px}
table{width:100%;border-collapse:collapse;overflow:auto}
th,td{text-align:left;padding:9px;border-bottom:1px solid var(--line);font-size:12px}
th{color:var(--muted)}
.login{max-width:420px;margin:10vh auto;padding:25px;background:var(--panel);border:1px solid #7f1d1d;border-radius:12px}
.login h1{color:#ef4444;text-align:center}
.tag{padding:3px 7px;background:#252b39;border-radius:5px;font-size:11px}
.danger{background:#991b1b}
@media(max-width:800px){.layout{grid-template-columns:1fr}aside{display:flex;overflow:auto;gap:5px}aside .nav{min-width:145px}main{padding:10px}header{padding:0 9px}}
</style>
</head>
<body>
<div id="loginView" class="login">
<h1>FBI COMMAND</h1>
<p class="muted" style="text-align:center">NATIONAL CONTROL SYSTEM · ROLEPLAY</p>
<div class="row"><input id="loginUser" placeholder="Username" autocomplete="username"></div>
<div class="row"><input id="loginPass" type="password" placeholder="Password" autocomplete="current-password"></div>
<button style="width:100%" onclick="login()">SIGN IN</button>
<p id="loginError" style="color:#f87171"></p>
<hr style="border-color:#252b39">
<div class="row">
<a href="https://discord.gg/hm4x5drWU" target="_blank" rel="noopener" style="color:white">Discord</a>
<a href="https://www.tiktok.com/@fbi.hq1" target="_blank" rel="noopener" style="color:white">TikTok</a>
<a href="https://www.youtube.com/@fbspkfbi" target="_blank" rel="noopener" style="color:white">YouTube</a>
</div>
</div>
<div id="appView" class="hidden">
<header>
<strong>FBI COMMAND <span class="tag">ONLINE</span></strong>
<div><span id="userLabel"></span> <button class="secondary" onclick="logout()">EXIT</button></div>
</header>
<div class="layout">
<aside id="nav"></aside>
<main id="main">
<section id="dashboard">
<h2>COMMAND CENTER</h2>
<div class="grid" id="stats"></div>
<div class="panel"><h3>Recent Activity</h3><div id="recentLogs"></div></div>
</section>

<section id="mdt" class="hidden">
<h2>MDT RECORDS</h2>
<div class="panel">
<div class="row"><input id="mdtId" placeholder="Plate / Citizen ID"><input id="mdtName" placeholder="Subject name"><select id="mdtStatus"><option>CLEAR</option><option>WANTED</option><option>BOLO</option></select><input id="mdtNotes" placeholder="Notes"><button onclick="createMdt()">SAVE RECORD</button></div>
<div id="mdtList"></div>
</div>
</section>

<section id="reports" class="hidden">
<h2>REPORT ROOMS & ARCHIVE</h2>
<div class="panel">
<div class="row"><select id="reportType"><option value="FIELD">FIELD</option><option value="INVESTIGATION">INVESTIGATION</option><option value="LEADER">LEADER</option></select><input id="reportCode" placeholder="Report code"><input id="reportTitle" placeholder="Title"></div>
<textarea id="reportSummary" rows="4" style="width:100%" placeholder="Report details"></textarea>
<div class="row"><button onclick="createReport()">CREATE REPORT + IMAGE</button><select id="roomFilter" onchange="loadReports()"><option value="all">ALL ALLOWED</option><option value="field_room">FIELD ROOM</option><option value="investigators_room">INVESTIGATORS ROOM</option><option value="leadership_room">LEADERSHIP ROOM</option></select></div>
<div id="reportList"></div>
</div>
</section>

<section id="tracker" class="hidden">
<h2>UNIT TRACKER — ROLEPLAY SIMULATION</h2>
<div class="panel">
<p class="muted">Manual unit markers for roleplay only. This is not real GPS tracking.</p>
<div class="row"><input id="unitCall" placeholder="Callsign"><select id="unitType"><option>PATROL</option><option>TACTICAL</option><option>INTEL</option><option>AVIATION</option></select><select id="unitStatus"><option>MOVING</option><option>RESPONDING</option><option>STATIONARY</option><option>OFFLINE</option></select><input id="unitSector" placeholder="Sector"><button onclick="saveUnit()">SAVE UNIT</button></div>
<div id="unitList"></div>
</div>
</section>

<section id="cases" class="hidden">
<h2>CASE MANAGEMENT</h2>
<div class="panel"><div class="row"><input id="caseCode" placeholder="Case code"><input id="caseTitle" placeholder="Title"><input id="caseSuspect" placeholder="Suspect"><select id="casePriority"><option>NORMAL</option><option>HIGH</option><option>CRITICAL</option></select><button onclick="createCase()">OPEN CASE</button></div><div id="caseList"></div></div>
</section>

<section id="requests" class="hidden">
<h2>REQUESTS</h2>
<div class="panel"><div class="row"><input id="reqCode" placeholder="Request code"><select id="reqType"><option>PROMOTION</option><option>TRANSFER</option><option>WARRANT</option><option>LEAVE</option></select><input id="reqDetails" placeholder="Details"><button onclick="createRequest()">SUBMIT</button></div><div id="requestList"></div></div>
</section>

<section id="notifications" class="hidden"><h2>NOTIFICATIONS</h2><div class="panel"><button onclick="markRead()">MARK ALL READ</button><div id="notificationList"></div></div></section>

<section id="members" class="hidden">
<h2>MEMBER MANAGEMENT</h2>
<div class="panel"><div class="row"><input id="newUsername" placeholder="Username"><input id="newPassword" type="password" placeholder="Password"><input id="newName" placeholder="Full name"><select id="newRank"></select><button onclick="createUser()">CREATE MEMBER</button></div><div id="memberList"></div></div>
</section>

<section id="permissions" class="hidden"><h2>PERMISSIONS</h2><div class="panel"><div id="permissionEditor"></div><button onclick="savePermissions()">SAVE PERMISSIONS</button></div></section>
<section id="logs" class="hidden"><h2>ACTIVITY LOGS</h2><div class="panel" id="logsList"></div></section>

<section id="evidence" class="hidden">
<h2>EVIDENCE VAULT</h2><div class="panel"><div class="row"><input id="evTag" placeholder="Tag"><input id="evItem" placeholder="Item"><input id="evCase" placeholder="Case ref"><input id="evCustody" placeholder="Custody chain"><button onclick="createEvidence()">DEPOSIT</button></div><div id="evidenceList"></div></div>
</section>

<section id="ministry" class="hidden">
<h2 id="ministryTitle">SECTOR RECORDS</h2><div class="panel"><div class="row"><select id="ministrySelect" onchange="loadMinistry()"><option value="lspd">LSPD</option><option value="swat">SWAT</option><option value="cia">CIA</option><option value="jd">JD</option><option value="esm">ESM</option></select><input id="minRef" placeholder="Reference"><input id="minSubject" placeholder="Subject"><input id="minDirective" placeholder="Directive"><button onclick="createMinistry()">ADD RECORD</button></div><div id="ministryList"></div></div>
</section>
</main>
</div>
</div>

<script>
let me=null,permissions={};
const ranks=${JSON.stringify(ALL_RANKS)};
const navItems=[
["dashboard","Command Center","command_center"],
["mdt","MDT System","mdt"],
["reports","Reports Archive","reports"],
["tracker","Unit Tracker","tracker"],
["cases","Case Management","cases"],
["evidence","Evidence Vault","evidence"],
["requests","Requests","requests"],
["notifications","Notifications",null],
["members","Member Management","members"],
["permissions","Permissions","permissions"],
["logs","Activity Logs","logs"],
["ministry","Sector Records","lspd"]
];

function esc(v){
 return String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
async function api(url,method="GET",body){
 const r=await fetch(url,{method,headers:{"Content-Type":"application/json"},body:body?JSON.stringify(body):undefined});
 let d={};try{d=await r.json()}catch{}
 if(!r.ok)throw new Error(d.error||"Request failed");
 return d;
}
function table(rows,cols){
 if(!rows||!rows.length)return "<p class='muted'>No records found.</p>";
 return "<div style='overflow:auto'><table><thead><tr>"+cols.map(c=>"<th>"+esc(c[1])+"</th>").join("")+"</tr></thead><tbody>"+
 rows.map(row=>"<tr>"+cols.map(c=>"<td>"+esc(row[c[0]])+"</td>").join("")+"</tr>").join("")+
 "</tbody></table></div>";
}
function allowed(sec){return me?.rank==="OWNER"||(permissions[sec]||[]).includes(me?.rank)}
function showTab(id,sec){
 if(sec&&!allowed(sec)){alert("Access denied");return}
 document.querySelectorAll("main section").forEach(x=>x.classList.add("hidden"));
 document.getElementById(id)?.classList.remove("hidden");
 document.querySelectorAll(".nav").forEach(x=>x.classList.toggle("active",x.dataset.tab===id));
 const loaders={dashboard:loadDashboard,mdt:loadMdt,reports:loadReports,tracker:loadUnits,cases:loadCases,requests:loadRequests,notifications:loadNotifications,members:loadMembers,permissions:loadPermissions,logs:loadLogs,evidence:loadEvidence,ministry:loadMinistry};
 if(loaders[id])loaders[id]().catch(err=>alert(err.message));
}
function renderNav(){
 const el=document.getElementById("nav");
 el.innerHTML=navItems.filter(x=>!x[2]||allowed(x[2])).map(x=>'<button class="nav" data-tab="'+x[0]+'" onclick="showTab(\\''+x[0]+'\\',\\''+(x[2]||"")+'\\')">'+esc(x[1])+'</button>').join("");
}
async function login(){
 try{
  await api("/api/login","POST",{username:loginUser.value.trim(),password:loginPass.value});
  location.reload();
 }catch(e){loginError.textContent=e.message}
}
async function logout(){await api("/api/logout","POST").catch(()=>{});location.reload()}
async function boot(){
 try{
  me=await api("/api/me");
  permissions=await api("/api/permissions").catch(()=>({}));
  loginView.classList.add("hidden");appView.classList.remove("hidden");
  userLabel.textContent=(me.full_name||me.username)+" · "+me.rank;
  newRank.innerHTML=ranks.map(r=>'<option>'+esc(r)+'</option>').join("");
  renderNav();showTab("dashboard");
 }catch{loginView.classList.remove("hidden")}
}
async function loadDashboard(){
 const d=await api("/api/command-summary");
 stats.innerHTML=[["ACTIVE AGENTS",d.active_agents],["MDT RECORDS",d.mdt_count],["REPORTS",d.reports_count],["OPEN CASES",d.open_cases],["UNITS",d.units_count],["PENDING REQUESTS",d.pending_requests]].map(x=>'<div class="kpi"><span class="muted">'+x[0]+'</span><b>'+esc(x[1])+'</b></div>').join("");
 recentLogs.innerHTML=table(d.logs,[["actor","Actor"],["action","Action"],["details","Details"]]);
}
async function loadMdt(){mdtList.innerHTML=table(await api("/api/mdt"),[["plate_or_id","ID"],["subject_name","Name"],["warrant_status","Status"],["bolo_notes","Notes"],["created_by","By"]])}
async function createMdt(){await api("/api/mdt","POST",{plate_or_id:mdtId.value,subject_name:mdtName.value,warrant_status:mdtStatus.value,bolo_notes:mdtNotes.value});loadMdt()}
async function createReport(){
 const type=reportType.value,code=reportCode.value||("REP-"+Date.now());
 const title=reportTitle.value||"Report",summary=reportSummary.value;
 const canvas=document.createElement("canvas");canvas.width=1000;canvas.height=500;
 const ctx=canvas.getContext("2d");ctx.fillStyle="#080b12";ctx.fillRect(0,0,1000,500);
 ctx.strokeStyle="#dc2626";ctx.lineWidth=7;ctx.strokeRect(15,15,970,470);
 ctx.fillStyle="#dc2626";ctx.fillRect(15,15,970,75);
 ctx.fillStyle="white";ctx.font="bold 32px Arial";ctx.fillText("FBI COMMAND — ROLEPLAY REPORT",40,65);
 ctx.fillStyle="#fff";ctx.font="bold 24px Arial";ctx.fillText("CODE: "+code,40,145);
 ctx.font="22px Arial";ctx.fillText("TYPE: "+type,40,190);
 ctx.font="bold 25px Arial";ctx.fillText(title.slice(0,55),40,250);
 ctx.font="18px Arial";ctx.fillStyle="#cbd5e1";
 const words=summary.split(/\\s+/);let line="",y=300;
 for(const word of words){const next=line+word+" ";if(ctx.measureText(next).width>900){ctx.fillText(line,40,y);line=word+" ";y+=30;if(y>420)break}else line=next}
 ctx.fillText(line,40,y);
 const image=canvas.toDataURL("image/png");
 await api("/api/reports-v2","POST",{report_code:code,report_type:type,title,summary,image_data_url:image});
 alert("Report created and routed.");
 loadReports();
}
async function loadReports(){
 const room=roomFilter.value;
 const rows=await api("/api/reports-v2?room="+encodeURIComponent(room));
 reportList.innerHTML=rows.map(x=>'<div class="panel"><b>'+esc(x.report_code)+' — '+esc(x.title)+'</b><p class="muted">'+esc(x.report_type)+' · '+esc(x.room_key)+' · '+esc(x.created_by)+'</p><p>'+esc(x.summary)+'</p>'+(x.image_data_url?'<img alt="Report image" style="max-width:100%" src="'+esc(x.image_data_url)+'">':"")+'</div>').join("")||"<p class='muted'>No reports.</p>";
}
async function loadUnits(){unitList.innerHTML=table(await api("/api/units"),[["callsign","Unit"],["unit_type","Type"],["status","Status"],["sector","Sector"],["speed_mph","Speed"]])}
async function saveUnit(){
 await api("/api/units","POST",{callsign:unitCall.value,unit_type:unitType.value,status:unitStatus.value,sector:unitSector.value||"HQ",x_pct:50,y_pct:50,speed_mph:0});
 loadUnits();
}
async function loadCases(){caseList.innerHTML=table(await api("/api/cases"),[["case_code","Code"],["title","Title"],["suspect","Suspect"],["priority","Priority"],["status","Status"]])}
async function createCase(){await api("/api/cases","POST",{case_code:caseCode.value,title:caseTitle.value,suspect:caseSuspect.value,priority:casePriority.value});loadCases()}
async function loadRequests(){requestList.innerHTML=table(await api("/api/requests"),[["req_code","Code"],["req_type","Type"],["created_by","By"],["details","Details"],["status","Status"]])}
async function createRequest(){await api("/api/requests","POST",{req_code:reqCode.value,req_type:reqType.value,details:reqDetails.value});loadRequests()}
async function loadNotifications(){notificationList.innerHTML=table(await api("/api/notifications"),[["title","Title"],["body","Message"],["is_read","Read"],["created_at","Date"]])}
async function markRead(){await api("/api/notifications/read","POST",{});loadNotifications()}
async function loadMembers(){memberList.innerHTML=table(await api("/api/users"),[["username","Username"],["full_name","Name"],["rank","Rank"],["radio_freq","Radio"],["current_sector","Sector"]])}
async function createUser(){await api("/api/users","POST",{username:newUsername.value,password:newPassword.value,full_name:newName.value,rank:newRank.value});loadMembers()}
async function loadPermissions(){
 permissionEditor.innerHTML=Object.entries(permissions).map(([key,vals])=>'<div class="panel"><b>'+esc(key)+'</b><div class="row">'+ranks.map(r=>'<label><input type="checkbox" data-sector="'+esc(key)+'" value="'+esc(r)+'" '+(vals.includes(r)?"checked":"")+'> '+esc(r)+'</label>').join(" ")+'</div></div>').join("");
}
async function savePermissions(){
 const next={};
 document.querySelectorAll("[data-sector]").forEach(el=>{const k=el.dataset.sector;(next[k]??=[]);if(el.checked)next[k].push(el.value)});
 permissions=await api("/api/permissions","POST",{permissions:next});
 renderNav();alert("Permissions saved.");
}
async function loadLogs(){logsList.innerHTML=table(await api("/api/logs"),[["created_at","Time"],["actor","Actor"],["action","Action"],["details","Details"]])}
async function loadEvidence(){evidenceList.innerHTML=table(await api("/api/evidence"),[["tag_code","Tag"],["item_name","Item"],["case_ref","Case"],["custody_chain","Custody"],["status","Status"]])}
async function createEvidence(){await api("/api/evidence","POST",{tag_code:evTag.value,item_name:evItem.value,case_ref:evCase.value,custody_chain:evCustody.value});loadEvidence()}
async function loadMinistry(){
 const m=ministrySelect.value;ministryTitle.textContent=m.toUpperCase()+" RECORDS";
 ministryList.innerHTML=table(await api("/api/ministries/"+m),[["ref_code","Reference"],["subject","Subject"],["directive","Directive"],["created_by","By"]]);
}
async function createMinistry(){
 await api("/api/ministries/"+ministrySelect.value,"POST",{ref_code:minRef.value,subject:minSubject.value,directive:minDirective.value});
 loadMinistry();
}
boot();
</script>
</body>
</html>`;

const server = http.createServer(async (req, res) => {
  const urlObj = new URL(req.url, `http://${req.headers.host || "localhost"}`);
  const path = urlObj.pathname;
  const method = req.method;

  if (path === "/" && method === "GET") {
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "same-origin"
    });
    return res.end(HTML_PAGE);
  }

  try {
    if (path === "/api/health" && method === "GET") {
      return sendJson(res, 200, { status: "online", system: "FBI COMMAND ROLEPLAY" });
    }

    if (path === "/api/login" && method === "POST") {
      const b = await parseBody(req);
      if (!validText(b.username, 50) || typeof b.password !== "string") {
        return sendError(res, 400, "Username and password are required");
      }

      const q = await pool.query(
        "SELECT * FROM fbi_users WHERE username=$1",
        [b.username.trim()]
      );

      if (!q.rows.length || !safeEqual(q.rows[0].password_hash, hashPass(b.password))) {
        await logAudit(b.username.trim().slice(0, 50), "LOGIN_FAILED", "Invalid credentials");
        return sendError(res, 401, "Invalid username or password");
      }

      const user = q.rows[0];
      const token = crypto.randomBytes(32).toString("hex");

      sessions.set(token, {
        id: user.id,
        expiresAt: Date.now() + SESSION_TTL
      });

      await pool.query(
        `UPDATE fbi_users SET on_duty=TRUE,
         duty_started_at=COALESCE(duty_started_at,CURRENT_TIMESTAMP)
         WHERE id=$1`,
        [user.id]
      );

      await logAudit(user.username, "LOGIN", user.rank);

      res.writeHead(200, {
        "Content-Type": "application/json",
        "Set-Cookie": `fbi_token=${token}; ${cookieOptions(req)}`
      });

      return res.end(JSON.stringify({ ok: true }));
    }

    if (path === "/api/logout" && method === "POST") {
      const token = getToken(req);
      const session = getSession(req);

      if (session) {
        await pool.query(
          `UPDATE fbi_users
           SET duty_seconds=duty_seconds+
             COALESCE(EXTRACT(EPOCH FROM (CURRENT_TIMESTAMP-duty_started_at))::int,0),
             on_duty=FALSE,duty_started_at=NULL
           WHERE id=$1`,
          [session.id]
        );
        sessions.delete(token);
      }

      res.writeHead(200, {
        "Content-Type": "application/json",
        "Set-Cookie": `fbi_token=; ${cookieOptions(req)}; Max-Age=0`
      });

      return res.end(JSON.stringify({ ok: true }));
    }

    const me = await getCurrentUser(req);
    if (!me) return sendError(res, 401, "Unauthorized");

    if (path === "/api/me" && method === "GET") {
      return sendJson(res, 200, me);
    }

    if (path === "/api/permissions" && method === "GET") {
      if (!canAccessSector(me.rank, "permissions")) {
        return sendError(res, 403, "Forbidden");
      }
      return sendJson(res, 200, runtimePermissions);
    }

    if (path === "/api/permissions" && method === "POST") {
      if (me.username !== OWNER_USER || me.rank !== "OWNER") {
        return sendError(res, 403, "Only the owner can change permissions");
      }

      const b = await parseBody(req);
      if (!b.permissions || typeof b.permissions !== "object" || Array.isArray(b.permissions)) {
        return sendError(res, 400, "Invalid permissions");
      }

      const next = {};

      for (const key of Object.keys(DEFAULT_PERMISSIONS)) {
        const ranks = b.permissions[key];
        if (!Array.isArray(ranks)) {
          next[key] = DEFAULT_PERMISSIONS[key];
          continue;
        }
        next[key] = [...new Set(ranks.filter(validRank))];
      }

      next.permissions = ["OWNER"];

      runtimePermissions = next;

      for (const [key, ranks] of Object.entries(runtimePermissions)) {
        await pool.query(
          `INSERT INTO fbi_permissions (sector_key,allowed_ranks)
           VALUES ($1,$2)
           ON CONFLICT (sector_key)
           DO UPDATE SET allowed_ranks=EXCLUDED.allowed_ranks`,
          [key, JSON.stringify(ranks)]
        );
      }

      await logAudit(me.username, "PERMISSIONS_UPDATE", "Permission matrix updated");
      return sendJson(res, 200, runtimePermissions);
    }

    if (path === "/api/command-summary" && method === "GET") {
      if (!await requireAccess(res, me, "command_center")) return;

      const [agents, mdt, reports, cases, units, requests, logs] = await Promise.all([
        pool.query("SELECT COUNT(*)::int AS c FROM fbi_users WHERE on_duty=TRUE"),
        pool.query("SELECT COUNT(*)::int AS c FROM fbi_mdt_records"),
        pool.query("SELECT COUNT(*)::int AS c FROM fbi_reports_v2"),
        pool.query("SELECT COUNT(*)::int AS c FROM fbi_investigations WHERE status<>'CLOSED'"),
        pool.query("SELECT COUNT(*)::int AS c FROM fbi_units_tracker"),
        pool.query("SELECT COUNT(*)::int AS c FROM fbi_requests WHERE status='PENDING'"),
        pool.query("SELECT actor,action,details FROM fbi_audit_logs ORDER BY id DESC LIMIT 8")
      ]);

      return sendJson(res, 200, {
        active_agents: agents.rows[0].c,
        mdt_count: mdt.rows[0].c,
        reports_count: reports.rows[0].c,
        open_cases: cases.rows[0].c,
        units_count: units.rows[0].c,
        pending_requests: requests.rows[0].c,
        logs: logs.rows
      });
    }

    if (path === "/api/mdt") {
      if (!await requireAccess(res, me, "mdt")) return;

      if (method === "GET") {
        const q = await pool.query("SELECT * FROM fbi_mdt_records ORDER BY id DESC LIMIT 300");
        return sendJson(res, 200, q.rows);
      }

      if (method === "POST") {
        const b = await parseBody(req);
        if (!validText(b.plate_or_id, 50) || !validText(b.subject_name, 150)) {
          return sendError(res, 400, "ID and subject name are required");
        }

        const status = ["CLEAR", "WANTED", "BOLO"].includes(b.warrant_status)
          ? b.warrant_status : "CLEAR";

        await pool.query(
          `INSERT INTO fbi_mdt_records
           (plate_or_id,subject_name,warrant_status,bolo_notes,created_by)
           VALUES ($1,$2,$3,$4,$5)`,
          [b.plate_or_id.trim(), b.subject_name.trim(), status,
            String(b.bolo_notes || "").slice(0, 1000), me.username]
        );

        await logAudit(me.username, "MDT_RECORD_CREATE", b.plate_or_id);
        return sendJson(res, 201, { ok: true });
      }
    }

    if (path === "/api/reports-v2") {
      if (method === "GET") {
        if (!canAccessSector(me.rank, "reports")) return sendError(res, 403, "Forbidden");

        const room = urlObj.searchParams.get("room") || "all";
        const validRooms = ["all", "field_room", "investigators_room", "leadership_room"];

        if (!validRooms.includes(room)) return sendError(res, 400, "Invalid room");

        let sql = "SELECT * FROM fbi_reports_v2";
        let params = [];

        if (room !== "all") {
          if (!canReadRoom(me.rank, room)) return sendError(res, 403, "Forbidden room");
          sql += " WHERE room_key=$1";
          params.push(room);
        } else if (me.rank !== "OWNER") {
          const allowedRooms = ["field_room"];
          if (canReadRoom(me.rank, "investigators_room")) allowedRooms.push("investigators_room");
          if (canReadRoom(me.rank, "leadership_room")) allowedRooms.push("leadership_room");

          sql += " WHERE room_key = ANY($1)";
          params.push(allowedRooms);
        }

        sql += " ORDER BY id DESC LIMIT 200";
        const q = await pool.query(sql, params);
        return sendJson(res, 200, q.rows);
      }

      if (method === "POST") {
        if (!canAccessSector(me.rank, "reports")) return sendError(res, 403, "Forbidden");

        const b = await parseBody(req);
        const roomKey = resolveRoomForReportType(b.report_type);

        if (!roomKey) return sendError(res, 400, "Invalid report type");
        if (!validText(b.title, 180) || !validText(b.summary, 10000)) {
          return sendError(res, 400, "Report title and details are required");
        }

        if (!canReadRoom(me.rank, roomKey)) {
          return sendError(res, 403, "You cannot submit to this report room");
        }

        const code = String(b.report_code || "REP-AUTO").slice(0, 40);
        const image = String(b.image_data_url || "");

        if (image && (!image.startsWith("data:image/png;base64,") || image.length > 2500000)) {
          return sendError(res, 400, "Invalid or oversized report image");
        }

        const result = await pool.query(
          `INSERT INTO fbi_reports_v2
           (report_code,report_type,room_key,title,summary,image_data_url,created_by)
           VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
          [code, b.report_type, roomKey, b.title.trim(),
            b.summary.trim(), image, me.username]
        );

        await logAudit(me.username, "REPORT_CREATE", `${code} -> ${roomKey}`);

        if (roomKey === "leadership_room") {
          await pushNotification("FBI_DIRECTOR", null, "Leadership Report", code, "reports");
        } else if (roomKey === "investigators_room") {
          await pushNotification("INVESTIGATOR", null, "Investigation Report", code, "reports");
        }

        return sendJson(res, 201, {
          ok: true,
          id: result.rows[0].id,
          room_key: roomKey
        });
      }
    }

    if (path.startsWith("/api/reports-v2/") && method === "GET") {
      if (!canAccessSector(me.rank, "reports")) return sendError(res, 403, "Forbidden");

      const id = Number(path.split("/").pop());
      if (!Number.isInteger(id) || id < 1) return sendError(res, 400, "Invalid report ID");

      const q = await pool.query("SELECT * FROM fbi_reports_v2 WHERE id=$1", [id]);
      if (!q.rows.length) return sendError(res, 404, "Report not found");

      if (!canReadRoom(me.rank, q.rows[0].room_key)) {
        return sendError(res, 403, "Forbidden room");
      }

      return sendJson(res, 200, q.rows[0]);
    }

    if (path === "/api/units") {
      if (!await requireAccess(res, me, "tracker")) return;

      if (method === "GET") {
        const q = await pool.query("SELECT * FROM fbi_units_tracker ORDER BY callsign");
        return sendJson(res, 200, q.rows);
      }

      if (method === "POST") {
        const b = await parseBody(req);
        if (!validText(b.callsign, 30)) return sendError(res, 400, "Callsign is required");

        const statuses = ["MOVING", "STATIONARY", "RESPONDING", "OFFLINE"];
        const types = ["PATROL", "TACTICAL", "INTEL", "AVIATION", "COMMAND"];

        const status = statuses.includes(b.status) ? b.status : "MOVING";
        const type = types.includes(b.unit_type) ? b.unit_type : "PATROL";
        const x = Number.isFinite(Number(b.x_pct)) ? Math.max(0, Math.min(100, Number(b.x_pct))) : 50;
        const y = Number.isFinite(Number(b.y_pct)) ? Math.max(0, Math.min(100, Number(b.y_pct))) : 50;
        const speed = Number.isFinite(Number(b.speed_mph)) ? Math.max(0, Math.min(300, Number(b.speed_mph))) : 0;

        await pool.query(
          `INSERT INTO fbi_units_tracker
           (callsign,unit_type,status,sector,x_pct,y_pct,speed_mph,updated_by,updated_at)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,CURRENT_TIMESTAMP)
           ON CONFLICT (callsign) DO UPDATE SET
           unit_type=EXCLUDED.unit_type,status=EXCLUDED.status,
           sector=EXCLUDED.sector,x_pct=EXCLUDED.x_pct,
           y_pct=EXCLUDED.y_pct,speed_mph=EXCLUDED.speed_mph,
           updated_by=EXCLUDED.updated_by,updated_at=CURRENT_TIMESTAMP`,
          [b.callsign.trim(), type, status, String(b.sector || "HQ").slice(0, 40),
            x, y, speed, me.username]
        );

        await logAudit(me.username, "UNIT_UPDATE", b.callsign);
        return sendJson(res, 201, { ok: true });
      }
    }

    if (path === "/api/cases") {
      if (!await requireAccess(res, me, "cases")) return;

      if (method === "GET") {
        const q = await pool.query("SELECT * FROM fbi_investigations ORDER BY id DESC LIMIT 300");
        return sendJson(res, 200, q.rows);
      }

      if (method === "POST") {
        const b = await parseBody(req);
        if (!validText(b.case_code, 30) || !validText(b.title, 180)) {
          return sendError(res, 400, "Case code and title are required");
        }

        const priority = ["NORMAL", "HIGH", "CRITICAL"].includes(b.priority)
          ? b.priority : "NORMAL";

        await pool.query(
          `INSERT INTO fbi_investigations
           (case_code,title,suspect,lead_investigator,status,priority,created_by)
           VALUES ($1,$2,$3,$4,'OPEN',$5,$4)`,
          [b.case_code.trim(), b.title.trim(),
            String(b.suspect || "UNSPECIFIED").slice(0, 150),
            me.username, priority]
        );

        await logAudit(me.username, "CASE_OPEN", b.case_code);
        return sendJson(res, 201, { ok: true });
      }
    }

    if (path.startsWith("/api/cases/") && method === "PATCH") {
      if (!await requireAccess(res, me, "cases")) return;

      const id = Number(path.split("/").pop());
      const b = await parseBody(req);
      const statuses = ["OPEN", "INVESTIGATING", "CLOSED"];

      if (!Number.isInteger(id) || !statuses.includes(b.status)) {
        return sendError(res, 400, "Invalid case update");
      }

      await pool.query("UPDATE fbi_investigations SET status=$1 WHERE id=$2", [b.status, id]);
      await logAudit(me.username, "CASE_STATUS", `${id}: ${b.status}`);
      return sendJson(res, 200, { ok: true });
    }

    if (path === "/api/requests") {
      if (method === "GET") {
        if (!await requireAccess(res, me, "requests")) return;

        const isLead = HIGH_LEADERSHIP.has(me.rank);
        const q = isLead
          ? await pool.query("SELECT * FROM fbi_requests ORDER BY id DESC LIMIT 300")
          : await pool.query("SELECT * FROM fbi_requests WHERE created_by=$1 ORDER BY id DESC LIMIT 100", [me.username]);

        return sendJson(res, 200, q.rows);
      }

      if (method === "POST") {
        const b = await parseBody(req);
        const types = ["PROMOTION", "TRANSFER", "WARRANT", "LEAVE"];

        if (!types.includes(b.req_type) || !validText(b.details, 1500)) {
          return sendError(res, 400, "Invalid request details");
        }

        await pool.query(
          `INSERT INTO fbi_requests (req_code,req_type,details,created_by)
           VALUES ($1,$2,$3,$4)`,
          [String(b.req_code || "REQ-AUTO").slice(0, 30),
            b.req_type, b.details.trim(), me.username]
        );

        await pushNotification("FBI_DIRECTOR", null, "New Request", me.username + ": " + b.req_type, "requests");
        await logAudit(me.username, "REQUEST_CREATE", b.req_type);
        return sendJson(res, 201, { ok: true });
      }
    }

    if (path.startsWith("/api/requests/") && method === "PATCH") {
      if (!HIGH_LEADERSHIP.has(me.rank)) return sendError(res, 403, "Leadership only");

      const id = Number(path.split("/").pop());
      const b = await parseBody(req);

      if (!Number.isInteger(id) || !["APPROVED", "DENIED"].includes(b.status)) {
        return sendError(res, 400, "Invalid request review");
      }

      await pool.query(
        "UPDATE fbi_requests SET status=$1,reviewed_by=$2 WHERE id=$3",
        [b.status, me.username, id]
      );

      await logAudit(me.username, "REQUEST_REVIEW", `${b.status} #${id}`);
      return sendJson(res, 200, { ok: true });
    }

    if (path === "/api/notifications" && method === "GET") {
      const q = await pool.query(
        `SELECT * FROM fbi_notifications
         WHERE target_user=$1 OR target_rank=$2
         OR (target_user IS NULL AND target_rank IS NULL)
         ORDER BY id DESC LIMIT 60`,
        [me.username, me.rank]
      );
      return sendJson(res, 200, q.rows);
    }

    if (path === "/api/notifications/read" && method === "POST") {
      await pool.query(
        `UPDATE fbi_notifications SET is_read=TRUE
         WHERE target_user=$1 OR target_rank=$2`,
        [me.username, me.rank]
      );
      return sendJson(res, 200, { ok: true });
    }

    if (path === "/api/logs" && method === "GET") {
      if (!await requireAccess(res, me, "logs")) return;
      const q = await pool.query("SELECT * FROM fbi_audit_logs ORDER BY id DESC LIMIT 150");
      return sendJson(res, 200, q.rows);
    }

    if (path === "/api/agents-radar" && method === "GET") {
      if (!await requireAccess(res, me, "agent_radar")) return;

      const q = await pool.query(
        `SELECT username,full_name,rank,radio_freq,hide_freq,current_sector,coords
         FROM fbi_users WHERE on_duty=TRUE ORDER BY username`
      );

      const isLead = HIGH_LEADERSHIP.has(me.rank);

      return sendJson(res, 200, q.rows.map(user => ({
        ...user,
        radio_freq: user.hide_freq && !isLead ? "HIDDEN" : user.radio_freq,
        coords: user.coords
      })));
    }

    if (path === "/api/my-freq" && method === "POST") {
      const b = await parseBody(req);
      const freq = String(b.radio_freq || me.radio_freq || "1.0");

      if (!/^(1[.][0-9]|[2-5][.][0-9])$/.test(freq)) {
        return sendError(res, 400, "Invalid radio frequency");
      }

      const hide = typeof b.hide_freq === "boolean" ? b.hide_freq : me.hide_freq;

      await pool.query(
        "UPDATE fbi_users SET radio_freq=$1,hide_freq=$2 WHERE id=$3",
        [freq, hide, me.id]
      );

      return sendJson(res, 200, { ok: true });
    }

    if (path === "/api/my-location" && method === "POST") {
      const b = await parseBody(req);

      await pool.query(
        "UPDATE fbi_users SET current_sector=$1,coords=$2 WHERE id=$3",
        [
          String(b.current_sector || me.current_sector).slice(0, 40),
          String(b.coords || me.coords).slice(0, 40),
          me.id
        ]
      );

      return sendJson(res, 200, { ok: true });
    }

    if (path === "/api/evidence") {
      if (!await requireAccess(res, me, "evidence")) return;

      if (method === "GET") {
        const q = await pool.query("SELECT * FROM fbi_evidence ORDER BY id DESC LIMIT 300");
        return sendJson(res, 200, q.rows);
      }

      if (method === "POST") {
        const b = await parseBody(req);
        if (!validText(b.tag_code, 40) || !validText(b.item_name, 180)) {
          return sendError(res, 400, "Tag and item are required");
        }

        await pool.query(
          `INSERT INTO fbi_evidence
           (tag_code,item_name,case_ref,custody_chain,created_by)
           VALUES ($1,$2,$3,$4,$5)`,
          [b.tag_code.trim(), b.item_name.trim(),
            String(b.case_ref || "").slice(0, 40),
            String(b.custody_chain || "").slice(0, 1000),
            me.username]
        );

        await logAudit(me.username, "EVIDENCE_CREATE", b.tag_code);
        return sendJson(res, 201, { ok: true });
      }
    }

    if (path.startsWith("/api/ministries/")) {
      const ministry = path.split("/").pop().toLowerCase();
      const allowed = ["lspd", "swat", "cia", "jd", "esm"];

      if (!allowed.includes(ministry)) return sendError(res, 404, "Unknown sector");
      if (!await requireAccess(res, me, ministry)) return;

      if (method === "GET") {
        const q = await pool.query(
          "SELECT * FROM fbi_ministry_records WHERE ministry=$1 ORDER BY id DESC LIMIT 200",
          [ministry]
        );
        return sendJson(res, 200, q.rows);
      }

      if (method === "POST") {
        const b = await parseBody(req);
        if (!validText(b.ref_code, 40) || !validText(b.subject, 180)) {
          return sendError(res, 400, "Reference and subject are required");
        }

        await pool.query(
          `INSERT INTO fbi_ministry_records
           (ministry,ref_code,subject,directive,created_by)
           VALUES ($1,$2,$3,$4,$5)`,
          [ministry, b.ref_code.trim(), b.subject.trim(),
            String(b.directive || "").slice(0, 1500), me.username]
        );

        await logAudit(me.username, "SECTOR_RECORD_CREATE", ministry + ": " + b.ref_code);
        return sendJson(res, 201, { ok: true });
      }
    }

    if (path === "/api/alert" && method === "GET") {
      const q = await pool.query(
        `SELECT * FROM fbi_alerts
         WHERE active=TRUE
         AND created_at > CURRENT_TIMESTAMP - INTERVAL '10 minutes'
         ORDER BY id DESC LIMIT 1`
      );
      return sendJson(res, 200, q.rows[0] || null);
    }

    if (path === "/api/alert" && method === "POST") {
      if (!EMERGENCY_SENDERS.has(me.rank)) return sendError(res, 403, "Forbidden");

      const b = await parseBody(req);
      const sector = String(b.sector || "HQ").slice(0, 60);
      const message = String(b.message || "").trim();

      if (!validText(message, 500)) return sendError(res, 400, "Alert message is required");

      await pool.query("UPDATE fbi_alerts SET active=FALSE");

      await pool.query(
        `INSERT INTO fbi_alerts
         (level,title,message,sector,active,created_by)
         VALUES ('CRITICAL','EMERGENCY',$1,$2,TRUE,$3)`,
        [message, sector, me.username]
      );

      await pushNotification(null, null, "EMERGENCY ALERT", `[${sector}] ${message}`, "command_center");
      await logAudit(me.username, "EMERGENCY_ALERT", sector);
      return sendJson(res, 201, { ok: true });
    }

    if (path === "/api/alert/clear" && method === "POST") {
      if (!HIGH_LEADERSHIP.has(me.rank)) return sendError(res, 403, "Leadership only");

      await pool.query("UPDATE fbi_alerts SET active=FALSE");
      await logAudit(me.username, "EMERGENCY_CLEAR", "Alert cleared");
      return sendJson(res, 200, { ok: true });
    }

    if (path === "/api/users") {
      if (!await requireAccess(res, me, "members")) return;

      if (method === "GET") {
        const q = await pool.query(
          `SELECT id,username,full_name,rank,radio_freq,current_sector
           FROM fbi_users ORDER BY id`
        );
        return sendJson(res, 200, q.rows);
      }

      if (method === "POST") {
        if (me.username !== OWNER_USER) {
          return sendError(res, 403, "Only the owner can create members");
        }

        const b = await parseBody(req);
        if (!validText(b.username, 50) || !/^[a-zA-Z0-9._-]+$/.test(b.username)) {
          return sendError(res, 400, "Invalid username");
        }

        if (typeof b.password !== "string" || b.password.length < 8 || b.password.length > 200) {
          return sendError(res, 400, "Password must be at least 8 characters");
        }

        if (!validRank(b.rank) || b.rank === "OWNER") {
          return sendError(res, 400, "Invalid rank");
        }

        await pool.query(
          `INSERT INTO fbi_users (username,password_hash,full_name,rank)
           VALUES ($1,$2,$3,$4)`,
          [b.username.trim(), hashPass(b.password),
            String(b.full_name || "").slice(0, 120), b.rank]
        );

        await logAudit(me.username, "MEMBER_CREATE", b.username);
        return sendJson(res, 201, { ok: true });
      }
    }

    if (path.startsWith("/api/users/") && method === "PATCH") {
      if (me.username !== OWNER_USER || me.rank !== "OWNER") {
        return sendError(res, 403, "Only the owner can change ranks");
      }

      const id = Number(path.split("/").pop());
      const b = await parseBody(req);

      if (!Number.isInteger(id) || !validRank(b.rank) || b.rank === "OWNER") {
        return sendError(res, 400, "Invalid rank update");
      }

      const target = await pool.query(
        "SELECT username FROM fbi_users WHERE id=$1",
        [id]
      );

      if (!target.rows.length) return sendError(res, 404, "Member not found");
      if (target.rows[0].username === OWNER_USER) {
        return sendError(res, 403, "Owner account is protected");
      }

      await pool.query("UPDATE fbi_users SET rank=$1 WHERE id=$2", [b.rank, id]);
      await logAudit(me.username, "MEMBER_RANK_UPDATE", `${id}: ${b.rank}`);
      return sendJson(res, 200, { ok: true });
    }

    return sendError(res, 404, "Not found");

  } catch (err) {
    console.error("Request error:", err);

    if (!res.headersSent) {
      if (err.message === "Invalid JSON") {
        return sendError(res, 400, "Invalid JSON body");
      }
      if (err.message === "Request body too large") {
        return sendError(res, 413, "Request body too large");
      }
      if (err.code === "23505") {
        return sendError(res, 409, "This record already exists");
      }
      return sendError(res, 500, "Internal server error");
    }
  }
});

initDB()
  .then(() => {
    server.listen(PORT, () => {
      console.log("FBI COMMAND ROLEPLAY SYSTEM running on port", PORT);
    });
  })
  .catch(err => {
    console.error("Database initialization failed:", err);
    process.exit(1);
  });

process.on("SIGTERM", async () => {
  server.close();
  await pool.end();
  process.exit(0);
});
