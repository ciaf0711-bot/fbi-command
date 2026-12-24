const http = require("http");
const crypto = require("crypto");
const { Pool } = require("pg");

const PORT = Number(process.env.PORT || 3000);
const DATABASE_URL = process.env.DATABASE_URL;
const OWNER_USER = process.env.OWNER_USER || "owner";
const OWNER_PASS = process.env.OWNER_PASS || "FBI@2026";
const APP_VERSION = process.env.APP_VERSION || "2.0.0-NATIONAL";
const TIKTOK_URL = process.env.TIKTOK_URL || "https://www.tiktok.com/";
const DISCORD_URL = process.env.DISCORD_URL || "https://discord.com/";

if (!DATABASE_URL) {
  console.error("Missing DATABASE_URL environment variable.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: DATABASE_URL.includes("localhost") ? false : { rejectUnauthorized: false }
});

const ROLE_LEVEL = {
  MEMBER: 1,
  OFFICER: 2,
  SUPERVISOR: 3,
  ADMIN: 4,
  OWNER: 5
};

const GROUPS = [
  {
    key: "dashboard",
    title: "1. MAIN DASHBOARD",
    items: [
      ["overview", "Overview"],
      ["system-status", "System Status"],
      ["statistics", "Statistics"],
      ["live-activity", "Live Activity"],
      ["recent-updates", "Recent Updates"],
      ["quick-actions", "Quick Actions"],
      ["daily-summary", "Daily Summary"],
      ["performance-center", "Performance Center"]
    ]
  },
  {
    key: "administration",
    title: "2. ADMINISTRATION",
    items: [
      ["admin-management", "Admin Management"],
      ["admin-directory", "Admin Directory"],
      ["admin-permissions", "Admin Permissions"],
      ["admin-performance", "Admin Performance"],
      ["admin-evaluation", "Admin Evaluation"],
      ["admin-warnings", "Admin Warnings"],
      ["admin-promotions", "Admin Promotions"],
      ["admin-history", "Admin History"]
    ]
  },
  {
    key: "departments",
    title: "3. DEPARTMENTS",
    items: [
      ["department-overview", "Department Overview"],
      ["department-management", "Department Management"],
      ["department-members", "Department Members"],
      ["department-leaders", "Department Leaders"],
      ["department-applications", "Department Applications"],
      ["department-activity", "Department Activity"],
      ["department-reports", "Department Reports"],
      ["department-performance", "Department Performance"]
    ]
  },
  {
    key: "members",
    title: "4. MEMBERS MANAGEMENT",
    items: [
      ["members-directory", "Members Directory"],
      ["member-profiles", "Member Profiles"],
      ["member-search", "Member Search"],
      ["member-registration", "Member Registration"],
      ["member-verification", "Member Verification"],
      ["member-history", "Member History"],
      ["member-status", "Member Status"],
      ["member-notes", "Member Notes"]
    ]
  },
  {
    key: "reports",
    title: "5. REPORTS CENTER",
    items: [
      ["reports-dashboard", "Reports Dashboard"],
      ["create-report", "Create Report"],
      ["pending-reports", "Pending Reports"],
      ["active-reports", "Active Reports"],
      ["closed-reports", "Closed Reports"],
      ["report-assignment", "Report Assignment"],
      ["report-categories", "Report Categories"],
      ["report-statistics", "Report Statistics"]
    ]
  },
  {
    key: "cases",
    title: "6. CASE MANAGEMENT",
    items: [
      ["case-overview", "Case Overview"],
      ["create-case", "Create Case"],
      ["case-directory", "Case Directory"],
      ["case-details", "Case Details"],
      ["case-assignment", "Case Assignment"],
      ["case-documents", "Case Documents"],
      ["case-timeline", "Case Timeline"],
      ["case-archive", "Case Archive"]
    ]
  },
  {
    key: "requests",
    title: "7. REQUEST CENTER",
    items: [
      ["request-dashboard", "Request Dashboard"],
      ["new-requests", "New Requests"],
      ["pending-requests", "Pending Requests"],
      ["approved-requests", "Approved Requests"],
      ["rejected-requests", "Rejected Requests"],
      ["request-categories", "Request Categories"],
      ["request-history", "Request History"],
      ["request-statistics", "Request Statistics"]
    ]
  },
  {
    key: "communication",
    title: "8. COMMUNICATION CENTER",
    items: [
      ["announcements", "Announcements"],
      ["internal-messages", "Internal Messages"],
      ["notifications", "Notifications"],
      ["important-notices", "Important Notices"],
      ["meeting-schedule", "Meeting Schedule"],
      ["meeting-records", "Meeting Records"],
      ["internal-discussions", "Internal Discussions"],
      ["communication-history", "Communication History"]
    ]
  },
  {
    key: "equipment",
    title: "9. EQUIPMENT CENTER",
    items: [
      ["equipment-dashboard", "Equipment Dashboard"],
      ["equipment-inventory", "Equipment Inventory"],
      ["equipment-requests", "Equipment Requests"],
      ["equipment-assignment", "Equipment Assignment"],
      ["equipment-maintenance", "Equipment Maintenance"],
      ["equipment-records", "Equipment Records"],
      ["equipment-categories", "Equipment Categories"],
      ["equipment-history", "Equipment History"]
    ]
  },
  {
    key: "security",
    title: "10. SECURITY & ACCESS",
    items: [
      ["account-management", "Account Management"],
      ["login-history", "Login History"],
      ["active-sessions", "Active Sessions"],
      ["role-management", "Role Management"],
      ["access-permissions", "Access Permissions"],
      ["security-settings", "Security Settings"],
      ["account-recovery", "Account Recovery"],
      ["access-logs", "Access Logs"]
    ]
  },
  {
    key: "analytics",
    title: "11. ANALYTICS & REPORTING",
    items: [
      ["analytics-dashboard", "Analytics Dashboard"],
      ["monthly-statistics", "Monthly Statistics"],
      ["weekly-statistics", "Weekly Statistics"],
      ["admin-statistics", "Admin Statistics"],
      ["department-statistics", "Department Statistics"],
      ["member-statistics", "Member Statistics"],
      ["activity-reports", "Activity Reports"],
      ["export-reports", "Export Reports"]
    ]
  },
  {
    key: "system",
    title: "12. SYSTEM MANAGEMENT",
    items: [
      ["system-settings", "System Settings"],
      ["website-appearance", "Website Appearance"],
      ["database-management", "Database Management"],
      ["backup-center", "Backup Center"],
      ["system-logs", "System Logs"],
      ["error-reports", "Error Reports"],
      ["maintenance-mode", "Maintenance Mode"],
      ["version-management", "Version Management"]
    ]
  }
];

const ALL_SECTIONS = GROUPS.flatMap((g) =>
  g.items.map(([slug, title]) => ({ slug, title, groupKey: g.key, groupTitle: g.title }))
);
const SECTION_MAP = new Map(ALL_SECTIONS.map((s) => [s.slug, s]));

function defaultMinRoleForGroup(groupKey) {
  if (groupKey === "system") return "OWNER";
  if (groupKey === "security" || groupKey === "administration") return "ADMIN";
  if (groupKey === "departments" || groupKey === "analytics") return "SUPERVISOR";
  if (groupKey === "members" || groupKey === "reports" || groupKey === "cases" || groupKey === "requests" || groupKey === "equipment") return "OFFICER";
  return "MEMBER";
}

function hashPassword(password, salt = null) {
  const actualSalt = salt || crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(String(password), actualSalt, 64).toString("hex");
  return `${actualSalt}:${derived}`;
}

function verifyPassword(password, stored) {
  const [salt, key] = String(stored || "").split(":");
  if (!salt || !key) return false;
  const derived = crypto.scryptSync(String(password), salt, 64);
  const keyBuf = Buffer.from(key, "hex");
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie || "";
  raw.split(";").forEach((part) => {
    const idx = part.indexOf("=");
    if (idx > 0) out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  });
  return out;
}

function isHttpsRequest(req) {
  const proto = String(req.headers["x-forwarded-proto"] || "").toLowerCase();
  return proto === "https" || Boolean(req.socket && req.socket.encrypted);
}

function sendJson(res, status, payload, extraHeaders = {}) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", ...extraHeaders });
  res.end(JSON.stringify(payload));
}

function parseBody(req, maxBytes = 2 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > maxBytes) {
        req.destroy();
        reject(new Error("Payload too large"));
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      try {
        const txt = Buffer.concat(chunks).toString("utf8");
        resolve(txt ? JSON.parse(txt) : {});
      } catch {
        reject(new Error("Invalid JSON"));
      }
    });
    req.on("error", reject);
  });
}

function parseNumericId(value) {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 ? n : null;
}

async function initDB() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS nc_users (
      id SERIAL PRIMARY KEY,
      username VARCHAR(60) UNIQUE NOT NULL,
      full_name VARCHAR(120) NOT NULL DEFAULT '',
      password_hash TEXT NOT NULL,
      role VARCHAR(20) NOT NULL DEFAULT 'MEMBER',
      verified BOOLEAN NOT NULL DEFAULT TRUE,
      status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS nc_sessions (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES nc_users(id) ON DELETE CASCADE,
      token_hash VARCHAR(128) UNIQUE NOT NULL,
      ip_address VARCHAR(80) NOT NULL DEFAULT '',
      user_agent TEXT NOT NULL DEFAULT '',
      expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS nc_login_history (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES nc_users(id) ON DELETE SET NULL,
      username VARCHAR(60) NOT NULL,
      success BOOLEAN NOT NULL,
      ip_address VARCHAR(80) NOT NULL DEFAULT '',
      user_agent TEXT NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS nc_section_permissions (
      section_slug VARCHAR(64) PRIMARY KEY,
      min_role VARCHAR(20) NOT NULL DEFAULT 'MEMBER',
      can_write_role VARCHAR(20) NOT NULL DEFAULT 'OFFICER',
      can_delete_role VARCHAR(20) NOT NULL DEFAULT 'ADMIN',
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS nc_records (
      id SERIAL PRIMARY KEY,
      section_slug VARCHAR(64) NOT NULL,
      title VARCHAR(180) NOT NULL,
      category VARCHAR(80) NOT NULL DEFAULT 'GENERAL',
      status VARCHAR(30) NOT NULL DEFAULT 'ACTIVE',
      priority VARCHAR(20) NOT NULL DEFAULT 'NORMAL',
      assignee VARCHAR(80) NOT NULL DEFAULT '',
      notes TEXT NOT NULL DEFAULT '',
      metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
      created_by VARCHAR(60) NOT NULL,
      updated_by VARCHAR(60) NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_nc_records_slug ON nc_records(section_slug, id DESC);`);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS nc_audit_logs (
      id SERIAL PRIMARY KEY,
      section_slug VARCHAR(64) NOT NULL DEFAULT 'system',
      record_id INTEGER NULL,
      actor VARCHAR(60) NOT NULL,
      action VARCHAR(32) NOT NULL,
      details TEXT NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS nc_notifications (
      id SERIAL PRIMARY KEY,
      section_slug VARCHAR(64) NOT NULL,
      title VARCHAR(160) NOT NULL,
      message TEXT NOT NULL,
      min_role VARCHAR(20) NOT NULL DEFAULT 'MEMBER',
      created_by VARCHAR(60) NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS nc_system_settings (
      key VARCHAR(80) PRIMARY KEY,
      value TEXT NOT NULL,
      updated_by VARCHAR(60) NOT NULL DEFAULT 'system',
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  await pool.query(
    `INSERT INTO nc_system_settings (key, value, updated_by) VALUES ('maintenance_mode', 'false', 'system') ON CONFLICT (key) DO NOTHING;`
  );
  await pool.query(
    `INSERT INTO nc_system_settings (key, value, updated_by) VALUES ('appearance_accent', 'crimson', 'system') ON CONFLICT (key) DO NOTHING;`
  );

  for (const s of ALL_SECTIONS) {
    const minRole = defaultMinRoleForGroup(s.groupKey);
    const writeRole = s.groupKey === "system" ? "OWNER" : (s.groupKey === "security" || s.groupKey === "administration" ? "ADMIN" : "OFFICER");
    const deleteRole = s.groupKey === "system" ? "OWNER" : "ADMIN";
    await pool.query(
      `INSERT INTO nc_section_permissions (section_slug, min_role, can_write_role, can_delete_role)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT (section_slug) DO NOTHING`,
      [s.slug, minRole, writeRole, deleteRole]
    );
  }

  const ownerCheck = await pool.query("SELECT id, password_hash, status, role FROM nc_users WHERE LOWER(username) = LOWER($1)", [OWNER_USER]);
  const freshHash = hashPassword(OWNER_PASS);
  if (!ownerCheck.rows.length) {
    await pool.query(
      `INSERT INTO nc_users (username, full_name, password_hash, role, verified, status)
       VALUES ($1, 'National Owner', $2, 'OWNER', TRUE, 'ACTIVE')`,
      [OWNER_USER, freshHash]
    );
  } else {
    const existing = ownerCheck.rows[0];
    if (!verifyPassword(OWNER_PASS, existing.password_hash) || existing.status !== "ACTIVE" || existing.role !== "OWNER") {
      await pool.query(
        `UPDATE nc_users SET password_hash = $1, status = 'ACTIVE', role = 'OWNER', verified = TRUE, updated_at = NOW() WHERE id = $2`,
        [freshHash, existing.id]
      );
    }
  }
}

async function addAudit(sectionSlug, recordId, actor, action, details) {
  await pool.query(
    `INSERT INTO nc_audit_logs (section_slug, record_id, actor, action, details) VALUES ($1, $2, $3, $4, $5)`,
    [sectionSlug, recordId, actor, action, details]
  );
}

async function addNotification(sectionSlug, title, message, minRole, actor) {
  await pool.query(
    `INSERT INTO nc_notifications (section_slug, title, message, min_role, created_by) VALUES ($1, $2, $3, $4, $5)`,
    [sectionSlug, title, message, minRole, actor]
  );
}

async function getMaintenanceMode() {
  const q = await pool.query("SELECT value FROM nc_system_settings WHERE key = 'maintenance_mode'");
  return q.rows[0]?.value === "true";
}

async function getAuthUser(req) {
  const cookies = parseCookies(req);
  const token = cookies.nc_session;
  if (!token) return null;
  const tokenHash = hashToken(token);
  const q = await pool.query(
    `SELECT u.id, u.username, u.full_name, u.role, u.verified, u.status, s.id AS session_id
     FROM nc_sessions s
     JOIN nc_users u ON u.id = s.user_id
     WHERE s.token_hash = $1 AND s.expires_at > NOW() AND u.status = 'ACTIVE'`,
    [tokenHash]
  );
  return q.rows[0] || null;
}

function hasRole(userRole, requiredRole) {
  return (ROLE_LEVEL[userRole] || 0) >= (ROLE_LEVEL[requiredRole] || 99);
}

function escapeHtmlAttr(val) {
  return String(val || "").replace(/[&<>"']/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[m]));
}

const HTML_PAGE = `<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>FBI COMMAND — NATIONAL CONTROL</title>
  <style>
    :root {
      --bg: #000000;
      --surface: #09090b;
      --surface-2: #110709;
      --border: #271014;
      --crimson: #7f1d1d;
      --crimson-hi: #991b1b;
      --yellow: #facc15;
      --text: #f4f4f5;
      --muted: #a1a1aa;
    }
    * { box-sizing: border-box; font-family: system-ui, -apple-system, "Segoe UI", sans-serif; }
    body { margin: 0; background: var(--bg); color: var(--text); min-height: 100vh; overflow-x: hidden; }
    .hidden { display: none !important; }

    .fbi-motion-layer {
      position: fixed; inset: 0; pointer-events: none; z-index: 0; overflow: hidden;
      background: radial-gradient(circle at 50% 15%, rgba(127, 29, 29, 0.22), transparent 55%), #000000;
    }
    .fbi-motion-word {
      position: absolute; left: 50%; transform: translateX(-50%);
      font-size: clamp(96px, 20vw, 240px); font-weight: 900; letter-spacing: 24px;
      color: rgba(250, 204, 21, 0.08); user-select: none;
      animation: fbiVerticalSweep 11s ease-in-out infinite alternate;
    }
    @keyframes fbiVerticalSweep {
      0% { top: -4%; }
      100% { top: 68%; }
    }

    .corner-brand {
      position: fixed; top: 12px; left: 14px; z-index: 60;
      color: var(--yellow); font-weight: 900; letter-spacing: 2px; font-size: 13px;
      background: rgba(0, 0, 0, 0.85); border: 1px solid var(--crimson);
      padding: 6px 12px; border-radius: 6px;
    }

    .login-wrap { position: relative; z-index: 2; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px; }
    .login-card { width: 100%; max-width: 420px; background: rgba(9, 9, 11, 0.96); border: 1px solid var(--crimson); border-radius: 10px; padding: 24px; }
    .login-card h1 { margin: 0 0 6px; color: var(--yellow); font-size: 20px; letter-spacing: 1.5px; }
    .login-card p { margin: 0 0 14px; color: var(--muted); font-size: 12px; }
    .auth-tabs { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; margin-bottom: 12px; }
    .social-row { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-top: 12px; }
    .social-link {
      display: flex; align-items: center; justify-content: center; gap: 6px;
      padding: 9px 10px; border-radius: 6px; border: 1px solid var(--border);
      background: #070709; color: var(--yellow); text-decoration: none; font-size: 12px; font-weight: 700;
    }
    .social-link:hover { border-color: var(--crimson-hi); background: var(--surface-2); }

    input, select, textarea, button {
      width: 100%; padding: 9px 11px; border-radius: 6px;
      border: 1px solid var(--border); background: #050507; color: var(--text); font-size: 13px;
    }
    button { background: var(--crimson); border-color: var(--crimson-hi); color: #ffffff; font-weight: 700; cursor: pointer; }
    button:hover { background: var(--crimson-hi); }
    button.ghost { background: #0c0c0f; border-color: #27272a; color: var(--text); }
    button.warn { background: #450a0a; border-color: #dc2626; color: #fecaca; }

    .shell { position: relative; z-index: 2; display: grid; grid-template-columns: 280px 1fr; min-height: 100vh; }
    .sidebar { background: rgba(7, 7, 9, 0.97); border-right: 1px solid var(--border); padding: 56px 10px 24px; overflow-y: auto; max-height: 100vh; position: sticky; top: 0; }
    .sidebar-logo { color: var(--yellow); font-weight: 900; letter-spacing: 2px; font-size: 15px; padding: 6px 8px 12px; border-bottom: 1px solid var(--border); margin-bottom: 10px; }
    .group-title { color: #f87171; font-size: 10px; font-weight: 800; letter-spacing: 1px; margin: 12px 6px 4px; }
    .nav-item { text-align: left; background: transparent; border: 1px solid transparent; color: #d4d4d8; padding: 7px 9px; font-size: 12px; margin-bottom: 2px; }
    .nav-item.active, .nav-item:hover { background: var(--surface-2); border-color: var(--crimson); color: var(--yellow); }

    .main { padding: 56px 20px 32px; }
    .topbar { display: flex; flex-wrap: wrap; gap: 10px; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--border); padding-bottom: 12px; margin-bottom: 16px; }
    .toolbar { display: grid; grid-template-columns: 2fr 1fr 1fr 1fr auto; gap: 8px; margin-bottom: 14px; }
    .card { background: rgba(9, 9, 11, 0.95); border: 1px solid var(--border); border-radius: 8px; padding: 14px; margin-bottom: 14px; }
    .grid-4 { display: grid; grid-template-columns: repeat(4, minmax(150px, 1fr)); gap: 10px; margin-bottom: 14px; }
    .kpi { background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; padding: 12px; }
    .kpi .v { font-size: 22px; font-weight: 900; color: var(--yellow); margin-top: 4px; }

    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { border-bottom: 1px solid #18181b; padding: 8px; text-align: left; vertical-align: top; }
    th { color: #fca5a5; font-size: 11px; }
    .row-actions { display: flex; gap: 6px; }
    .row-actions button { width: auto; padding: 5px 8px; font-size: 11px; }

    .modal-bg { position: fixed; inset: 0; background: rgba(0,0,0,0.82); z-index: 120; display: flex; align-items: center; justify-content: center; padding: 16px; }
    .modal { width: 100%; max-width: 560px; background: #09090b; border: 1px solid var(--crimson-hi); border-radius: 10px; padding: 18px; }
    .form-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
    .form-grid .full { grid-column: 1 / -1; }

    .mobile-toggle { display: none; width: auto; padding: 6px 10px; }
    @media (max-width: 900px) {
      .shell { grid-template-columns: 1fr; }
      .sidebar { position: fixed; inset: 0 auto 0 0; width: 270px; z-index: 90; transform: translateX(-105%); transition: transform 0.2s; }
      .sidebar.open { transform: translateX(0); }
      .mobile-toggle { display: inline-block; }
      .toolbar { grid-template-columns: 1fr; }
      .grid-4, .form-grid { grid-template-columns: 1fr; }
    }
  </style>
</head>
<body>
  <div class="fbi-motion-layer"><div class="fbi-motion-word">FBI</div></div>
  <div class="corner-brand">FBI COMMAND</div>

  <div id="loginView" class="login-wrap">
    <div class="login-card">
      <h1>FBI COMMAND</h1>
      <p>NATIONAL CONTROL — Independent Web Portal</p>

      <div class="auth-tabs">
        <button type="button" id="tabLoginBtn" onclick="switchAuthMode('login')">Sign In</button>
        <button type="button" id="tabRegBtn" class="ghost" onclick="switchAuthMode('register')">Create Account</button>
      </div>

      <form id="loginForm" onsubmit="handleLogin(event)" style="display:grid;gap:10px;">
        <input id="loginUser" placeholder="Username (e.g. owner)" required autocomplete="username" />
        <input id="loginPass" type="password" placeholder="Password" required autocomplete="current-password" />
        <button type="submit">Sign In</button>
      </form>

      <form id="registerForm" class="hidden" onsubmit="handleRegister(event)" style="display:grid;gap:10px;">
        <input id="regFullName" placeholder="Full Name" required />
        <input id="regUser" placeholder="Username (3-40 chars)" required />
        <input id="regPass" type="password" placeholder="Password (min 6 chars)" required />
        <button type="submit">Register Account</button>
      </form>

      <div id="loginErr" style="color:#f87171;font-size:12px;margin-top:10px;"></div>

      <div class="social-row">
        <a class="social-link" href="${escapeHtmlAttr(TIKTOK_URL)}" target="_blank" rel="noopener noreferrer">TikTok Account</a>
        <a class="social-link" href="${escapeHtmlAttr(DISCORD_URL)}" target="_blank" rel="noopener noreferrer">Discord Server</a>
      </div>
    </div>
  </div>

  <div id="appView" class="shell hidden">
    <aside id="sidebar" class="sidebar">
      <div class="sidebar-logo">FBI COMMAND</div>
      <div id="navContainer"></div>
    </aside>
    <main class="main">
      <div class="topbar">
        <div style="display:flex;align-items:center;gap:10px;">
          <button class="mobile-toggle ghost" onclick="sidebar.classList.toggle('open')">Menu</button>
          <div>
            <div id="sectionTitle" style="font-size:18px;font-weight:900;color:var(--yellow);">Overview</div>
            <div id="sectionMeta" style="font-size:11px;color:var(--muted);"></div>
          </div>
        </div>
        <div style="display:flex;gap:8px;align-items:center;">
          <span id="userBadge" style="font-size:12px;color:#fca5a5;"></span>
          <button class="ghost" style="width:auto;" onclick="handleLogout()">Logout</button>
        </div>
      </div>

      <div id="maintenanceBanner" class="card hidden" style="border-color:#dc2626;color:#fecaca;">
        MAINTENANCE MODE IS ACTIVE — Non-OWNER write operations are restricted.
      </div>

      <div id="kpiRow" class="grid-4"></div>

      <div class="card">
        <div class="toolbar">
          <input id="qSearch" placeholder="Search title, category, assignee, notes..." oninput="loadSectionData()" />
          <select id="qStatus" onchange="loadSectionData()">
            <option value="">All Statuses</option>
            <option value="ACTIVE">ACTIVE</option>
            <option value="PENDING">PENDING</option>
            <option value="APPROVED">APPROVED</option>
            <option value="REJECTED">REJECTED</option>
            <option value="CLOSED">CLOSED</option>
          </select>
          <select id="qSort" onchange="loadSectionData()">
            <option value="newest">Newest First</option>
            <option value="oldest">Oldest First</option>
            <option value="title_asc">Title A-Z</option>
            <option value="priority_desc">Priority High-Low</option>
          </select>
          <button id="exportBtn" class="ghost" onclick="exportCurrentSection()">Export CSV</button>
          <button id="newRecordBtn" onclick="openRecordModal()">+ New Record</button>
        </div>

        <div style="overflow-x:auto;">
          <table>
            <thead>
              <tr>
                <th>ID</th><th>Title</th><th>Category</th><th>Status</th><th>Priority</th><th>Assignee</th><th>Created / Updated</th><th>By</th><th>Actions</th>
              </tr>
            </thead>
            <tbody id="recordsBody"></tbody>
          </table>
        </div>
      </div>

      <div class="grid-4" style="grid-template-columns:1fr 1fr;">
        <div class="card">
          <h3 style="margin:0 0 10px;font-size:13px;color:var(--yellow);">Section Audit Log</h3>
          <table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Details</th></tr></thead><tbody id="auditBody"></tbody></table>
        </div>
        <div class="card">
          <h3 style="margin:0 0 10px;font-size:13px;color:var(--yellow);">Notifications</h3>
          <table><thead><tr><th>Time</th><th>Title</th><th>Message</th></tr></thead><tbody id="notifBody"></tbody></table>
        </div>
      </div>
    </main>
  </div>

  <div id="recordModal" class="modal-bg hidden" onclick="if(event.target===this)closeRecordModal()">
    <form class="modal" onsubmit="saveRecord(event)">
      <h3 id="modalTitle" style="margin:0 0 12px;color:var(--yellow);">Record</h3>
      <input type="hidden" id="recId" />
      <div class="form-grid">
        <div class="full"><input id="recTitle" placeholder="Title" required /></div>
        <input id="recCategory" placeholder="Category" value="GENERAL" />
        <select id="recStatus">
          <option value="ACTIVE">ACTIVE</option>
          <option value="PENDING">PENDING</option>
          <option value="APPROVED">APPROVED</option>
          <option value="REJECTED">REJECTED</option>
          <option value="CLOSED">CLOSED</option>
        </select>
        <select id="recPriority">
          <option value="LOW">LOW</option>
          <option value="NORMAL">NORMAL</option>
          <option value="HIGH">HIGH</option>
          <option value="CRITICAL">CRITICAL</option>
        </select>
        <input id="recAssignee" placeholder="Assignee / Target" />
        <div class="full"><textarea id="recNotes" rows="3" placeholder="Details / Notes"></textarea></div>
        <div class="full"><input id="recMeta" placeholder='Optional JSON metadata e.g. {"role":"ADMIN"}' /></div>
      </div>
      <div style="display:flex;gap:8px;margin-top:12px;">
        <button type="submit">Save</button>
        <button type="button" class="ghost" onclick="closeRecordModal()">Cancel</button>
      </div>
    </form>
  </div>

  <script>
    const GROUPS = ${JSON.stringify(GROUPS)};
    let state = { user: null, sections: [], activeSlug: "overview", records: [], activePerm: null };

    async function api(url, method = "GET", body = null) {
      const res = await fetch(url, {
        method,
        headers: { "Content-Type": "application/json" },
        body: body ? JSON.stringify(body) : null
      });
      const data = await res.json().catch(() => ({}));
      return { ok: res.ok, status: res.status, data };
    }

    function switchAuthMode(mode) {
      loginErr.textContent = "";
      const isReg = mode === "register";
      loginForm.classList.toggle("hidden", isReg);
      registerForm.classList.toggle("hidden", !isReg);
      tabLoginBtn.classList.toggle("ghost", isReg);
      tabRegBtn.classList.toggle("ghost", !isReg);
    }

    async function handleLogin(e) {
      e.preventDefault();
      loginErr.textContent = "";
      const r = await api("/api/auth/login", "POST", { username: loginUser.value.trim(), password: loginPass.value });
      if (!r.ok) { loginErr.textContent = r.data.error || "Authentication failed"; return; }
      await boot();
    }

    async function handleRegister(e) {
      e.preventDefault();
      loginErr.textContent = "";
      const r = await api("/api/auth/register", "POST", {
        full_name: regFullName.value.trim(),
        username: regUser.value.trim(),
        password: regPass.value
      });
      if (!r.ok) { loginErr.textContent = r.data.error || "Registration failed"; return; }
      await boot();
    }

    async function handleLogout() {
      await api("/api/auth/logout", "POST");
      location.reload();
    }

    function renderSidebar() {
      navContainer.innerHTML = GROUPS.map((g) => {
        const btns = g.items.map(([slug, title]) => {
          const meta = state.sections.find((s) => s.slug === slug);
          const allowed = meta ? meta.can_read : true;
          const active = slug === state.activeSlug ? "active" : "";
          return '<button class="nav-item ' + active + '" ' + (allowed ? '' : 'disabled style="opacity:0.35;"') + ' onclick="selectSection(\'' + slug + '\')">' + title + '</button>';
        }).join("");
        return '<div class="group-title">' + g.title + '</div>' + btns;
      }).join("");
    }

    async function selectSection(slug) {
      state.activeSlug = slug;
      sidebar.classList.remove("open");
      renderSidebar();
      await loadSectionData();
    }

    async function loadSectionData() {
      const params = new URLSearchParams({
        q: qSearch.value.trim(),
        status: qStatus.value,
        sort: qSort.value
      });
      const r = await api("/api/sections/" + state.activeSlug + "/records?" + params.toString());
      if (!r.ok) { alert(r.data.error || "Access denied"); return; }

      const { section, permission, kpis, records, audit, notifications, maintenanceMode } = r.data;
      state.records = records || [];
      state.activePerm = permission;

      sectionTitle.textContent = section.title;
      sectionMeta.textContent = section.groupTitle + " • slug: " + section.slug + " • min_role: " + permission.min_role;
      maintenanceBanner.classList.toggle("hidden", !maintenanceMode);
      newRecordBtn.disabled = !permission.can_write;

      kpiRow.innerHTML = [
        ["Total Records", kpis.total],
        ["Active / Open", kpis.active],
        ["Pending", kpis.pending],
        ["Critical / High", kpis.critical]
      ].map(([l, v]) => '<div class="kpi"><div style="font-size:11px;color:#a1a1aa;">' + l + '</div><div class="v">' + v + '</div></div>').join("");

      recordsBody.innerHTML = state.records.map((rec) => {
        const editBtn = permission.can_write ? '<button class="ghost" onclick="editRecord(' + rec.id + ')">Edit</button>' : '';
        const delBtn = permission.can_delete ? '<button class="warn" onclick="deleteRecord(' + rec.id + ')">Delete</button>' : '';
        return '<tr>' +
          '<td>#' + rec.id + '</td>' +
          '<td><b>' + esc(rec.title) + '</b><div style="color:#a1a1aa;font-size:11px;">' + esc(rec.notes) + '</div></td>' +
          '<td>' + esc(rec.category) + '</td>' +
          '<td>' + esc(rec.status) + '</td>' +
          '<td>' + esc(rec.priority) + '</td>' +
          '<td>' + esc(rec.assignee) + '</td>' +
          '<td style="font-size:11px;color:#a1a1aa;">C: ' + fmt(rec.created_at) + '<br>U: ' + fmt(rec.updated_at) + '</td>' +
          '<td>' + esc(rec.updated_by) + '</td>' +
          '<td><div class="row-actions">' + editBtn + delBtn + '</div></td>' +
        '</tr>';
      }).join("") || '<tr><td colspan="9" style="color:#a1a1aa;">No records found.</td></tr>';

      auditBody.innerHTML = (audit || []).map((a) => '<tr><td>' + fmt(a.created_at) + '</td><td>' + esc(a.actor) + '</td><td>' + esc(a.action) + '</td><td>' + esc(a.details) + '</td></tr>').join("");
      notifBody.innerHTML = (notifications || []).map((n) => '<tr><td>' + fmt(n.created_at) + '</td><td>' + esc(n.title) + '</td><td>' + esc(n.message) + '</td></tr>').join("");
    }

    function openRecordModal(rec = null) {
      modalTitle.textContent = rec ? ("Edit #" + rec.id) : ("New Record — " + state.activeSlug);
      recId.value = rec ? rec.id : "";
      recTitle.value = rec ? rec.title : "";
      recCategory.value = rec ? rec.category : "GENERAL";
      recStatus.value = rec ? rec.status : "ACTIVE";
      recPriority.value = rec ? rec.priority : "NORMAL";
      recAssignee.value = rec ? rec.assignee : "";
      recNotes.value = rec ? rec.notes : "";
      recMeta.value = rec && rec.metadata && Object.keys(rec.metadata).length ? JSON.stringify(rec.metadata) : "";
      recordModal.classList.remove("hidden");
    }

    function closeRecordModal() { recordModal.classList.add("hidden"); }

    function editRecord(id) {
      const rec = state.records.find((x) => x.id === id);
      if (rec) openRecordModal(rec);
    }

    async function saveRecord(e) {
      e.preventDefault();
      let metadata = {};
      if (recMeta.value.trim()) {
        try { metadata = JSON.parse(recMeta.value.trim()); } catch { return alert("Metadata must be valid JSON"); }
      }
      const payload = {
        title: recTitle.value.trim(),
        category: recCategory.value.trim() || "GENERAL",
        status: recStatus.value,
        priority: recPriority.value,
        assignee: recAssignee.value.trim(),
        notes: recNotes.value.trim(),
        metadata
      };
      const id = recId.value;
      const r = id
        ? await api("/api/sections/" + state.activeSlug + "/records/" + id, "PATCH", payload)
        : await api("/api/sections/" + state.activeSlug + "/records", "POST", payload);
      if (!r.ok) return alert(r.data.error || "Save failed");
      closeRecordModal();
      await loadSectionData();
    }

    async function deleteRecord(id) {
      if (!confirm("Confirm permanent deletion of record #" + id + "?")) return;
      const r = await api("/api/sections/" + state.activeSlug + "/records/" + id, "DELETE");
      if (!r.ok) return alert(r.data.error || "Delete failed");
      await loadSectionData();
    }

    function exportCurrentSection() {
      window.location.href = "/api/sections/" + state.activeSlug + "/export";
    }

    function esc(s) {
      return String(s || "").replace(/[&<>"']/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[m]));
    }
    function fmt(ts) { return ts ? new Date(ts).toLocaleString() : "-"; }

    async function boot() {
      const meRes = await api("/api/auth/me");
      if (!meRes.ok) { loginView.classList.remove("hidden"); appView.classList.add("hidden"); return; }
      state.user = meRes.data.user;
      state.sections = meRes.data.sections || [];
      loginView.classList.add("hidden");
      appView.classList.remove("hidden");
      userBadge.textContent = state.user.username + " [" + state.user.role + "]";
      renderSidebar();
      await loadSectionData();
    }

    boot();
  </script>
</body>
</html>`;

async function createSessionForUser(req, user) {
  const ip = req.headers["x-forwarded-for"] || req.socket.remoteAddress || "";
  const ua = req.headers["user-agent"] || "";
  const rawToken = crypto.randomBytes(32).toString("hex");
  const tokenHash = hashToken(rawToken);
  await pool.query(
    "INSERT INTO nc_sessions (user_id, token_hash, ip_address, user_agent, expires_at) VALUES ($1,$2,$3,$4,NOW() + INTERVAL '24 hours')",
    [user.id, tokenHash, String(ip), String(ua)]
  );
  const secureFlag = isHttpsRequest(req) ? "; Secure" : "";
  return {
    ip,
    ua,
    cookie: `nc_session=${rawToken}; HttpOnly; Path=/; SameSite=Lax${secureFlag}; Max-Age=86400`
  };
}

const server = http.createServer(async (req, res) => {
  const urlObj = new URL(req.url, `http://${req.headers.host || "localhost"}`);
  const pathname = urlObj.pathname;

  try {
    if (pathname === "/" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      return res.end(HTML_PAGE);
    }

    if (pathname === "/api/auth/login" && req.method === "POST") {
      const { username, password } = await parseBody(req);
      const cleanUser = String(username || "").trim();
      const q = await pool.query("SELECT * FROM nc_users WHERE LOWER(username) = LOWER($1) LIMIT 1", [cleanUser]);
      const user = q.rows[0];
      const ip = req.headers["x-forwarded-for"] || req.socket.remoteAddress || "";
      const ua = req.headers["user-agent"] || "";

      if (!user || !verifyPassword(password, user.password_hash)) {
        await pool.query("INSERT INTO nc_login_history (user_id, username, success, ip_address, user_agent) VALUES ($1,$2,FALSE,$3,$4)", [user?.id || null, cleanUser, String(ip), String(ua)]);
        return sendJson(res, 401, { error: "Invalid username or password" });
      }
      if (user.status !== "ACTIVE") {
        await pool.query("INSERT INTO nc_login_history (user_id, username, success, ip_address, user_agent) VALUES ($1,$2,FALSE,$3,$4)", [user.id, user.username, String(ip), String(ua)]);
        return sendJson(res, 403, { error: "Account is inactive" });
      }

      const sess = await createSessionForUser(req, user);
      await pool.query("INSERT INTO nc_login_history (user_id, username, success, ip_address, user_agent) VALUES ($1,$2,TRUE,$3,$4)", [user.id, user.username, String(sess.ip), String(sess.ua)]);
      await addAudit("login-history", null, user.username, "LOGIN", `IP=${sess.ip}`);

      return sendJson(res, 200, { ok: true, role: user.role }, { "Set-Cookie": sess.cookie });
    }

    if (pathname === "/api/auth/register" && req.method === "POST") {
      const { username, full_name, password } = await parseBody(req);
      const cleanUser = String(username || "").trim();
      const cleanName = String(full_name || "").trim();
      const rawPass = String(password || "");
      if (!/^[a-zA-Z0-9._-]{3,40}$/.test(cleanUser)) {
        return sendJson(res, 400, { error: "Username must be 3-40 alphanumeric characters" });
      }
      if (rawPass.length < 6) {
        return sendJson(res, 400, { error: "Password must be at least 6 characters" });
      }
      const exists = await pool.query("SELECT id FROM nc_users WHERE LOWER(username) = LOWER($1)", [cleanUser]);
      if (exists.rows.length) {
        return sendJson(res, 409, { error: "Username already exists" });
      }
      const ins = await pool.query(
        `INSERT INTO nc_users (username, full_name, password_hash, role, verified, status)
         VALUES ($1,$2,$3,'MEMBER',FALSE,'ACTIVE')
         RETURNING id, username, role`,
        [cleanUser, cleanName || cleanUser, hashPassword(rawPass)]
      );
      const newUser = ins.rows[0];
      const sess = await createSessionForUser(req, newUser);
      await addAudit("account-management", newUser.id, newUser.username, "REGISTER", "Self-registered MEMBER");
      return sendJson(res, 201, { ok: true, role: newUser.role }, { "Set-Cookie": sess.cookie });
    }

    const user = await getAuthUser(req);
    if (!user) return sendJson(res, 401, { error: "Unauthorized" });

    if (pathname === "/api/auth/logout" && req.method === "POST") {
      await pool.query("DELETE FROM nc_sessions WHERE id = $1", [user.session_id]);
      await addAudit("active-sessions", user.session_id, user.username, "LOGOUT", "Session terminated");
      return sendJson(res, 200, { ok: true }, { "Set-Cookie": "nc_session=; HttpOnly; Path=/; Max-Age=0" });
    }

    if (pathname === "/api/auth/me" && req.method === "GET") {
      const permsQ = await pool.query("SELECT * FROM nc_section_permissions");
      const permMap = new Map(permsQ.rows.map((p) => [p.section_slug, p]));
      const sections = ALL_SECTIONS.map((s) => {
        const p = permMap.get(s.slug) || { min_role: "MEMBER", can_write_role: "OFFICER", can_delete_role: "ADMIN" };
        return {
          ...s,
          min_role: p.min_role,
          can_read: hasRole(user.role, p.min_role),
          can_write: hasRole(user.role, p.can_write_role),
          can_delete: hasRole(user.role, p.can_delete_role)
        };
      });
      return sendJson(res, 200, { user, sections, version: APP_VERSION });
    }

    const matchList = pathname.match(/^\/api\/sections\/([a-z0-9-]+)\/records$/);
    const matchItem = pathname.match(/^\/api\/sections\/([a-z0-9-]+)\/records\/(\d+)$/);
    const matchExport = pathname.match(/^\/api\/sections\/([a-z0-9-]+)\/export$/);
    const slug = (matchList || matchItem || matchExport)?.[1];

    if (slug) {
      const section = SECTION_MAP.get(slug);
      if (!section) return sendJson(res, 404, { error: "Unknown section" });

      const permQ = await pool.query("SELECT * FROM nc_section_permissions WHERE section_slug = $1", [slug]);
      const permRow = permQ.rows[0] || { min_role: "MEMBER", can_write_role: "OFFICER", can_delete_role: "ADMIN" };
      const permission = {
        min_role: permRow.min_role,
        can_write_role: permRow.can_write_role,
        can_delete_role: permRow.can_delete_role,
        can_read: hasRole(user.role, permRow.min_role),
        can_write: hasRole(user.role, permRow.can_write_role),
        can_delete: hasRole(user.role, permRow.can_delete_role)
      };

      if (!permission.can_read) return sendJson(res, 403, { error: "Forbidden by database policy" });
      const maintenanceMode = await getMaintenanceMode();

      if (matchExport && req.method === "GET") {
        const rows = (await pool.query("SELECT * FROM nc_records WHERE section_slug = $1 ORDER BY id DESC", [slug])).rows;
        const header = "id,title,category,status,priority,assignee,created_by,updated_by,created_at,updated_at\n";
        const body = rows.map((r) => [r.id, r.title, r.category, r.status, r.priority, r.assignee, r.created_by, r.updated_by, r.created_at.toISOString(), r.updated_at.toISOString()].map((v) => `"${String(v || "").replace(/"/g, '""')}"`).join(",")).join("\n");
        await addAudit(slug, null, user.username, "EXPORT", `rows=${rows.length}`);
        res.writeHead(200, {
          "Content-Type": "text/csv; charset=utf-8",
          "Content-Disposition": `attachment; filename="${slug}.csv"`
        });
        return res.end(header + body);
      }

      if (matchList && req.method === "GET") {
        const q = (urlObj.searchParams.get("q") || "").trim().toLowerCase();
        const status = (urlObj.searchParams.get("status") || "").trim().toUpperCase();
        const sort = urlObj.searchParams.get("sort") || "newest";

        const orderBy =
          sort === "oldest" ? "id ASC" :
          sort === "title_asc" ? "title ASC" :
          sort === "priority_desc" ? "CASE priority WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'NORMAL' THEN 2 ELSE 1 END DESC, id DESC" :
          "id DESC";

        let rows = (await pool.query(`SELECT * FROM nc_records WHERE section_slug = $1 ORDER BY ${orderBy}`, [slug])).rows;
        if (status) rows = rows.filter((r) => r.status === status);
        if (q) rows = rows.filter((r) => `${r.title} ${r.category} ${r.assignee} ${r.notes}`.toLowerCase().includes(q));

        const allRows = (await pool.query("SELECT status, priority FROM nc_records WHERE section_slug = $1", [slug])).rows;
        const kpis = {
          total: allRows.length,
          active: allRows.filter((r) => r.status === "ACTIVE").length,
          pending: allRows.filter((r) => r.status === "PENDING").length,
          critical: allRows.filter((r) => r.priority === "CRITICAL" || r.priority === "HIGH").length
        };

        const audit = (await pool.query("SELECT * FROM nc_audit_logs WHERE section_slug = $1 ORDER BY id DESC LIMIT 25", [slug])).rows;
        const notifications = (await pool.query("SELECT * FROM nc_notifications ORDER BY id DESC LIMIT 25")).rows;

        return sendJson(res, 200, { section, permission, kpis, records: rows, audit, notifications, maintenanceMode });
      }

      if (matchList && req.method === "POST") {
        if (!permission.can_write) return sendJson(res, 403, { error: "Write forbidden" });
        if (maintenanceMode && user.role !== "OWNER") return sendJson(res, 503, { error: "Maintenance mode enabled" });
        const b = await parseBody(req);
        const title = String(b.title || "").trim();
        if (!title) return sendJson(res, 400, { error: "Title is required" });

        const ins = await pool.query(
          `INSERT INTO nc_records (section_slug, title, category, status, priority, assignee, notes, metadata, created_by, updated_by)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$9) RETURNING *`,
          [slug, title, String(b.category || "GENERAL"), String(b.status || "ACTIVE"), String(b.priority || "NORMAL"), String(b.assignee || ""), String(b.notes || ""), JSON.stringify(b.metadata || {}), user.username]
        );
        const rec = ins.rows[0];

        if (slug === "maintenance-mode" && user.role === "OWNER") {
          const val = String(b.status || "").toUpperCase() === "ACTIVE" ? "true" : "false";
          await pool.query("UPDATE nc_system_settings SET value = $1, updated_by = $2, updated_at = NOW() WHERE key = 'maintenance_mode'", [val, user.username]);
        }
        if (slug === "access-permissions" && user.role === "OWNER" && b.metadata?.target_slug && b.metadata?.min_role) {
          await pool.query("UPDATE nc_section_permissions SET min_role = $1, updated_at = NOW() WHERE section_slug = $2", [String(b.metadata.min_role), String(b.metadata.target_slug)]);
        }

        await addAudit(slug, rec.id, user.username, "CREATE", title);
        await addNotification(slug, `New ${section.title}`, `${title} (${rec.status})`, permission.min_role, user.username);
        return sendJson(res, 201, { record: rec });
      }

      if (matchItem && req.method === "PATCH") {
        if (!permission.can_write) return sendJson(res, 403, { error: "Write forbidden" });
        if (maintenanceMode && user.role !== "OWNER") return sendJson(res, 503, { error: "Maintenance mode enabled" });
        const id = parseNumericId(matchItem[2]);
        if (!id) return sendJson(res, 400, { error: "Invalid id" });
        const b = await parseBody(req);

        const upd = await pool.query(
          `UPDATE nc_records
           SET title = COALESCE(NULLIF($1, ''), title),
               category = COALESCE(NULLIF($2, ''), category),
               status = COALESCE(NULLIF($3, ''), status),
               priority = COALESCE(NULLIF($4, ''), priority),
               assignee = $5,
               notes = $6,
               metadata = COALESCE($7::jsonb, metadata),
               updated_by = $8,
               updated_at = NOW()
           WHERE id = $9 AND section_slug = $10 RETURNING *`,
          [String(b.title || ""), String(b.category || ""), String(b.status || ""), String(b.priority || ""), String(b.assignee || ""), String(b.notes || ""), b.metadata ? JSON.stringify(b.metadata) : null, user.username, id, slug]
        );
        if (!upd.rows.length) return sendJson(res, 404, { error: "Not found" });
        await addAudit(slug, id, user.username, "UPDATE", upd.rows[0].title);
        return sendJson(res, 200, { record: upd.rows[0] });
      }

      if (matchItem && req.method === "DELETE") {
        if (!permission.can_delete) return sendJson(res, 403, { error: "Delete forbidden" });
        if (maintenanceMode && user.role !== "OWNER") return sendJson(res, 503, { error: "Maintenance mode enabled" });
        const id = parseNumericId(matchItem[2]);
        if (!id) return sendJson(res, 400, { error: "Invalid id" });
        const del = await pool.query("DELETE FROM nc_records WHERE id = $1 AND section_slug = $2 RETURNING id, title", [id, slug]);
        if (!del.rows.length) return sendJson(res, 404, { error: "Not found" });
        await addAudit(slug, id, user.username, "DELETE", del.rows[0].title);
        return sendJson(res, 200, { deleted: true });
      }
    }

    return sendJson(res, 404, { error: "Endpoint not found" });
  } catch (err) {
    console.error("Server error:", err.message);
    return sendJson(res, 500, { error: "Internal server error" });
  }
});

initDB()
  .then(() => server.listen(PORT, () => console.log(`FBI COMMAND — NATIONAL CONTROL running on port ${PORT}`)))
  .catch((err) => {
    console.error("DB init failed:", err.message);
    process.exit(1);
  });
