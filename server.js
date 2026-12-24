const express = require("express");
const crypto = require("crypto");
const path = require("path");
const fs = require("fs");
const { Pool } = require("pg");

const app = express();
app.use(express.json({ limit: "20mb" }));
app.use(express.urlencoded({ extended: true }));

const UPLOAD_DIR = process.env.UPLOAD_DIR || path.join(__dirname, "uploads");
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL?.includes("localhost")
    ? false
    : { rejectUnauthorized: false },
});

const OWNER_USER = String(process.env.OWNER_USER || "owner").trim().toLowerCase();
const OWNER_PASS = String(process.env.OWNER_PASS || "FBI@2026");

const ROLE_LEVEL = {
  TRAINEE: 1,
  SPECIAL_AGENT: 2,
  SUPERVISOR: 3,
  DEPARTMENT_HEAD: 4,
  DEPUTY_DIRECTOR: 5,
  DIRECTOR: 6,
  OWNER: 7,
};

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(String(password), salt, 64).toString("hex");
  return `${salt}:${hash}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || typeof storedHash !== "string" || !storedHash.includes(":")) return false;
  const [salt, keyHex] = storedHash.split(":");
  if (!salt || !keyHex) return false;
  const derived = crypto.scryptSync(String(password), salt, 64);
  const keyBuf = Buffer.from(keyHex, "hex");
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

function hashSessionToken(token) {
  return crypto.createHash("sha256").update(String(token)).digest("hex");
}

function parseCookies(req) {
  const header = req.headers.cookie || "";
  return Object.fromEntries(
    header
      .split(";")
      .map((part) => part.trim())
      .filter(Boolean)
      .map((part) => {
        const idx = part.indexOf("=");
        return idx === -1
          ? [part, ""]
          : [part.slice(0, idx), decodeURIComponent(part.slice(idx + 1))];
      })
  );
}

async function initDB() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS public.nc_users (
      id SERIAL PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      full_name TEXT NOT NULL DEFAULT 'Agent',
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'SPECIAL_AGENT',
      verified BOOLEAN NOT NULL DEFAULT TRUE,
      status TEXT NOT NULL DEFAULT 'ACTIVE',
      badge_number TEXT,
      agent_code TEXT,
      division TEXT DEFAULT 'General Command',
      duty_status TEXT DEFAULT 'OFF_DUTY',
      avatar_url TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS public.nc_sessions (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES public.nc_users(id) ON DELETE CASCADE,
      token_hash TEXT UNIQUE NOT NULL,
      expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS public.nc_login_history (
      id SERIAL PRIMARY KEY,
      username TEXT NOT NULL,
      success BOOLEAN NOT NULL,
      ip_address TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS public.nc_cases (
      id SERIAL PRIMARY KEY,
      case_number TEXT UNIQUE NOT NULL,
      title TEXT NOT NULL,
      investigator_id INTEGER REFERENCES public.nc_users(id),
      division TEXT NOT NULL DEFAULT 'Investigation Division',
      details TEXT,
      related_persons TEXT,
      notes TEXT,
      status TEXT NOT NULL DEFAULT 'OPEN',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS public.nc_reports (
      id SERIAL PRIMARY KEY,
      report_number TEXT UNIQUE NOT NULL,
      title TEXT NOT NULL,
      author_id INTEGER REFERENCES public.nc_users(id),
      division TEXT NOT NULL DEFAULT 'Reports Center',
      report_type TEXT NOT NULL DEFAULT 'Incident Report',
      details TEXT,
      related_persons TEXT,
      notes TEXT,
      status TEXT NOT NULL DEFAULT 'PENDING REVIEW',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS public.nc_tasks (
      id SERIAL PRIMARY KEY,
      title TEXT NOT NULL,
      description TEXT,
      assigned_to INTEGER REFERENCES public.nc_users(id),
      assigned_by INTEGER REFERENCES public.nc_users(id),
      division TEXT,
      priority TEXT NOT NULL DEFAULT 'MEDIUM',
      due_date TIMESTAMPTZ,
      status TEXT NOT NULL DEFAULT 'NEW',
      notes TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS public.nc_equipment (
      id SERIAL PRIMARY KEY,
      asset_code TEXT UNIQUE NOT NULL,
      name TEXT NOT NULL,
      description TEXT,
      category TEXT NOT NULL,
      image_url TEXT,
      division TEXT,
      assigned_to INTEGER REFERENCES public.nc_users(id),
      status TEXT NOT NULL DEFAULT 'AVAILABLE',
      issued_at TIMESTAMPTZ,
      returned_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS public.nc_records (
      id SERIAL PRIMARY KEY,
      record_code TEXT UNIQUE NOT NULL,
      category TEXT NOT NULL,
      subject_name TEXT NOT NULL,
      summary TEXT,
      status TEXT NOT NULL DEFAULT 'ACTIVE',
      created_by INTEGER REFERENCES public.nc_users(id),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS public.nc_attachments (
      id SERIAL PRIMARY KEY,
      entity_type TEXT NOT NULL,
      entity_id TEXT,
      file_name TEXT NOT NULL,
      mime_type TEXT NOT NULL,
      file_size BIGINT NOT NULL DEFAULT 0,
      storage_path TEXT NOT NULL,
      uploaded_by INTEGER REFERENCES public.nc_users(id),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS public.nc_field_ops (
      id SERIAL PRIMARY KEY,
      op_code TEXT UNIQUE NOT NULL,
      sector TEXT NOT NULL,
      lead_agent TEXT,
      objective TEXT,
      status TEXT NOT NULL DEFAULT 'ACTIVE',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS public.nc_radio_messages (
      id SERIAL PRIMARY KEY,
      channel TEXT NOT NULL,
      sender_username TEXT NOT NULL,
      message TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS public.nc_emergency_alerts (
      id SERIAL PRIMARY KEY,
      triggered_by INTEGER REFERENCES public.nc_users(id),
      triggered_by_name TEXT NOT NULL,
      message TEXT NOT NULL,
      started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      expires_at TIMESTAMPTZ NOT NULL,
      stopped_at TIMESTAMPTZ,
      stopped_by INTEGER REFERENCES public.nc_users(id)
    );
  `);

  try {
    await pool.query(`
      ALTER TABLE public.nc_users
        ADD COLUMN IF NOT EXISTS badge_number TEXT,
        ADD COLUMN IF NOT EXISTS agent_code TEXT,
        ADD COLUMN IF NOT EXISTS division TEXT DEFAULT 'General Command',
        ADD COLUMN IF NOT EXISTS duty_status TEXT DEFAULT 'OFF_DUTY',
        ADD COLUMN IF NOT EXISTS avatar_url TEXT;
    `);
  } catch (e) {
    console.error("nc_users alter skipped:", e.message);
  }

  const existing = await pool.query(
    `SELECT id, password_hash, status FROM public.nc_users WHERE LOWER(username) = $1 LIMIT 1`,
    [OWNER_USER]
  );

  const ownerHash = hashPassword(OWNER_PASS);
  if (existing.rows.length === 0) {
    await pool.query(
      `INSERT INTO public.nc_users (username, full_name, password_hash, role, verified, status, badge_number, agent_code, division, duty_status)
       VALUES ($1, 'National Owner', $2, 'OWNER', TRUE, 'ACTIVE', 'FBI-0001', 'AGT-00', 'General Command', 'ON_DUTY')`,
      [OWNER_USER, ownerHash]
    );
  } else {
    const row = existing.rows[0];
    if (!verifyPassword(OWNER_PASS, row.password_hash) || row.status !== "ACTIVE") {
      await pool.query(
        `UPDATE public.nc_users
         SET password_hash = $1, role = 'OWNER', status = 'ACTIVE', verified = TRUE, updated_at = NOW()
         WHERE id = $2`,
        [ownerHash, row.id]
      );
    }
  }
}

async function createSession(req, res, userId) {
  const token = crypto.randomBytes(32).toString("hex");
  await pool.query(
    `INSERT INTO public.nc_sessions (user_id, token_hash, expires_at)
     VALUES ($1, $2, NOW() + INTERVAL '7 days')`,
    [userId, hashSessionToken(token)]
  );
  const isHttps = req.secure || req.headers["x-forwarded-proto"] === "https";
  res.cookie("nc_session", token, {
    httpOnly: true,
    sameSite: "lax",
    secure: Boolean(isHttps),
    path: "/",
    maxAge: 7 * 24 * 60 * 60 * 1000,
  });
}

async function getSessionUser(req) {
  const token = parseCookies(req).nc_session;
  if (!token) return null;
  const q = await pool.query(
    `SELECT u.id, u.username, u.full_name, u.role, u.status,
            COALESCE(u.badge_number, 'FBI-' || LPAD(u.id::text, 4, '0')) AS badge_number,
            COALESCE(u.agent_code, 'AGT-' || LPAD(u.id::text, 2, '0')) AS agent_code,
            COALESCE(u.division, 'General Command') AS division,
            COALESCE(u.duty_status, 'OFF_DUTY') AS duty_status
     FROM public.nc_sessions s
     JOIN public.nc_users u ON u.id = s.user_id
     WHERE s.token_hash = $1 AND s.expires_at > NOW() AND u.status = 'ACTIVE'
     LIMIT 1`,
    [hashSessionToken(token)]
  );
  return q.rows[0] || null;
}

async function requireAuth(req, res, next) {
  try {
    const user = await getSessionUser(req);
    if (!user) return res.status(401).json({ error: "Unauthenticated" });
    req.user = user;
    next();
  } catch (err) {
    return res.status(500).json({ error: "Authentication check failed" });
  }
}

function requireRole(minRole) {
  return (req, res, next) => {
    const level = ROLE_LEVEL[req.user?.role] || 0;
    if (level < (ROLE_LEVEL[minRole] || 99)) {
      return res.status(403).json({ error: "Insufficient permissions" });
    }
    next();
  };
}

function requireOwner(req, res, next) {
  if (req.user?.role !== "OWNER") {
    return res.status(403).json({ error: "OWNER EXCLUSIVE ACTION" });
  }
  next();
}

async function logLoginAttempt(username, success, ip) {
  try {
    await pool.query(
      `INSERT INTO public.nc_login_history (username, success, ip_address) VALUES ($1,$2,$3)`,
      [username || "unknown", Boolean(success), ip]
    );
  } catch (_) {}
}

// ================= AUTH =================
app.post("/api/auth/login", async (req, res) => {
  const username = String(req.body?.username || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  const ip = req.headers["x-forwarded-for"]?.toString().split(",")[0].trim() || req.socket?.remoteAddress || "unknown";
  try {
    const r = await pool.query(
      `SELECT id, username, full_name, password_hash, role, status FROM public.nc_users WHERE LOWER(username) = $1 LIMIT 1`,
      [username]
    );
    const user = r.rows[0];
    let ok = false;
    if (user && typeof user.password_hash === "string" && user.password_hash.includes(":")) {
      try { ok = verifyPassword(password, user.password_hash); } catch { ok = false; }
    }
    await logLoginAttempt(username, ok, ip);
    if (!ok) return res.status(401).json({ error: "Invalid username or password" });
    if (user.status !== "ACTIVE") return res.status(403).json({ error: "Account is not active" });
    await createSession(req, res, user.id);
    return res.json({ ok: true, user: { id: user.id, username: user.username, full_name: user.full_name, role: user.role } });
  } catch (err) {
    return res.status(500).json({ error: err.message || "Internal server error" });
  }
});

app.post("/api/auth/logout", async (req, res) => {
  try {
    const token = parseCookies(req).nc_session;
    if (token) await pool.query(`DELETE FROM public.nc_sessions WHERE token_hash = $1`, [hashSessionToken(token)]);
    res.clearCookie("nc_session", { path: "/" });
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: "Logout failed" });
  }
});

app.get("/api/auth/me", requireAuth, (req, res) => res.json({ ok: true, user: req.user }));

// ================= DIRECTORY =================
app.get("/api/directory", requireAuth, async (_req, res) => {
  const q = await pool.query(
    `SELECT id, username, full_name, role, status,
            COALESCE(badge_number, 'FBI-' || LPAD(id::text, 4, '0')) AS badge_number,
            COALESCE(agent_code, 'AGT-' || LPAD(id::text, 2, '0')) AS agent_code,
            COALESCE(division, 'General Command') AS division,
            COALESCE(duty_status, 'OFF_DUTY') AS duty_status
     FROM public.nc_users ORDER BY id ASC`
  );
  res.json({ rows: q.rows });
});

app.patch("/api/directory/duty", requireAuth, async (req, res) => {
  const nextStatus = req.body?.duty_status === "ON_DUTY" ? "ON_DUTY" : "OFF_DUTY";
  await pool.query(`UPDATE public.nc_users SET duty_status = $1 WHERE id = $2`, [nextStatus, req.user.id]);
  res.json({ ok: true, duty_status: nextStatus });
});

// ================= CASES =================
app.get("/api/cases", requireAuth, async (_req, res) => {
  const q = await pool.query(`SELECT * FROM public.nc_cases ORDER BY id DESC LIMIT 100`).catch(() => ({ rows: [] }));
  res.json({ rows: q.rows });
});
app.post("/api/cases", requireAuth, async (req, res) => {
  const caseNumber = "CASE-" + Date.now().toString().slice(-6);
  const q = await pool.query(
    `INSERT INTO public.nc_cases (case_number, title, investigator_id, division, details, related_persons, notes, status)
     VALUES ($1,$2,$3,$4,$5,$6,$7,'OPEN') RETURNING *`,
    [caseNumber, req.body.title, req.user.id, req.body.division || "Investigation Division", req.body.details || "", req.body.related_persons || "", req.body.notes || ""]
  );
  res.status(201).json(q.rows[0]);
});

// ================= REPORTS =================
app.get("/api/reports", requireAuth, async (_req, res) => {
  const q = await pool.query(`SELECT * FROM public.nc_reports ORDER BY id DESC LIMIT 100`).catch(() => ({ rows: [] }));
  res.json({ rows: q.rows });
});
app.post("/api/reports", requireAuth, async (req, res) => {
  const num = "RPT-" + Date.now().toString().slice(-6);
  const q = await pool.query(
    `INSERT INTO public.nc_reports (report_number, title, author_id, division, report_type, details, related_persons, notes, status)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'PENDING REVIEW') RETURNING *`,
    [num, req.body.title, req.user.id, req.body.division || "Reports Center", req.body.report_type || "Incident Report", req.body.details || "", req.body.related_persons || "", req.body.notes || ""]
  );
  res.status(201).json(q.rows[0]);
});
app.patch("/api/reports/:id/status", requireAuth, requireRole("SUPERVISOR"), async (req, res) => {
  const allowed = ["PENDING REVIEW", "UNDER REVIEW", "APPROVED", "REJECTED", "ARCHIVED"];
  if (!allowed.includes(req.body?.status)) return res.status(400).json({ error: "Invalid status" });
  const q = await pool.query(`UPDATE public.nc_reports SET status = $1 WHERE id = $2 RETURNING *`, [req.body.status, req.params.id]);
  res.json(q.rows[0] || {});
});

// ================= TASKS =================
app.get("/api/tasks", requireAuth, async (_req, res) => {
  const q = await pool.query(`SELECT * FROM public.nc_tasks ORDER BY id DESC LIMIT 100`).catch(() => ({ rows: [] }));
  res.json({ rows: q.rows });
});
app.post("/api/tasks", requireAuth, async (req, res) => {
  const q = await pool.query(
    `INSERT INTO public.nc_tasks (title, description, assigned_to, assigned_by, division, priority, status)
     VALUES ($1,$2,$3,$4,$5,$6,'ASSIGNED') RETURNING *`,
    [req.body.title, req.body.description || "", req.body.assigned_to || null, req.user.id, req.body.division || "General Command", req.body.priority || "MEDIUM"]
  );
  res.status(201).json(q.rows[0]);
});
app.patch("/api/tasks/:id/status", requireAuth, async (req, res) => {
  const allowed = ["NEW", "ASSIGNED", "IN PROGRESS", "COMPLETED", "CANCELLED"];
  if (!allowed.includes(req.body?.status)) return res.status(400).json({ error: "Invalid status" });
  const q = await pool.query(`UPDATE public.nc_tasks SET status = $1 WHERE id = $2 RETURNING *`, [req.body.status, req.params.id]);
  res.json(q.rows[0] || {});
});

// ================= RECORDS =================
app.get("/api/records", requireAuth, async (_req, res) => {
  const q = await pool.query(`SELECT * FROM public.nc_records ORDER BY id DESC LIMIT 100`).catch(() => ({ rows: [] }));
  res.json({ rows: q.rows });
});
app.post("/api/records", requireAuth, async (req, res) => {
  const code = "REC-" + Date.now().toString().slice(-6);
  const q = await pool.query(
    `INSERT INTO public.nc_records (record_code, category, subject_name, summary, status, created_by)
     VALUES ($1,$2,$3,$4,'ACTIVE',$5) RETURNING *`,
    [code, req.body.category || "PERSON", req.body.subject_name, req.body.summary || "", req.user.id]
  );
  res.status(201).json(q.rows[0]);
});

// ================= FIELD OPS =================
app.get("/api/field-ops", requireAuth, async (_req, res) => {
  const q = await pool.query(`SELECT * FROM public.nc_field_ops ORDER BY id DESC LIMIT 50`).catch(() => ({ rows: [] }));
  res.json({ rows: q.rows });
});
app.post("/api/field-ops", requireAuth, async (req, res) => {
  const code = "OP-" + Date.now().toString().slice(-5);
  const q = await pool.query(
    `INSERT INTO public.nc_field_ops (op_code, sector, lead_agent, objective, status)
     VALUES ($1,$2,$3,$4,'ACTIVE') RETURNING *`,
    [code, req.body.sector || "Sector A", req.user.username, req.body.objective || ""]
  );
  res.status(201).json(q.rows[0]);
});

// ================= EQUIPMENT (OWNER EXCLUSIVE) =================
app.get("/api/equipment", requireAuth, async (_req, res) => {
  const q = await pool.query(`SELECT * FROM public.nc_equipment ORDER BY id DESC`).catch(() => ({ rows: [] }));
  res.json({ rows: q.rows });
});
app.post("/api/equipment", requireAuth, requireOwner, async (req, res) => {
  const assetCode = "EQ-" + Date.now().toString().slice(-5);
  const q = await pool.query(
    `INSERT INTO public.nc_equipment (asset_code, name, description, category, image_url, division, status)
     VALUES ($1,$2,$3,$4,$5,$6,'AVAILABLE') RETURNING *`,
    [assetCode, req.body.name, req.body.description || "", req.body.category || "Tactical", req.body.image_url || "", req.body.division || "General Command"]
  );
  res.status(201).json(q.rows[0]);
});
app.delete("/api/equipment/:id", requireAuth, requireOwner, async (req, res) => {
  await pool.query(`DELETE FROM public.nc_equipment WHERE id = $1`, [req.params.id]);
  res.json({ ok: true });
});

// ================= FILES =================
app.post("/api/files/upload", requireAuth, async (req, res) => {
  const { file_name, mime_type, base64_data, entity_type = "GENERAL", entity_id = "" } = req.body || {};
  if (!file_name || !base64_data) return res.status(400).json({ error: "Missing file payload" });
  const cleanName = path.basename(String(file_name)).replace(/[^a-zA-Z0-9._-]/g, "_");
  const savedName = `${Date.now()}-${crypto.randomBytes(4).toString("hex")}-${cleanName}`;
  const fullPath = path.join(UPLOAD_DIR, savedName);
  const raw = String(base64_data).includes(",") ? String(base64_data).split(",")[1] : String(base64_data);
  const buf = Buffer.from(raw, "base64");
  if (!buf.length || buf.length > 15 * 1024 * 1024) return res.status(400).json({ error: "Invalid or oversized file" });
  fs.writeFileSync(fullPath, buf);
  const q = await pool.query(
    `INSERT INTO public.nc_attachments (entity_type, entity_id, file_name, mime_type, file_size, storage_path, uploaded_by)
     VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING *`,
    [entity_type, String(entity_id), cleanName, mime_type || "application/octet-stream", buf.length, savedName, req.user.id]
  );
  res.status(201).json(q.rows[0]);
});
app.get("/api/files", requireAuth, async (_req, res) => {
  const q = await pool.query(`SELECT * FROM public.nc_attachments ORDER BY id DESC LIMIT 100`).catch(() => ({ rows: [] }));
  res.json({ rows: q.rows });
});
app.get("/api/files/:id/raw", requireAuth, async (req, res) => {
  const q = await pool.query(`SELECT * FROM public.nc_attachments WHERE id = $1 LIMIT 1`, [req.params.id]);
  const file = q.rows[0];
  if (!file) return res.status(404).end();
  const fullPath = path.join(UPLOAD_DIR, path.basename(file.storage_path));
  if (!fs.existsSync(fullPath)) return res.status(404).end();
  res.setHeader("Content-Type", file.mime_type);
  res.setHeader("Content-Disposition", `inline; filename="${file.file_name}"`);
  fs.createReadStream(fullPath).pipe(res);
});

// ================= RADIO =================
app.get("/api/radio", requireAuth, async (_req, res) => {
  const q = await pool.query(`SELECT * FROM public.nc_radio_messages ORDER BY id DESC LIMIT 40`).catch(() => ({ rows: [] }));
  res.json({ rows: q.rows });
});
app.post("/api/radio", requireAuth, async (req, res) => {
  const q = await pool.query(
    `INSERT INTO public.nc_radio_messages (channel, sender_username, message) VALUES ($1,$2,$3) RETURNING *`,
    [req.body.channel || "CH-1 OPS", req.user.username, String(req.body.message || "").slice(0, 300)]
  );
  res.status(201).json(q.rows[0]);
});

// ================= EMERGENCY ALERT (SSE) =================
const alertClients = new Set();
function broadcastAlert(payload) {
  const data = `data: ${JSON.stringify(payload)}\n\n`;
  for (const c of alertClients) c.write(data);
}
app.get("/api/emergency/stream", requireAuth, async (req, res) => {
  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache");
  res.setHeader("Connection", "keep-alive");
  res.flushHeaders?.();
  alertClients.add(res);
  const active = await pool
    .query(`SELECT * FROM public.nc_emergency_alerts WHERE stopped_at IS NULL AND expires_at > NOW() ORDER BY id DESC LIMIT 1`)
    .catch(() => ({ rows: [] }));
  res.write(`data: ${JSON.stringify({ active: active.rows[0] || null })}\n\n`);
  req.on("close", () => alertClients.delete(res));
});
app.post("/api/emergency/trigger", requireAuth, requireRole("DEPARTMENT_HEAD"), async (req, res) => {
  const msg = String(req.body?.message || "ALL UNITS RESPOND IMMEDIATELY — CODE RED").trim();
  const q = await pool.query(
    `INSERT INTO public.nc_emergency_alerts (triggered_by, triggered_by_name, message, expires_at)
     VALUES ($1,$2,$3, NOW() + INTERVAL '10 minutes') RETURNING *`,
    [req.user.id, req.user.full_name || req.user.username, msg]
  );
  broadcastAlert({ active: q.rows[0] });
  res.status(201).json(q.rows[0]);
});
app.post("/api/emergency/stop", requireAuth, requireRole("DEPARTMENT_HEAD"), async (req, res) => {
  await pool.query(`UPDATE public.nc_emergency_alerts SET stopped_at = NOW(), stopped_by = $1 WHERE stopped_at IS NULL AND expires_at > NOW()`, [req.user.id]);
  broadcastAlert({ active: null });
  res.json({ ok: true });
});

app.get("/api/security/login-history", requireAuth, async (_req, res) => {
  const q = await pool.query(`SELECT * FROM public.nc_login_history ORDER BY created_at DESC LIMIT 50`).catch(() => ({ rows: [] }));
  res.json({ rows: q.rows });
});

// ================= LOGIN =================
app.get("/", (_req, res) => {
  res.type("html").send(`<!doctype html><html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/><title>FBI COMMAND — HUD LOGIN</title>
  <style>
    *{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;font-family:Inter,system-ui,sans-serif;color:#f8fafc;background:radial-gradient(circle at 50% 25%,rgba(239,68,68,.18),transparent 55%),#050608}
    .box{width:min(440px,92vw);padding:34px;border-radius:16px;background:rgba(13,17,26,.92);border:1px solid rgba(239,68,68,.55);box-shadow:0 28px 90px rgba(0,0,0,.8)}
    .tag{color:#facc15;font-size:11px;font-weight:900;letter-spacing:.22em}h1{margin:6px 0 4px;font-size:24px;letter-spacing:.06em}
    p{margin:0 0 24px;color:#94a3b8;font-size:13px}input{width:100%;height:46px;margin-bottom:14px;padding:0 14px;border-radius:9px;border:1px solid #263147;background:#07090e;color:#fff;font-size:14px;outline:none}
    input:focus{border-color:#ef4444;box-shadow:0 0 0 3px rgba(239,68,68,.2)}button{width:100%;height:46px;border:0;border-radius:9px;background:linear-gradient(90deg,#991b1b,#ef4444);color:#fff;font-weight:900;letter-spacing:.08em;cursor:pointer}
    #msg{margin-top:12px;color:#fca5a5;font-size:13px}
  </style></head><body><div class="box"><div class="tag">FEDERAL BUREAU OF INVESTIGATION</div><h1>FBI COMMAND</h1><p>CYBER-FEDERAL HUD • SECURE ACCESS</p>
  <form id="f"><input id="u" placeholder="Username" required/><input id="p" type="password" placeholder="Password" required/><button>AUTHENTICATE</button></form><div id="msg"></div></div>
  <script>f.onsubmit=async e=>{e.preventDefault();msg.textContent="";const r=await fetch("/api/auth/login",{method:"POST",headers:{"Content-Type":"application/json"},credentials:"include",body:JSON.stringify({username:u.value.trim(),password:p.value})});const d=await r.json().catch(()=>({}));if(!r.ok){msg.textContent=d.error||"Access denied";return;}location.href="/overview";};</script></body></html>`);
});

// ================= HUD OVERVIEW =================
app.get("/overview", async (req, res) => {
  try {
    const user = await getSessionUser(req);
    if (!user) return res.redirect("/");
    res.type("html");
    res.setHeader("Cache-Control", "no-store");
    return res.send(`<!doctype html><html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/><title>FBI COMMAND — CYBER HUD</title>
<style>
  :root{--bg:#040507;--side:#080b11;--card:#0d121c;--line:rgba(239,68,68,.35);--red:#ef4444;--gold:#facc15;--cyan:#38bdf8;--green:#22c55e;--muted:#94a3b8}
  *{box-sizing:border-box}html,body{margin:0;min-height:100vh;background:radial-gradient(circle at 80% 0%,rgba(239,68,68,.11),transparent 42%),var(--bg);color:#f8fafc;font-family:Inter,system-ui,sans-serif;display:flex}
  .sidebar{width:270px;background:var(--side);border-right:1px solid var(--line);padding:14px;display:flex;flex-direction:column;gap:6px;position:sticky;top:0;height:100vh;overflow-y:auto;flex-shrink:0}
  .sidebar.collapsed{width:76px}.sidebar.collapsed span,.sidebar.collapsed .me-info{display:none}
  .brand{padding:13px;border-radius:10px;background:linear-gradient(135deg,rgba(153,27,27,.35),rgba(13,18,28,.95));border:1px solid rgba(250,204,21,.45);color:var(--gold);font-weight:900;letter-spacing:.12em;text-align:center;font-size:13px}
  .nav-item{display:flex;align-items:center;gap:10px;padding:9px 12px;border-radius:9px;border:1px solid transparent;background:transparent;color:var(--muted);cursor:pointer;text-align:left;font-size:12.5px;font-weight:700}
  .nav-item:hover,.nav-item.active{background:rgba(239,68,68,.18);color:#fff;border-color:var(--line)}
  .side-foot{margin-top:auto;border-top:1px solid #1b2436;padding-top:12px;display:flex;flex-direction:column;gap:7px}.me-info{font-size:11.5px;color:var(--muted);line-height:1.5}
  .main{flex:1;min-width:0;display:flex;flex-direction:column}
  .telemetry{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;padding:7px 18px;background:#06080d;border-bottom:1px solid #172033;font-size:11px;color:var(--muted)}
  .dot{display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--green);box-shadow:0 0 8px var(--green);margin-right:6px}
  .topbar{display:flex;gap:10px;align-items:center;padding:12px 18px;background:rgba(8,11,17,.94);border-bottom:1px solid #1c263b;position:sticky;top:0;z-index:10;backdrop-filter:blur(8px)}
  .search{flex:1;max-width:480px;background:#070a10;border:1px solid #25324a;color:#fff;padding:9px 12px;border-radius:8px}
  .content{padding:18px;display:grid;gap:14px}
  .stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px}
  .stat{background:var(--card);border:1px solid #1c263b;border-radius:12px;padding:13px}.stat b{display:block;font-size:22px;color:var(--gold);margin-top:4px}
  .grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(275px,1fr));gap:12px}
  .agent-card,.panel{background:linear-gradient(180deg,rgba(17,24,39,.92),rgba(10,14,22,.96));border:1px solid #1f2a40;border-radius:12px;padding:16px}
  .agent-card{cursor:pointer;position:relative;overflow:hidden}.agent-card:hover{border-color:var(--red);box-shadow:0 0 24px rgba(239,68,68,.16)}
  .row{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
  .pill{font-size:10.5px;font-weight:800;padding:3px 9px;border-radius:999px;letter-spacing:.05em}
  .on{background:rgba(34,197,94,.16);color:#4ade80;border:1px solid rgba(34,197,94,.45)}.off{background:rgba(239,68,68,.16);color:#f87171;border:1px solid rgba(239,68,68,.45)}
  .btn-red,.panic-btn{background:linear-gradient(90deg,#991b1b,#dc2626);border:1px solid var(--red);color:#fff;font-weight:800;padding:8px 14px;border-radius:8px;cursor:pointer}
  .btn-ghost{background:#121826;border:1px solid #2b3852;color:#e2e8f0;padding:8px 12px;border-radius:8px;cursor:pointer}
  .form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:9px;margin-top:10px}.form-grid textarea{grid-column:1/-1;min-height:76px}
  input,textarea,select{background:#070a10;border:1px solid #25324a;color:#fff;padding:10px 12px;border-radius:8px;width:100%}
  table{width:100%;border-collapse:collapse;font-size:13px;margin-top:10px}th,td{padding:10px;border-bottom:1px solid #1a2438;text-align:left}th{color:var(--gold);font-size:11.5px;letter-spacing:.06em}
  .modal{position:fixed;inset:0;background:rgba(0,0,0,.85);display:none;place-items:center;z-index:40;padding:16px;backdrop-filter:blur(6px)}
  .fbi-wallet{width:min(820px,96vw);display:grid;grid-template-columns:1fr 1fr;gap:14px;padding:18px;border-radius:18px;background:radial-gradient(circle at top,#242b3b,#06070a 75%);border:2px solid rgba(250,204,21,.6);box-shadow:0 30px 90px rgba(0,0,0,.9)}
  .fbi-id-card{border-radius:14px;padding:18px;background:linear-gradient(150deg,#e2e8f0 0%,#64748b 52%,#1e293b 100%);color:#0b1120;display:flex;flex-direction:column;justify-content:space-between;min-height:320px}
  .fbi-banner{background:#090d16;color:#facc15;text-align:center;font-weight:900;letter-spacing:.28em;padding:8px;border-radius:6px;margin-bottom:12px}
  .fbi-fields{display:grid;gap:8px;font-size:13px;font-weight:900;border-top:1px solid rgba(9,13,22,.3);padding-top:12px}
  .fbi-shield-side{border-radius:14px;padding:18px;background:#080b10;border:1px solid #28344d;display:grid;place-items:center;text-align:center;min-height:320px}
  .fbi-shield{width:205px;padding:22px 14px;border-radius:28px 28px 95px 95px;background:linear-gradient(180deg,#fef08a 0%,#eab308 48%,#713f12 100%);color:#090d16;border:2px solid #fef9c3;box-shadow:0 0 35px rgba(250,204,21,.22)}
  .fbi-shield-top{background:#090d16;color:#facc15;font-weight:900;font-size:24px;letter-spacing:.18em;padding:6px 10px;border-radius:8px;margin-bottom:10px}
  .wallet-actions{grid-column:1/-1;display:flex;justify-content:flex-end;gap:8px}
  .alert-overlay{position:fixed;inset:0;background:radial-gradient(circle,#991b1b 0%,#450a0a 75%);z-index:99;display:none;place-items:center;text-align:center;padding:24px;color:#fff;animation:pulseRed 1.4s infinite}
  @keyframes pulseRed{0%,100%{box-shadow:inset 0 0 0 0 rgba(250,204,21,0)}50%{box-shadow:inset 0 0 120px rgba(250,204,21,.25)}}
  .alert-timer{font-size:54px;font-weight:900;margin:14px 0;color:#fde047;letter-spacing:.08em}
  .radio-wrap{display:grid;grid-template-columns:300px 1fr;gap:20px;align-items:start}
  .handset{width:280px;margin:80px auto 0;background:linear-gradient(#1f2633,#0d1118);border:2px solid #334155;border-radius:24px;padding:16px 16px 22px;position:relative}
  .antenna{width:16px;height:86px;background:#07090d;border:1px solid #334155;border-radius:8px 8px 0 0;margin:-100px auto 10px 22px}
  .r-screen{background:#071b12;border:2px solid #166534;border-radius:10px;padding:12px;color:#4ade80;font-family:ui-monospace,monospace;text-align:center;margin-bottom:12px}
  .wave{display:flex;gap:3px;justify-content:center;align-items:flex-end;height:22px;margin-top:8px}.wave i{display:block;width:4px;height:7px;background:#4ade80;border-radius:2px;animation:eq .9s infinite ease-in-out}
  .wave i:nth-child(2){animation-delay:.15s}.wave i:nth-child(3){animation-delay:.3s}.wave i:nth-child(4){animation-delay:.45s}
  @keyframes eq{0%,100%{height:6px}50%{height:22px}}
  .ptt{width:100%;height:56px;border:0;border-radius:12px;background:linear-gradient(180deg,#ef4444,#991b1b);color:#fff;font-weight:900;cursor:pointer}
  @media(max-width:860px){.radio-wrap,.fbi-wallet{grid-template-columns:1fr}body{flex-direction:column}.sidebar{width:100%;height:auto;position:static;border-right:0;border-bottom:1px solid var(--line)}}
</style></head><body>
  <aside id="sidebar" class="sidebar">
    <div class="brand">FBI COMMAND HUD</div>
    <nav id="nav">
      <button class="nav-item active" data-sec="directory">👮 <span>Federal Directory</span></button>
      <button class="nav-item" data-sec="command">🏛️ <span>General Command</span></button>
      <button class="nav-item" data-sec="investigation">🔎 <span>Investigation Division</span></button>
      <button class="nav-item" data-sec="reports">📑 <span>Reports Center</span></button>
      <button class="nav-item" data-sec="tasks">📋 <span>Task Assignment</span></button>
      <button class="nav-item" data-sec="equipment">📦 <span>Equipment & Inventory</span></button>
      <button class="nav-item" data-sec="records">🗄️ <span>Records Center</span></button>
      <button class="nav-item" data-sec="comms">📡 <span>Communications & Radio</span></button>
      <button class="nav-item" data-sec="academy">🎓 <span>Training Academy</span></button>
      <button class="nav-item" data-sec="intel">🧠 <span>Intelligence & Analysis</span></button>
      <button class="nav-item" data-sec="field">🚔 <span>Field Operations</span></button>
      <button class="nav-item" data-sec="files">📎 <span>Document & File Center</span></button>
      <button class="nav-item" data-sec="support">🛎️ <span>Support & Services</span></button>
      <button class="nav-item" data-sec="security">⚙️ <span>System & Security</span></button>
    </nav>
    <div class="side-foot">
      <div id="meInfo" class="me-info"></div>
      <button id="dutyBtn" class="btn-ghost" type="button">Toggle Duty</button>
      <button id="logoutBtn" class="btn-red" type="button">Sign Out</button>
    </div>
  </aside>
  <div class="main">
    <div class="telemetry">
      <div><span class="dot"></span><strong>AES-256 / RBAC ACTIVE</strong> • NATIONAL CONTROL</div>
      <div id="clock"></div>
    </div>
    <header class="topbar">
      <button id="toggleSide" class="btn-ghost" type="button">☰</button>
      <input id="globalSearch" class="search" placeholder="Global search: badges, agents, units..." />
      <button id="triggerAlert" class="panic-btn" type="button">🚨 GLOBAL EMERGENCY</button>
    </header>
    <main id="view" class="content"></main>
  </div>
  <div id="badgeModal" class="modal" style="display:none" onclick="if(event.target===this)this.style.display='none'"><div id="badgeCard"></div></div>
  <div id="alertOverlay" class="alert-overlay" style="display:none">
    <div>
      <div style="letter-spacing:.25em;font-weight:900;color:#fde047">FEDERAL CODE RED</div>
      <h1 style="font-size:36px;margin:6px 0">🚨 GLOBAL EMERGENCY ALERT</h1>
      <p id="alertMsg" style="font-size:19px"></p>
      <div id="alertTimer" class="alert-timer">10:00</div>
      <div id="alertActor"></div>
      <div class="row" style="justify-content:center;margin-top:18px">
        <button id="enableAudioBtn" class="panic-btn" style="background:#090d16;border-color:#facc15;color:#fde047;display:none" type="button">🔊 ENABLE SIREN AUDIO</button>
        <button id="stopAlertBtn" class="panic-btn" style="background:#000" type="button">STOP ALERT</button>
      </div>
    </div>
  </div>
<script>
let ME = null, alertInterval = null, sirenCtx = null, sirenTimer = null, sirenActive = false, audioUnlocked = false;
setInterval(() => { clock.textContent = new Date().toISOString().replace("T"," ").slice(0,19) + " UTC"; }, 1000);
function unlockAudio(){audioUnlocked=true;try{const C=window.AudioContext||window.webkitAudioContext;if(!C)return;if(!sirenCtx)sirenCtx=new C();if(sirenCtx.state==="suspended")sirenCtx.resume().catch(()=>{});}catch(_){}}
function playSirenPulse(){if(!sirenCtx||sirenCtx.state!=="running")return;const t=sirenCtx.currentTime,o=sirenCtx.createOscillator(),g=sirenCtx.createGain();o.type="sawtooth";o.frequency.setValueAtTime(620,t);o.frequency.exponentialRampToValueAtTime(1180,t+.55);o.frequency.exponentialRampToValueAtTime(620,t+1.1);g.gain.setValueAtTime(.001,t);g.gain.linearRampToValueAtTime(.14,t+.08);g.gain.exponentialRampToValueAtTime(.001,t+1.15);o.connect(g);g.connect(sirenCtx.destination);o.start(t);o.stop(t+1.18);}
async function startSiren(){if(sirenActive)return;sirenActive=true;try{const C=window.AudioContext||window.webkitAudioContext;if(!C)return;if(!sirenCtx)sirenCtx=new C();if(sirenCtx.state==="suspended")await sirenCtx.resume();playSirenPulse();sirenTimer=setInterval(playSirenPulse,1300);enableAudioBtn.style.display="none";}catch(_){enableAudioBtn.style.display="inline-block";}}
function stopSiren(){sirenActive=false;if(sirenTimer){clearInterval(sirenTimer);sirenTimer=null;}}
["pointerdown","keydown","touchstart"].forEach(ev=>window.addEventListener(ev,()=>{unlockAudio();if(alertOverlay.style.display==="grid"&&!sirenActive)startSiren();},{passive:true}));
const api = async(u,o={})=>{const r=await fetch(u,{credentials:"include",headers:{"Content-Type":"application/json"},...o});const d=await r.json().catch(()=>({}));if(!r.ok)throw new Error(d.error||"Error");return d;};
const openBadge = a => {
  const rank=String(a.role||"SPECIAL_AGENT").replaceAll("_"," ");
  badgeCard.className="fbi-wallet";
  badgeCard.innerHTML='<div class="fbi-id-card"><div><div class="fbi-banner">FBI</div><div class="fbi-fields"><div>NAME : '+(a.full_name||a.username)+'</div><div>RANK : '+rank+'</div><div>UNIT : '+(a.division||'General Command')+'</div><div>🕵🏽 BADGE : '+a.badge_number+'</div><div>📟 AGENT : '+a.agent_code+'</div></div></div><div class="row"><span class="pill '+(a.duty_status==='ON_DUTY'?'on':'off')+'">'+a.duty_status+'</span><strong>NATIONAL CONTROL</strong></div></div>'
    +'<div class="fbi-shield-side"><div class="fbi-shield"><div class="fbi-shield-top">FBI</div><div style="font-size:10px;font-weight:900">DEPT. OF JUSTICE</div><div style="font-size:32px;margin:8px 0">🦅</div><div style="font-weight:900">'+rank+'</div></div></div>'
    +'<div class="wallet-actions"><button class="btn-ghost" onclick="window.print()">Print</button><button class="btn-red" onclick="badgeModal.style.display=\\'none\\'">Close</button></div>';
  badgeModal.style.display="grid";
};
async function renderDirectory(q=""){
  const {rows=[]}=await api("/api/directory");
  const list=rows.filter(a=>JSON.stringify(a).toLowerCase().includes(q.toLowerCase()));
  const onDuty=rows.filter(a=>a.duty_status==="ON_DUTY").length;
  view.innerHTML='<div class="stats"><div class="stat">TOTAL AGENTS<b>'+rows.length+'</b></div><div class="stat">ON DUTY<b>'+onDuty+'</b></div><div class="stat">CLEARANCE<b>'+ME.role+'</b></div></div>'
    +'<div class="grid">'+list.map((a,i)=>'<div class="agent-card" data-i="'+i+'"><div class="row"><strong>'+(a.full_name||a.username)+'</strong><span class="pill '+(a.duty_status==='ON_DUTY'?'on':'off')+'">'+a.duty_status+'</span></div><div style="color:var(--muted);font-size:12px;margin-top:6px">🎖️ '+a.role+' • '+a.division+'</div><div style="font-size:12px;margin-top:10px;color:var(--gold)">🕵🏽 '+a.badge_number+' &nbsp;|&nbsp; 📟 '+a.agent_code+'</div></div>').join("")+'</div>';
  document.querySelectorAll(".agent-card").forEach(el=>el.onclick=()=>openBadge(list[el.dataset.i]));
}
async function openSec(sec){
  if(sec==="directory")return renderDirectory(globalSearch.value);
  if(sec==="investigation"){
    const {rows=[]}=await api("/api/cases");
    view.innerHTML='<div class="panel"><h3>🔎 Investigation Division</h3><form id="cf" class="form-grid"><input name="title" placeholder="Case Title" required/><input name="related_persons" placeholder="Subjects"/><textarea name="details" placeholder="Details"></textarea><button class="btn-red">Open Case</button></form><table><thead><tr><th>Case #</th><th>Title</th><th>Status</th></tr></thead><tbody>'+rows.map(c=>'<tr><td>'+c.case_number+'</td><td>'+c.title+'</td><td>'+c.status+'</td></tr>').join("")+'</tbody></table></div>';
    cf.onsubmit=async e=>{e.preventDefault();await api("/api/cases",{method:"POST",body:JSON.stringify(Object.fromEntries(new FormData(cf)))});openSec(sec);};return;
  }
  if(sec==="reports"){
    const {rows=[]}=await api("/api/reports");const canReview=["OWNER","DIRECTOR","DEPUTY_DIRECTOR","DEPARTMENT_HEAD","SUPERVISOR"].includes(ME.role);
    view.innerHTML='<div class="panel"><h3>📑 Reports Center</h3><form id="rf" class="form-grid"><input name="title" placeholder="Title" required/><select name="report_type"><option>Incident Report</option><option>Daily Report</option><option>Weekly Report</option></select><textarea name="details" placeholder="Summary"></textarea><button class="btn-red">Submit</button></form><table><thead><tr><th>#</th><th>Title</th><th>Type</th><th>Status</th>'+(canReview?'<th>Action</th>':'')+'</tr></thead><tbody>'+rows.map(r=>'<tr><td>'+r.report_number+'</td><td>'+r.title+'</td><td>'+r.report_type+'</td><td>'+r.status+'</td>'+(canReview?'<td><button class="btn-ghost" onclick="setRpt('+r.id+',\\'APPROVED\\')">Approve</button></td>':'')+'</tr>').join("")+'</tbody></table></div>';
    rf.onsubmit=async e=>{e.preventDefault();await api("/api/reports",{method:"POST",body:JSON.stringify(Object.fromEntries(new FormData(rf)))});openSec(sec);};return;
  }
  if(sec==="tasks"||sec==="support"){
    const [{rows=[]},{rows:users=[]}]=await Promise.all([api("/api/tasks"),api("/api/directory")]);
    view.innerHTML='<div class="panel"><h3>📋 Task Assignment</h3><form id="tf" class="form-grid"><input name="title" placeholder="Task" required/><select name="assigned_to">'+users.map(u=>'<option value="'+u.id+'">'+(u.full_name||u.username)+'</option>').join("")+'</select><select name="priority"><option>LOW</option><option selected>MEDIUM</option><option>HIGH</option><option>CRITICAL</option></select><button class="btn-red">Assign</button></form><table><thead><tr><th>Task</th><th>Priority</th><th>Status</th></tr></thead><tbody>'+rows.map(t=>'<tr><td>'+t.title+'</td><td>'+t.priority+'</td><td>'+t.status+'</td></tr>').join("")+'</tbody></table></div>';
    tf.onsubmit=async e=>{e.preventDefault();await api("/api/tasks",{method:"POST",body:JSON.stringify(Object.fromEntries(new FormData(tf)))});openSec(sec);};return;
  }
  if(sec==="equipment"){
    const {rows=[]}=await api("/api/equipment");const isOwner=ME.role==="OWNER";
    view.innerHTML='<div class="panel"><h3>📦 Equipment & Inventory '+(isOwner?'(OWNER)':'(READ-ONLY)')+'</h3>'+(isOwner?'<form id="ef" class="form-grid"><input name="name" placeholder="Asset Name" required/><input name="category" placeholder="Category" required/><button class="btn-red">Add Asset</button></form>':'')+'<table><thead><tr><th>Code</th><th>Name</th><th>Category</th></tr></thead><tbody>'+rows.map(x=>'<tr><td>'+x.asset_code+'</td><td>'+x.name+'</td><td>'+x.category+'</td></tr>').join("")+'</tbody></table></div>';
    if(isOwner&&document.getElementById("ef"))ef.onsubmit=async e=>{e.preventDefault();await api("/api/equipment",{method:"POST",body:JSON.stringify(Object.fromEntries(new FormData(ef)))});openSec(sec);};return;
  }
  if(sec==="records"||sec==="intel"){
    const {rows=[]}=await api("/api/records");
    view.innerHTML='<div class="panel"><h3>🗄️ Records & Intelligence</h3><form id="rcf" class="form-grid"><select name="category"><option>PERSON</option><option>VEHICLE</option><option>WANTED</option><option>EVIDENCE</option></select><input name="subject_name" placeholder="Subject" required/><textarea name="summary" placeholder="Intel Summary"></textarea><button class="btn-red">Save</button></form><table><thead><tr><th>Code</th><th>Category</th><th>Subject</th></tr></thead><tbody>'+rows.map(r=>'<tr><td>'+r.record_code+'</td><td>'+r.category+'</td><td>'+r.subject_name+'</td></tr>').join("")+'</tbody></table></div>';
    rcf.onsubmit=async e=>{e.preventDefault();await api("/api/records",{method:"POST",body:JSON.stringify(Object.fromEntries(new FormData(rcf)))});openSec(sec);};return;
  }
  if(sec==="comms"){
    const {rows=[]}=await api("/api/radio");
    view.innerHTML='<div class="radio-wrap"><div class="handset"><div class="antenna"></div><div class="r-screen"><div style="font-size:11px;font-weight:800">راديو مكتب التحقيقات العامه</div><div style="font-size:24px;font-weight:900;margin:6px 0">154.920</div><div class="wave"><i></i><i></i><i></i><i></i></div></div><button class="ptt" type="button">PUSH TO TALK</button></div><div class="panel"><h3>📡 Tactical Radio</h3><form id="rdf" class="row"><input name="m" placeholder="Transmit..." required style="flex:1"/><button class="btn-red">Send</button></form>'+rows.map(x=>'<div style="padding:8px;border-bottom:1px solid #1a2438"><strong>'+x.sender_username+'</strong>: '+x.message+'</div>').join("")+'</div></div>';
    rdf.onsubmit=async e=>{e.preventDefault();await api("/api/radio",{method:"POST",body:JSON.stringify({channel:"CH-1 OPS",message:rdf.m.value})});openSec(sec);};return;
  }
  if(sec==="field"||sec==="command"){
    const {rows=[]}=await api("/api/field-ops");
    view.innerHTML='<div class="panel"><h3>🚔 '+sec.toUpperCase()+'</h3><form id="opf" class="form-grid"><input name="sector" placeholder="Sector" required/><input name="objective" placeholder="Objective" required/><button class="btn-red">Deploy</button></form><table><thead><tr><th>Code</th><th>Sector</th><th>Lead</th><th>Status</th></tr></thead><tbody>'+rows.map(o=>'<tr><td>'+o.op_code+'</td><td>'+o.sector+'</td><td>'+o.lead_agent+'</td><td>'+o.status+'</td></tr>').join("")+'</tbody></table></div>';
    opf.onsubmit=async e=>{e.preventDefault();await api("/api/field-ops",{method:"POST",body:JSON.stringify(Object.fromEntries(new FormData(opf)))});openSec(sec);};return;
  }
  if(sec==="files"||sec==="academy"){
    const {rows=[]}=await api("/api/files");
    view.innerHTML='<div class="panel"><h3>📎 Files & Academy (Images / PDF / Audio)</h3><div class="row"><input id="fp" type="file" accept="image/*,application/pdf,audio/*" style="max-width:340px"/><button id="up" class="btn-red">Upload</button></div>'+rows.map(f=>'<div style="padding:9px;border-bottom:1px solid #1a2438"><strong>'+f.file_name+'</strong> — <a href="/api/files/'+f.id+'/raw" target="_blank" style="color:var(--gold)">Open / Play</a></div>').join("")+'</div>';
    up.onclick=async()=>{const f=fp.files?.[0];if(!f)return;const b64=await new Promise((res,rej)=>{const r=new FileReader();r.onload=()=>res(r.result);r.onerror=rej;r.readAsDataURL(f);});await api("/api/files/upload",{method:"POST",body:JSON.stringify({file_name:f.name,mime_type:f.type,base64_data:b64})});openSec(sec);};return;
  }
  const {rows=[]}=await api("/api/security/login-history");
  view.innerHTML='<div class="panel"><h3>⚙️ System & Security Logs</h3><table><thead><tr><th>User</th><th>Result</th><th>IP</th></tr></thead><tbody>'+rows.map(l=>'<tr><td>'+l.username+'</td><td>'+(l.success?'SUCCESS':'FAILED')+'</td><td>'+(l.ip_address||'-')+'</td></tr>').join("")+'</tbody></table></div>';
}
window.setRpt=async(id,status)=>{await api("/api/reports/"+id+"/status",{method:"PATCH",body:JSON.stringify({status})});openSec("reports");};
(async()=>{
  ME=(await api("/api/auth/me")).user;
  meInfo.innerHTML='<strong>'+ME.username+'</strong> ('+ME.role+')<br/>'+ME.badge_number+' • '+ME.agent_code;
  dutyBtn.onclick=async()=>{const n=ME.duty_status==='ON_DUTY'?'OFF_DUTY':'ON_DUTY';await api("/api/directory/duty",{method:"PATCH",body:JSON.stringify({duty_status:n})});ME.duty_status=n;openSec("directory");};
  logoutBtn.onclick=async()=>{await api("/api/auth/logout",{method:"POST"});location.href="/";};
  toggleSide.onclick=()=>sidebar.classList.toggle("collapsed");
  globalSearch.oninput=e=>renderDirectory(e.target.value);
  triggerAlert.onclick=async()=>{unlockAudio();const m=prompt("Alert message:","CODE RED — ALL UNITS RESPOND");if(m)await api("/api/emergency/trigger",{method:"POST",body:JSON.stringify({message:m})}).catch(e=>alert(e.message));};
  enableAudioBtn.onclick=()=>{unlockAudio();startSiren();};
  stopAlertBtn.onclick=async()=>{stopSiren();await api("/api/emergency/stop",{method:"POST"}).catch(e=>alert(e.message));};
  document.querySelectorAll(".nav-item").forEach(b=>b.onclick=()=>{document.querySelectorAll(".nav-item").forEach(x=>x.classList.remove("active"));b.classList.add("active");openSec(b.dataset.sec);});
  const es=new EventSource("/api/emergency/stream");
  es.onmessage=ev=>{
    const {active}=JSON.parse(ev.data);clearInterval(alertInterval);
    if(!active){stopSiren();alertOverlay.style.display="none";return;}
    alertOverlay.style.display="grid";alertMsg.textContent=active.message;alertActor.textContent="By: "+active.triggered_by_name;
    if(audioUnlocked)startSiren();else enableAudioBtn.style.display="inline-block";
    const end=new Date(active.expires_at).getTime();
    const tick=()=>{const s=Math.max(0,Math.floor((end-Date.now())/1000));alertTimer.textContent=String(Math.floor(s/60)).padStart(2,"0")+":"+String(s%60).padStart(2,"0");if(s<=0){clearInterval(alertInterval);stopSiren();alertOverlay.style.display="none";}};
    tick();alertInterval=setInterval(tick,1000);
  };
  openSec("directory");
})();
</script></body></html>`);
  } catch (err) {
    console.error("GET /overview failed:", err);
    return res.status(500).send("Internal server error");
  }
});

const PORT = process.env.PORT || 3000;
initDB()
  .then(() => app.listen(PORT, () => console.log(`FBI COMMAND running on ${PORT}`)))
  .catch((err) => { console.error("DB init failed:", err); process.exit(1); });
