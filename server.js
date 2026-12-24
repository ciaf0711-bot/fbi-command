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

    CREATE TABLE IF NOT EXISTS public.nc_agency_links (
      id SERIAL PRIMARY KEY,
      sector TEXT NOT NULL,
      priority TEXT NOT NULL DEFAULT 'HIGH',
      sender_username TEXT NOT NULL,
      message TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'DISPATCHED',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS public.nc_emergency_alerts (
      id SERIAL PRIMARY KEY,
      triggered_by INTEGER REFERENCES public.nc_users(id),
      triggered_by_name TEXT NOT NULL,
      triggered_by_role TEXT NOT NULL DEFAULT 'DEPARTMENT_HEAD',
      location_label TEXT NOT NULL DEFAULT 'Sector Unknown',
      lat DOUBLE PRECISION,
      lng DOUBLE PRECISION,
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
      ALTER TABLE public.nc_emergency_alerts
        ADD COLUMN IF NOT EXISTS triggered_by_role TEXT NOT NULL DEFAULT 'DEPARTMENT_HEAD',
        ADD COLUMN IF NOT EXISTS location_label TEXT NOT NULL DEFAULT 'Sector Unknown',
        ADD COLUMN IF NOT EXISTS lat DOUBLE PRECISION,
        ADD COLUMN IF NOT EXISTS lng DOUBLE PRECISION;
    `);
  } catch (e) {
    console.error("Schema alter skipped:", e.message);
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
  } catch {
    return res.status(500).json({ error: "Authentication check failed" });
  }
}

function requireRole(minRole) {
  return (req, res, next) => {
    const level = ROLE_LEVEL[req.user?.role] || 0;
    if (level < (ROLE_LEVEL[minRole] || 99)) {
      return res.status(403).json({ error: "LEADER CLEARANCE REQUIRED" });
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

// ================= INTER-AGENCY SELF-LINK =================
const agencyClients = new Set();
function broadcastAgency(payload) {
  const data = `data: ${JSON.stringify(payload)}\n\n`;
  for (const c of agencyClients) c.write(data);
}

app.get("/api/agency-links", requireAuth, async (_req, res) => {
  const q = await pool.query(`SELECT * FROM public.nc_agency_links ORDER BY id DESC LIMIT 60`).catch(() => ({ rows: [] }));
  res.json({ rows: q.rows });
});

app.post("/api/agency-links", requireAuth, async (req, res) => {
  const sector = String(req.body?.sector || "العدل / DOJ").slice(0, 80);
  const priority = String(req.body?.priority || "HIGH").slice(0, 20);
  const message = String(req.body?.message || "").trim().slice(0, 400);
  if (!message) return res.status(400).json({ error: "Message required" });
  const q = await pool.query(
    `INSERT INTO public.nc_agency_links (sector, priority, sender_username, message, status)
     VALUES ($1,$2,$3,$4,'DISPATCHED') RETURNING *`,
    [sector, priority, req.user.username, message]
  );
  broadcastAgency({ type: "agency", item: q.rows[0] });
  res.status(201).json(q.rows[0]);
});

// ================= MODULES =================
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

// ================= GLOBAL EMERGENCY ALERT (LEADERS ONLY + LOCATION + ALL RANKS) =================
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
  agencyClients.add(res);

  const active = await pool
    .query(`SELECT * FROM public.nc_emergency_alerts WHERE stopped_at IS NULL AND expires_at > NOW() ORDER BY id DESC LIMIT 1`)
    .catch(() => ({ rows: [] }));
  res.write(`data: ${JSON.stringify({ type: "alert", active: active.rows[0] || null })}\n\n`);

  const keepAlive = setInterval(() => {
    try { res.write(`: ping\n\n`); } catch (_) {}
  }, 25000);

  req.on("close", () => {
    clearInterval(keepAlive);
    alertClients.delete(res);
    agencyClients.delete(res);
  });
});

app.post("/api/emergency/trigger", requireAuth, requireRole("DEPARTMENT_HEAD"), async (req, res) => {
  const msg = String(req.body?.message || "ALL UNITS RESPOND IMMEDIATELY — CODE RED").trim();
  const lat = Number.isFinite(Number(req.body?.lat)) ? Number(req.body.lat) : null;
  const lng = Number.isFinite(Number(req.body?.lng)) ? Number(req.body.lng) : null;
  const locLabel = String(
    req.body?.location_label ||
      (lat !== null && lng !== null
        ? `GPS ${lat.toFixed(4)}, ${lng.toFixed(4)}`
        : req.user.division || "General Command")
  ).slice(0, 140);

  const q = await pool.query(
    `INSERT INTO public.nc_emergency_alerts
      (triggered_by, triggered_by_name, triggered_by_role, location_label, lat, lng, message, expires_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7, NOW() + INTERVAL '10 minutes') RETURNING *`,
    [req.user.id, req.user.full_name || req.user.username, req.user.role, locLabel, lat, lng, msg]
  );
  broadcastAlert({ type: "alert", active: q.rows[0] });
  res.status(201).json(q.rows[0]);
});

app.post("/api/emergency/stop", requireAuth, requireRole("DEPARTMENT_HEAD"), async (req, res) => {
  await pool.query(
    `UPDATE public.nc_emergency_alerts SET stopped_at = NOW(), stopped_by = $1 WHERE stopped_at IS NULL AND expires_at > NOW()`,
    [req.user.id]
  );
  broadcastAlert({ type: "alert", active: null });
  res.json({ ok: true });
});

app.get("/api/security/login-history", requireAuth, async (_req, res) => {
  const q = await pool.query(`SELECT * FROM public.nc_login_history ORDER BY created_at DESC LIMIT 50`).catch(() => ({ rows: [] }));
  res.json({ rows: q.rows });
});

// ================= LOGIN =================
app.get("/", (_req, res) => {
  res.type("html").send(`<!doctype html><html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/><title>FBI COMMAND — MDT LOGIN</title>
  <style>
    *{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;font-family:Inter,system-ui,sans-serif;color:#f8fafc;background:radial-gradient(circle at 50% 20%,rgba(59,130,246,.22),transparent 55%),#060911}
    .box{width:min(440px,92vw);padding:34px;border-radius:16px;background:rgba(11,16,28,.95);border:1px solid rgba(59,130,246,.45);box-shadow:0 28px 90px rgba(0,0,0,.85)}
    .tag{color:#facc15;font-size:11px;font-weight:900;letter-spacing:.2em}h1{margin:6px 0 4px;font-size:24px}p{margin:0 0 22px;color:#94a3b8;font-size:13px}
    input{width:100%;height:46px;margin-bottom:13px;padding:0 14px;border-radius:9px;border:1px solid #24324d;background:#070b14;color:#fff;font-size:14px;outline:none}
    input:focus{border-color:#3b82f6}button{width:100%;height:46px;border:0;border-radius:9px;background:linear-gradient(90deg,#1d4ed8,#dc2626);color:#fff;font-weight:900;cursor:pointer}
    #msg{margin-top:12px;color:#fca5a5;font-size:13px}
  </style></head><body><div class="box"><div class="tag">LAW ENFORCEMENT MDT</div><h1>FBI COMMAND</h1><p>NATIONAL CONTROL • SECURE ACCESS</p>
  <form id="f"><input id="u" placeholder="Username" required/><input id="p" type="password" placeholder="Password" required/><button>SIGN IN</button></form><div id="msg"></div></div>
  <script>f.onsubmit=async e=>{e.preventDefault();msg.textContent="";const r=await fetch("/api/auth/login",{method:"POST",headers:{"Content-Type":"application/json"},credentials:"include",body:JSON.stringify({username:u.value.trim(),password:p.value})});const d=await r.json().catch(()=>({}));if(!r.ok){msg.textContent=d.error||"Access denied";return;}location.href="/overview";};</script></body></html>`);
});

// ================= MDT OVERVIEW =================
app.get("/overview", async (req, res) => {
  try {
    const user = await getSessionUser(req);
    if (!user) return res.redirect("/");
    res.type("html");
    res.setHeader("Cache-Control", "no-store");
    return res.send(`<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/><title>FBI COMMAND — MDT</title>
<style>
  :root{--bg:#050811;--side:#080d1a;--card:#0c1424;--line:#1a2942;--blue:#2563eb;--red:#dc2626;--gold:#facc15;--green:#22c55e;--muted:#94a3b8}
  *{box-sizing:border-box}html,body{margin:0;min-height:100vh;background:radial-gradient(circle at 20% 0%,rgba(37,99,235,.15),transparent 45%),var(--bg);color:#f8fafc;font-family:Inter,system-ui,sans-serif;display:flex}
  .sidebar{width:265px;background:var(--side);border-left:1px solid var(--line);padding:12px;display:flex;flex-direction:column;gap:4px;position:sticky;top:0;height:100vh;overflow-y:auto;flex-shrink:0}
  .sidebar.collapsed{width:74px}.sidebar.collapsed span,.sidebar.collapsed .me-info{display:none}
  .brand{padding:11px;border-radius:10px;background:#0c162b;border:1px solid #23385e;color:#e2e8f0;font-weight:900;font-size:13px;display:flex;justify-content:space-between;align-items:center}
  .brand small{color:var(--gold);font-size:10px}
  .nav-group{font-size:10px;font-weight:800;color:#64748b;padding:10px 10px 4px;letter-spacing:.08em}
  .nav-item{display:flex;align-items:center;gap:10px;padding:9px 11px;border-radius:8px;border:1px solid transparent;background:transparent;color:var(--muted);cursor:pointer;text-align:right;font-size:12.5px;font-weight:700}
  .nav-item:hover,.nav-item.active{background:rgba(37,99,235,.22);color:#fff;border-color:rgba(59,130,246,.55)}
  .side-foot{margin-top:auto;border-top:1px solid var(--line);padding-top:10px;display:flex;flex-direction:column;gap:6px}.me-info{font-size:11.5px;color:var(--muted);line-height:1.45}
  .main{flex:1;min-width:0;display:flex;flex-direction:column}
  .topbar{display:flex;gap:10px;align-items:center;padding:11px 18px;background:rgba(8,13,26,.95);border-bottom:1px solid var(--line);position:sticky;top:0;z-index:10;backdrop-filter:blur(8px)}
  .search{flex:1;max-width:460px;background:#060a14;border:1px solid #213250;color:#fff;padding:9px 12px;border-radius:8px}
  .content{padding:18px;display:grid;gap:14px}
  .grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(265px,1fr));gap:12px}
  .agent-card,.panel{background:linear-gradient(180deg,#0f192e,#09101e);border:1px solid #1b2b47;border-radius:11px;padding:14px}
  .agent-card{cursor:pointer;transition:.15s}.agent-card:hover{border-color:#3b82f6}
  .tags{display:flex;gap:5px;flex-wrap:wrap;margin-top:9px}.tag-chip{font-size:10px;font-weight:800;padding:2px 7px;border-radius:5px;background:#11203d;color:#93c5fd;border:1px solid #243f70}
  .row{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
  .pill{font-size:10.5px;font-weight:800;padding:3px 9px;border-radius:999px}
  .on{background:rgba(34,197,94,.16);color:#4ade80;border:1px solid rgba(34,197,94,.45)}.off{background:rgba(220,38,38,.18);color:#f87171;border:1px solid rgba(220,38,38,.45)}
  .btn-blue{background:#2563eb;border:1px solid #3b82f6;color:#fff;font-weight:800;padding:7px 12px;border-radius:7px;cursor:pointer;font-size:12px}
  .btn-red,.panic-btn{background:linear-gradient(90deg,#991b1b,#dc2626);border:1px solid #ef4444;color:#fff;font-weight:800;padding:8px 14px;border-radius:8px;cursor:pointer}
  .btn-ghost{background:#101a2e;border:1px solid #263859;color:#e2e8f0;padding:8px 12px;border-radius:8px;cursor:pointer}
  .form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:9px;margin-top:10px}.form-grid textarea{grid-column:1/-1;min-height:74px}
  input,textarea,select{background:#060a14;border:1px solid #213250;color:#fff;padding:10px 12px;border-radius:8px;width:100%}
  table{width:100%;border-collapse:collapse;font-size:13px;margin-top:10px}th,td{padding:10px;border-bottom:1px solid #182640;text-align:right}th{color:var(--gold);font-size:11.5px}
  .modal{position:fixed;inset:0;background:rgba(0,0,0,.85);display:none;place-items:center;z-index:40;padding:16px}
  .fbi-wallet{width:min(820px,96vw);display:grid;grid-template-columns:1fr 1fr;gap:14px;padding:18px;border-radius:18px;background:radial-gradient(circle at top,#242b3b,#06070a 75%);border:2px solid rgba(250,204,21,.65)}
  .fbi-id-card{border-radius:14px;padding:18px;background:linear-gradient(150deg,#e2e8f0 0%,#64748b 52%,#1e293b 100%);color:#0b1120;display:flex;flex-direction:column;justify-content:space-between;min-height:310px;text-align:left;direction:ltr}
  .fbi-banner{background:#090d16;color:#facc15;text-align:center;font-weight:900;letter-spacing:.28em;padding:8px;border-radius:6px;margin-bottom:12px}
  .fbi-fields{display:grid;gap:8px;font-size:13px;font-weight:900;border-top:1px solid rgba(9,13,22,.3);padding-top:12px}
  .fbi-shield-side{border-radius:14px;padding:18px;background:#080b10;border:1px solid #28344d;display:grid;place-items:center;text-align:center;min-height:310px}
  .fbi-shield{width:205px;padding:22px 14px;border-radius:28px 28px 95px 95px;background:linear-gradient(180deg,#fef08a 0%,#eab308 48%,#713f12 100%);color:#090d16;border:2px solid #fef9c3}
  .fbi-shield-top{background:#090d16;color:#facc15;font-weight:900;font-size:24px;letter-spacing:.18em;padding:6px 10px;border-radius:8px;margin-bottom:10px}
  .wallet-actions{grid-column:1/-1;display:flex;justify-content:flex-end;gap:8px}
  .alert-overlay{position:fixed;inset:0;background:radial-gradient(circle,#991b1b 0%,#450a0a 75%);z-index:99;display:none;place-items:center;text-align:center;padding:24px;color:#fff;animation:pulseRed 1.2s infinite}
  @keyframes pulseRed{0%,100%{box-shadow:inset 0 0 0 0 rgba(250,204,21,0)}50%{box-shadow:inset 0 0 140px rgba(250,204,21,.3)}}
  .alert-timer{font-size:54px;font-weight:900;margin:12px 0;color:#fde047}
  .alert-meta{background:rgba(0,0,0,.45);border:1px solid rgba(253,224,71,.45);border-radius:12px;padding:12px 16px;margin:12px auto;max-width:560px;font-size:14px;line-height:1.7}
  @media(max-width:860px){.fbi-wallet{grid-template-columns:1fr}body{flex-direction:column}.sidebar{width:100%;height:auto;position:static;border-left:0;border-bottom:1px solid var(--line)}}
</style></head><body>
  <aside id="sidebar" class="sidebar">
    <div class="brand"><span>FBI MDT</span><small>COMMAND</small></div>
    <div class="nav-group">OPERATIONS</div>
    <button class="nav-item active" data-sec="directory">👮 <span>Officers Management</span></button>
    <button class="nav-item" data-sec="agency">🔗 <span>التواصل الذاتي (القطاعات)</span></button>
    <button class="nav-item" data-sec="investigation">🔎 <span>القضايا والتحقيقات</span></button>
    <button class="nav-item" data-sec="reports">📑 <span>مركز التقارير</span></button>
    <button class="nav-item" data-sec="tasks">📋 <span>توزيع المهام</span></button>
    <div class="nav-group">SYSTEM & ASSETS</div>
    <button class="nav-item" data-sec="equipment">📦 <span>العتاد والمخزون</span></button>
    <button class="nav-item" data-sec="records">🗄️ <span>السجلات والمطلوبين</span></button>
    <button class="nav-item" data-sec="comms">📡 <span>الراديو التكتيكي</span></button>
    <button class="nav-item" data-sec="field">🚔 <span>العمليات الميدانية</span></button>
    <button class="nav-item" data-sec="files">📎 <span>مركز الملفات والأدلة</span></button>
    <button class="nav-item" data-sec="security">⚙️ <span>الأمان وسجل الدخول</span></button>
    <div class="side-foot">
      <div id="meInfo" class="me-info"></div>
      <button id="dutyBtn" class="btn-ghost" type="button">تبديل حالة الخدمة</button>
      <button id="logoutBtn" class="btn-red" type="button">تسجيل الخروج</button>
    </div>
  </aside>
  <div class="main">
    <header class="topbar">
      <button id="toggleSide" class="btn-ghost" type="button">☰</button>
      <input id="globalSearch" class="search" placeholder="Search officers, badges, units..." />
      <button id="triggerAlert" class="panic-btn" type="button" style="display:none">🚨 طوارئ عامة (Leaders)</button>
    </header>
    <main id="view" class="content"></main>
  </div>
  <div id="badgeModal" class="modal" style="display:none" onclick="if(event.target===this)this.style.display='none'"><div id="badgeCard"></div></div>
  <div id="alertOverlay" class="alert-overlay" style="display:none">
    <div>
      <div style="letter-spacing:.22em;font-weight:900;color:#fde047">CODE RED • ALL RANKS NOTIFIED</div>
      <h1 style="font-size:36px;margin:6px 0">🚨 GLOBAL EMERGENCY ALERT</h1>
      <p id="alertMsg" style="font-size:19px;margin:6px 0"></p>
      <div id="alertMeta" class="alert-meta"></div>
      <div id="alertTimer" class="alert-timer">10:00</div>
      <div class="row" style="justify-content:center;margin-top:16px">
        <button id="enableAudioBtn" class="panic-btn" style="background:#090d16;border-color:#facc15;color:#fde047" type="button">🔊 تشغيل الصفارة الآن</button>
        <button id="muteBtn" class="btn-ghost" type="button">🔇 كتم مؤقت</button>
        <button id="stopAlertBtn" class="panic-btn" style="background:#000;display:none" type="button">STOP ALERT</button>
      </div>
    </div>
  </div>
<script>
const LEADER_ROLES = ["OWNER","DIRECTOR","DEPUTY_DIRECTOR","DEPARTMENT_HEAD"];
let ME = null, alertInterval = null, lastAlertId = null, sirenCtx = null, sirenTimer = null, sirenActive = false, muted = false;
if ("Notification" in window && Notification.permission === "default") Notification.requestPermission().catch(()=>{});

function ensureAudioContext(){
  const C = window.AudioContext || window.webkitAudioContext;
  if (!C) return null;
  if (!sirenCtx) sirenCtx = new C();
  return sirenCtx;
}
function playSirenPulse(){
  if (muted || !sirenCtx || sirenCtx.state !== "running") return;
  const t = sirenCtx.currentTime;
  const o = sirenCtx.createOscillator();
  const g = sirenCtx.createGain();
  o.type = "sawtooth";
  o.frequency.setValueAtTime(640, t);
  o.frequency.exponentialRampToValueAtTime(1260, t + 0.55);
  o.frequency.exponentialRampToValueAtTime(640, t + 1.1);
  g.gain.setValueAtTime(0.001, t);
  g.gain.linearRampToValueAtTime(0.28, t + 0.06);
  g.gain.exponentialRampToValueAtTime(0.001, t + 1.16);
  o.connect(g); g.connect(sirenCtx.destination);
  o.start(t); o.stop(t + 1.18);
}
async function startSiren(){
  if (muted) return;
  const ctx = ensureAudioContext();
  if (!ctx) return;
  try {
    if (ctx.state === "suspended") await ctx.resume();
    if (!sirenActive) {
      sirenActive = true;
      playSirenPulse();
      sirenTimer = setInterval(playSirenPulse, 1280);
    }
    enableAudioBtn.style.display = "none";
  } catch (_) {
    enableAudioBtn.style.display = "inline-block";
  }
}
function stopSiren(){
  sirenActive = false;
  if (sirenTimer) { clearInterval(sirenTimer); sirenTimer = null; }
}
["pointerdown","keydown","touchstart"].forEach(ev=>{
  window.addEventListener(ev, ()=>{
    const ctx = ensureAudioContext();
    if (ctx && ctx.state === "suspended") ctx.resume().catch(()=>{});
    if (alertOverlay.style.display === "grid" && !sirenActive && !muted) startSiren();
  }, { passive:true });
});

function getUserLocation(){
  return new Promise(resolve=>{
    if (!navigator.geolocation) return resolve({ location_label: ME?.division || "General Command", lat: null, lng: null });
    navigator.geolocation.getCurrentPosition(
      pos => resolve({
        location_label: "GPS " + pos.coords.latitude.toFixed(4) + ", " + pos.coords.longitude.toFixed(4),
        lat: pos.coords.latitude,
        lng: pos.coords.longitude
      }),
      () => resolve({ location_label: (ME?.division || "General Command") + " (Location Denied)", lat: null, lng: null }),
      { timeout: 3500 }
    );
  });
}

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
  view.innerHTML='<div class="panel"><div class="row"><h3>👮 Officer Database</h3><span class="tag-chip">'+list.length+' OFFICERS</span></div>'
    +'<div class="grid" style="margin-top:12px">'+list.map((a,i)=>'<div class="agent-card" data-i="'+i+'"><div class="row"><strong>'+(a.full_name||a.username)+'</strong><span class="pill '+(a.duty_status==='ON_DUTY'?'on':'off')+'">'+a.duty_status+'</span></div>'
    +'<div style="color:var(--muted);font-size:12px;margin-top:5px">🎖️ '+a.role+' • '+a.division+'</div>'
    +'<div style="font-size:12px;margin-top:8px;color:var(--gold)">🕵🏽 '+a.badge_number+' | 📟 '+a.agent_code+'</div>'
    +'<div class="tags"><span class="tag-chip">FBI</span><span class="tag-chip">DOJ</span><span class="tag-chip">MDT</span></div>'
    +'<div class="row" style="margin-top:12px"><small style="color:var(--muted)">Badge & Shield</small><button class="btn-blue" type="button">Details</button></div></div>').join("")+'</div></div>';
  document.querySelectorAll(".agent-card").forEach(el=>el.onclick=()=>openBadge(list[el.dataset.i]));
}
async function renderAgency(){
  const {rows=[]}=await api("/api/agency-links");
  view.innerHTML='<div class="panel"><h3>🔗 التواصل الذاتي مع القطاعات (العدل، الشرطة، الاستخبارات، الطوارئ)</h3>'
    +'<form id="agf" class="form-grid">'
    +'<select name="sector"><option>العدل / DOJ</option><option>الشرطة / Police</option><option>الاستخبارات / Intel</option><option>الطوارئ الطبية / EMS</option><option>الوحدات التكتيكية / SWAT</option></select>'
    +'<select name="priority"><option>HIGH</option><option>CRITICAL</option><option>NORMAL</option></select>'
    +'<textarea name="message" placeholder="اكتب بلاغ أو تنسيق مشترك مع القطاع..." required></textarea>'
    +'<button class="btn-blue">إرسال للقطاع</button></form>'
    +'<table><thead><tr><th>القطاع</th><th>الأولوية</th><th>المرسل</th><th>البلاغ</th><th>الحالة</th></tr></thead><tbody>'
    +rows.map(x=>'<tr><td>'+x.sector+'</td><td>'+x.priority+'</td><td>'+x.sender_username+'</td><td>'+x.message+'</td><td>'+x.status+'</td></tr>').join("")+'</tbody></table></div>';
  agf.onsubmit=async e=>{e.preventDefault();await api("/api/agency-links",{method:"POST",body:JSON.stringify(Object.fromEntries(new FormData(agf)))});renderAgency();};
}
async function openSec(sec){
  if(sec==="directory")return renderDirectory(globalSearch.value);
  if(sec==="agency")return renderAgency();
  if(sec==="investigation"){
    const {rows=[]}=await api("/api/cases");
    view.innerHTML='<div class="panel"><h3>🔎 القضايا والتحقيقات</h3><form id="cf" class="form-grid"><input name="title" placeholder="عنوان القضية" required/><input name="related_persons" placeholder="الأطراف"/><textarea name="details" placeholder="التفاصيل"></textarea><button class="btn-blue">فتح قضية</button></form><table><thead><tr><th>الرقم</th><th>العنوان</th><th>الحالة</th></tr></thead><tbody>'+rows.map(c=>'<tr><td>'+c.case_number+'</td><td>'+c.title+'</td><td>'+c.status+'</td></tr>').join("")+'</tbody></table></div>';
    cf.onsubmit=async e=>{e.preventDefault();await api("/api/cases",{method:"POST",body:JSON.stringify(Object.fromEntries(new FormData(cf)))});openSec(sec);};return;
  }
  if(sec==="reports"){
    const {rows=[]}=await api("/api/reports");const canReview=["OWNER","DIRECTOR","DEPUTY_DIRECTOR","DEPARTMENT_HEAD","SUPERVISOR"].includes(ME.role);
    view.innerHTML='<div class="panel"><h3>📑 مركز التقارير</h3><form id="rf" class="form-grid"><input name="title" placeholder="عنوان التقرير" required/><select name="report_type"><option>Incident Report</option><option>Daily Report</option><option>Weekly Report</option></select><textarea name="details" placeholder="الملخص"></textarea><button class="btn-blue">إرسال</button></form><table><thead><tr><th>الرقم</th><th>العنوان</th><th>النوع</th><th>الحالة</th>'+(canReview?'<th>اعتماد</th>':'')+'</tr></thead><tbody>'+rows.map(r=>'<tr><td>'+r.report_number+'</td><td>'+r.title+'</td><td>'+r.report_type+'</td><td>'+r.status+'</td>'+(canReview?'<td><button class="btn-ghost" onclick="setRpt('+r.id+',\\'APPROVED\\')">اعتماد</button></td>':'')+'</tr>').join("")+'</tbody></table></div>';
    rf.onsubmit=async e=>{e.preventDefault();await api("/api/reports",{method:"POST",body:JSON.stringify(Object.fromEntries(new FormData(rf)))});openSec(sec);};return;
  }
  if(sec==="tasks"){
    const [{rows=[]},{rows:users=[]}]=await Promise.all([api("/api/tasks"),api("/api/directory")]);
    view.innerHTML='<div class="panel"><h3>📋 توزيع المهام</h3><form id="tf" class="form-grid"><input name="title" placeholder="المهمة" required/><select name="assigned_to">'+users.map(u=>'<option value="'+u.id+'">'+(u.full_name||u.username)+'</option>').join("")+'</select><select name="priority"><option>LOW</option><option selected>MEDIUM</option><option>HIGH</option><option>CRITICAL</option></select><button class="btn-blue">إسناد</button></form><table><thead><tr><th>المهمة</th><th>الأولوية</th><th>الحالة</th></tr></thead><tbody>'+rows.map(t=>'<tr><td>'+t.title+'</td><td>'+t.priority+'</td><td>'+t.status+'</td></tr>').join("")+'</tbody></table></div>';
    tf.onsubmit=async e=>{e.preventDefault();await api("/api/tasks",{method:"POST",body:JSON.stringify(Object.fromEntries(new FormData(tf)))});openSec(sec);};return;
  }
  if(sec==="equipment"){
    const {rows=[]}=await api("/api/equipment");const isOwner=ME.role==="OWNER";
    view.innerHTML='<div class="panel"><h3>📦 العتاد والمخزون</h3>'+(isOwner?'<form id="ef" class="form-grid"><input name="name" placeholder="اسم العتاد" required/><input name="category" placeholder="الفئة" required/><button class="btn-blue">إضافة</button></form>':'')+'<table><thead><tr><th>الكود</th><th>الاسم</th><th>الفئة</th></tr></thead><tbody>'+rows.map(x=>'<tr><td>'+x.asset_code+'</td><td>'+x.name+'</td><td>'+x.category+'</td></tr>').join("")+'</tbody></table></div>';
    if(isOwner&&document.getElementById("ef"))ef.onsubmit=async e=>{e.preventDefault();await api("/api/equipment",{method:"POST",body:JSON.stringify(Object.fromEntries(new FormData(ef)))});openSec(sec);};return;
  }
  if(sec==="records"){
    const {rows=[]}=await api("/api/records");
    view.innerHTML='<div class="panel"><h3>🗄️ السجلات والمطلوبين</h3><form id="rcf" class="form-grid"><select name="category"><option>PERSON</option><option>VEHICLE</option><option>WANTED</option><option>EVIDENCE</option></select><input name="subject_name" placeholder="الاسم / اللوحة" required/><textarea name="summary" placeholder="التفاصيل"></textarea><button class="btn-blue">حفظ</button></form><table><thead><tr><th>الكود</th><th>الفئة</th><th>الاسم</th></tr></thead><tbody>'+rows.map(r=>'<tr><td>'+r.record_code+'</td><td>'+r.category+'</td><td>'+r.subject_name+'</td></tr>').join("")+'</tbody></table></div>';
    rcf.onsubmit=async e=>{e.preventDefault();await api("/api/records",{method:"POST",body:JSON.stringify(Object.fromEntries(new FormData(rcf)))});openSec(sec);};return;
  }
  if(sec==="comms"){
    const {rows=[]}=await api("/api/radio");
    view.innerHTML='<div class="panel"><h3>📡 الراديو التكتيكي</h3><form id="rdf" class="row"><input name="m" placeholder="بث رسالة..." required style="flex:1"/><button class="btn-blue">إرسال</button></form>'+rows.map(x=>'<div style="padding:8px;border-bottom:1px solid #182640"><strong>'+x.sender_username+'</strong>: '+x.message+'</div>').join("")+'</div>';
    rdf.onsubmit=async e=>{e.preventDefault();await api("/api/radio",{method:"POST",body:JSON.stringify({channel:"CH-1 OPS",message:rdf.m.value})});openSec(sec);};return;
  }
  if(sec==="field"){
    const {rows=[]}=await api("/api/field-ops");
    view.innerHTML='<div class="panel"><h3>🚔 العمليات الميدانية</h3><form id="opf" class="form-grid"><input name="sector" placeholder="القطاع" required/><input name="objective" placeholder="الهدف" required/><button class="btn-blue">تفعيل</button></form><table><thead><tr><th>الكود</th><th>القطاع</th><th>القائد</th><th>الحالة</th></tr></thead><tbody>'+rows.map(o=>'<tr><td>'+o.op_code+'</td><td>'+o.sector+'</td><td>'+o.lead_agent+'</td><td>'+o.status+'</td></tr>').join("")+'</tbody></table></div>';
    opf.onsubmit=async e=>{e.preventDefault();await api("/api/field-ops",{method:"POST",body:JSON.stringify(Object.fromEntries(new FormData(opf)))});openSec(sec);};return;
  }
  if(sec==="files"){
    const {rows=[]}=await api("/api/files");
    view.innerHTML='<div class="panel"><h3>📎 مركز الملفات والأدلة</h3><div class="row"><input id="fp" type="file" accept="image/*,application/pdf,audio/*" style="max-width:340px"/><button id="up" class="btn-blue">رفع</button></div>'+rows.map(f=>'<div style="padding:9px;border-bottom:1px solid #182640"><strong>'+f.file_name+'</strong> — <a href="/api/files/'+f.id+'/raw" target="_blank" style="color:var(--gold)">فتح</a></div>').join("")+'</div>';
    up.onclick=async()=>{const f=fp.files?.[0];if(!f)return;const b64=await new Promise((res,rej)=>{const r=new FileReader();r.onload=()=>res(r.result);r.onerror=rej;r.readAsDataURL(f);});await api("/api/files/upload",{method:"POST",body:JSON.stringify({file_name:f.name,mime_type:f.type,base64_data:b64})});openSec(sec);};return;
  }
  const {rows=[]}=await api("/api/security/login-history");
  view.innerHTML='<div class="panel"><h3>⚙️ سجل الدخول والأمان</h3><table><thead><tr><th>المستخدم</th><th>النتيجة</th><th>IP</th></tr></thead><tbody>'+rows.map(l=>'<tr><td>'+l.username+'</td><td>'+(l.success?'SUCCESS':'FAILED')+'</td><td>'+(l.ip_address||'-')+'</td></tr>').join("")+'</tbody></table></div>';
}
window.setRpt=async(id,status)=>{await api("/api/reports/"+id+"/status",{method:"PATCH",body:JSON.stringify({status})});openSec("reports");};
(async()=>{
  ME=(await api("/api/auth/me")).user;
  const isLeader = LEADER_ROLES.includes(ME.role);
  if (isLeader) {
    triggerAlert.style.display = "inline-block";
    stopAlertBtn.style.display = "inline-block";
  }
  meInfo.innerHTML='<strong>'+ME.username+'</strong> ('+ME.role+')<br/>'+ME.badge_number+' • '+ME.agent_code;
  dutyBtn.onclick=async()=>{const n=ME.duty_status==='ON_DUTY'?'OFF_DUTY':'ON_DUTY';await api("/api/directory/duty",{method:"PATCH",body:JSON.stringify({duty_status:n})});ME.duty_status=n;openSec("directory");};
  logoutBtn.onclick=async()=>{await api("/api/auth/logout",{method:"POST"});location.href="/";};
  toggleSide.onclick=()=>sidebar.classList.toggle("collapsed");
  globalSearch.oninput=e=>renderDirectory(e.target.value);
  triggerAlert.onclick=async()=>{
    muted = false;
    await startSiren();
    const m = prompt("نص نداء الطوارئ للجميع:","CODE RED — ALL UNITS RESPOND");
    if(!m)return;
    const loc = await getUserLocation();
    await api("/api/emergency/trigger",{method:"POST",body:JSON.stringify({message:m,...loc})}).catch(e=>alert(e.message));
  };
  enableAudioBtn.onclick=()=>{ muted = false; startSiren(); };
  muteBtn.onclick=()=>{ muted = !muted; if(muted){ stopSiren(); muteBtn.textContent="🔊 إلغاء الكتم"; } else { muteBtn.textContent="🔇 كتم مؤقت"; startSiren(); } };
  stopAlertBtn.onclick=async()=>{stopSiren();await api("/api/emergency/stop",{method:"POST"}).catch(e=>alert(e.message));};
  document.querySelectorAll(".nav-item").forEach(b=>b.onclick=()=>{document.querySelectorAll(".nav-item").forEach(x=>x.classList.remove("active"));b.classList.add("active");openSec(b.dataset.sec);});
  const es=new EventSource("/api/emergency/stream");
  es.onmessage=ev=>{
    const payload=JSON.parse(ev.data);
    if(payload.type==="alert"){
      const active=payload.active;clearInterval(alertInterval);
      if(!active){stopSiren();lastAlertId=null;alertOverlay.style.display="none";return;}
      alertOverlay.style.display="grid";
      alertMsg.textContent=active.message;
      const mapLink = (active.lat!=null && active.lng!=null)
        ? ' • <a href="https://maps.google.com/?q='+active.lat+','+active.lng+'" target="_blank" style="color:#fde047">Maps</a>'
        : '';
      alertMeta.innerHTML = 'المرسل: <strong>'+active.triggered_by_name+'</strong> ('+active.triggered_by_role+')<br/>الموقع المحدد: <strong>'+active.location_label+'</strong>'+mapLink;
      if(lastAlertId!==active.id){
        lastAlertId=active.id;
        muted=false;
        if("Notification" in window && Notification.permission==="granted"){
          try{new Notification("🚨 FBI EMERGENCY ALERT",{body:active.message+" — "+active.location_label});}catch(_){}
        }
      }
      startSiren();
      const end=new Date(active.expires_at).getTime();
      const tick=()=>{const s=Math.max(0,Math.floor((end-Date.now())/1000));alertTimer.textContent=String(Math.floor(s/60)).padStart(2,"0")+":"+String(s%60).padStart(2,"0");if(s<=0){clearInterval(alertInterval);stopSiren();alertOverlay.style.display="none";}};
      tick();alertInterval=setInterval(tick,1000);
    }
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
