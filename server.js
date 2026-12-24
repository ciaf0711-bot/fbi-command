const express = require("express");
const crypto = require("crypto");
const path = require("path");
const fs = require("fs");
const { Pool } = require("pg");

const app = express();
app.use(express.json({ limit: "20mb" }));
app.use(express.urlencoded({ extended: true }));

const PUBLIC_DIR = path.join(__dirname, "public");
const UPLOAD_DIR = process.env.UPLOAD_DIR || path.join(__dirname, "uploads");
fs.mkdirSync(PUBLIC_DIR, { recursive: true });
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

app.use(
  express.static(PUBLIC_DIR, {
    etag: false,
    maxAge: 0,
    setHeaders: (res) => res.setHeader("Cache-Control", "no-store"),
  })
);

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
    console.error("Auth middleware error:", err);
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
      `INSERT INTO public.nc_login_history (username, success, ip_address)
       VALUES ($1, $2, $3)`,
      [username || "unknown", Boolean(success), ip]
    );
  } catch (e) {
    console.error("nc_login_history skipped:", e.message);
  }
}

// ================= AUTH ROUTES =================
app.post("/api/auth/login", async (req, res) => {
  const username = String(req.body?.username || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  const ip =
    req.headers["x-forwarded-for"]?.toString().split(",")[0].trim() ||
    req.socket?.remoteAddress ||
    "unknown";

  try {
    const r = await pool.query(
      `SELECT id, username, full_name, password_hash, role, status
       FROM public.nc_users WHERE LOWER(username) = $1 LIMIT 1`,
      [username]
    );
    const user = r.rows[0];
    let ok = false;
    if (user && typeof user.password_hash === "string" && user.password_hash.includes(":")) {
      try {
        ok = verifyPassword(password, user.password_hash);
      } catch {
        ok = false;
      }
    }
    await logLoginAttempt(username, ok, ip);
    if (!ok) return res.status(401).json({ error: "Invalid username or password" });
    if (user.status !== "ACTIVE") return res.status(403).json({ error: "Account is not active" });

    await createSession(req, res, user.id);
    return res.json({
      ok: true,
      user: { id: user.id, username: user.username, full_name: user.full_name, role: user.role },
    });
  } catch (err) {
    console.error("Login error:", err);
    return res.status(500).json({ error: err.message || "Internal server error" });
  }
});

app.post("/api/auth/logout", async (req, res) => {
  try {
    const token = parseCookies(req).nc_session;
    if (token) {
      await pool.query(`DELETE FROM public.nc_sessions WHERE token_hash = $1`, [
        hashSessionToken(token),
      ]);
    }
    res.clearCookie("nc_session", { path: "/" });
    res.json({ ok: true });
  } catch (err) {
    console.error("Logout error:", err);
    res.status(500).json({ error: "Logout failed" });
  }
});

app.get("/api/auth/me", requireAuth, (req, res) => res.json({ ok: true, user: req.user }));

// ================= DIRECTORY & BADGE =================
app.get("/api/directory", requireAuth, async (_req, res) => {
  try {
    const q = await pool.query(
      `SELECT id, username, full_name, role, status,
              COALESCE(badge_number, 'FBI-' || LPAD(id::text, 4, '0')) AS badge_number,
              COALESCE(agent_code, 'AGT-' || LPAD(id::text, 2, '0')) AS agent_code,
              COALESCE(division, 'General Command') AS division,
              COALESCE(duty_status, 'OFF_DUTY') AS duty_status
       FROM public.nc_users ORDER BY id ASC`
    );
    res.json({ rows: q.rows });
  } catch (err) {
    console.error("Directory error:", err);
    res.status(500).json({ error: "Failed to load directory" });
  }
});

app.patch("/api/directory/duty", requireAuth, async (req, res) => {
  try {
    const nextStatus = req.body?.duty_status === "ON_DUTY" ? "ON_DUTY" : "OFF_DUTY";
    await pool.query(`UPDATE public.nc_users SET duty_status = $1 WHERE id = $2`, [
      nextStatus,
      req.user.id,
    ]);
    res.json({ ok: true, duty_status: nextStatus });
  } catch (err) {
    console.error("Duty update error:", err);
    res.status(500).json({ error: "Failed to update duty status" });
  }
});

// ================= CASES =================
app.get("/api/cases", requireAuth, async (_req, res) => {
  const q = await pool
    .query(`SELECT * FROM public.nc_cases ORDER BY created_at DESC LIMIT 100`)
    .catch(() => ({ rows: [] }));
  res.json({ rows: q.rows });
});

app.post("/api/cases", requireAuth, async (req, res) => {
  try {
    const caseNumber = "CASE-" + Date.now().toString().slice(-6);
    const q = await pool.query(
      `INSERT INTO public.nc_cases (case_number, title, investigator_id, division, details, related_persons, notes, status)
       VALUES ($1,$2,$3,$4,$5,$6,$7,'OPEN') RETURNING *`,
      [
        caseNumber,
        req.body.title,
        req.user.id,
        req.body.division || req.user.division,
        req.body.details || "",
        req.body.related_persons || "",
        req.body.notes || "",
      ]
    );
    res.status(201).json(q.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ================= REPORTS =================
app.get("/api/reports", requireAuth, async (_req, res) => {
  const q = await pool
    .query(`SELECT * FROM public.nc_reports ORDER BY id DESC LIMIT 100`)
    .catch(() => ({ rows: [] }));
  res.json({ rows: q.rows });
});

app.post("/api/reports", requireAuth, async (req, res) => {
  try {
    const num = "RPT-" + Date.now().toString().slice(-6);
    const q = await pool.query(
      `INSERT INTO public.nc_reports (report_number, title, author_id, division, report_type, details, related_persons, notes, status)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'PENDING REVIEW') RETURNING *`,
      [
        num,
        req.body.title,
        req.user.id,
        req.body.division || req.user.division,
        req.body.report_type || "Incident Report",
        req.body.details || "",
        req.body.related_persons || "",
        req.body.notes || "",
      ]
    );
    res.status(201).json(q.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch("/api/reports/:id/status", requireAuth, requireRole("SUPERVISOR"), async (req, res) => {
  const allowed = ["PENDING REVIEW", "UNDER REVIEW", "APPROVED", "REJECTED", "ARCHIVED"];
  if (!allowed.includes(req.body?.status)) return res.status(400).json({ error: "Invalid status" });
  const q = await pool.query(`UPDATE public.nc_reports SET status = $1 WHERE id = $2 RETURNING *`, [
    req.body.status,
    req.params.id,
  ]);
  res.json(q.rows[0] || {});
});

// ================= TASKS =================
app.get("/api/tasks", requireAuth, async (_req, res) => {
  const q = await pool
    .query(`SELECT * FROM public.nc_tasks ORDER BY id DESC LIMIT 100`)
    .catch(() => ({ rows: [] }));
  res.json({ rows: q.rows });
});

app.post("/api/tasks", requireAuth, async (req, res) => {
  try {
    const q = await pool.query(
      `INSERT INTO public.nc_tasks (title, description, assigned_to, assigned_by, division, priority, status)
       VALUES ($1,$2,$3,$4,$5,$6,'ASSIGNED') RETURNING *`,
      [
        req.body.title,
        req.body.description || "",
        req.body.assigned_to || null,
        req.user.id,
        req.body.division || req.user.division,
        req.body.priority || "MEDIUM",
      ]
    );
    res.status(201).json(q.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch("/api/tasks/:id/status", requireAuth, async (req, res) => {
  const allowed = ["NEW", "ASSIGNED", "IN PROGRESS", "COMPLETED", "CANCELLED"];
  if (!allowed.includes(req.body?.status)) return res.status(400).json({ error: "Invalid status" });
  const q = await pool.query(`UPDATE public.nc_tasks SET status = $1 WHERE id = $2 RETURNING *`, [
    req.body.status,
    req.params.id,
  ]);
  res.json(q.rows[0] || {});
});

// ================= RECORDS =================
app.get("/api/records", requireAuth, async (_req, res) => {
  const q = await pool
    .query(`SELECT * FROM public.nc_records ORDER BY id DESC LIMIT 100`)
    .catch(() => ({ rows: [] }));
  res.json({ rows: q.rows });
});

app.post("/api/records", requireAuth, async (req, res) => {
  try {
    const code = "REC-" + Date.now().toString().slice(-6);
    const q = await pool.query(
      `INSERT INTO public.nc_records (record_code, category, subject_name, summary, status, created_by)
       VALUES ($1,$2,$3,$4,'ACTIVE',$5) RETURNING *`,
      [code, req.body.category || "PERSON", req.body.subject_name, req.body.summary || "", req.user.id]
    );
    res.status(201).json(q.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ================= FIELD OPS =================
app.get("/api/field-ops", requireAuth, async (_req, res) => {
  const q = await pool
    .query(`SELECT * FROM public.nc_field_ops ORDER BY id DESC LIMIT 50`)
    .catch(() => ({ rows: [] }));
  res.json({ rows: q.rows });
});

app.post("/api/field-ops", requireAuth, async (req, res) => {
  try {
    const code = "OP-" + Date.now().toString().slice(-5);
    const q = await pool.query(
      `INSERT INTO public.nc_field_ops (op_code, sector, lead_agent, objective, status)
       VALUES ($1,$2,$3,$4,'ACTIVE') RETURNING *`,
      [code, req.body.sector || "Sector A", req.user.username, req.body.objective || ""]
    );
    res.status(201).json(q.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ================= EQUIPMENT (OWNER EXCLUSIVE WRITE) =================
app.get("/api/equipment", requireAuth, async (_req, res) => {
  const q = await pool
    .query(`SELECT * FROM public.nc_equipment ORDER BY id DESC`)
    .catch(() => ({ rows: [] }));
  res.json({ rows: q.rows });
});

app.post("/api/equipment", requireAuth, requireOwner, async (req, res) => {
  try {
    const assetCode = "EQ-" + Date.now().toString().slice(-5);
    const q = await pool.query(
      `INSERT INTO public.nc_equipment (asset_code, name, description, category, image_url, division, status)
       VALUES ($1,$2,$3,$4,$5,$6,'AVAILABLE') RETURNING *`,
      [
        assetCode,
        req.body.name,
        req.body.description || "",
        req.body.category || "Tactical",
        req.body.image_url || "",
        req.body.division || "General Command",
      ]
    );
    res.status(201).json(q.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete("/api/equipment/:id", requireAuth, requireOwner, async (req, res) => {
  await pool.query(`DELETE FROM public.nc_equipment WHERE id = $1`, [req.params.id]);
  res.json({ ok: true });
});

// ================= FILES (PERSISTENT STORAGE) =================
app.post("/api/files/upload", requireAuth, async (req, res) => {
  try {
    const {
      file_name,
      mime_type,
      base64_data,
      entity_type = "GENERAL",
      entity_id = "",
    } = req.body || {};
    if (!file_name || !base64_data) {
      return res.status(400).json({ error: "Missing file payload" });
    }
    const cleanName = path.basename(String(file_name)).replace(/[^a-zA-Z0-9._-]/g, "_");
    const savedName = `${Date.now()}-${crypto.randomBytes(4).toString("hex")}-${cleanName}`;
    const fullPath = path.join(UPLOAD_DIR, savedName);

    const raw = String(base64_data).includes(",")
      ? String(base64_data).split(",")[1]
      : String(base64_data);
    const buf = Buffer.from(raw, "base64");
    if (!buf.length || buf.length > 15 * 1024 * 1024) {
      return res.status(400).json({ error: "Invalid or oversized file (max 15MB)" });
    }

    fs.writeFileSync(fullPath, buf);
    const q = await pool.query(
      `INSERT INTO public.nc_attachments (entity_type, entity_id, file_name, mime_type, file_size, storage_path, uploaded_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING *`,
      [
        entity_type,
        String(entity_id),
        cleanName,
        mime_type || "application/octet-stream",
        buf.length,
        savedName,
        req.user.id,
      ]
    );
    res.status(201).json(q.rows[0]);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get("/api/files", requireAuth, async (_req, res) => {
  const q = await pool
    .query(`SELECT * FROM public.nc_attachments ORDER BY id DESC LIMIT 100`)
    .catch(() => ({ rows: [] }));
  res.json({ rows: q.rows });
});

app.get("/api/files/:id/raw", requireAuth, async (req, res) => {
  const q = await pool.query(`SELECT * FROM public.nc_attachments WHERE id = $1 LIMIT 1`, [
    req.params.id,
  ]);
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
  const q = await pool
    .query(`SELECT * FROM public.nc_radio_messages ORDER BY id DESC LIMIT 40`)
    .catch(() => ({ rows: [] }));
  res.json({ rows: q.rows });
});

app.post("/api/radio", requireAuth, async (req, res) => {
  try {
    const q = await pool.query(
      `INSERT INTO public.nc_radio_messages (channel, sender_username, message)
       VALUES ($1,$2,$3) RETURNING *`,
      [req.body.channel || "CH-1 OPS", req.user.username, String(req.body.message || "").slice(0, 300)]
    );
    res.status(201).json(q.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ================= GLOBAL EMERGENCY ALERT (SSE + SERVER TIMER) =================
const alertClients = new Set();

function broadcastAlert(payload) {
  const data = `data: ${JSON.stringify(payload)}\n\n`;
  for (const client of alertClients) client.write(data);
}

app.get("/api/emergency/stream", requireAuth, async (req, res) => {
  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache");
  res.setHeader("Connection", "keep-alive");
  res.flushHeaders?.();
  alertClients.add(res);

  const active = await pool
    .query(
      `SELECT * FROM public.nc_emergency_alerts
       WHERE stopped_at IS NULL AND expires_at > NOW()
       ORDER BY id DESC LIMIT 1`
    )
    .catch(() => ({ rows: [] }));

  res.write(`data: ${JSON.stringify({ active: active.rows[0] || null })}\n\n`);
  req.on("close", () => alertClients.delete(res));
});

app.post("/api/emergency/trigger", requireAuth, requireRole("DEPARTMENT_HEAD"), async (req, res) => {
  try {
    const msg = String(req.body?.message || "ALL UNITS RESPOND IMMEDIATELY — CODE RED").trim();
    const q = await pool.query(
      `INSERT INTO public.nc_emergency_alerts (triggered_by, triggered_by_name, message, expires_at)
       VALUES ($1,$2,$3, NOW() + INTERVAL '10 minutes') RETURNING *`,
      [req.user.id, req.user.full_name || req.user.username, msg]
    );
    broadcastAlert({ active: q.rows[0] });
    res.status(201).json(q.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post("/api/emergency/stop", requireAuth, requireRole("DEPARTMENT_HEAD"), async (req, res) => {
  try {
    await pool.query(
      `UPDATE public.nc_emergency_alerts SET stopped_at = NOW(), stopped_by = $1
       WHERE stopped_at IS NULL AND expires_at > NOW()`,
      [req.user.id]
    );
    broadcastAlert({ active: null });
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ================= LOGS =================
app.get("/api/security/login-history", requireAuth, async (_req, res) => {
  const q = await pool
    .query(`SELECT * FROM public.nc_login_history ORDER BY created_at DESC LIMIT 50`)
    .catch(() => ({ rows: [] }));
  res.json({ rows: q.rows });
});

// ================= PAGES =================
app.get("/", (_req, res) => {
  res.type("html").send(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" /><meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>FBI COMMAND — NATIONAL CONTROL</title>
  <style>
    *{box-sizing:border-box}
    html,body{margin:0;min-height:100vh;font-family:Inter,system-ui,sans-serif;color:#f3f4f6;background:radial-gradient(circle at 50% 42%,rgba(56,65,86,.35),rgba(16,18,24,.96) 72%),#151820}
    .topbar{position:fixed;top:14px;left:16px}
    .brand-pill{padding:8px 14px;border-radius:6px;background:rgba(31,34,43,.92);border:1px solid rgba(239,68,68,.55);color:#facc15;font-weight:800;font-size:13px;letter-spacing:.08em}
    .stage{min-height:100vh;display:grid;place-items:center;padding:24px}
    .card{width:100%;max-width:470px;padding:34px 36px 32px;border-radius:10px;background:rgba(29,32,41,.86);border:1px solid rgba(239,68,68,.55);box-shadow:0 24px 60px rgba(0,0,0,.55)}
    .card-title{margin:0;color:#facc15;font-size:20px;font-weight:800}
    .card-sub{margin:6px 0 28px;color:#cbd5e1;font-size:12.5px}
    .field{margin-bottom:20px}
    .field input{width:100%;height:44px;padding:10px 12px;border:0;border-bottom:1.5px solid rgba(148,163,184,.45);border-radius:4px 4px 0 0;background:rgba(18,21,29,.65);color:#fff;font-size:14px;outline:none}
    .field input:focus{border-bottom-color:#ef4444}
    .btn-submit{width:100%;height:44px;border:0;border-radius:5px;background:#ef4444;color:#fff;font-weight:700;cursor:pointer}
    .msg{margin-top:14px;font-size:13px;color:#fca5a5}
  </style>
</head>
<body>
  <header class="topbar"><span class="brand-pill">FBI COMMAND</span></header>
  <main class="stage">
    <section class="card">
      <h1 class="card-title">FBI COMMAND</h1>
      <p class="card-sub">NATIONAL CONTROL — Independent Web Portal</p>
      <form id="loginForm">
        <div class="field"><input id="username" placeholder="Username" required /></div>
        <div class="field"><input id="password" type="password" placeholder="Password" required /></div>
        <button class="btn-submit" type="submit">Sign In</button>
      </form>
      <div id="msg" class="msg"></div>
    </section>
  </main>
  <script>
    const msg = document.getElementById("msg");
    document.getElementById("loginForm").onsubmit = async (e) => {
      e.preventDefault();
      msg.textContent = "";
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "include",
        body: JSON.stringify({
          username: document.getElementById("username").value.trim(),
          password: document.getElementById("password").value,
        }),
      });
      const d = await res.json().catch(() => ({}));
      if (!res.ok) {
        msg.textContent = d.error || "Login failed";
        return;
      }
      location.href = "/overview";
    };
  </script>
</body>
</html>`);
});

app.get("/overview", async (req, res) => {
  try {
    const user = await getSessionUser(req);
    if (!user) return res.redirect("/");
    const htmlPath = path.join(PUBLIC_DIR, "overview.html");
    if (!fs.existsSync(htmlPath)) {
      return res.status(500).send("Missing public/overview.html");
    }
    res.setHeader("Cache-Control", "no-store");
    return res.sendFile(htmlPath);
  } catch (err) {
    console.error("GET /overview failed:", err);
    return res.status(500).send("Internal server error");
  }
});

const PORT = process.env.PORT || 3000;
initDB()
  .then(() => app.listen(PORT, () => console.log(`FBI COMMAND running on ${PORT}`)))
  .catch((err) => {
    console.error("DB init failed:", err);
    process.exit(1);
  });
