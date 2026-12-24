const express = require("express");
const crypto = require("crypto");
const { Pool } = require("pg");

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL?.includes("localhost")
    ? false
    : { rejectUnauthorized: false },
});

const OWNER_USER = String(process.env.OWNER_USER || "owner").trim().toLowerCase();
const OWNER_PASS = String(process.env.OWNER_PASS || "FBI@2026");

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
      role TEXT NOT NULL DEFAULT 'AGENT',
      verified BOOLEAN NOT NULL DEFAULT TRUE,
      status TEXT NOT NULL DEFAULT 'ACTIVE',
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

  const existing = await pool.query(
    `SELECT id, password_hash, status FROM public.nc_users WHERE LOWER(username) = $1 LIMIT 1`,
    [OWNER_USER]
  );

  const ownerHash = hashPassword(OWNER_PASS);
  if (existing.rows.length === 0) {
    await pool.query(
      `INSERT INTO public.nc_users (username, full_name, password_hash, role, verified, status)
       VALUES ($1, 'National Owner', $2, 'OWNER', TRUE, 'ACTIVE')`,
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
  const tokenHash = hashSessionToken(token);

  await pool.query(
    `INSERT INTO public.nc_sessions (user_id, token_hash, expires_at)
     VALUES ($1, $2, NOW() + INTERVAL '7 days')`,
    [userId, tokenHash]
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
  const cookies = parseCookies(req);
  const token = cookies.nc_session;
  if (!token) return null;

  const q = await pool.query(
    `SELECT u.id, u.username, u.full_name, u.role, u.status
     FROM public.nc_sessions s
     JOIN public.nc_users u ON u.id = s.user_id
     WHERE s.token_hash = $1 AND s.expires_at > NOW() AND u.status = 'ACTIVE'
     LIMIT 1`,
    [hashSessionToken(token)]
  );
  return q.rows[0] || null;
}

async function requireAuth(req, res, next) {
  const user = await getSessionUser(req);
  if (!user) return res.status(401).json({ error: "Unauthenticated" });
  req.user = user;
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

// ==================== API: AUTH ====================
app.post("/api/auth/login", async (req, res) => {
  const username = String(req.body?.username || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  const ip =
    req.headers["x-forwarded-for"]?.toString().split(",")[0].trim() ||
    req.socket?.remoteAddress ||
    "unknown";

  try {
    const result = await pool.query(
      `SELECT id, username, full_name, password_hash, role, status
       FROM public.nc_users
       WHERE LOWER(username) = $1
       LIMIT 1`,
      [username]
    );

    const user = result.rows[0];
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
  const cookies = parseCookies(req);
  if (cookies.nc_session) {
    await pool.query(`DELETE FROM public.nc_sessions WHERE token_hash = $1`, [
      hashSessionToken(cookies.nc_session),
    ]);
  }
  res.clearCookie("nc_session", { path: "/" });
  return res.json({ ok: true });
});

app.get("/api/auth/me", requireAuth, (req, res) => {
  res.json({ ok: true, user: req.user });
});

// ==================== API: DASHBOARD DATA ====================
app.get("/api/dashboard/stats", requireAuth, async (_req, res) => {
  try {
    const [users, sessions, logins] = await Promise.all([
      pool.query(`SELECT COUNT(*)::int AS c FROM public.nc_users`),
      pool.query(`SELECT COUNT(*)::int AS c FROM public.nc_sessions WHERE expires_at > NOW()`),
      pool.query(`SELECT COUNT(*)::int AS c FROM public.nc_login_history`),
    ]);
    res.json({
      users: users.rows[0].c,
      sessions: sessions.rows[0].c,
      logins: logins.rows[0].c,
      uptime: Math.floor(process.uptime()),
    });
  } catch (e) {
    res.json({ users: 0, sessions: 0, logins: 0, uptime: Math.floor(process.uptime()) });
  }
});

app.get("/api/dashboard/users", requireAuth, async (_req, res) => {
  try {
    const q = await pool.query(
      `SELECT id, username, full_name, role, status, verified, created_at
       FROM public.nc_users ORDER BY id ASC LIMIT 100`
    );
    res.json({ rows: q.rows });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get("/api/dashboard/login-history", requireAuth, async (_req, res) => {
  try {
    const q = await pool.query(
      `SELECT * FROM public.nc_login_history ORDER BY created_at DESC LIMIT 50`
    );
    res.json({ rows: q.rows });
  } catch (e) {
    res.json({ rows: [] });
  }
});

app.get("/api/dashboard/audit-logs", requireAuth, async (_req, res) => {
  try {
    const q = await pool.query(`SELECT * FROM public.nc_audit_logs ORDER BY 1 DESC LIMIT 50`);
    res.json({ rows: q.rows });
  } catch (e) {
    res.json({ rows: [] });
  }
});

app.get("/api/dashboard/notifications", requireAuth, async (_req, res) => {
  try {
    const q = await pool.query(`SELECT * FROM public.nc_notifications ORDER BY 1 DESC LIMIT 30`);
    res.json({ rows: q.rows });
  } catch (e) {
    res.json({ rows: [] });
  }
});

// ==================== LOGIN PAGE ====================
app.get("/", (_req, res) => {
  res.type("html").send(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>FBI COMMAND — NATIONAL CONTROL</title>
  <style>
    * { box-sizing: border-box; }
    html, body {
      margin: 0; min-height: 100vh;
      font-family: Inter, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      color: #f3f4f6;
      background:
        radial-gradient(circle at 50% 42%, rgba(56, 65, 86, 0.35), rgba(16, 18, 24, 0.96) 72%),
        #151820;
    }
    .topbar { position: fixed; top: 14px; left: 16px; z-index: 10; }
    .brand-pill {
      display: inline-flex; align-items: center; padding: 8px 14px;
      border-radius: 6px; background: rgba(31, 34, 43, 0.92);
      border: 1px solid rgba(239, 68, 68, 0.55); color: #facc15;
      font-weight: 800; font-size: 13px; letter-spacing: 0.08em; text-transform: uppercase;
    }
    .stage { min-height: 100vh; display: grid; place-items: center; padding: 24px; }
    .card {
      width: 100%; max-width: 470px; padding: 34px 36px 32px;
      border-radius: 10px; background: rgba(29, 32, 41, 0.86);
      border: 1px solid rgba(239, 68, 68, 0.55);
      box-shadow: 0 24px 60px rgba(0, 0, 0, 0.55); backdrop-filter: blur(8px);
    }
    .card-title { margin: 0; color: #facc15; font-size: 20px; font-weight: 800; letter-spacing: 0.05em; }
    .card-sub { margin: 6px 0 28px; color: #cbd5e1; font-size: 12.5px; }
    .field { margin-bottom: 20px; }
    .field input {
      width: 100%; height: 44px; padding: 10px 12px; border: 0;
      border-bottom: 1.5px solid rgba(148, 163, 184, 0.45);
      border-radius: 4px 4px 0 0; background: rgba(18, 21, 29, 0.65);
      color: #f8fafc; font-size: 14px; outline: none;
    }
    .field input:focus { border-bottom-color: #ef4444; background: rgba(18, 21, 29, 0.9); }
    .btn-submit {
      width: 100%; height: 44px; margin-top: 6px; border: 0; border-radius: 5px;
      background: #ef4444; color: #fff; font-size: 14px; font-weight: 700; cursor: pointer;
    }
    .btn-submit:hover { background: #dc2626; }
    .msg { margin-top: 14px; min-height: 18px; font-size: 13px; color: #fca5a5; }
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
        <button id="submitBtn" class="btn-submit" type="submit">Sign In</button>
      </form>
      <div id="msg" class="msg"></div>
    </section>
  </main>
  <script>
    const form = document.getElementById("loginForm");
    const msg = document.getElementById("msg");
    form.addEventListener("submit", async (e) => {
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
      const data = await res.json().catch(() => ({}));
      if (!res.ok) { msg.textContent = data.error || "Login failed"; return; }
      window.location.href = "/overview";
    });
  </script>
</body>
</html>`);
});

// ==================== FULL COMMAND DASHBOARD (/overview) ====================
app.get("/overview", async (req, res) => {
  const user = await getSessionUser(req);
  if (!user) return res.redirect("/");

  res.type("html").send(`<!doctype html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>FBI COMMAND — لوحة التحكم</title>
  <style>
    :root {
      --bg: #0f1219; --panel: #171c26; --panel2: #1f2633;
      --border: rgba(239,68,68,.38); --red: #ef4444; --gold: #facc15;
      --green: #22c55e; --text: #f1f5f9; --muted: #94a3b8;
    }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); display: flex; min-height: 100vh; }

    /* Sidebar */
    .sidebar {
      width: 250px; background: #121620; border-left: 1px solid var(--border);
      display: flex; flex-direction: column; padding: 16px; gap: 6px; position: sticky; top: 0; height: 100vh;
    }
    .brand {
      padding: 12px; border: 1px solid var(--border); border-radius: 8px;
      background: #1a202c; color: var(--gold); font-weight: 800; text-align: center; letter-spacing: .06em; margin-bottom: 10px;
    }
    .nav-btn {
      width: 100%; text-align: right; padding: 11px 13px; border: 1px solid transparent;
      border-radius: 8px; background: transparent; color: var(--muted); font-size: 14px; font-weight: 600; cursor: pointer;
      display: flex; justify-content: space-between; align-items: center;
    }
    .nav-btn:hover { background: var(--panel); color: var(--text); }
    .nav-btn.active { background: rgba(239,68,68,.16); color: #fff; border-color: var(--border); }
    .sidebar-foot { margin-top: auto; border-top: 1px solid #263042; padding-top: 12px; }
    .user-chip { font-size: 12.5px; color: var(--muted); margin-bottom: 10px; }
    .user-chip strong { color: var(--gold); }
    .logout-btn { width: 100%; padding: 10px; border: 0; border-radius: 7px; background: var(--red); color: #fff; font-weight: 700; cursor: pointer; }

    /* Main */
    .main { flex: 1; padding: 24px; overflow-x: auto; }
    .topbar { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; border-bottom: 1px solid #252f42; padding-bottom: 12px; }
    .topbar h1 { margin: 0; font-size: 20px; color: var(--gold); }
    .status-dot { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: var(--green); background: rgba(34,197,94,.12); padding: 5px 10px; border-radius: 999px; }

    .section { display: none; }
    .section.active { display: block; }

    .grid-4 { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 14px; margin-bottom: 20px; }
    .stat-card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
    .stat-card .label { color: var(--muted); font-size: 12.5px; }
    .stat-card .val { font-size: 28px; font-weight: 800; margin-top: 6px; color: #fff; }

    .panel { background: var(--panel); border: 1px solid #283347; border-radius: 10px; padding: 18px; margin-bottom: 16px; }
    .panel h3 { margin: 0 0 12px; font-size: 15px; color: var(--gold); }

    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: right; padding: 10px; border-bottom: 1px solid #242e40; }
    th { color: var(--muted); font-weight: 600; }
    .badge { padding: 3px 8px; border-radius: 99px; font-size: 11px; font-weight: 700; }
    .b-ok { background: rgba(34,197,94,.16); color: #86efac; }
    .b-err { background: rgba(239,68,68,.18); color: #fca5a5; }
    .b-gold { background: rgba(250,204,21,.16); color: #fde047; }

    /* Classic Long Tactical Radio */
    .radio-layout { display: grid; grid-template-columns: 310px 1fr; gap: 22px; align-items: start; }
    .handset {
      width: 290px; margin: 0 auto; background: linear-gradient(180deg, #252b36 0%, #151921 100%);
      border: 2px solid #3a4457; border-radius: 26px; padding: 18px 18px 24px;
      box-shadow: 0 22px 50px rgba(0,0,0,.65), inset 0 1px 0 rgba(255,255,255,.08);
      position: relative;
    }
    .antenna {
      width: 18px; height: 95px; background: linear-gradient(90deg, #0b0d12, #2c3340, #0b0d12);
      border-radius: 8px 8px 0 0; margin: -110px auto 12px 24px; border: 1px solid #384152;
    }
    .speaker-grill {
      display: grid; gap: 5px; margin: 6px 0 14px; padding: 8px 12px;
      background: #0d1016; border-radius: 10px; border: 1px solid #2b3342;
    }
    .speaker-grill span { display: block; height: 4px; background: #262e3d; border-radius: 99px; }
    .radio-screen {
      background: #0d2318; border: 2px solid #1f4d35; border-radius: 10px;
      padding: 12px; color: #4ade80; font-family: ui-monospace, monospace; margin-bottom: 14px;
      box-shadow: inset 0 0 18px rgba(34,197,94,.18);
    }
    .radio-screen .r-title { font-size: 12px; font-weight: 800; color: #86efac; text-align: center; margin-bottom: 8px; }
    .radio-screen .r-freq { font-size: 24px; font-weight: 900; text-align: center; letter-spacing: .06em; }
    .radio-screen .r-meta { display: flex; justify-content: space-between; font-size: 11px; margin-top: 8px; color: #a7f3d0; }
    .ch-row { display: grid; grid-template-columns: repeat(5, 1fr); gap: 6px; margin-bottom: 14px; }
    .ch-btn {
      padding: 8px 0; border: 1px solid #374151; border-radius: 7px;
      background: #1b222e; color: #cbd5e1; font-weight: 700; cursor: pointer; font-size: 12px;
    }
    .ch-btn.active { background: #16a34a; border-color: #22c55e; color: #fff; }
    .ptt-btn {
      width: 100%; height: 64px; border-radius: 14px; border: 2px solid #b91c1c;
      background: linear-gradient(180deg, #ef4444, #b91c1c); color: #fff;
      font-size: 16px; font-weight: 900; cursor: pointer; letter-spacing: .04em;
      box-shadow: 0 6px 0 #7f1d1d; transition: transform .05s;
    }
    .ptt-btn:active, .ptt-btn.transmitting { transform: translateY(4px); box-shadow: 0 2px 0 #7f1d1d; background: #22c55e; border-color: #15803d; }
    .radio-log { max-height: 360px; overflow-y: auto; display: flex; flex-direction: column; gap: 8px; margin-bottom: 12px; }
    .r-msg { background: var(--panel2); border-right: 3px solid var(--gold); padding: 9px 12px; border-radius: 6px; font-size: 13px; }
    .r-msg .meta { font-size: 11px; color: var(--muted); margin-bottom: 3px; }
    .row-flex { display: flex; gap: 8px; }
    input[type="text"], select {
      background: #0f141e; border: 1px solid #334155; color: #fff; padding: 9px 11px; border-radius: 7px; flex: 1;
    }
    .btn { background: var(--red); color: #fff; border: 0; padding: 9px 16px; border-radius: 7px; font-weight: 700; cursor: pointer; }
    .btn-ghost { background: #253046; color: #e2e8f0; border: 1px solid #3a4966; }

    @media (max-width: 900px) {
      body { flex-direction: column; }
      .sidebar { width: 100%; height: auto; position: static; flex-direction: row; flex-wrap: wrap; }
      .brand, .sidebar-foot { width: 100%; }
      .nav-btn { width: auto; }
      .radio-layout { grid-template-columns: 1fr; }
      .antenna { margin-top: -40px; height: 50px; }
    }
  </style>
</head>
<body>
  <aside class="sidebar">
    <div class="brand">FBI COMMAND</div>
    <button class="nav-btn active" data-tab="overview">نظرة عامة <span>●</span></button>
    <button class="nav-btn" data-tab="radio">راديو مكتب التحقيقات <span>📡</span></button>
    <button class="nav-btn" data-tab="users">الأعضاء والرتب <span>👥</span></button>
    <button class="nav-btn" data-tab="cases">البلاغات والعمليات <span>🚨</span></button>
    <button class="nav-btn" data-tab="logins">سجل الدخول <span>🔐</span></button>
    <button class="nav-btn" data-tab="audit">سجل التدقيق <span>🧾</span></button>
    <button class="nav-btn" data-tab="notifications">التنبيهات <span>🔔</span></button>
    <button class="nav-btn" data-tab="settings">الصلاحيات والإعدادات <span>⚙️</span></button>

    <div class="sidebar-foot">
      <div class="user-chip">المستخدم: <strong>${user.username}</strong> (${user.role})</div>
      <button id="logoutBtn" class="logout-btn" type="button">تسجيل الخروج</button>
    </div>
  </aside>

  <main class="main">
    <div class="topbar">
      <h1 id="pageTitle">نظرة عامة — NATIONAL CONTROL</h1>
      <span class="status-dot">● النظام متصل</span>
    </div>

    <!-- 1. OVERVIEW -->
    <section id="tab-overview" class="section active">
      <div class="grid-4">
        <div class="stat-card"><div class="label">إجمالي الأعضاء</div><div class="val" id="stUsers">-</div></div>
        <div class="stat-card"><div class="label">الجلسات النشطة</div><div class="val" id="stSessions">-</div></div>
        <div class="stat-card"><div class="label">محاولات الدخول</div><div class="val" id="stLogins">-</div></div>
        <div class="stat-card"><div class="label">وقت التشغيل (ث)</div><div class="val" id="stUptime">-</div></div>
      </div>
      <div class="panel">
        <h3>ملخص سريع للعمليات</h3>
        <p style="color:var(--muted);margin:0">جميع الأقسام مربوطة ومفعّلة. استخدم القائمة الجانبية للتنقل بين الراديو الميداني، الأعضاء، البلاغات، وسجلات النظام.</p>
      </div>
    </section>

    <!-- 2. RADIO -->
    <section id="tab-radio" class="section">
      <div class="radio-layout">
        <div style="padding-top:95px">
          <div class="handset">
            <div class="antenna"></div>
            <div class="speaker-grill"><span></span><span></span><span></span><span></span></div>
            <div class="radio-screen">
              <div class="r-title">راديو مكتب التحقيقات العامه</div>
              <div class="r-freq" id="radioFreq">154.920</div>
              <div class="r-meta">
                <span id="radioChLabel">CH-1 العمليات</span>
                <span id="radioStatus">STANDBY</span>
              </div>
            </div>
            <div class="ch-row">
              <button class="ch-btn active" data-ch="1" data-freq="154.920" data-name="العمليات">CH1</button>
              <button class="ch-btn" data-ch="2" data-freq="155.475" data-name="الميدان">CH2</button>
              <button class="ch-btn" data-ch="3" data-freq="156.100" data-name="التحقيقات">CH3</button>
              <button class="ch-btn" data-ch="4" data-freq="158.730" data-name="الطوارئ">CH4</button>
              <button class="ch-btn" data-ch="5" data-freq="160.250" data-name="القيادة">CH5</button>
            </div>
            <button id="pttBtn" class="ptt-btn" type="button">اضغط للتحدث (PTT)</button>
          </div>
        </div>

        <div class="panel">
          <h3>سجل البرقيات اللاسلكية</h3>
          <div id="radioLog" class="radio-log"></div>
          <div class="row-flex">
            <input id="radioInput" type="text" placeholder="اكتب برقية قصيرة على القناة الحالية..." />
            <button id="radioSend" class="btn" type="button">إرسال</button>
          </div>
        </div>
      </div>
    </section>

    <!-- 3. USERS -->
    <section id="tab-users" class="section">
      <div class="panel">
        <h3>قائمة الأعضاء والرتب (public.nc_users)</h3>
        <table>
          <thead><tr><th>ID</th><th>اسم المستخدم</th><th>الاسم</th><th>الرتبة</th><th>الحالة</th></tr></thead>
          <tbody id="usersBody"></tbody>
        </table>
      </div>
    </section>

    <!-- 4. CASES -->
    <section id="tab-cases" class="section">
      <div class="panel">
        <h3>متابعة البلاغات الميدانية</h3>
        <div class="row-flex" style="margin-bottom:14px">
          <input id="caseTitle" type="text" placeholder="وصف البلاغ (مثال: رصد مركبة مشبوهة - القطاع الشمالي)" />
          <select id="casePriority" style="max-width:140px">
            <option value="عالي">عالي</option>
            <option value="متوسط" selected>متوسط</option>
            <option value="منخفض">منخفض</option>
          </select>
          <button id="addCaseBtn" class="btn" type="button">إضافة</button>
        </div>
        <table>
          <thead><tr><th>الرقم</th><th>البلاغ</th><th>الأولوية</th><th>الحالة</th><th>إجراء</th></tr></thead>
          <tbody id="casesBody"></tbody>
        </table>
      </div>
    </section>

    <!-- 5. LOGIN HISTORY -->
    <section id="tab-logins" class="section">
      <div class="panel">
        <h3>سجل محاولات الدخول (public.nc_login_history)</h3>
        <table>
          <thead><tr><th>المستخدم</th><th>النتيجة</th><th>IP</th><th>الوقت</th></tr></thead>
          <tbody id="loginsBody"></tbody>
        </table>
      </div>
    </section>

    <!-- 6. AUDIT LOGS -->
    <section id="tab-audit" class="section">
      <div class="panel">
        <h3>سجل التدقيق (public.nc_audit_logs)</h3>
        <pre id="auditBox" style="margin:0;color:#cbd5e1;white-space:pre-wrap;font-size:12px">جاري التحميل...</pre>
      </div>
    </section>

    <!-- 7. NOTIFICATIONS -->
    <section id="tab-notifications" class="section">
      <div class="panel">
        <h3>مركز التنبيهات (public.nc_notifications)</h3>
        <div id="notifBox" style="color:var(--muted)">جاري التحميل...</div>
      </div>
    </section>

    <!-- 8. SETTINGS -->
    <section id="tab-settings" class="section">
      <div class="panel">
        <h3>إعدادات وصلاحيات البوابة</h3>
        <table>
          <tbody>
            <tr><td>اسم البوابة</td><td><strong>FBI COMMAND — NATIONAL CONTROL</strong></td></tr>
            <tr><td>المستخدم الحالي</td><td>${user.username} (${user.role})</td></tr>
            <tr><td>حماية الجلسات</td><td><span class="badge b-ok">SHA-256 token_hash</span></td></tr>
            <tr><td>تشفير كلمات المرور</td><td><span class="badge b-ok">scrypt + timingSafeEqual</span></td></tr>
          </tbody>
        </table>
      </div>
    </section>
  </main>

  <script>
    const titles = {
      overview: "نظرة عامة — NATIONAL CONTROL",
      radio: "راديو مكتب التحقيقات العامه",
      users: "الأعضاء والرتب",
      cases: "البلاغات والعمليات",
      logins: "سجل الدخول",
      audit: "سجل التدقيق",
      notifications: "التنبيهات",
      settings: "الصلاحيات والإعدادات",
    };

    document.querySelectorAll(".nav-btn").forEach((btn) => {
      btn.onclick = () => {
        const tab = btn.dataset.tab;
        document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        document.querySelectorAll(".section").forEach((s) => s.classList.remove("active"));
        document.getElementById("tab-" + tab).classList.add("active");
        document.getElementById("pageTitle").textContent = titles[tab] || tab;
        if (tab === "users") loadUsers();
        if (tab === "logins") loadLogins();
        if (tab === "audit") loadAudit();
        if (tab === "notifications") loadNotifs();
      };
    });

    document.getElementById("logoutBtn").onclick = async () => {
      await fetch("/api/auth/logout", { method: "POST", credentials: "include" });
      window.location.href = "/";
    };

    async function loadStats() {
      const r = await fetch("/api/dashboard/stats").then((x) => x.json());
      document.getElementById("stUsers").textContent = r.users ?? 0;
      document.getElementById("stSessions").textContent = r.sessions ?? 0;
      document.getElementById("stLogins").textContent = r.logins ?? 0;
      document.getElementById("stUptime").textContent = r.uptime ?? 0;
    }

    async function loadUsers() {
      const r = await fetch("/api/dashboard/users").then((x) => x.json());
      document.getElementById("usersBody").innerHTML = (r.rows || []).map((u) =>
        "<tr><td>" + u.id + "</td><td><strong>" + u.username + "</strong></td><td>" +
        (u.full_name || "-") + "</td><td><span class='badge b-gold'>" + u.role +
        "</span></td><td><span class='badge " + (u.status === "ACTIVE" ? "b-ok" : "b-err") + "'>" + u.status + "</span></td></tr>"
      ).join("") || "<tr><td colspan='5'>لا توجد بيانات</td></tr>";
    }

    async function loadLogins() {
      const r = await fetch("/api/dashboard/login-history").then((x) => x.json());
      document.getElementById("loginsBody").innerHTML = (r.rows || []).map((l) =>
        "<tr><td>" + (l.username || "-") + "</td><td><span class='badge " + (l.success ? "b-ok" : "b-err") + "'>" +
        (l.success ? "نجاح" : "فشل") + "</span></td><td>" + (l.ip_address || "-") +
        "</td><td>" + (l.created_at ? new Date(l.created_at).toLocaleString("ar-SA") : "-") + "</td></tr>"
      ).join("") || "<tr><td colspan='4'>لا توجد محاولات</td></tr>";
    }

    async function loadAudit() {
      const r = await fetch("/api/dashboard/audit-logs").then((x) => x.json());
      document.getElementById("auditBox").textContent = r.rows?.length ? JSON.stringify(r.rows, null, 2) : "لا توجد سجلات تدقيق حالياً.";
    }

    async function loadNotifs() {
      const r = await fetch("/api/dashboard/notifications").then((x) => x.json());
      document.getElementById("notifBox").innerHTML = r.rows?.length
        ? r.rows.map((n) => "<div class='r-msg'>" + JSON.stringify(n) + "</div>").join("")
        : "لا توجد تنبيهات جديدة.";
    }

    // Radio logic
    let currentCh = "CH-1 العمليات";
    const radioLog = document.getElementById("radioLog");
    function addRadioMsg(sender, text) {
      const el = document.createElement("div");
      el.className = "r-msg";
      el.innerHTML = "<div class='meta'>" + sender + " • " + currentCh + " • " + new Date().toLocaleTimeString("ar-SA") + "</div><div>" + text + "</div>";
      radioLog.prepend(el);
    }
    addRadioMsg("القيادة", "تم فتح قناة الاتصال لراديو مكتب التحقيقات العامه.");

    document.querySelectorAll(".ch-btn").forEach((b) => {
      b.onclick = () => {
        document.querySelectorAll(".ch-btn").forEach((x) => x.classList.remove("active"));
        b.classList.add("active");
        document.getElementById("radioFreq").textContent = b.dataset.freq;
        currentCh = "CH-" + b.dataset.ch + " " + b.dataset.name;
        document.getElementById("radioChLabel").textContent = currentCh;
      };
    });

    const pttBtn = document.getElementById("pttBtn");
    const rStatus = document.getElementById("radioStatus");
    const setTx = (on) => {
      pttBtn.classList.toggle("transmitting", on);
      rStatus.textContent = on ? "ON AIR" : "STANDBY";
      rStatus.style.color = on ? "#fca5a5" : "#a7f3d0";
    };
    pttBtn.addEventListener("mousedown", () => setTx(true));
    pttBtn.addEventListener("mouseup", () => setTx(false));
    pttBtn.addEventListener("mouseleave", () => setTx(false));
    pttBtn.addEventListener("touchstart", (e) => { e.preventDefault(); setTx(true); });
    pttBtn.addEventListener("touchend", () => setTx(false));

    document.getElementById("radioSend").onclick = () => {
      const inp = document.getElementById("radioInput");
      if (!inp.value.trim()) return;
      addRadioMsg("${user.username}", inp.value.trim());
      inp.value = "";
    };

    // Cases logic
    let cases = [
      { id: "FBI-101", title: "متابعة بلاغ مراقبة ميدانية — المنطقة الوسطى", priority: "عالي", status: "قيد التنفيذ" },
    ];
    function renderCases() {
      document.getElementById("casesBody").innerHTML = cases.map((c, i) =>
        "<tr><td>" + c.id + "</td><td>" + c.title + "</td><td><span class='badge b-gold'>" + c.priority +
        "</span></td><td>" + c.status + "</td><td><button class='btn btn-ghost' onclick='toggleCase(" + i + ")'>تغيير الحالة</button></td></tr>"
      ).join("");
    }
    window.toggleCase = (i) => {
      cases[i].status = cases[i].status === "مغلق" ? "قيد التنفيذ" : "مغلق";
      renderCases();
    };
    document.getElementById("addCaseBtn").onclick = () => {
      const t = document.getElementById("caseTitle").value.trim();
      if (!t) return;
      cases.unshift({ id: "FBI-" + (101 + cases.length), title: t, priority: document.getElementById("casePriority").value, status: "جديد" });
      document.getElementById("caseTitle").value = "";
      renderCases();
    };

    renderCases();
    loadStats();
  </script>
</body>
</html>`);
});

const PORT = process.env.PORT || 3000;
initDB()
  .then(() => {
    app.listen(PORT, () => console.log(`FBI COMMAND running on port ${PORT}`));
  })
  .catch((err) => {
    console.error("DB init failed:", err);
    process.exit(1);
  });
