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
  if (!storedHash || typeof storedHash !== "string" || !storedHash.includes(":")) {
    return false;
  }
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

  const tokenHash = hashSessionToken(token);

  const q = await pool.query(
    `SELECT u.id, u.username, u.full_name, u.role, u.status
     FROM public.nc_sessions s
     JOIN public.nc_users u ON u.id = s.user_id
     WHERE s.token_hash = $1 AND s.expires_at > NOW() AND u.status = 'ACTIVE'
     LIMIT 1`,
    [tokenHash]
  );

  return q.rows[0] || null;
}

async function logLoginAttempt(username, success, ip) {
  try {
    await pool.query(
      `INSERT INTO public.nc_login_history (username, success, ip_address)
       VALUES ($1, $2, $3)`,
      [username || "unknown", Boolean(success), ip]
    );
  } catch (e) {
    console.error("nc_login_history insert skipped:", e.message, e.routine || "");
  }
}

// إنشاء حساب جديد
app.post("/api/auth/register", async (req, res) => {
  const username = String(req.body?.username || "").trim().toLowerCase();
  const fullName = String(req.body?.full_name || username || "Agent").trim();
  const password = String(req.body?.password || "");

  if (!/^[a-z0-9_]{3,24}$/.test(username)) {
    return res
      .status(400)
      .json({ error: "Username must be 3-24 chars (a-z, 0-9, _)" });
  }
  if (password.length < 6) {
    return res
      .status(400)
      .json({ error: "Password must be at least 6 characters" });
  }

  try {
    const dup = await pool.query(
      `SELECT id FROM public.nc_users WHERE LOWER(username) = $1 LIMIT 1`,
      [username]
    );
    if (dup.rows.length > 0) {
      return res.status(409).json({ error: "Username already exists" });
    }

    const created = await pool.query(
      `INSERT INTO public.nc_users (username, full_name, password_hash, role, verified, status)
       VALUES ($1, $2, $3, 'AGENT', TRUE, 'ACTIVE')
       RETURNING id, username, full_name, role`,
      [username, fullName, hashPassword(password)]
    );

    const user = created.rows[0];
    await createSession(req, res, user.id);

    return res.status(201).json({ ok: true, user });
  } catch (err) {
    console.error("Register error:", err);
    return res.status(500).json({ error: "Registration failed" });
  }
});

// تسجيل الدخول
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
      } catch (hashErr) {
        console.error("Hash verify failed:", hashErr.message);
        ok = false;
      }
    }

    await logLoginAttempt(username, ok, ip);

    if (!ok) {
      return res.status(401).json({ error: "Invalid username or password" });
    }
    if (user.status !== "ACTIVE") {
      return res.status(403).json({ error: "Account is not active" });
    }

    await createSession(req, res, user.id);
    return res.json({
      ok: true,
      user: {
        id: user.id,
        username: user.username,
        full_name: user.full_name,
        role: user.role,
      },
    });
  } catch (err) {
    console.error("Login error:", err);
    return res.status(500).json({ error: err.message || "Internal server error" });
  }
});

// فحص الجلسة الحالية
app.get("/api/auth/me", async (req, res) => {
  const user = await getSessionUser(req);
  if (!user) return res.status(401).json({ error: "Unauthenticated" });
  return res.json({ ok: true, user });
});

// تسجيل الخروج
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

// صفحة الدخول بنفس تصميم الصورة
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
      margin: 0;
      min-height: 100vh;
      font-family: Inter, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      color: #f3f4f6;
      background:
        radial-gradient(circle at 50% 42%, rgba(56, 65, 86, 0.35), rgba(16, 18, 24, 0.96) 72%),
        #151820;
    }
    .topbar {
      position: fixed;
      top: 14px;
      left: 16px;
      z-index: 10;
    }
    .brand-pill {
      display: inline-flex;
      align-items: center;
      padding: 8px 14px;
      border-radius: 6px;
      background: rgba(31, 34, 43, 0.92);
      border: 1px solid rgba(239, 68, 68, 0.55);
      color: #facc15;
      font-weight: 800;
      font-size: 13px;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      box-shadow: 0 8px 24px rgba(0, 0, 0, 0.35);
    }
    .stage {
      min-height: 100vh;
      display: grid;
      place-items: center;
      padding: 24px;
    }
    .card {
      width: 100%;
      max-width: 470px;
      padding: 34px 36px 32px;
      border-radius: 10px;
      background: rgba(29, 32, 41, 0.86);
      border: 1px solid rgba(239, 68, 68, 0.55);
      box-shadow: 0 24px 60px rgba(0, 0, 0, 0.55);
      backdrop-filter: blur(8px);
    }
    .card-title {
      margin: 0;
      color: #facc15;
      font-size: 20px;
      font-weight: 800;
      letter-spacing: 0.05em;
      text-transform: uppercase;
    }
    .card-sub {
      margin: 6px 0 28px;
      color: #cbd5e1;
      font-size: 12.5px;
      letter-spacing: 0.02em;
    }
    .field {
      margin-bottom: 20px;
    }
    .field input {
      width: 100%;
      height: 44px;
      padding: 10px 12px;
      border: 0;
      border-bottom: 1.5px solid rgba(148, 163, 184, 0.45);
      border-radius: 4px 4px 0 0;
      background: rgba(18, 21, 29, 0.65);
      color: #f8fafc;
      font-size: 14px;
      outline: none;
      transition: border-color 0.15s ease, background 0.15s ease;
    }
    .field input::placeholder {
      color: #cbd5e1;
      opacity: 0.9;
    }
    .field input:focus {
      border-bottom-color: #ef4444;
      background: rgba(18, 21, 29, 0.9);
    }
    .btn-submit {
      width: 100%;
      height: 44px;
      margin-top: 6px;
      border: 0;
      border-radius: 5px;
      background: #ef4444;
      color: #ffffff;
      font-size: 14px;
      font-weight: 700;
      letter-spacing: 0.02em;
      cursor: pointer;
      transition: background 0.15s ease, transform 0.05s ease;
    }
    .btn-submit:hover {
      background: #dc2626;
    }
    .btn-submit:active {
      transform: translateY(1px);
    }
    .btn-submit:disabled {
      opacity: 0.65;
      cursor: not-allowed;
    }
    .msg {
      margin-top: 14px;
      min-height: 18px;
      font-size: 13px;
      color: #fca5a5;
    }
    .msg.ok {
      color: #86efac;
    }
  </style>
</head>
<body>
  <header class="topbar">
    <span class="brand-pill">FBI COMMAND</span>
  </header>

  <main class="stage">
    <section class="card">
      <h1 class="card-title">FBI COMMAND</h1>
      <p class="card-sub">NATIONAL CONTROL — Independent Web Portal</p>

      <form id="loginForm" autocomplete="on">
        <div class="field">
          <input
            id="username"
            name="username"
            type="text"
            placeholder="Username"
            required
          />
        </div>
        <div class="field">
          <input
            id="password"
            name="password"
            type="password"
            placeholder="Password"
            required
          />
        </div>
        <button id="submitBtn" class="btn-submit" type="submit">Sign In</button>
      </form>

      <div id="msg" class="msg" role="alert"></div>
    </section>
  </main>

  <script>
    const form = document.getElementById("loginForm");
    const btn = document.getElementById("submitBtn");
    const msg = document.getElementById("msg");

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      msg.textContent = "";
      msg.className = "msg";

      const username = document.getElementById("username").value.trim();
      const password = document.getElementById("password").value;

      btn.disabled = true;
      btn.textContent = "Signing In...";

      try {
        const res = await fetch("/api/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          credentials: "include",
          body: JSON.stringify({ username, password }),
        });

        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          msg.textContent = data.error || "Invalid username or password";
          return;
        }

        msg.textContent = "Authenticated. Redirecting...";
        msg.classList.add("ok");
        window.location.href = "/overview";
      } catch (_err) {
        msg.textContent = "Network error while signing in";
      } finally {
        btn.disabled = false;
        btn.textContent = "Sign In";
      }
    });
  </script>
</body>
</html>`);
});

// صفحة نظرة عامة بسيطة بعد الدخول (عدّلها أو اربط لوحتك هنا)
app.get("/overview", async (req, res) => {
  const user = await getSessionUser(req);
  if (!user) return res.redirect("/");

  res.type("html").send(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Overview — FBI COMMAND</title>
  <style>
    body{margin:0;font-family:system-ui;background:#151820;color:#f3f4f6;display:grid;place-items:center;min-height:100vh}
    .box{padding:28px 32px;border-radius:10px;background:#1d2029;border:1px solid rgba(239,68,68,.55);max-width:440px;width:92vw}
    .accent{color:#facc15;font-weight:800}
    button{margin-top:18px;padding:10px 16px;border:0;border-radius:6px;background:#ef4444;color:#fff;font-weight:700;cursor:pointer}
  </style>
</head>
<body>
  <div class="box">
    <div class="accent">FBI COMMAND — OVERVIEW</div>
    <p>Signed in as <strong>${user.username}</strong> (${user.role})</p>
    <button id="logoutBtn" type="button">Sign Out</button>
  </div>
  <script>
    document.getElementById("logoutBtn").onclick = async () => {
      await fetch("/api/auth/logout", { method: "POST", credentials: "include" });
      window.location.href = "/";
    };
  </script>
</body>
</html>`);
});

const PORT = process.env.PORT || 3000;
initDB()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`FBI COMMAND — NATIONAL CONTROL running on port ${PORT}`);
    });
  })
  .catch((err) => {
    console.error("DB init failed:", err);
    process.exit(1);
  });
