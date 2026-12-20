const http = require("http");
const fs = require("fs");
const path = require("path");
const { Pool } = require("pg");

const PORT = process.env.PORT || 3000;
const DATABASE_URL = process.env.DATABASE_URL;

if (!DATABASE_URL) {
  console.error("Missing DATABASE_URL environment variable.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.PGSSLMODE === "disable" ? false : { rejectUnauthorized: false }
});

function sendJSON(res, code, data) {
  res.writeHead(code, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(data));
}

function parseBody(req) {
  return new Promise((resolve) => {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      try {
        resolve(JSON.parse(body || "{}"));
      } catch {
        resolve({});
      }
    });
  });
}

async function initDB() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS agents (
      id SERIAL PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      callsign TEXT NOT NULL,
      rank TEXT NOT NULL DEFAULT 'CADET',
      status TEXT NOT NULL DEFAULT 'ACTIVE'
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS cases (
      id SERIAL PRIMARY KEY,
      code TEXT NOT NULL,
      summary TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'OPEN',
      created_by TEXT NOT NULL
    );
  `);

  const ownerUser = (process.env.OWNER_USER || "owner").trim();
  const ownerPass = process.env.OWNER_PASS || "FBI@2026";
  await pool.query(
    `
    INSERT INTO agents (username, password, callsign, rank, status)
    VALUES ($1, $2, 'DIRECTOR-01', 'OWNER', 'ACTIVE')
    ON CONFLICT (username) DO NOTHING;
    `,
    [ownerUser, ownerPass]
  );
}

const server = http.createServer(async (req, res) => {
  const url = (req.url || "/").split("?")[0];

  try {
    // تسجيل الدخول
    if (url === "/api/login" && req.method === "POST") {
      const { username, password } = await parseBody(req);
      const cleanUser = String(username || "").trim().toLowerCase();
      const result = await pool.query(
        "SELECT username, callsign, rank, status FROM agents WHERE LOWER(username) = $1 AND password = $2 LIMIT 1",
        [cleanUser, password]
      );
      if (!result.rows.length) {
        return sendJSON(res, 401, { error: "Invalid username or password." });
      }
      return sendJSON(res, 200, { user: result.rows[0] });
    }

    // جلب الأعضاء والقضايا
    if (url === "/api/data" && req.method === "GET") {
      const usersRes = await pool.query(
        "SELECT username, callsign, rank, status FROM agents ORDER BY id ASC"
      );
      const casesRes = await pool.query(
        "SELECT code, summary, status, created_by AS \"createdBy\" FROM cases ORDER BY id DESC"
      );
      return sendJSON(res, 200, { users: usersRes.rows, cases: casesRes.rows });
    }

    // إنشاء حساب عضو جديد (للأونر فقط)
    if (url === "/api/users" && req.method === "POST") {
      const { ownerUsername, ownerPassword, username, password, callsign, rank } =
        await parseBody(req);

      const ownerCheck = await pool.query(
        "SELECT rank FROM agents WHERE LOWER(username) = $1 AND password = $2 AND rank = 'OWNER' LIMIT 1",
        [String(ownerUsername || "").trim().toLowerCase(), ownerPassword]
      );
      if (!ownerCheck.rows.length) {
        return sendJSON(res, 403, { error: "Unauthorized: OWNER clearance required." });
      }

      const cleanUser = String(username || "").trim();
      if (!cleanUser || !password) {
        return sendJSON(res, 400, { error: "Username and password are required." });
      }

      const exists = await pool.query(
        "SELECT 1 FROM agents WHERE LOWER(username) = LOWER($1) LIMIT 1",
        [cleanUser]
      );
      if (exists.rows.length) {
        return sendJSON(res, 409, { error: "Username already exists." });
      }

      await pool.query(
        "INSERT INTO agents (username, password, callsign, rank, status) VALUES ($1, $2, $3, $4, 'ACTIVE')",
        [
          cleanUser,
          String(password),
          String(callsign || cleanUser).trim().toUpperCase(),
          rank || "CADET"
        ]
      );
      return sendJSON(res, 200, { ok: true });
    }

    // إضافة قضية جديدة
    if (url === "/api/cases" && req.method === "POST") {
      const { code, summary, createdBy } = await parseBody(req);
      if (!code || !summary) {
        return sendJSON(res, 400, { error: "Case code and summary are required." });
      }
      await pool.query(
        "INSERT INTO cases (code, summary, status, created_by) VALUES ($1, $2, 'OPEN', $3)",
        [String(code).trim().toUpperCase(), String(summary).trim(), createdBy || "SYSTEM"]
      );
      return sendJSON(res, 200, { ok: true });
    }

    // ملفات الواجهة الثابتة
    const safePath = url === "/" ? "index.html" : url.replace(/^\/+/, "");
    const filePath = path.join(__dirname, safePath);
    const ext = path.extname(filePath).toLowerCase();
    const types = {
      ".html": "text/html; charset=utf-8",
      ".js": "application/javascript; charset=utf-8",
      ".css": "text/css; charset=utf-8",
      ".json": "application/json; charset=utf-8"
    };

    if (fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
      res.writeHead(200, { "Content-Type": types[ext] || "application/octet-stream" });
      fs.createReadStream(filePath).pipe(res);
    } else {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not Found");
    }
  } catch (err) {
    console.error(err);
    sendJSON(res, 500, { error: "Database or server error." });
  }
});

initDB()
  .then(() => {
    server.listen(PORT, "0.0.0.0", () => {
      console.log(`FBI Terminal connected to PostgreSQL on port ${PORT}`);
    });
  })
  .catch((err) => {
    console.error("Failed to initialize database:", err);
    process.exit(1);
  });
