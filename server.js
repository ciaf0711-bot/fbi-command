const http = require("http");
const { Pool } = require("pg");
const crypto = require("crypto");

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

// تخزين الجلسات في الذاكرة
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
  if (!match) return null;
  return sessions.get(match[1]) || null;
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

  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_cases (
      id SERIAL PRIMARY KEY,
      case_code VARCHAR(30) NOT NULL,
      title TEXT NOT NULL,
      suspect TEXT DEFAULT 'غير محدد',
      status VARCHAR(20) NOT NULL DEFAULT 'OPEN',
      created_by VARCHAR(50),
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);

  // إنشاء حساب الأونر إذا لم يكن موجوداً
  const existing = await pool.query("SELECT id FROM fbi_users WHERE username = $1", [OWNER_USER]);
  if (existing.rows.length === 0) {
    await pool.query(
      "INSERT INTO fbi_users (username, password_hash, rank) VALUES ($1, $2, 'OWNER')",
      [OWNER_USER, hashPass(OWNER_PASS)]
    );
    console.log("Default OWNER account created:", OWNER_USER);
  }
}

const HTML_PAGE = `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>FBI COMMAND TERMINAL</title>
  <style>
    * { box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; }
    body { margin: 0; background: #0a0e17; color: #e2e8f0; min-height: 100vh; }
    .container { max-width: 1050px; margin: 0 auto; padding: 20px; }
    .card { background: #111827; border: 1px solid #1e293b; border-radius: 10px; padding: 20px; margin-bottom: 20px; }
    .header { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #1e293b; padding-bottom: 15px; margin-bottom: 20px; flex-wrap: wrap; gap: 10px; }
    .badge { background: #1d4ed8; color: #fff; padding: 4px 10px; border-radius: 6px; font-size: 12px; font-weight: bold; }
    .badge-owner { background: #b91c1c; }
    .badge-open { background: #059669; }
    .badge-closed { background: #475569; }
    input, select, button { padding: 10px 14px; border-radius: 6px; border: 1px solid #334155; background: #0f172a; color: #fff; font-size: 14px; }
    button { background: #2563eb; border: none; cursor: pointer; font-weight: 600; transition: 0.2s; }
    button:hover { background: #1d4ed8; }
    button.danger { background: #dc2626; }
    button.danger:hover { background: #b91c1c; }
    button.secondary { background: #334155; }
    .grid-form { display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 15px; }
    .grid-form input, .grid-form select { flex: 1; min-width: 150px; }
    table { width: 100%; border-collapse: collapse; margin-top: 10px; }
    th, td { padding: 12px; text-align: right; border-bottom: 1px solid #1e293b; }
    th { color: #94a3b8; font-size: 13px; }
    .tabs { display: flex; gap: 10px; margin-bottom: 20px; }
    .tab-btn { background: #1e293b; color: #cbd5e1; }
    .tab-btn.active { background: #2563eb; color: #fff; }
    .hidden { display: none; }
    #loginBox { max-width: 400px; margin: 12vh auto; }
    #loginBox input { width: 100%; margin-bottom: 12px; }
    #loginBox button { width: 100%; }
    .msg { color: #f87171; font-size: 13px; margin-top: 8px; }
  </style>
</head>
<body>
  <div id="loginBox" class="card">
    <h2 style="margin-top:0; text-align:center;">🛡️ FBI COMMAND TERMINAL</h2>
    <p style="text-align:center; color:#94a3b8; font-size:13px;">نظام إدارة القضايا والعملاء السري</p>
    <input id="loginUser" type="text" placeholder="اسم المستخدم" />
    <input id="loginPass" type="password" placeholder="كلمة المرور" />
    <button onclick="login()">تسجيل الدخول</button>
    <div id="loginErr" class="msg"></div>
  </div>

  <div id="app" class="container hidden">
    <div class="header">
      <div>
        <h2 style="margin:0;">🛡️ FBI COMMAND TERMINAL</h2>
        <span style="color:#94a3b8; font-size:13px;">مرحباً: <b id="meName"></b> — الرتبة: <span id="meRank" class="badge"></span></span>
      </div>
      <button class="secondary" onclick="logout()">تسجيل خروج</button>
    </div>

    <div class="tabs">
      <button id="tabCases" class="tab-btn active" onclick="showTab('cases')">📁 القضايا (Cases)</button>
      <button id="tabUsers" class="tab-btn hidden" onclick="showTab('users')">👥 إدارة الأعضاء (Owner)</button>
    </div>

    <div id="sectionCases" class="card">
      <h3>إضافة قضية جديدة</h3>
      <div class="grid-form">
        <input id="caseCode" placeholder="رقم القضية (مثال: FBI-101)" />
        <input id="caseTitle" placeholder="عنوان القضية" />
        <input id="caseSuspect" placeholder="المشتبه به" />
        <button onclick="addCase()">+ فتح قضية</button>
      </div>
      <table>
        <thead>
          <tr><th>الرمز</th><th>العنوان</th><th>المشتبه به</th><th>الحالة</th><th>بواسطة</th><th>إجراء</th></tr>
        </thead>
        <tbody id="casesTable"></tbody>
      </table>
    </div>

    <div id="sectionUsers" class="card hidden">
      <h3>إنشاء حساب عضو جديد</h3>
      <div class="grid-form">
        <input id="newUser" placeholder="اسم المستخدم" />
        <input id="newPass" type="password" placeholder="كلمة المرور" />
        <select id="newRank">
          <option value="CADET">CADET</option>
          <option value="AGENT">AGENT</option>
          <option value="SENIOR">SENIOR</option>
          <option value="SUPERVISOR">SUPERVISOR</option>
          <option value="COMMANDER">COMMANDER</option>
          <option value="OWNER">OWNER</option>
        </select>
        <button onclick="addUser()">+ إنشاء حساب</button>
      </div>
      <table>
        <thead>
          <tr><th>اسم المستخدم</th><th>الرتبة</th><th>تغيير الرتبة</th><th>حذف</th></tr>
        </thead>
        <tbody id="usersTable"></tbody>
      </table>
    </div>
  </div>

  <script>
    let currentUser = null;

    async function api(url, method = "GET", body = null) {
      const opts = { method, headers: { "Content-Type": "application/json" } };
      if (body) opts.body = JSON.stringify(body);
      const res = await fetch(url, opts);
      return { ok: res.ok, data: await res.json() };
    }

    async function checkMe() {
      const res = await api("/api/me");
      if (res.ok) {
        currentUser = res.data;
        document.getElementById("loginBox").classList.add("hidden");
        document.getElementById("app").classList.remove("hidden");
        document.getElementById("meName").innerText = currentUser.username;
        const rEl = document.getElementById("meRank");
        rEl.innerText = currentUser.rank;
        if (currentUser.rank === "OWNER") {
          rEl.classList.add("badge-owner");
          document.getElementById("tabUsers").classList.remove("hidden");
        }
        loadCases();
      }
    }

    async function login() {
      const username = document.getElementById("loginUser").value.trim();
      const password = document.getElementById("loginPass").value;
      const res = await api("/api/login", "POST", { username, password });
      if (!res.ok) {
        document.getElementById("loginErr").innerText = res.data.error || "بيانات خاطئة";
        return;
      }
      location.reload();
    }

    async function logout() {
      await api("/api/logout", "POST");
      location.reload();
    }

    function showTab(tab) {
      document.getElementById("sectionCases").classList.toggle("hidden", tab !== "cases");
      document.getElementById("sectionUsers").classList.toggle("hidden", tab !== "users");
      document.getElementById("tabCases").classList.toggle("active", tab === "cases");
      document.getElementById("tabUsers").classList.toggle("active", tab === "users");
      if (tab === "cases") loadCases();
      if (tab === "users") loadUsers();
    }

    async function loadCases() {
      const res = await api("/api/cases");
      const tb = document.getElementById("casesTable");
      tb.innerHTML = (res.data || []).map(c => \`
        <tr>
          <td><b>\${c.case_code}</b></td>
          <td>\${c.title}</td>
          <td>\${c.suspect}</td>
          <td><span class="badge \${c.status === 'OPEN' ? 'badge-open' : 'badge-closed'}">\${c.status}</span></td>
          <td>\${c.created_by}</td>
          <td>
            <button class="secondary" onclick="toggleCase(\${c.id}, '\${c.status === 'OPEN' ? 'CLOSED' : 'OPEN'}')">
              \${c.status === 'OPEN' ? 'إغلاق' : 'إعادة فتح'}
            </button>
            \${currentUser.rank === 'OWNER' ? \`<button class="danger" onclick="deleteCase(\${c.id})">حذف</button>\` : ''}
          </td>
        </tr>
      \`).join("");
    }

    async function addCase() {
      const case_code = document.getElementById("caseCode").value.trim();
      const title = document.getElementById("caseTitle").value.trim();
      const suspect = document.getElementById("caseSuspect").value.trim() || "غير محدد";
      if (!case_code || !title) return alert("اكتب رقم القضية والعنوان");
      await api("/api/cases", "POST", { case_code, title, suspect });
      document.getElementById("caseCode").value = "";
      document.getElementById("caseTitle").value = "";
      document.getElementById("caseSuspect").value = "";
      loadCases();
    }

    async function toggleCase(id, status) {
      await api("/api/cases/" + id, "PATCH", { status });
      loadCases();
    }

    async function deleteCase(id) {
      if (!confirm("متأكد من حذف القضية؟")) return;
      await api("/api/cases/" + id, "DELETE");
      loadCases();
    }

    async function loadUsers() {
      const res = await api("/api/users");
      const tb = document.getElementById("usersTable");
      const ranks = ["CADET", "AGENT", "SENIOR", "SUPERVISOR", "COMMANDER", "OWNER"];
      tb.innerHTML = (res.data || []).map(u => \`
        <tr>
          <td><b>\${u.username}</b></td>
          <td><span class="badge \${u.rank === 'OWNER' ? 'badge-owner' : ''}">\${u.rank}</span></td>
          <td>
            <select onchange="updateRank(\${u.id}, this.value)">
              \${ranks.map(r => \`<option value="\${r}" \${u.rank === r ? 'selected' : ''}>\${r}</option>\`).join("")}
            </select>
          </td>
          <td>\${u.username !== currentUser.username ? \`<button class="danger" onclick="deleteUser(\${u.id})">حذف</button>\` : '—'}</td>
        </tr>
      \`).join("");
    }

    async function addUser() {
      const username = document.getElementById("newUser").value.trim();
      const password = document.getElementById("newPass").value;
      const rank = document.getElementById("newRank").value;
      if (!username || !password) return alert("أدخل اسم المستخدم وكلمة المرور");
      const res = await api("/api/users", "POST", { username, password, rank });
      if (!res.ok) return alert(res.data.error);
      document.getElementById("newUser").value = "";
      document.getElementById("newPass").value = "";
      loadUsers();
    }

    async function updateRank(id, rank) {
      await api("/api/users/" + id, "PATCH", { rank });
      loadUsers();
    }

    async function deleteUser(id) {
      if (!confirm("متأكد من حذف الحساب؟")) return;
      await api("/api/users/" + id, "DELETE");
      loadUsers();
    }

    checkMe();
  </script>
</body>
</html>`;

const server = http.createServer(async (req, res) => {
  const url = req.url.split("?")[0];

  if (url === "/" && req.method === "GET") {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    return res.end(HTML_PAGE);
  }

  try {
    if (url === "/api/login" && req.method === "POST") {
      const { username, password } = await parseBody(req);
      const q = await pool.query("SELECT * FROM fbi_users WHERE username = $1", [username]);
      if (q.rows.length === 0 || q.rows[0].password_hash !== hashPass(password || "")) {
        return sendJson(res, 401, { error: "اسم المستخدم أو كلمة المرور غير صحيحة" });
      }
      const token = crypto.randomBytes(24).toString("hex");
      const user = { id: q.rows[0].id, username: q.rows[0].username, rank: q.rows[0].rank };
      sessions.set(token, user);
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Set-Cookie": `fbi_token=${token}; HttpOnly; Path=/; SameSite=Lax`
      });
      return res.end(JSON.stringify(user));
    }

    if (url === "/api/logout" && req.method === "POST") {
      res.writeHead(200, { "Set-Cookie": "fbi_token=; HttpOnly; Path=/; Max-Age=0" });
      return res.end(JSON.stringify({ ok: true }));
    }

    const session = getSession(req);
    if (!session) return sendJson(res, 401, { error: "Unauthorized" });

    if (url === "/api/me" && req.method === "GET") {
      return sendJson(res, 200, session);
    }

    // القضايا
    if (url === "/api/cases" && req.method === "GET") {
      const q = await pool.query("SELECT * FROM fbi_cases ORDER BY id DESC");
      return sendJson(res, 200, q.rows);
    }

    if (url === "/api/cases" && req.method === "POST") {
      const { case_code, title, suspect } = await parseBody(req);
      await pool.query(
        "INSERT INTO fbi_cases (case_code, title, suspect, created_by) VALUES ($1, $2, $3, $4)",
        [case_code, title, suspect, session.username]
      );
      return sendJson(res, 201, { ok: true });
    }

    if (url.startsWith("/api/cases/") && req.method === "PATCH") {
      const id = url.split("/").pop();
      const { status } = await parseBody(req);
      await pool.query("UPDATE fbi_cases SET status = $1 WHERE id = $2", [status, id]);
      return sendJson(res, 200, { ok: true });
    }

    if (url.startsWith("/api/cases/") && req.method === "DELETE") {
      if (session.rank !== "OWNER") return sendJson(res, 403, { error: "Forbidden" });
      const id = url.split("/").pop();
      await pool.query("DELETE FROM fbi_cases WHERE id = $1", [id]);
      return sendJson(res, 200, { ok: true });
    }

    // إدارة الأعضاء (للأونر فقط)
    if (url.startsWith("/api/users")) {
      if (session.rank !== "OWNER") return sendJson(res, 403, { error: "Forbidden" });

      if (url === "/api/users" && req.method === "GET") {
        const q = await pool.query("SELECT id, username, rank, created_at FROM fbi_users ORDER BY id ASC");
        return sendJson(res, 200, q.rows);
      }

      if (url === "/api/users" && req.method === "POST") {
        const { username, password, rank } = await parseBody(req);
        try {
          await pool.query(
            "INSERT INTO fbi_users (username, password_hash, rank) VALUES ($1, $2, $3)",
            [username, hashPass(password), rank || "CADET"]
          );
          return sendJson(res, 201, { ok: true });
        } catch {
          return sendJson(res, 400, { error: "اسم المستخدم موجود مسبقاً" });
        }
      }

      if (url.startsWith("/api/users/") && req.method === "PATCH") {
        const id = url.split("/").pop();
        const { rank } = await parseBody(req);
        await pool.query("UPDATE fbi_users SET rank = $1 WHERE id = $2", [rank, id]);
        return sendJson(res, 200, { ok: true });
      }

      if (url.startsWith("/api/users/") && req.method === "DELETE") {
        const id = url.split("/").pop();
        await pool.query("DELETE FROM fbi_users WHERE id = $1", [id]);
        return sendJson(res, 200, { ok: true });
      }
    }

    sendJson(res, 404, { error: "Not found" });
  } catch (err) {
    console.error("Server error:", err);
    sendJson(res, 500, { error: "Internal server error" });
  }
});

initDB()
  .then(() => {
    server.listen(PORT, () => {
      console.log(`FBI Terminal connected to PostgreSQL on port ${PORT}`);
    });
  })
  .catch((err) => {
    console.error("Database connection failed:", err.message);
    process.exit(1);
  });
