const http = require("http");
const fs = require("fs");
const path = require("path");

const PORT = process.env.PORT || 3000;
const DB_FILE = path.join(__dirname, "data.json");

// الحساب الافتراضي للأونر (تقدر تغيّره من هنا أو من إعدادات Railway)
const DEFAULT_OWNER = {
  username: process.env.OWNER_USER || "owner",
  password: process.env.OWNER_PASS || "FBI@2026",
  callsign: "DIRECTOR-01",
  rank: "OWNER",
  status: "ACTIVE"
};

function loadDB() {
  if (!fs.existsSync(DB_FILE)) {
    const initial = { users: [DEFAULT_OWNER], cases: [] };
    fs.writeFileSync(DB_FILE, JSON.stringify(initial, null, 2));
    return initial;
  }
  return JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
}

function saveDB(db) {
  fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
}

function sendJSON(res, code, data) {
  res.writeHead(code, { "Content-Type": "application/json" });
  res.end(JSON.stringify(data));
}

function parseBody(req) {
  return new Promise((resolve) => {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      try { resolve(JSON.parse(body || "{}")); }
      catch { resolve({}); }
    });
  });
}

const server = http.createServer(async (req, res) => {
  const url = req.url.split("?")[0];

  // --- API تسجيل الدخول ---
  if (url === "/api/login" && req.method === "POST") {
    const { username, password } = await parseBody(req);
    const db = loadDB();
    const user = db.users.find(
      (u) => u.username.toLowerCase() === String(username || "").toLowerCase() && u.password === password
    );
    if (!user) return sendJSON(res, 401, { error: "اسم المستخدم أو كلمة المرور غير صحيحة" });
    return sendJSON(res, 200, {
      user: { username: user.username, callsign: user.callsign, rank: user.rank, status: user.status }
    });
  }

  // --- API جلب الأعضاء والقضايا ---
  if (url === "/api/data" && req.method === "GET") {
    const db = loadDB();
    return sendJSON(res, 200, {
      users: db.users.map(({ password, ...rest }) => rest),
      cases: db.cases
    });
  }

  // --- API إنشاء حساب جديد (للأونر فقط) ---
  if (url === "/api/users" && req.method === "POST") {
    const { ownerUsername, ownerPassword, username, password, callsign, rank } = await parseBody(req);
    const db = loadDB();
    const owner = db.users.find(
      (u) => u.username.toLowerCase() === String(ownerUsername || "").toLowerCase() && u.password === ownerPassword && u.rank === "OWNER"
    );
    if (!owner) return sendJSON(res, 403, { error: "صلاحية غير مصرح بها (للأونر فقط)" });

    if (!username || !password) return sendJSON(res, 400, { error: "أدخل اسم المستخدم وكلمة المرور" });
    if (db.users.some((u) => u.username.toLowerCase() === username.toLowerCase())) {
      return sendJSON(res, 409, { error: "اسم المستخدم موجود مسبقاً" });
    }

    db.users.push({
      username: username.trim(),
      password,
      callsign: (callsign || username).toUpperCase(),
      rank: rank || "CADET",
      status: "ACTIVE"
    });
    saveDB(db);
    return sendJSON(res, 200, { ok: true });
  }

  // --- API إضافة قضية جديدة ---
  if (url === "/api/cases" && req.method === "POST") {
    const { code, summary, createdBy } = await parseBody(req);
    const db = loadDB();
    db.cases.unshift({ code, summary, status: "OPEN", createdBy });
    saveDB(db);
    return sendJSON(res, 200, { ok: true });
  }

  // --- تشغيل ملفات الموقع الثابتة ---
  let filePath = path.join(__dirname, url === "/" ? "index.html" : url);
  const ext = path.extname(filePath);
  const types = { ".html": "text/html", ".js": "application/javascript", ".css": "text/css", ".json": "application/json" };

  if (fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
    res.writeHead(200, { "Content-Type": types[ext] || "text/plain" });
    fs.createReadStream(filePath).pipe(res);
  } else {
    res.writeHead(404);
    res.end("Not Found");
  }
});

server.listen(PORT, () => console.log(`FBI Terminal running on port ${PORT}`));

let session = null;
const $ = (id) => document.getElementById(id);

function startClock() {
  setInterval(() => {
    const el = $("utcClock");
    if (el) el.textContent = new Date().toISOString().slice(11, 19) + " UTC";
  }, 1000);
}

function setAuthError(msg) {
  const box = $("authError");
  box.textContent = msg || "";
  box.classList.toggle("hidden", !msg);
}

async function refreshData() {
  const res = await fetch("/api/data");
  const data = await res.json();

  $("statAgents").textContent = data.users.length;
  $("statCases").textContent = data.cases.length;

  $("rosterBody").innerHTML = data.users
    .map(
      (u) => `<tr>
        <td class="mono">${u.callsign}</td>
        <td>${u.username}</td>
        <td><span class="rank-pill">${u.rank}</span></td>
        <td>${u.status}</td>
      </tr>`
    )
    .join("");

  $("casesBody").innerHTML = data.cases
    .map(
      (c) => `<tr>
        <td class="mono">${c.code}</td>
        <td>${c.summary}</td>
        <td>${c.status}</td>
      </tr>`
    )
    .join("");
}

function bindTabs() {
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const tab = btn.dataset.tab;
      if (tab === "accounts" && session?.rank !== "OWNER") return;
      document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b === btn));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${tab}`));
      $("tabTitle").textContent = btn.textContent.trim();
    });
  });
}

function boot() {
  startClock();
  bindTabs();

  $("loginForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    setAuthError("");
    const username = $("loginEmail").value.trim();
    const password = $("loginPassword").value;

    const res = await fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password })
    });
    const data = await res.json();
    if (!res.ok) return setAuthError(data.error || "Login failed");

    session = { ...data.user, password };
    $("sessionEmail").textContent = session.username;
    $("sessionRank").textContent = session.rank;
    $("statRole").textContent = session.rank;
    $("connStatus").textContent = "ONLINE // RAILWAY";

    const isOwner = session.rank === "OWNER";
    document.querySelectorAll(".owner-only").forEach((el) => el.classList.toggle("hidden", !isOwner));

    $("authView").classList.add("hidden");
    $("appView").classList.remove("hidden");
    refreshData();
  });

  $("logoutBtn").addEventListener("click", () => {
    session = null;
    $("appView").classList.add("hidden");
    $("authView").classList.remove("hidden");
  });

  $("caseForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    await fetch("/api/cases", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        code: $("caseCode").value.trim().toUpperCase(),
        summary: $("caseSummary").value.trim(),
        createdBy: session.username
      })
    });
    e.target.reset();
    refreshData();
  });

  $("createAccountForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const msg = $("provisionMsg");
    const res = await fetch("/api/users", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ownerUsername: session.username,
        ownerPassword: session.password,
        callsign: $("newCallsign").value.trim(),
        username: $("newEmail").value.trim(),
        password: $("newPassword").value,
        rank: $("newRank").value
      })
    });
    const data = await res.json();
    msg.textContent = res.ok ? "تم إنشاء حساب العضو بنجاح!" : data.error;
    msg.classList.remove("hidden");
    if (res.ok) {
      e.target.reset();
      refreshData();
    }
  });
}

boot();
