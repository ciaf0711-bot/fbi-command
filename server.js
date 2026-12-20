const http = require("http");
const fs = require("fs");
const path = require("path");

const PORT = process.env.PORT || 3000;
const DB_FILE = path.join(__dirname, "data.json");

// الحساب الافتراضي للأونر (تقدر تغيره من هنا أو من Variables في Railway)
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

const server = http.createServer(async (req, res) => {
  const url = (req.url || "/").split("?")[0];

  // تسجيل الدخول
  if (url === "/api/login" && req.method === "POST") {
    const { username, password } = await parseBody(req);
    const db = loadDB();
    const user = db.users.find(
      (u) =>
        u.username.toLowerCase() === String(username || "").trim().toLowerCase() &&
        u.password === password
    );
    if (!user) {
      return sendJSON(res, 401, { error: "Invalid username or password." });
    }
    return sendJSON(res, 200, {
      user: {
        username: user.username,
        callsign: user.callsign,
        rank: user.rank,
        status: user.status
      }
    });
  }

  // جلب البيانات (الأعضاء والقضايا)
  if (url === "/api/data" && req.method === "GET") {
    const db = loadDB();
    return sendJSON(res, 200, {
      users: db.users.map(({ password, ...rest }) => rest),
      cases: db.cases
    });
  }

  // إنشاء حساب عضو جديد (للأونر فقط)
  if (url === "/api/users" && req.method === "POST") {
    const { ownerUsername, ownerPassword, username, password, callsign, rank } =
      await parseBody(req);
    const db = loadDB();
    const owner = db.users.find(
      (u) =>
        u.username.toLowerCase() === String(ownerUsername || "").trim().toLowerCase() &&
        u.password === ownerPassword &&
        u.rank === "OWNER"
    );
    if (!owner) {
      return sendJSON(res, 403, { error: "Unauthorized: OWNER clearance required." });
    }

    const cleanUser = String(username || "").trim();
    if (!cleanUser || !password) {
      return sendJSON(res, 400, { error: "Username and password are required." });
    }
    if (db.users.some((u) => u.username.toLowerCase() === cleanUser.toLowerCase())) {
      return sendJSON(res, 409, { error: "Username already exists." });
    }

    db.users.push({
      username: cleanUser,
      password: String(password),
      callsign: String(callsign || cleanUser).trim().toUpperCase(),
      rank: rank || "CADET",
      status: "ACTIVE"
    });
    saveDB(db);
    return sendJSON(res, 200, { ok: true });
  }

  // إضافة قضية جديدة
  if (url === "/api/cases" && req.method === "POST") {
    const { code, summary, createdBy } = await parseBody(req);
    if (!code || !summary) {
      return sendJSON(res, 400, { error: "Case code and summary are required." });
    }
    const db = loadDB();
    db.cases.unshift({
      code: String(code).trim().toUpperCase(),
      summary: String(summary).trim(),
      status: "OPEN",
      createdBy: createdBy || "SYSTEM"
    });
    saveDB(db);
    return sendJSON(res, 200, { ok: true });
  }

  // تقديم ملفات الواجهة الثابتة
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
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`FBI Terminal running on port ${PORT}`);
});
