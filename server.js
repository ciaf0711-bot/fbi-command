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

async function logAudit(actor, action, details = "") {
  try {
    await pool.query(
      "INSERT INTO fbi_audit_logs (actor, action, details) VALUES ($1, $2, $3)",
      [actor, action, details]
    );
  } catch (e) {
    console.error("Audit log error:", e.message);
  }
}

async function sendPrivateMsg(toUser, title, body) {
  try {
    await pool.query(
      "INSERT INTO fbi_messages (to_username, title, body) VALUES ($1, $2, $3)",
      [toUser, title, body]
    );
  } catch (e) {
    console.error("Message error:", e.message);
  }
}

async function initDB() {
  // الجداول الأساسية (آمنة مع بياناتك القديمة)
  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_users (
      id SERIAL PRIMARY KEY,
      username VARCHAR(50) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      rank VARCHAR(30) NOT NULL DEFAULT 'CADET',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);

  // أعمدة الهوية والتهيئة الجديدة (تضاف تلقائياً لو ما كانت موجودة)
  await pool.query(`ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS full_name TEXT DEFAULT '';`);
  await pool.query(`ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS badge_number VARCHAR(30) DEFAULT '';`);
  await pool.query(`ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS division VARCHAR(50) DEFAULT 'FIELD OPS';`);
  await pool.query(`ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS id_photo TEXT DEFAULT '';`);
  await pool.query(`ALTER TABLE fbi_users ADD COLUMN IF NOT EXISTS onboarded BOOLEAN DEFAULT FALSE;`);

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

  // سجل التدقيق السري (الأونر فقط)
  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_audit_logs (
      id SERIAL PRIMARY KEY,
      actor VARCHAR(50) NOT NULL,
      action VARCHAR(80) NOT NULL,
      details TEXT DEFAULT '',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);

  // إعدادات التطبيق (الاسم، اللون، رابط التدريب)
  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_settings (
      key VARCHAR(50) PRIMARY KEY,
      value TEXT NOT NULL
    );
  `);

  // قسم العملاء السريين (Undercover)
  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_undercover (
      id SERIAL PRIMARY KEY,
      agent_username VARCHAR(50) NOT NULL,
      cover_name VARCHAR(80) NOT NULL,
      target_org VARCHAR(100) NOT NULL,
      status VARCHAR(25) NOT NULL DEFAULT 'ACTIVE',
      notes TEXT DEFAULT '',
      created_by VARCHAR(50),
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);

  // صندوق الرسائل الخاص (الخاص داخل التطبيق)
  await pool.query(`
    CREATE TABLE IF NOT EXISTS fbi_messages (
      id SERIAL PRIMARY KEY,
      to_username VARCHAR(50) NOT NULL,
      title TEXT NOT NULL,
      body TEXT NOT NULL,
      is_read BOOLEAN DEFAULT FALSE,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);

  // إعدادات افتراضية
  const defaults = [
    ["app_name", "FBI COMMAND TERMINAL"],
    ["theme_color", "#2563eb"],
    ["training_media_url", ""],
    ["training_notes", "مرحباً بك في الوكالة. شاهد التعليمات ثم أنشئ هويتك الفدرالية الرسمية."]
  ];
  for (const [k, v] of defaults) {
    await pool.query(
      "INSERT INTO fbi_settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING",
      [k, v]
    );
  }

  // حساب الأونر
  const existing = await pool.query("SELECT id FROM fbi_users WHERE username = $1", [OWNER_USER]);
  if (existing.rows.length === 0) {
    await pool.query(
      "INSERT INTO fbi_users (username, password_hash, rank, full_name, badge_number, division, onboarded) VALUES ($1, $2, 'OWNER', 'Director', 'FBI-0001', 'HIGH COMMAND', TRUE)",
      [OWNER_USER, hashPass(OWNER_PASS)]
    );
    console.log("Default OWNER account created:", OWNER_USER);
  } else {
    // ضمان أن الأونر ما يعلق في شاشة التدريب
    await pool.query("UPDATE fbi_users SET onboarded = TRUE WHERE username = $1 AND onboarded IS NULL", [OWNER_USER]);
  }
}

async function getSettings() {
  const q = await pool.query("SELECT key, value FROM fbi_settings");
  const obj = {
    app_name: "FBI COMMAND TERMINAL",
    theme_color: "#2563eb",
    training_media_url: "",
    training_notes: ""
  };
  for (const r of q.rows) obj[r.key] = r.value;
  return obj;
}

const HTML_PAGE = `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>FBI COMMAND TERMINAL</title>
  <style>
    :root {
      --accent: #2563eb;
      --bg: #070b14;
      --panel: #0f172a;
      --panel-2: #111827;
      --border: #1e293b;
      --text: #e2e8f0;
      --muted: #94a3b8;
    }
    * { box-sizing: border-box; font-family: system-ui, -apple-system, 'Segoe UI', sans-serif; }
    body { margin: 0; background: var(--bg); color: var(--text); min-height: 100vh; }
    .hidden { display: none !important; }
    input, select, textarea, button {
      padding: 10px 14px; border-radius: 8px; border: 1px solid #334155;
      background: #0b1120; color: #fff; font-size: 14px; outline: none;
    }
    input:focus, select:focus, textarea:focus { border-color: var(--accent); }
    button {
      background: var(--accent); border: none; cursor: pointer; font-weight: 600; transition: 0.2s;
    }
    button:hover { filter: brightness(1.12); }
    button.secondary { background: #1e293b; color: #e2e8f0; border: 1px solid #334155; }
    button.danger { background: #dc2626; }
    .card {
      background: var(--panel); border: 1px solid var(--border);
      border-radius: 12px; padding: 20px; margin-bottom: 18px;
    }
    .login-wrap {
      min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px;
      background: radial-gradient(circle at top, color-mix(in srgb, var(--accent) 22%, transparent), var(--bg) 55%);
    }
    #loginBox { width: 100%; max-width: 410px; }
    #loginBox input, #loginBox button { width: 100%; margin-bottom: 12px; }
    .layout { display: grid; grid-template-columns: 250px 1fr; min-height: 100vh; }
    @media (max-width: 820px) { .layout { grid-template-columns: 1fr; } }
    .sidebar {
      background: var(--panel-2); border-left: 1px solid var(--border); padding: 18px;
      display: flex; flex-direction: column; gap: 8px;
    }
    .brand {
      padding: 12px; border-radius: 10px; background: #0b1120; border: 1px solid var(--border);
      border-right: 4px solid var(--accent); margin-bottom: 12px;
    }
    .brand h2 { margin: 0; font-size: 16px; letter-spacing: 0.5px; }
    .brand small { color: var(--muted); font-size: 12px; }
    .nav-btn {
      width: 100%; text-align: right; background: transparent; color: #cbd5e1;
      border: 1px solid transparent; padding: 11px 12px; border-radius: 8px;
      display: flex; justify-content: space-between; align-items: center;
    }
    .nav-btn:hover { background: #1e293b; }
    .nav-btn.active { background: var(--accent); color: #fff; }
    .main { padding: 22px; overflow-x: auto; }
    .badge {
      display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 11px;
      font-weight: 700; background: var(--accent); color: #fff;
    }
    .badge-owner { background: #b91c1c; }
    .badge-open, .badge-active { background: #059669; }
    .badge-closed, .badge-extracted { background: #475569; }
    .badge-compromised { background: #dc2626; }
    .grid-form { display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 15px; }
    .grid-form > * { flex: 1; min-width: 150px; }
    .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 18px; }
    .kpi { background: #0b1120; border: 1px solid var(--border); border-top: 3px solid var(--accent); border-radius: 10px; padding: 14px; }
    .kpi .num { font-size: 24px; font-weight: 800; margin-top: 4px; }
    .kpi .lbl { font-size: 12px; color: var(--muted); }
    table { width: 100%; border-collapse: collapse; margin-top: 8px; }
    th, td { padding: 11px; text-align: right; border-bottom: 1px solid var(--border); font-size: 13px; }
    th { color: var(--muted); font-size: 12px; }
    .id-card {
      max-width: 440px; border-radius: 14px; padding: 20px; color: #fff;
      background: linear-gradient(135deg, #0b1120 0%, #172554 60%, var(--accent) 160%);
      border: 1px solid color-mix(in srgb, var(--accent) 60%, #fff 15%);
      box-shadow: 0 12px 30px rgba(0,0,0,0.45);
    }
    .id-card-top { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid rgba(255,255,255,0.2); padding-bottom: 10px; margin-bottom: 14px; }
    .id-card-body { display: flex; gap: 14px; align-items: center; }
    .id-photo {
      width: 78px; height: 96px; border-radius: 8px; object-fit: cover;
      border: 2px solid rgba(255,255,255,0.35); background: #0f172a;
      display: flex; align-items: center; justify-content: center; font-size: 32px; flex-shrink: 0;
    }
    .msg-item { background: #0b1120; border: 1px solid var(--border); border-right: 4px solid var(--accent); border-radius: 8px; padding: 14px; margin-bottom: 10px; }
    .msg-item.unread { border-right-color: #f59e0b; }
    .msg-body { white-space: pre-wrap; color: #cbd5e1; font-size: 13px; margin-top: 6px; line-height: 1.6; }
    .err { color: #f87171; font-size: 13px; margin-top: 6px; }
    .ok { color: #34d399; font-size: 13px; margin-top: 6px; }
  </style>
</head>
<body>

  <!-- شاشة تسجيل الدخول -->
  <div id="loginView" class="login-wrap">
    <div id="loginBox" class="card">
      <h2 id="loginTitle" style="margin:0 0 6px; text-align:center;">🛡️ FBI COMMAND TERMINAL</h2>
      <p style="text-align:center; color:var(--muted); font-size:13px; margin:0 0 18px;">بوابة الدخول الآمنة للعملاء والقيادة</p>
      <input id="loginUser" placeholder="اسم المستخدم" />
      <input id="loginPass" type="password" placeholder="كلمة المرور" />
      <button onclick="login()">تسجيل الدخول للطرفية</button>
      <div id="loginErr" class="err"></div>
    </div>
  </div>

  <!-- معالج التدريب وتوليد الهوية لأول دخول -->
  <div id="onboardView" class="login-wrap hidden">
    <div class="card" style="max-width:600px; width:100%;">
      <h2 style="margin-top:0;">🎓 التهيئة الفدرالية وإصدار الهوية الرسمية</h2>
      <p id="onboardNotes" style="color:var(--muted); font-size:14px; line-height:1.6;"></p>
      <div id="onboardMedia" style="margin:14px 0;"></div>
      <hr style="border-color:var(--border); margin:16px 0;" />
      <h4 style="margin:0 0 10px;">أكمل بياناتك لإنشاء هويتك الرسمية (توصلك نسخة في الخاص)</h4>
      <div class="grid-form">
        <input id="obFullName" placeholder="الاسم الكامل / اسم العميل" />
        <select id="obDivision">
          <option value="FIELD OPS">العمليات الميدانية (FIELD OPS)</option>
          <option value="INTELLIGENCE">الاستخبارات (INTELLIGENCE)</option>
          <option value="UNDERCOVER">الأندركفر (UNDERCOVER)</option>
          <option value="CYBER UNIT">الوحدة السيبرانية (CYBER UNIT)</option>
          <option value="SWAT / TACTICAL">التكتيكي (TACTICAL)</option>
        </select>
      </div>
      <input id="obPhoto" style="width:100%; margin-bottom:12px;" placeholder="رابط صورة الهوية (اختياري - URL)" />
      <button style="width:100%;" onclick="completeOnboarding()">✅ إتمام التدريب وإصدار الهوية</button>
      <div id="obErr" class="err"></div>
    </div>
  </div>

  <!-- التطبيق الرئيسي -->
  <div id="appView" class="layout hidden">
    <aside class="sidebar">
      <div class="brand">
        <h2 id="brandName">FBI COMMAND</h2>
        <small id="meSummary">...</small>
      </div>
      <button class="nav-btn active" data-tab="dash" onclick="showTab('dash')">📊 لوحة القيادة</button>
      <button class="nav-btn" data-tab="cases" onclick="showTab('cases')">📁 القضايا (Cases)</button>
      <button class="nav-btn" data-tab="undercover" onclick="showTab('undercover')">🕵️ العملاء السريين (Undercover)</button>
      <button class="nav-btn" data-tab="idcard" onclick="showTab('idcard')">🪪 هويتي الفدرالية</button>
      <button class="nav-btn" data-tab="inbox" onclick="showTab('inbox')">
        <span>✉️ الخاص (الرسائل)</span>
        <span id="unreadBadge" class="badge hidden" style="background:#f59e0b; color:#000;">0</span>
      </button>

      <!-- أقسام الأونر فقط -->
      <div id="ownerNav" class="hidden" style="margin-top:10px; border-top:1px solid var(--border); padding-top:10px;">
        <small style="color:var(--muted); padding:0 8px; display:block; margin-bottom:6px;">صلاحيات الأونر فقط</small>
        <button class="nav-btn" data-tab="users" onclick="showTab('users')">👥 إدارة الأعضاء</button>
        <button class="nav-btn" data-tab="logs" onclick="showTab('logs')">📜 سجل التدقيق (Logs)</button>
        <button class="nav-btn" data-tab="settings" onclick="showTab('settings')">⚙️ إعدادات التطبيق</button>
      </div>

      <button class="secondary" style="margin-top:auto;" onclick="logout()">🚪 تسجيل خروج</button>
    </aside>

    <main class="main">
      <!-- لوحة القيادة -->
      <section id="tab-dash">
        <h2 style="margin-top:0;">لوحة القيادة</h2>
        <div class="kpis">
          <div class="kpi"><div class="lbl">إجمالي القضايا</div><div class="num" id="kpiCases">0</div></div>
          <div class="kpi"><div class="lbl">القضايا المفتوحة</div><div class="num" id="kpiOpen">0</div></div>
          <div class="kpi"><div class="lbl">مهام الأندركفر النشطة</div><div class="num" id="kpiUC">0</div></div>
          <div class="kpi"><div class="lbl">الرسائل غير المقروءة</div><div class="num" id="kpiMsg">0</div></div>
        </div>
        <div class="card">
          <h3 style="margin-top:0;">ملخص بطاقتك الحالية</h3>
          <div id="dashCardPreview"></div>
        </div>
      </section>

      <!-- القضايا -->
      <section id="tab-cases" class="hidden">
        <div class="card">
          <h3 style="margin-top:0;">فتح قضية جديدة</h3>
          <div class="grid-form">
            <input id="caseCode" placeholder="رمز القضية (مثال: FBI-101)" />
            <input id="caseTitle" placeholder="عنوان القضية" />
            <input id="caseSuspect" placeholder="المشتبه به" />
            <button onclick="addCase()">+ فتح قضية</button>
          </div>
          <table>
            <thead><tr><th>الرمز</th><th>العنوان</th><th>المشتبه به</th><th>الحالة</th><th>بواسطة</th><th>إجراء</th></tr></thead>
            <tbody id="casesTable"></tbody>
          </table>
        </div>
      </section>

      <!-- العملاء السريين (Undercover) -->
      <section id="tab-undercover" class="hidden">
        <div class="card">
          <h3 style="margin-top:0;">🕵️ قسم العملاء السريين (Undercover Ops)</h3>
          <div class="grid-form">
            <input id="ucAgent" placeholder="اسم العميل (مثال: agent1)" />
            <input id="ucCover" placeholder="الاسم الحركي / التمويه" />
            <input id="ucTarget" placeholder="المنظمة / الهدف" />
            <input id="ucNotes" placeholder="ملاحظات العملية" />
            <button onclick="addUC()">+ تفعيل أندركفر</button>
          </div>
          <table>
            <thead><tr><th>العميل</th><th>الاسم الحركي</th><th>الهدف</th><th>الحالة</th><th>ملاحظات</th><th>إجراء</th></tr></thead>
            <tbody id="ucTable"></tbody>
          </table>
        </div>
      </section>

      <!-- الهوية الفدرالية -->
      <section id="tab-idcard" class="hidden">
        <div class="card">
          <h3 style="margin-top:0;">🪪 بطاقتك الفدرالية الرسمية</h3>
          <div id="myIdCard"></div>
        </div>
      </section>

      <!-- الخاص / الرسائل -->
      <section id="tab-inbox" class="hidden">
        <div class="card">
          <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:12px;">
            <h3 style="margin:0;">✉️ صندوق الرسائل الخاص (الخاص)</h3>
            <button class="secondary" onclick="markAllRead()">تعليم الكل كمقروء</button>
          </div>
          <div id="inboxList"></div>
        </div>
      </section>

      <!-- إدارة الأعضاء (للأونر فقط) -->
      <section id="tab-users" class="hidden">
        <div class="card">
          <h3 style="margin-top:0;">👥 إضافة عضو جديد</h3>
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
            <thead><tr><th>المستخدم</th><th>الاسم / الشارة</th><th>الرتبة</th><th>تغيير الرتبة</th><th>حذف</th></tr></thead>
            <tbody id="usersTable"></tbody>
          </table>
        </div>
      </section>

      <!-- سجل التدقيق السري (للأونر فقط) -->
      <section id="tab-logs" class="hidden">
        <div class="card">
          <h3 style="margin-top:0;">📜 سجل التدقيق السري (يظهر للأونر فقط)</h3>
          <table>
            <thead><tr><th>الوقت</th><th>المنفّذ</th><th>الإجراء</th><th>التفاصيل</th></tr></thead>
            <tbody id="logsTable"></tbody>
          </table>
        </div>
      </section>

      <!-- إعدادات التطبيق (للأونر فقط) -->
      <section id="tab-settings" class="hidden">
        <div class="card" style="max-width:650px;">
          <h3 style="margin-top:0;">⚙️ إعدادات التطبيق والهوية</h3>
          <label style="font-size:13px; color:var(--muted);">اسم التطبيق / الوكالة</label>
          <input id="setAppName" style="width:100%; margin:6px 0 14px;" />
          <label style="font-size:13px; color:var(--muted);">اللون الرئيسي للموقع (Theme Color)</label>
          <div style="display:flex; gap:10px; margin:6px 0 14px; align-items:center;">
            <input id="setThemeColor" type="color" style="width:60px; height:42px; padding:2px;" />
            <button class="secondary" onclick="setColor('#2563eb')">أزرق FBI</button>
            <button class="secondary" onclick="setColor('#b91c1c')">أحمر طوارئ</button>
            <button class="secondary" onclick="setColor('#d97706')">ذهبي قيادة</button>
            <button class="secondary" onclick="setColor('#059669')">أخضر تكتيكي</button>
          </div>
          <label style="font-size:13px; color:var(--muted);">رابط مقطع الفيديو أو صورة التدريب للعملاء الجدد (YouTube / MP4 / Image URL)</label>
          <input id="setMediaUrl" style="width:100%; margin:6px 0 14px;" placeholder="https://..." />
          <label style="font-size:13px; color:var(--muted);">رسالة التدريب التي تظهر للعميل الجديد قبل الهوية</label>
          <textarea id="setMediaNotes" rows="3" style="width:100%; margin:6px 0 14px;"></textarea>
          <button onclick="saveSettings()">💾 حفظ الإعدادات وتطبيقها للجميع</button>
          <div id="setMsg" class="ok"></div>
        </div>
      </section>
    </main>
  </div>

  <script>
    let me = null;
    let settings = {};

    async function api(url, method = "GET", body = null) {
      const opts = { method, headers: { "Content-Type": "application/json" } };
      if (body) opts.body = JSON.stringify(body);
      const res = await fetch(url, opts);
      let data = {};
      try { data = await res.json(); } catch {}
      return { ok: res.ok, status: res.status, data };
    }

    function applySettings(s) {
      settings = s || {};
      if (settings.theme_color) {
        document.documentElement.style.setProperty("--accent", settings.theme_color);
      }
      if (settings.app_name) {
        document.title = settings.app_name;
        document.getElementById("loginTitle").innerText = "🛡️ " + settings.app_name;
        document.getElementById("brandName").innerText = "🛡️ " + settings.app_name;
      }
    }

    function renderMediaHtml(url) {
      if (!url) return "";
      if (url.match(/\\.(png|jpe?g|webp|gif)(\\?.*)?$/i)) {
        return '<img src="' + url + '" style="width:100%; border-radius:10px; max-height:280px; object-fit:cover;" />';
      }
      if (url.match(/\\.mp4(\\?.*)?$/i)) {
        return '<video src="' + url + '" controls style="width:100%; border-radius:10px; max-height:280px;"></video>';
      }
      if (url.includes("youtube.com/watch?v=")) {
        const vid = url.split("v=")[1].split("&")[0];
        return '<iframe style="width:100%; height:260px; border:0; border-radius:10px;" src="https://www.youtube.com/embed/' + vid + '" allowfullscreen></iframe>';
      }
      if (url.includes("youtu.be/")) {
        const vid = url.split("youtu.be/")[1].split("?")[0];
        return '<iframe style="width:100%; height:260px; border:0; border-radius:10px;" src="https://www.youtube.com/embed/' + vid + '" allowfullscreen></iframe>';
      }
      return '<a href="' + url + '" target="_blank" style="color:var(--accent);">🔗 فتح رابط التدريب</a>';
    }

    function buildIdCardHtml(u) {
      const photo = u.id_photo
        ? '<img class="id-photo" src="' + u.id_photo + '" onerror="this.style.display=\\'none\\'" />'
        : '<div class="id-photo">🕵️</div>';
      return \`
        <div class="id-card">
          <div class="id-card-top">
            <div>
              <div style="font-size:11px; opacity:0.8; letter-spacing:1px;">OFFICIAL FEDERAL ID</div>
              <div style="font-weight:800; font-size:15px;">\${settings.app_name || 'FBI COMMAND'}</div>
            </div>
            <span class="badge \${u.rank === 'OWNER' ? 'badge-owner' : ''}">\${u.rank}</span>
          </div>
          <div class="id-card-body">
            \${photo}
            <div style="line-height:1.7; font-size:13px;">
              <div><span style="opacity:0.75;">الاسم:</span> <b>\${u.full_name || u.username}</b></div>
              <div><span style="opacity:0.75;">اسم الدخول:</span> \${u.username}</div>
              <div><span style="opacity:0.75;">رقم الشارة:</span> <b>\${u.badge_number || 'PENDING'}</b></div>
              <div><span style="opacity:0.75;">القسم:</span> \${u.division || 'FIELD OPS'}</div>
            </div>
          </div>
        </div>
      \`;
    }

    async function boot() {
      const sRes = await api("/api/public-settings");
      if (sRes.ok) applySettings(sRes.data);

      const mRes = await api("/api/me");
      if (!mRes.ok) {
        document.getElementById("loginView").classList.remove("hidden");
        return;
      }
      me = mRes.data;
      document.getElementById("loginView").classList.add("hidden");

      if (!me.onboarded && me.rank !== "OWNER") {
        document.getElementById("onboardView").classList.remove("hidden");
        document.getElementById("onboardNotes").innerText = settings.training_notes || "";
        document.getElementById("onboardMedia").innerHTML = renderMediaHtml(settings.training_media_url);
        return;
      }

      document.getElementById("appView").classList.remove("hidden");
      document.getElementById("meSummary").innerText = me.username + " • " + me.rank;
      if (me.rank === "OWNER") {
        document.getElementById("ownerNav").classList.remove("hidden");
      }
      document.getElementById("myIdCard").innerHTML = buildIdCardHtml(me);
      document.getElementById("dashCardPreview").innerHTML = buildIdCardHtml(me);
      await refreshAll();
    }

    async function login() {
      const username = document.getElementById("loginUser").value.trim();
      const password = document.getElementById("loginPass").value;
      const res = await api("/api/login", "POST", { username, password });
      if (!res.ok) {
        document.getElementById("loginErr").innerText = res.data.error || "خطأ في تسجيل الدخول";
        return;
      }
      location.reload();
    }

    async function logout() {
      await api("/api/logout", "POST");
      location.reload();
    }

    async function completeOnboarding() {
      const full_name = document.getElementById("obFullName").value.trim();
      const division = document.getElementById("obDivision").value;
      const id_photo = document.getElementById("obPhoto").value.trim();
      if (!full_name) {
        document.getElementById("obErr").innerText = "اكتب اسمك الكامل لإصدار الهوية";
        return;
      }
      const res = await api("/api/onboarding", "POST", { full_name, division, id_photo });
      if (!res.ok) {
        document.getElementById("obErr").innerText = res.data.error || "تعذر إصدار الهوية";
        return;
      }
      location.reload();
    }

    function showTab(tab) {
      document.querySelectorAll("main section").forEach(s => s.classList.add("hidden"));
      document.getElementById("tab-" + tab).classList.remove("hidden");
      document.querySelectorAll(".nav-btn").forEach(b => b.classList.toggle("active", b.dataset.tab === tab));
      if (tab === "cases") loadCases();
      if (tab === "undercover") loadUC();
      if (tab === "inbox") loadInbox();
      if (tab === "users") loadUsers();
      if (tab === "logs") loadLogs();
      if (tab === "settings") loadSettingsForm();
    }

    async function refreshAll() {
      await Promise.all([loadCases(), loadUC(), loadInbox()]);
    }

    async function loadCases() {
      const res = await api("/api/cases");
      const rows = res.ok ? res.data : [];
      document.getElementById("kpiCases").innerText = rows.length;
      document.getElementById("kpiOpen").innerText = rows.filter(r => r.status === "OPEN").length;
      document.getElementById("casesTable").innerHTML = rows.map(c => \`
        <tr>
          <td><b>\${c.case_code}</b></td>
          <td>\${c.title}</td>
          <td>\${c.suspect}</td>
          <td><span class="badge \${c.status === 'OPEN' ? 'badge-open' : 'badge-closed'}">\${c.status}</span></td>
          <td>\${c.created_by || '-'}</td>
          <td>
            <button class="secondary" onclick="toggleCase(\${c.id}, '\${c.status === 'OPEN' ? 'CLOSED' : 'OPEN'}')">
              \${c.status === 'OPEN' ? 'إغلاق' : 'فتح'}
            </button>
            \${me.rank === 'OWNER' ? \`<button class="danger" onclick="deleteCase(\${c.id})">حذف</button>\` : ''}
          </td>
        </tr>
      \`).join("");
    }

    async function addCase() {
      const case_code = document.getElementById("caseCode").value.trim();
      const title = document.getElementById("caseTitle").value.trim();
      const suspect = document.getElementById("caseSuspect").value.trim() || "غير محدد";
      if (!case_code || !title) return alert("اكتب رمز القضية وعنوانها");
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
      if (!confirm("حذف القضية نهائياً؟")) return;
      await api("/api/cases/" + id, "DELETE");
      loadCases();
    }

    async function loadUC() {
      const res = await api("/api/undercover");
      const rows = res.ok ? res.data : [];
      document.getElementById("kpiUC").innerText = rows.filter(r => r.status === "ACTIVE").length;
      document.getElementById("ucTable").innerHTML = rows.map(u => \`
        <tr>
          <td><b>\${u.agent_username}</b></td>
          <td>\${u.cover_name}</td>
          <td>\${u.target_org}</td>
          <td><span class="badge badge-\${u.status.toLowerCase()}">\${u.status}</span></td>
          <td>\${u.notes || '-'}</td>
          <td>
            <select onchange="updateUC(\${u.id}, this.value)">
              <option value="ACTIVE" \${u.status === 'ACTIVE' ? 'selected' : ''}>ACTIVE</option>
              <option value="COMPROMISED" \${u.status === 'COMPROMISED' ? 'selected' : ''}>COMPROMISED</option>
              <option value="EXTRACTED" \${u.status === 'EXTRACTED' ? 'selected' : ''}>EXTRACTED</option>
            </select>
            \${me.rank === 'OWNER' ? \`<button class="danger" onclick="deleteUC(\${u.id})">حذف</button>\` : ''}
          </td>
        </tr>
      \`).join("");
    }

    async function addUC() {
      const agent_username = document.getElementById("ucAgent").value.trim();
      const cover_name = document.getElementById("ucCover").value.trim();
      const target_org = document.getElementById("ucTarget").value.trim();
      const notes = document.getElementById("ucNotes").value.trim();
      if (!agent_username || !cover_name || !target_org) return alert("عبّئ العميل والاسم الحركي والهدف");
      await api("/api/undercover", "POST", { agent_username, cover_name, target_org, notes });
      document.getElementById("ucAgent").value = "";
      document.getElementById("ucCover").value = "";
      document.getElementById("ucTarget").value = "";
      document.getElementById("ucNotes").value = "";
      loadUC();
    }

    async function updateUC(id, status) {
      await api("/api/undercover/" + id, "PATCH", { status });
      loadUC();
    }

    async function deleteUC(id) {
      if (!confirm("حذف سجل الأندركفر؟")) return;
      await api("/api/undercover/" + id, "DELETE");
      loadUC();
    }

    async function loadInbox() {
      const res = await api("/api/messages");
      const rows = res.ok ? res.data : [];
      const unread = rows.filter(m => !m.is_read).length;
      document.getElementById("kpiMsg").innerText = unread;
      const b = document.getElementById("unreadBadge");
      b.innerText = unread;
      b.classList.toggle("hidden", unread === 0);
      document.getElementById("inboxList").innerHTML = rows.length
        ? rows.map(m => \`
          <div class="msg-item \${m.is_read ? '' : 'unread'}">
            <div style="display:flex; justify-content:space-between;">
              <b>\${m.title}</b>
              <small style="color:var(--muted);">\${new Date(m.created_at).toLocaleString('ar-SA')}</small>
            </div>
            <div class="msg-body">\${m.body}</div>
          </div>
        \`).join("")
        : '<p style="color:var(--muted);">لا توجد رسائل في الخاص بعد.</p>';
    }

    async function markAllRead() {
      await api("/api/messages/read", "POST");
      loadInbox();
    }

    async function loadUsers() {
      const res = await api("/api/users");
      const rows = res.ok ? res.data : [];
      const ranks = ["CADET", "AGENT", "SENIOR", "SUPERVISOR", "COMMANDER", "OWNER"];
      document.getElementById("usersTable").innerHTML = rows.map(u => \`
        <tr>
          <td><b>\${u.username}</b></td>
          <td>\${u.full_name || '-'} <br><small style="color:var(--muted);">\${u.badge_number || 'لم يُصدر بعد'}</small></td>
          <td><span class="badge \${u.rank === 'OWNER' ? 'badge-owner' : ''}">\${u.rank}</span></td>
          <td>
            <select onchange="updateRank(\${u.id}, this.value)">
              \${ranks.map(r => \`<option value="\${r}" \${u.rank === r ? 'selected' : ''}>\${r}</option>\`).join("")}
            </select>
          </td>
          <td>\${u.username !== me.username ? \`<button class="danger" onclick="deleteUser(\${u.id})">حذف</button>\` : '—'}</td>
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
      if (!confirm("حذف الحساب نهائياً؟")) return;
      await api("/api/users/" + id, "DELETE");
      loadUsers();
    }

    async function loadLogs() {
      const res = await api("/api/logs");
      const rows = res.ok ? res.data : [];
      document.getElementById("logsTable").innerHTML = rows.map(l => \`
        <tr>
          <td style="color:var(--muted); white-space:nowrap;">\${new Date(l.created_at).toLocaleString('ar-SA')}</td>
          <td><b>\${l.actor}</b></td>
          <td><span class="badge">\${l.action}</span></td>
          <td>\${l.details || '-'}</td>
        </tr>
      \`).join("");
    }

    function loadSettingsForm() {
      document.getElementById("setAppName").value = settings.app_name || "";
      document.getElementById("setThemeColor").value = settings.theme_color || "#2563eb";
      document.getElementById("setMediaUrl").value = settings.training_media_url || "";
      document.getElementById("setMediaNotes").value = settings.training_notes || "";
      document.getElementById("setMsg").innerText = "";
    }

    function setColor(hex) {
      document.getElementById("setThemeColor").value = hex;
    }

    async function saveSettings() {
      const payload = {
        app_name: document.getElementById("setAppName").value.trim() || "FBI COMMAND TERMINAL",
        theme_color: document.getElementById("setThemeColor").value,
        training_media_url: document.getElementById("setMediaUrl").value.trim(),
        training_notes: document.getElementById("setMediaNotes").value.trim()
      };
      const res = await api("/api/settings", "POST", payload);
      if (res.ok) {
        applySettings(payload);
        document.getElementById("setMsg").innerText = "✅ تم حفظ الإعدادات وتحديث التطبيق";
      }
    }

    boot();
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
    if (url === "/api/public-settings" && req.method === "GET") {
      return sendJson(res, 200, await getSettings());
    }

    if (url === "/api/login" && req.method === "POST") {
      const { username, password } = await parseBody(req);
      const q = await pool.query("SELECT * FROM fbi_users WHERE username = $1", [username]);
      if (q.rows.length === 0 || q.rows[0].password_hash !== hashPass(password || "")) {
        return sendJson(res, 401, { error: "اسم المستخدم أو كلمة المرور غير صحيحة" });
      }
      const u = q.rows[0];
      const token = crypto.randomBytes(24).toString("hex");
      sessions.set(token, { id: u.id, username: u.username, rank: u.rank });
      await logAudit(u.username, "LOGIN", "تسجيل دخول للطرفية (" + u.rank + ")");
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Set-Cookie": `fbi_token=${token}; HttpOnly; Path=/; SameSite=Lax`
      });
      return res.end(JSON.stringify({ ok: true }));
    }

    if (url === "/api/logout" && req.method === "POST") {
      const s = getSession(req);
      if (s) await logAudit(s.username, "LOGOUT", "تسجيل خروج");
      res.writeHead(200, { "Set-Cookie": "fbi_token=; HttpOnly; Path=/; Max-Age=0" });
      return res.end(JSON.stringify({ ok: true }));
    }

    const session = getSession(req);
    if (!session) return sendJson(res, 401, { error: "Unauthorized" });

    // تحديث بيانات الجلسة من DB دائماً لضمان دقة الرتبة والهوية
    const meQ = await pool.query(
      "SELECT id, username, rank, full_name, badge_number, division, id_photo, onboarded FROM fbi_users WHERE id = $1",
      [session.id]
    );
    if (meQ.rows.length === 0) return sendJson(res, 401, { error: "Unauthorized" });
    const me = meQ.rows[0];

    if (url === "/api/me" && req.method === "GET") {
      return sendJson(res, 200, me);
    }

    // إتمام التدريب وإصدار الهوية + إرسال رسالة في الخاص
    if (url === "/api/onboarding" && req.method === "POST") {
      const { full_name, division, id_photo } = await parseBody(req);
      const badge_number = "FBI-" + String(1000 + me.id) + "-" + crypto.randomBytes(1).toString("hex").toUpperCase();
      await pool.query(
        "UPDATE fbi_users SET full_name = $1, division = $2, id_photo = $3, badge_number = $4, onboarded = TRUE WHERE id = $5",
        [full_name, division || "FIELD OPS", id_photo || "", badge_number, me.id]
      );
      const msgBody =
        "مرحباً أيها العميل " + full_name + "،\n" +
        "تم إصدار هويتك الفدرالية الرسمية بنجاح:\n" +
        "• اسم الدخول: " + me.username + "\n" +
        "• الرتبة: " + me.rank + "\n" +
        "• رقم الشارة: " + badge_number + "\n" +
        "• القسم: " + (division || "FIELD OPS") + "\n\n" +
        "احتفظ بهذه البيانات ولا تشاركها مع أي جهة غير مصرح لها.";
      await sendPrivateMsg(me.username, "🪪 هويتك الفدرالية الرسمية وبياناتك", msgBody);
      await logAudit(me.username, "ONBOARDING_ID", "إصدار هوية " + badge_number + " (" + full_name + ")");
      return sendJson(res, 200, { ok: true, badge_number });
    }

    // صندوق الرسائل الخاص
    if (url === "/api/messages" && req.method === "GET") {
      const q = await pool.query(
        "SELECT * FROM fbi_messages WHERE to_username = $1 ORDER BY id DESC",
        [me.username]
      );
      return sendJson(res, 200, q.rows);
    }

    if (url === "/api/messages/read" && req.method === "POST") {
      await pool.query("UPDATE fbi_messages SET is_read = TRUE WHERE to_username = $1", [me.username]);
      return sendJson(res, 200, { ok: true });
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
        [case_code, title, suspect, me.username]
      );
      await logAudit(me.username, "CASE_OPEN", case_code + " - " + title);
      return sendJson(res, 201, { ok: true });
    }

    if (url.startsWith("/api/cases/") && req.method === "PATCH") {
      const id = url.split("/").pop();
      const { status } = await parseBody(req);
      await pool.query("UPDATE fbi_cases SET status = $1 WHERE id = $2", [status, id]);
      await logAudit(me.username, "CASE_STATUS", "ID #" + id + " → " + status);
      return sendJson(res, 200, { ok: true });
    }

    if (url.startsWith("/api/cases/") && req.method === "DELETE") {
      if (me.rank !== "OWNER") return sendJson(res, 403, { error: "Forbidden" });
      const id = url.split("/").pop();
      await pool.query("DELETE FROM fbi_cases WHERE id = $1", [id]);
      await logAudit(me.username, "CASE_DELETE", "ID #" + id);
      return sendJson(res, 200, { ok: true });
    }

    // العملاء السريين (Undercover)
    if (url === "/api/undercover" && req.method === "GET") {
      const q = await pool.query("SELECT * FROM fbi_undercover ORDER BY id DESC");
      return sendJson(res, 200, q.rows);
    }

    if (url === "/api/undercover" && req.method === "POST") {
      const { agent_username, cover_name, target_org, notes } = await parseBody(req);
      await pool.query(
        "INSERT INTO fbi_undercover (agent_username, cover_name, target_org, notes, created_by) VALUES ($1, $2, $3, $4, $5)",
        [agent_username, cover_name, target_org, notes || "", me.username]
      );
      await sendPrivateMsg(
        agent_username,
        "🕵️ تكليف مهمة أندركفر سرية",
        "تم إدراجك في عملية أندركفر جديدة:\n• الاسم الحركي: " + cover_name + "\n• الهدف: " + target_org + "\n• ملاحظات: " + (notes || "لا يوجد")
      );
      await logAudit(me.username, "UNDERCOVER_START", agent_username + " كـ " + cover_name + " ضد " + target_org);
      return sendJson(res, 201, { ok: true });
    }

    if (url.startsWith("/api/undercover/") && req.method === "PATCH") {
      const id = url.split("/").pop();
      const { status } = await parseBody(req);
      await pool.query("UPDATE fbi_undercover SET status = $1 WHERE id = $2", [status, id]);
      await logAudit(me.username, "UNDERCOVER_STATUS", "ID #" + id + " → " + status);
      return sendJson(res, 200, { ok: true });
    }

    if (url.startsWith("/api/undercover/") && req.method === "DELETE") {
      if (me.rank !== "OWNER") return sendJson(res, 403, { error: "Forbidden" });
      const id = url.split("/").pop();
      await pool.query("DELETE FROM fbi_undercover WHERE id = $1", [id]);
      await logAudit(me.username, "UNDERCOVER_DELETE", "ID #" + id);
      return sendJson(res, 200, { ok: true });
    }

    // --- مسارات الأونر فقط ---
    if (url === "/api/logs" && req.method === "GET") {
      if (me.rank !== "OWNER") return sendJson(res, 403, { error: "Owner only" });
      const q = await pool.query("SELECT * FROM fbi_audit_logs ORDER BY id DESC LIMIT 200");
      return sendJson(res, 200, q.rows);
    }

    if (url === "/api/settings" && req.method === "POST") {
      if (me.rank !== "OWNER") return sendJson(res, 403, { error: "Owner only" });
      const body = await parseBody(req);
      for (const key of ["app_name", "theme_color", "training_media_url", "training_notes"]) {
        if (typeof body[key] === "string") {
          await pool.query(
            "INSERT INTO fbi_settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
            [key, body[key]]
          );
        }
      }
      await logAudit(me.username, "SETTINGS_UPDATE", "تحديث اسم/لون التطبيق أو رابط التدريب");
      return sendJson(res, 200, { ok: true });
    }

    if (url.startsWith("/api/users")) {
      if (me.rank !== "OWNER") return sendJson(res, 403, { error: "Owner only" });

      if (url === "/api/users" && req.method === "GET") {
        const q = await pool.query("SELECT id, username, rank, full_name, badge_number, division, created_at FROM fbi_users ORDER BY id ASC");
        return sendJson(res, 200, q.rows);
      }

      if (url === "/api/users" && req.method === "POST") {
        const { username, password, rank } = await parseBody(req);
        try {
          await pool.query(
            "INSERT INTO fbi_users (username, password_hash, rank, onboarded) VALUES ($1, $2, $3, FALSE)",
            [username, hashPass(password), rank || "CADET"]
          );
          await logAudit(me.username, "USER_CREATE", "إنشاء حساب " + username + " (" + (rank || "CADET") + ")");
          return sendJson(res, 201, { ok: true });
        } catch {
          return sendJson(res, 400, { error: "اسم المستخدم موجود مسبقاً" });
        }
      }

      if (url.startsWith("/api/users/") && req.method === "PATCH") {
        const id = url.split("/").pop();
        const { rank } = await parseBody(req);
        await pool.query("UPDATE fbi_users SET rank = $1 WHERE id = $2", [rank, id]);
        await logAudit(me.username, "USER_RANK", "User #" + id + " → " + rank);
        return sendJson(res, 200, { ok: true });
      }

      if (url.startsWith("/api/users/") && req.method === "DELETE") {
        const id = url.split("/").pop();
        await pool.query("DELETE FROM fbi_users WHERE id = $1", [id]);
        await logAudit(me.username, "USER_DELETE", "User #" + id);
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
      console.log(`FBI Terminal v2.0 connected to PostgreSQL on port ${PORT}`);
    });
  })
  .catch((err) => {
    console.error("Database connection failed:", err.message);
    process.exit(1);
  });
