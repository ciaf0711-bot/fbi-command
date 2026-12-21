const http = require('http');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 3000;
const DATA_FILE = path.join(__dirname, 'data.json');

const DEFAULT_DATA = {
  admin: 'Edward Mark',
  cases: [
    { id: 'CA-9154', title: 'مراقبة شبكة تهريب مشفرة', agent: 'D. Cole', status: 'In Progress' },
    { id: 'CA-9155', title: 'تأمين منشأة البيانات المركزية', agent: 'R. Hayes', status: 'Open' },
    { id: 'CA-9156', title: 'تحقيق مالي عابر للحدود', agent: 'K. Miller', status: 'In Progress' },
    { id: 'CA-9157', title: 'إغلاق ملف اختراق سابق', agent: 'Edward Mark', status: 'Completed' }
  ],
  tasks: [
    { id: 1, title: 'مراجعة كشوفات الدخول الليلية', priority: 'عاجل', done: false },
    { id: 2, title: 'تحديث صلاحيات الوحدات الميدانية', priority: 'متوسط', done: false },
    { id: 3, title: 'أرشفة التسجيلات الصوتية للقضية CA-9154', priority: 'عادي', done: true }
  ],
  reports: [
    {
      id: 'RP-4872',
      title: 'تقرير العمليات اليومي — القطاع الشمالي',
      author: 'Edward Mark',
      date: '2026-12-22',
      body: 'تمت متابعة جميع القضايا النشطة دون تسجيل خروقات أمنية جديدة.'
    }
  ]
};

function cloneDefault() {
  return JSON.parse(JSON.stringify(DEFAULT_DATA));
}

function readData() {
  try {
    if (!fs.existsSync(DATA_FILE)) {
      const fresh = cloneDefault();
      fs.writeFileSync(DATA_FILE, JSON.stringify(fresh, null, 2), 'utf8');
      return fresh;
    }
    const parsed = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
    return {
      admin: parsed.admin || DEFAULT_DATA.admin,
      cases: Array.isArray(parsed.cases) ? parsed.cases : cloneDefault().cases,
      tasks: Array.isArray(parsed.tasks) ? parsed.tasks : cloneDefault().tasks,
      reports: Array.isArray(parsed.reports) ? parsed.reports : cloneDefault().reports
    };
  } catch {
    return cloneDefault();
  }
}

function writeData(data) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(data, null, 2), 'utf8');
}

function sendJson(res, status, payload) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET,POST,PATCH,DELETE,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type'
  });
  res.end(JSON.stringify(payload));
}

function parseBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', chunk => {
      raw += chunk;
      if (raw.length > 1e6) reject(new Error('Payload too large'));
    });
    req.on('end', () => {
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

const APP_HTML = `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>FBI COMMAND — NATIONAL CONTROL V12</title>
  <style>
    :root {
      --bg: #000000;
      --panel: #000000;
      --panel-2: #080808;
      --border: #1d1d1d;
      --red: #b91c1c;
      --red-bright: #ef4444;
      --red-glow: rgba(185, 28, 28, 0.25);
      --text: #f3f4f6;
      --muted: #9ca3af;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    html, body {
      background: #000000 !important;
      color: var(--text);
      font-family: "Segoe UI", Tahoma, Arial, sans-serif;
      min-height: 100vh;
      overflow-x: hidden;
    }
    .live-ticker {
      position: sticky; top: 0; z-index: 60;
      background: #000000; border-bottom: 1px solid #2b0d0d;
      display: flex; align-items: center; height: 36px; overflow: hidden;
    }
    .ticker-badge {
      background: var(--red); color: #fff; font-weight: 800; font-size: 12px;
      padding: 0 14px; height: 100%; display: flex; align-items: center;
      white-space: nowrap; z-index: 2;
    }
    .ticker-track {
      display: flex; white-space: nowrap; padding-right: 24px;
      animation: tickerMove 28s linear infinite; font-size: 12.5px; color: #fca5a5;
    }
    .live-ticker.paused .ticker-track { animation-play-state: paused; }
    @keyframes tickerMove {
      0% { transform: translateX(0); }
      100% { transform: translateX(50%); }
    }
    header {
      background: #000000;
      border-bottom: 1px solid var(--border);
      padding: 12px 20px; display: flex; align-items: center;
      justify-content: space-between; gap: 12px; flex-wrap: wrap;
    }
    .brand-top { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
    .bars { display: flex; gap: 3px; transform: skewX(-18deg); }
    .bars span { width: 5px; height: 20px; background: var(--red-bright); display: block; }
    .brand-title { font-weight: 800; letter-spacing: 1px; font-size: 16px; }
    .brand-sub { color: var(--muted); font-size: 12px; }
    .status-pill {
      display: inline-flex; align-items: center; gap: 7px;
      border: 1px solid #065f46; background: #000000; color: #34d399;
      padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 700;
    }
    .status-dot { width: 8px; height: 8px; border-radius: 50%; background: #10b981; }
    .header-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .admin-box {
      background: #000000; border: 1px solid var(--border);
      padding: 5px 12px; border-radius: 8px; font-size: 12.5px;
    }
    .layout { display: grid; grid-template-columns: 1fr 265px; min-height: calc(100vh - 96px); }
    @media (max-width: 980px) {
      .layout { grid-template-columns: 1fr; }
      aside { order: -1; border-left: none !important; border-bottom: 1px solid var(--border); }
    }
    main { padding: 18px 20px 36px; display: flex; flex-direction: column; gap: 18px; }
    .hero {
      border: 1px solid #2b1111; border-radius: 12px;
      background: radial-gradient(circle at 20% 50%, rgba(185, 28, 28, 0.22), transparent 55%), #000000;
      padding: 22px; display: flex; justify-content: space-between;
      align-items: center; gap: 16px; flex-wrap: wrap;
    }
    .hero h1 { font-size: 25px; font-weight: 800; }
    .hero h1 span { color: var(--red-bright); }
    .hero p { color: var(--muted); font-size: 13px; margin-top: 6px; }
    .hero-controls { display: flex; gap: 8px; flex-wrap: wrap; }
    button, select, input, textarea {
      font-family: inherit; color: var(--text); background: var(--panel-2);
      border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px; font-size: 13px;
    }
    button { cursor: pointer; font-weight: 700; transition: 0.15s ease; }
    button:hover { border-color: var(--red-bright); }
    button.primary { background: var(--red); border-color: var(--red-bright); color: #fff; }
    button.ghost { background: #000000; }
    .stats { display: grid; grid-template-columns: repeat(4, minmax(150px, 1fr)); gap: 12px; }
    @media (max-width: 760px) { .stats { grid-template-columns: repeat(2, 1fr); } }
    .stat { background: #000000; border: 1px solid var(--border); border-radius: 10px; padding: 14px; }
    .stat .label { color: var(--muted); font-size: 12px; }
    .stat .val { font-size: 28px; font-weight: 800; margin-top: 6px; }
    .stat .delta { font-size: 11.5px; color: #34d399; margin-top: 4px; }
    .case-wall {
      background: #000000; border: 1px solid #351010;
      box-shadow: 0 0 28px var(--red-glow); border-radius: 12px;
      padding: 14px; display: flex; flex-direction: column; gap: 12px;
    }
    .section-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
    .section-title { font-size: 15px; font-weight: 800; }
    .wall-viewport {
      height: 168px; overflow: hidden; background: #000000;
      border: 1px solid #1a1a1a; border-radius: 10px; padding: 10px;
    }
    .wall-stream {
      display: flex; flex-direction: column; gap: 10px;
      animation: wallScroll var(--wall-speed, 22s) linear infinite;
    }
    .case-wall.paused .wall-stream { animation-play-state: paused; }
    @keyframes wallScroll {
      0% { transform: translateY(0); }
      100% { transform: translateY(-50%); }
    }
    .case-card {
      background: #000000; border: 1px solid #222; border-right: 4px solid var(--red-bright);
      border-radius: 8px; padding: 10px 14px; display: flex;
      align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
    }
    .case-meta { display: flex; flex-direction: column; gap: 3px; }
    .case-code { font-size: 12px; color: #f87171; font-weight: 800; }
    .case-name { font-size: 14px; font-weight: 700; }
    .case-sub { font-size: 12px; color: var(--muted); }
    .badge { padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 800; white-space: nowrap; }
    .b-open { background: #1d0505; color: #fca5a5; border: 1px solid #7f1d1d; }
    .b-prog { background: #1a1102; color: #fcd34d; border: 1px solid #78350f; }
    .b-done { background: #021a12; color: #6ee7b7; border: 1px solid #065f46; }
    .grid-2 { display: grid; grid-template-columns: 1.2fr 1fr; gap: 14px; }
    @media (max-width: 900px) { .grid-2 { grid-template-columns: 1fr; } }
    .box {
      background: #000000; border: 1px solid var(--border);
      border-radius: 12px; padding: 14px; display: flex; flex-direction: column; gap: 12px;
    }
    table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
    th, td { padding: 9px 8px; border-bottom: 1px solid #161616; text-align: right; }
    th { color: var(--muted); font-weight: 700; }
    .form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 10px; }
    textarea { width: 100%; min-height: 84px; resize: vertical; }
    aside {
      background: #000000; border-right: 1px solid var(--border);
      padding: 14px; display: flex; flex-direction: column; gap: 12px;
    }
    .emblem {
      text-align: center; padding: 12px 8px; border: 1px solid #261212;
      border-radius: 10px; background: radial-gradient(circle at top, rgba(185, 28, 28, 0.2), transparent 70%);
    }
    .emblem-title { font-weight: 900; font-size: 14px; letter-spacing: 1px; margin-top: 6px; }
    .nav-list { display: flex; flex-direction: column; gap: 5px; }
    .nav-btn {
      width: 100%; text-align: right; background: transparent; border: 1px solid transparent;
      color: #d1d5db; padding: 10px 12px; border-radius: 8px;
      display: flex; justify-content: space-between; align-items: center;
    }
    .nav-btn.active { background: #180606; border-color: #7f1d1d; color: #fff; }
    .tab-panel { display: none; flex-direction: column; gap: 16px; }
    .tab-panel.active { display: flex; }
    .task-item {
      display: flex; justify-content: space-between; align-items: center; gap: 10px;
      padding: 10px 12px; background: #000000; border: 1px solid #1d1d1d; border-radius: 8px; font-size: 13px;
    }
    .task-item.done span { text-decoration: line-through; color: var(--muted); }
    @media print {
      .live-ticker, aside, .hero-controls, .no-print { display: none !important; }
      .layout { grid-template-columns: 1fr; }
      body, .box, .case-wall, .stat { background: #fff !important; color: #000 !important; border-color: #ccc !important; }
    }
  </style>
</head>
<body>
  <div class="live-ticker" id="topTicker">
    <div class="ticker-badge">● قضايا حية</div>
    <div class="ticker-track" id="tickerTrack"></div>
  </div>

  <header>
    <div class="brand-top">
      <div class="bars"><span></span><span></span><span></span></div>
      <div>
        <div class="brand-title">FBI COMMAND — NATIONAL CONTROL V12</div>
        <div class="brand-sub">منظومة إدارة القضايا والمهام والتقارير</div>
      </div>
      <div class="status-pill"><span class="status-dot"></span> SYSTEM ONLINE</div>
    </div>
    <div class="header-actions">
      <div class="admin-box">المدير: <strong id="adminName"></strong></div>
      <button class="ghost no-print" id="motionBtn">إيقاف الحركة</button>
    </div>
  </header>

  <div class="layout">
    <main>
      <section class="hero">
        <div>
          <h1>مرحبًا بعودتك، <span id="heroAdmin"></span></h1>
          <p>تحكم كامل بالقضايا الحية، المهام الميدانية، والتقارير الرسمية — محفوظة في data.json.</p>
        </div>
        <div class="hero-controls no-print">
          <button class="primary" data-goto="cases">+ قضية جديدة</button>
          <button data-goto="tasks">+ مهمة جديدة</button>
          <button data-goto="reports">+ تقرير جديد</button>
        </div>
      </section>

      <section class="stats">
        <div class="stat"><div class="label">إجمالي القضايا</div><div class="val" id="statCases">0</div><div class="delta">تحديث مباشر</div></div>
        <div class="stat"><div class="label">قضايا قيد المتابعة</div><div class="val" id="statActiveCases">0</div><div class="delta">نشطة الآن</div></div>
        <div class="stat"><div class="label">المهام الميدانية</div><div class="val" id="statTasks">0</div><div class="delta" id="statTasksDone">0 مكتملة</div></div>
        <div class="stat"><div class="label">التقارير المعتمدة</div><div class="val" id="statReports">0</div><div class="delta">جاهزة للطباعة</div></div>
      </section>

      <section class="tab-panel active" id="tab-dashboard">
        <div class="case-wall" id="caseWall">
          <div class="section-head">
            <div class="section-title">📺 شاشة القضايا الحية (متحركة)</div>
            <div class="hero-controls no-print">
              <select id="speedSelect">
                <option value="32s">سرعة هادئة</option>
                <option value="22s" selected>سرعة متوسطة</option>
                <option value="12s">سرعة عالية</option>
              </select>
              <button id="wallPauseBtn">إيقاف الشاشة</button>
            </div>
          </div>
          <div class="wall-viewport">
            <div class="wall-stream" id="wallStream"></div>
          </div>
        </div>

        <div class="grid-2">
          <div class="box">
            <div class="section-head">
              <div class="section-title">📁 أحدث القضايا</div>
              <button class="ghost no-print" data-goto="cases">إدارة الكل</button>
            </div>
            <table>
              <thead><tr><th>الرمز</th><th>القضية</th><th>العميل</th><th>الحالة</th></tr></thead>
              <tbody id="dashCasesTable"></tbody>
            </table>
          </div>

          <div class="box">
            <div class="section-head">
              <div class="section-title">✅ المهام العاجلة</div>
              <button class="ghost no-print" data-goto="tasks">إدارة الكل</button>
            </div>
            <div id="dashTasksList" style="display:flex;flex-direction:column;gap:8px;"></div>
          </div>
        </div>
      </section>

      <section class="tab-panel" id="tab-cases">
        <div class="box">
          <div class="section-title">إضافة قضية جديدة (تظهر فورًا في الشاشة المتحركة)</div>
          <form class="form-grid" id="caseForm">
            <input id="caseTitle" placeholder="عنوان القضية" required />
            <input id="caseAgent" placeholder="العميل المسؤول" required />
            <select id="caseStatus">
              <option value="Open">مفتوحة</option>
              <option value="In Progress">قيد التنفيذ</option>
              <option value="Completed">مغلقة</option>
            </select>
            <button type="submit" class="primary">إضافة القضية</button>
          </form>
        </div>
        <div class="box">
          <div class="section-title">سجل القضايا الكامل</div>
          <table>
            <thead><tr><th>الرمز</th><th>العنوان</th><th>المسؤول</th><th>الحالة</th><th class="no-print">تحكم</th></tr></thead>
            <tbody id="casesTable"></tbody>
          </table>
        </div>
      </section>

      <section class="tab-panel" id="tab-tasks">
        <div class="box">
          <div class="section-title">إضافة مهمة جديدة</div>
          <form class="form-grid" id="taskForm">
            <input id="taskTitle" placeholder="وصف المهمة" required />
            <select id="taskPriority">
              <option value="عاجل">عاجل</option>
              <option value="متوسط">متوسط</option>
              <option value="عادي">عادي</option>
            </select>
            <button type="submit" class="primary">إضافة المهمة</button>
          </form>
        </div>
        <div class="box">
          <div class="section-title">قائمة المهام</div>
          <div id="tasksList" style="display:flex;flex-direction:column;gap:8px;"></div>
        </div>
      </section>

      <section class="tab-panel" id="tab-reports">
        <div class="box">
          <div class="section-head">
            <div class="section-title">إنشاء تقرير رسمي</div>
            <button class="ghost no-print" id="printReportsBtn">🖨️ طباعة التقارير</button>
          </div>
          <form class="form-grid" id="reportForm">
            <input id="reportTitle" placeholder="عنوان التقرير" required />
            <input id="reportAuthor" placeholder="معد التقرير" required />
            <button type="submit" class="primary">حفظ التقرير</button>
          </form>
          <textarea id="reportBody" placeholder="تفاصيل التقرير الميداني والاستنتاجات..." required></textarea>
        </div>
        <div class="box">
          <div class="section-title">أرشيف التقارير</div>
          <div id="reportsList" style="display:flex;flex-direction:column;gap:10px;"></div>
        </div>
      </section>
    </main>

    <aside>
      <div class="emblem">
        <div style="font-size:28px;">🛡️</div>
        <div class="emblem-title">FBI COMMAND</div>
        <div class="brand-sub">NATIONAL CONTROL V12</div>
      </div>
      <nav class="nav-list">
        <button class="nav-btn active" data-tab="dashboard"><span>لوحة القيادة</span><span>›</span></button>
        <button class="nav-btn" data-tab="cases"><span>القضايا</span><span id="navCasesCount">0</span></button>
        <button class="nav-btn" data-tab="tasks"><span>المهام</span><span id="navTasksCount">0</span></button>
        <button class="nav-btn" data-tab="reports"><span>التقارير</span><span id="navReportsCount">0</span></button>
      </nav>
      <div class="box" style="margin-top:auto;padding:12px;">
        <div class="brand-sub">إدارة البيانات</div>
        <button class="ghost" id="resetBtn">استعادة البيانات الافتراضية</button>
      </div>
    </aside>
  </div>

  <script>
    let state = { admin: 'Edward Mark', cases: [], tasks: [], reports: [] };
    let wallPaused = false;
    let allPaused = false;

    const esc = (v = '') => String(v)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');

    const statusBadge = (s) => s === 'Completed'
      ? '<span class="badge b-done">مغلقة</span>'
      : s === 'In Progress'
      ? '<span class="badge b-prog">قيد التنفيذ</span>'
      : '<span class="badge b-open">مفتوحة</span>';

    function switchTab(tab) {
      document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
      document.querySelectorAll('.nav-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
      document.getElementById('tab-' + tab).classList.add('active');
    }

    async function api(url, method = 'GET', body = null) {
      const res = await fetch(url, {
        method,
        headers: body ? { 'Content-Type': 'application/json' } : undefined,
        body: body ? JSON.stringify(body) : undefined
      });
      return res.json();
    }

    async function syncState() {
      state = await api('/api/state');
      renderAll();
    }

    function renderAll() {
      document.getElementById('adminName').textContent = state.admin;
      document.getElementById('heroAdmin').textContent = state.admin;

      const activeCases = state.cases.filter(c => c.status !== 'Completed').length;
      const doneTasks = state.tasks.filter(t => t.done).length;

      document.getElementById('statCases').textContent = state.cases.length;
      document.getElementById('statActiveCases').textContent = activeCases;
      document.getElementById('statTasks').textContent = state.tasks.length;
      document.getElementById('statTasksDone').textContent = doneTasks + ' مكتملة';
      document.getElementById('statReports').textContent = state.reports.length;

      document.getElementById('navCasesCount').textContent = state.cases.length;
      document.getElementById('navTasksCount').textContent = state.tasks.length;
      document.getElementById('navReportsCount').textContent = state.reports.length;

      const tickerItems = state.cases.length
        ? state.cases.map(c => '[' + c.id + '] ' + c.title + ' — المسؤول: ' + c.agent + ' (' + c.status + ')')
        : ['لا توجد قضايا نشطة حاليًا'];
      document.getElementById('tickerTrack').textContent = [...tickerItems, ...tickerItems].join('   •   ');

      const cards = state.cases.map(c =>
        '<div class="case-card"><div class="case-meta"><span class="case-code">' + esc(c.id) +
        '</span><span class="case-name">' + esc(c.title) +
        '</span><span class="case-sub">المسؤول: ' + esc(c.agent) + '</span></div>' + statusBadge(c.status) + '</div>'
      ).join('');
      document.getElementById('wallStream').innerHTML = cards ? cards + cards : '<div class="brand-sub">أضف قضية لتظهر هنا.</div>';

      document.getElementById('dashCasesTable').innerHTML = state.cases.slice(0, 5).map(c =>
        '<tr><td>' + esc(c.id) + '</td><td>' + esc(c.title) + '</td><td>' + esc(c.agent) + '</td><td>' + statusBadge(c.status) + '</td></tr>'
      ).join('') || '<tr><td colspan="4">لا توجد قضايا</td></tr>';

      document.getElementById('casesTable').innerHTML = state.cases.map(c =>
        '<tr><td>' + esc(c.id) + '</td><td>' + esc(c.title) + '</td><td>' + esc(c.agent) + '</td><td>' + statusBadge(c.status) +
        '</td><td class="no-print"><button class="ghost" data-cycle="' + esc(c.id) + '">تغيير الحالة</button> <button class="ghost" data-del-case="' + esc(c.id) + '">حذف</button></td></tr>'
      ).join('') || '<tr><td colspan="5">لا توجد قضايا</td></tr>';

      const renderTask = (t, compact) =>
        '<div class="task-item ' + (t.done ? 'done' : '') + '"><div><span>' + esc(t.title) +
        '</span><small style="color:var(--muted);margin-right:8px;">(' + esc(t.priority) + ')</small></div>' +
        '<div class="no-print" style="display:flex;gap:6px;"><button class="ghost" data-toggle-task="' + t.id + '">' + (t.done ? 'إلغاء' : 'إتمام') + '</button>' +
        (compact ? '' : '<button class="ghost" data-del-task="' + t.id + '">حذف</button>') + '</div></div>';

      document.getElementById('dashTasksList').innerHTML = state.tasks.slice(0, 4).map(t => renderTask(t, true)).join('') || '<div class="brand-sub">لا توجد مهام</div>';
      document.getElementById('tasksList').innerHTML = state.tasks.map(t => renderTask(t, false)).join('') || '<div class="brand-sub">لا توجد مهام</div>';

      document.getElementById('reportsList').innerHTML = state.reports.map(r =>
        '<div class="case-card" style="border-right-color:#7f1d1d;"><div class="case-meta" style="width:100%;">' +
        '<div style="display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap;"><span class="case-code">' + esc(r.id) + ' • ' + esc(r.date) +
        '</span><button class="ghost no-print" data-del-report="' + esc(r.id) + '">حذف</button></div>' +
        '<span class="case-name">' + esc(r.title) + '</span><span class="case-sub">المعد: ' + esc(r.author) +
        '</span><p style="margin-top:6px;font-size:13px;line-height:1.6;">' + esc(r.body) + '</p></div></div>'
      ).join('') || '<div class="brand-sub">لا توجد تقارير بعد</div>';
    }

    document.addEventListener('click', async (e) => {
      const btn = e.target.closest('button');
      if (!btn) return;
      if (btn.dataset.tab) switchTab(btn.dataset.tab);
      if (btn.dataset.goto) switchTab(btn.dataset.goto);

      if (btn.dataset.cycle) {
        const order = ['Open', 'In Progress', 'Completed'];
        const c = state.cases.find(x => x.id === btn.dataset.cycle);
        if (c) {
          await api('/api/cases/' + encodeURIComponent(c.id), 'PATCH', { status: order[(order.indexOf(c.status) + 1) % order.length] });
          await syncState();
        }
      }
      if (btn.dataset.delCase) {
        await api('/api/cases/' + encodeURIComponent(btn.dataset.delCase), 'DELETE');
        await syncState();
      }
      if (btn.dataset.toggleTask) {
        const t = state.tasks.find(x => x.id === Number(btn.dataset.toggleTask));
        if (t) {
          await api('/api/tasks/' + t.id, 'PATCH', { done: !t.done });
          await syncState();
        }
      }
      if (btn.dataset.delTask) {
        await api('/api/tasks/' + Number(btn.dataset.delTask), 'DELETE');
        await syncState();
      }
      if (btn.dataset.delReport) {
        await api('/api/reports/' + encodeURIComponent(btn.dataset.delReport), 'DELETE');
        await syncState();
      }
    });

    document.getElementById('caseForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      await api('/api/cases', 'POST', {
        title: document.getElementById('caseTitle').value.trim(),
        agent: document.getElementById('caseAgent').value.trim(),
        status: document.getElementById('caseStatus').value
      });
      e.target.reset();
      await syncState();
      switchTab('dashboard');
    });

    document.getElementById('taskForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      await api('/api/tasks', 'POST', {
        title: document.getElementById('taskTitle').value.trim(),
        priority: document.getElementById('taskPriority').value
      });
      e.target.reset();
      await syncState();
    });

    document.getElementById('reportForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      await api('/api/reports', 'POST', {
        title: document.getElementById('reportTitle').value.trim(),
        author: document.getElementById('reportAuthor').value.trim(),
        body: document.getElementById('reportBody').value.trim()
      });
      e.target.reset();
      await syncState();
    });

    document.getElementById('speedSelect').addEventListener('change', (e) => {
      document.getElementById('wallStream').style.setProperty('--wall-speed', e.target.value);
    });

    document.getElementById('wallPauseBtn').addEventListener('click', () => {
      wallPaused = !wallPaused;
      document.getElementById('caseWall').classList.toggle('paused', wallPaused || allPaused);
      document.getElementById('wallPauseBtn').textContent = wallPaused ? 'تشغيل الشاشة' : 'إيقاف الشاشة';
    });

    document.getElementById('motionBtn').addEventListener('click', () => {
      allPaused = !allPaused;
      document.getElementById('topTicker').classList.toggle('paused', allPaused);
      document.getElementById('caseWall').classList.toggle('paused', allPaused || wallPaused);
      document.getElementById('motionBtn').textContent = allPaused ? 'تشغيل الحركة' : 'إيقاف الحركة';
    });

    document.getElementById('printReportsBtn').addEventListener('click', () => window.print());
    document.getElementById('resetBtn').addEventListener('click', async () => {
      await api('/api/reset', 'POST');
      await syncState();
    });

    syncState();
  </script>
</body>
</html>`;

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = url.pathname;

  if (req.method === 'OPTIONS') return sendJson(res, 204, {});

  if (req.method === 'GET' && pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(APP_HTML);
  }

  if (req.method === 'GET' && pathname === '/api/state') {
    return sendJson(res, 200, readData());
  }

  if (req.method === 'POST' && pathname === '/api/reset') {
    const fresh = cloneDefault();
    writeData(fresh);
    return sendJson(res, 200, fresh);
  }

  try {
    if (pathname === '/api/cases') {
      const db = readData();
      if (req.method === 'GET') return sendJson(res, 200, db.cases);
      if (req.method === 'POST') {
        const body = await parseBody(req);
        if (!body.title || !body.agent) return sendJson(res, 400, { error: 'title و agent مطلوبان' });
        const item = {
          id: 'CA-' + Math.floor(9158 + Math.random() * 840),
          title: String(body.title).trim(),
          agent: String(body.agent).trim(),
          status: ['Open', 'In Progress', 'Completed'].includes(body.status) ? body.status : 'Open'
        };
        db.cases.unshift(item);
        writeData(db);
        return sendJson(res, 201, item);
      }
    }

    if (pathname.startsWith('/api/cases/')) {
      const id = decodeURIComponent(pathname.replace('/api/cases/', ''));
      const db = readData();
      if (req.method === 'PATCH') {
        const body = await parseBody(req);
        const item = db.cases.find(c => c.id === id);
        if (!item) return sendJson(res, 404, { error: 'القضية غير موجودة' });
        if (body.status) item.status = body.status;
        writeData(db);
        return sendJson(res, 200, item);
      }
      if (req.method === 'DELETE') {
        db.cases = db.cases.filter(c => c.id !== id);
        writeData(db);
        return sendJson(res, 200, { deleted: id });
      }
    }

    if (pathname === '/api/tasks') {
      const db = readData();
      if (req.method === 'GET') return sendJson(res, 200, db.tasks);
      if (req.method === 'POST') {
        const body = await parseBody(req);
        if (!body.title) return sendJson(res, 400, { error: 'title مطلوب' });
        const item = { id: Date.now(), title: String(body.title).trim(), priority: body.priority || 'عادي', done: false };
        db.tasks.unshift(item);
        writeData(db);
        return sendJson(res, 201, item);
      }
    }

    if (pathname.startsWith('/api/tasks/')) {
      const id = Number(pathname.replace('/api/tasks/', ''));
      const db = readData();
      if (req.method === 'PATCH') {
        const body = await parseBody(req);
        const item = db.tasks.find(t => t.id === id);
        if (!item) return sendJson(res, 404, { error: 'المهمة غير موجودة' });
        if (typeof body.done === 'boolean') item.done = body.done;
        writeData(db);
        return sendJson(res, 200, item);
      }
      if (req.method === 'DELETE') {
        db.tasks = db.tasks.filter(t => t.id !== id);
        writeData(db);
        return sendJson(res, 200, { deleted: id });
      }
    }

    if (pathname === '/api/reports') {
      const db = readData();
      if (req.method === 'GET') return sendJson(res, 200, db.reports);
      if (req.method === 'POST') {
        const body = await parseBody(req);
        if (!body.title || !body.author || !body.body) return sendJson(res, 400, { error: 'البيانات ناقصة' });
        const item = {
          id: 'RP-' + Math.floor(4873 + Math.random() * 900),
          title: String(body.title).trim(),
          author: String(body.author).trim(),
          date: new Date().toISOString().slice(0, 10),
          body: String(body.body).trim()
        };
        db.reports.unshift(item);
        writeData(db);
        return sendJson(res, 201, item);
      }
    }

    if (pathname.startsWith('/api/reports/')) {
      const id = decodeURIComponent(pathname.replace('/api/reports/', ''));
      const db = readData();
      if (req.method === 'DELETE') {
        db.reports = db.reports.filter(r => r.id !== id);
        writeData(db);
        return sendJson(res, 200, { deleted: id });
      }
    }

    return sendJson(res, 404, { error: 'المسار غير موجود' });
  } catch (err) {
    return sendJson(res, 400, { error: err.message || 'خطأ في الطلب' });
  }
});

server.listen(PORT, () => {
  console.log(`FBI COMMAND V12 running at http://localhost:${PORT}`);
});
