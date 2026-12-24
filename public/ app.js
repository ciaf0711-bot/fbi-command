let ME = null;
let AGENTS = [];
let alertInterval = null;

async function api(url, opts = {}) {
  const r = await fetch(url, {
    credentials: "include",
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts,
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || "Request failed");
  return d;
}

function openBadge(a) {
  const fullName = (a.full_name || a.username || "AGENT").toUpperCase();
  const rank = (a.role || "SPECIAL_AGENT").replaceAll("_", " ");
  const unit = (a.division || "General Command").toUpperCase();
  const badge = a.badge_number || "FBI-0001";
  const agentId = a.agent_code || "AGT-00";
  const duty = a.duty_status === "ON_DUTY" ? "ON_DUTY" : "OFF_DUTY";

  const card = document.getElementById("badgeCard");
  card.className = "fbi-wallet";
  card.innerHTML = `
    <div class="fbi-id-card">
      <div>
        <div class="fbi-seal">DOJ • FBI<br/>FEDERAL</div>
        <div class="fbi-banner">FBI</div>
        <div class="fbi-fields">
          <div>NAME : <span>${fullName}</span></div>
          <div>RANK : <span>${rank}</span></div>
          <div>UNIT : <span>${unit}</span></div>
          <div>🕵🏽 BADGE : <span>${badge}</span></div>
          <div>📟 AGENT : <span>${agentId}</span></div>
        </div>
      </div>
      <div class="row" style="margin-top:12px">
        <span class="pill ${duty === "ON_DUTY" ? "on" : "off"}">${duty}</span>
        <small style="font-weight:800">NATIONAL CONTROL</small>
      </div>
    </div>
    <div class="fbi-shield-side">
      <div class="fbi-shield">
        <div class="fbi-shield-top">FBI</div>
        <div style="font-weight:900;font-size:11px;letter-spacing:.05em">DEPARTMENT OF JUSTICE</div>
        <div style="font-size:28px;margin:8px 0">🦅</div>
        <div style="font-weight:900;font-size:12px">FEDERAL BUREAU</div>
        <div class="fbi-shield-sub">${rank}</div>
      </div>
    </div>
    <div class="wallet-actions">
      <button class="btn-ghost" type="button" onclick="window.print()">Print Credential</button>
      <button class="btn-red" type="button" onclick="badgeModal.classList.remove('open')">Close</button>
    </div>
  `;
  document.getElementById("badgeModal").classList.add("open");
}

async function renderDirectory(q = "") {
  const data = await api("/api/directory");
  AGENTS = data.rows || [];
  const filtered = AGENTS.filter((a) => JSON.stringify(a).toLowerCase().includes(q.toLowerCase()));
  document.getElementById("view").innerHTML = `
    <div class="grid">
      ${filtered.map((a, i) => `
        <div class="agent-card" data-idx="${i}">
          <div class="row"><strong>${a.full_name || a.username}</strong>
            <span class="pill ${a.duty_status === "ON_DUTY" ? "on" : "off"}">${a.duty_status}</span>
          </div>
          <div style="color:var(--muted);font-size:12px;margin-top:5px">🎖️ ${a.role} • ${a.division}</div>
          <div style="font-size:12px;margin-top:8px">🕵🏽 ${a.badge_number} &nbsp;|&nbsp; 📟 ${a.agent_code}</div>
        </div>`).join("")}
    </div>`;
  document.querySelectorAll(".agent-card").forEach((el) => {
    el.onclick = () => openBadge(filtered[el.dataset.idx]);
  });
}

async function renderCases() {
  const data = await api("/api/cases");
  document.getElementById("view").innerHTML = `
    <div class="panel"><h3>🔎 Investigation Division — New Case</h3>
      <form id="caseForm" class="form-grid">
        <input name="title" placeholder="Case Title" required />
        <input name="related_persons" placeholder="Related Persons" />
        <textarea name="details" placeholder="Case Details"></textarea>
        <button class="btn-red" type="submit">Create Case</button>
      </form>
    </div>
    <div class="panel" style="margin-top:12px"><h3>Active Cases</h3>
      <table><thead><tr><th>Case #</th><th>Title</th><th>Status</th></tr></thead>
      <tbody>${(data.rows || []).map((c) => `<tr><td>${c.case_number}</td><td>${c.title}</td><td>${c.status}</td></tr>`).join("")}</tbody></table>
    </div>`;
  document.getElementById("caseForm").onsubmit = async (e) => {
    e.preventDefault();
    await api("/api/cases", { method: "POST", body: JSON.stringify(Object.fromEntries(new FormData(e.target))) });
    renderCases();
  };
}

async function renderReports() {
  const data = await api("/api/reports");
  const canReview = ["OWNER", "DIRECTOR", "DEPUTY_DIRECTOR", "DEPARTMENT_HEAD", "SUPERVISOR"].includes(ME.role);
  document.getElementById("view").innerHTML = `
    <div class="panel"><h3>📑 Reports Center — Submit Report</h3>
      <form id="rptForm" class="form-grid">
        <input name="title" placeholder="Report Title" required />
        <select name="report_type">
          <option>Incident Report</option><option>Daily Report</option><option>Weekly Report</option><option>Performance Report</option>
        </select>
        <input name="related_persons" placeholder="Persons Involved" />
        <textarea name="details" placeholder="Incident Details"></textarea>
        <button class="btn-red" type="submit">Submit for Review</button>
      </form>
    </div>
    <div class="panel" style="margin-top:12px"><h3>Submitted Reports</h3>
      <table><thead><tr><th>#</th><th>Title</th><th>Type</th><th>Status</th>${canReview ? "<th>Review</th>" : ""}</tr></thead>
      <tbody>${(data.rows || []).map((r) => `<tr><td>${r.report_number}</td><td>${r.title}</td><td>${r.report_type}</td><td>${r.status}</td>
        ${canReview ? `<td><button class="btn-ghost" onclick="setRpt(${r.id},'APPROVED')">Approve</button></td>` : ""}</tr>`).join("")}</tbody></table>
    </div>`;
  document.getElementById("rptForm").onsubmit = async (e) => {
    e.preventDefault();
    await api("/api/reports", { method: "POST", body: JSON.stringify(Object.fromEntries(new FormData(e.target))) });
    renderReports();
  };
}
window.setRpt = async (id, status) => { await api(`/api/reports/${id}/status`, { method: "PATCH", body: JSON.stringify({ status }) }); renderReports(); };

async function renderTasks() {
  const [tasks, users] = await Promise.all([api("/api/tasks"), api("/api/directory")]);
  document.getElementById("view").innerHTML = `
    <div class="panel"><h3>📋 Task Assignment</h3>
      <form id="taskForm" class="form-grid">
        <input name="title" placeholder="Task Title" required />
        <select name="assigned_to">${(users.rows || []).map((u) => `<option value="${u.id}">${u.full_name || u.username} (${u.role})</option>`).join("")}</select>
        <select name="priority"><option>LOW</option><option selected>MEDIUM</option><option>HIGH</option><option>CRITICAL</option></select>
        <button class="btn-red" type="submit">Assign Task</button>
      </form>
    </div>
    <div class="panel" style="margin-top:12px"><h3>Task Tracker</h3>
      <table><thead><tr><th>Task</th><th>Priority</th><th>Status</th><th>Update</th></tr></thead>
      <tbody>${(tasks.rows || []).map((t) => `<tr><td>${t.title}</td><td>${t.priority}</td><td>${t.status}</td>
        <td><button class="btn-ghost" onclick="setTask(${t.id},'COMPLETED')">Complete</button></td></tr>`).join("")}</tbody></table>
    </div>`;
  document.getElementById("taskForm").onsubmit = async (e) => {
    e.preventDefault();
    await api("/api/tasks", { method: "POST", body: JSON.stringify(Object.fromEntries(new FormData(e.target))) });
    renderTasks();
  };
}
window.setTask = async (id, status) => { await api(`/api/tasks/${id}/status`, { method: "PATCH", body: JSON.stringify({ status }) }); renderTasks(); };

async function renderEquipment() {
  const data = await api("/api/equipment");
  const isOwner = ME.role === "OWNER";
  document.getElementById("view").innerHTML = `
    ${isOwner ? `<div class="panel"><h3>📦 Add Equipment (OWNER EXCLUSIVE)</h3>
      <form id="eqForm" class="form-grid">
        <input name="name" placeholder="Equipment Name" required />
        <input name="category" placeholder="Category (Weapon/Vehicle/Radio)" required />
        <input name="description" placeholder="Description" />
        <button class="btn-red" type="submit">Add Equipment</button>
      </form></div>` : `<div class="panel">Read-only view: Equipment management is exclusive to <strong>OWNER</strong>.</div>`}
    <div class="panel" style="margin-top:12px"><h3>Equipment Catalog</h3>
      <table><thead><tr><th>Code</th><th>Name</th><th>Category</th><th>Status</th>${isOwner ? "<th>Action</th>" : ""}</tr></thead>
      <tbody>${(data.rows || []).map((x) => `<tr><td>${x.asset_code}</td><td>${x.name}</td><td>${x.category}</td><td>${x.status}</td>
        ${isOwner ? `<td><button class="btn-ghost" onclick="delEq(${x.id})">Delete</button></td>` : ""}</tr>`).join("")}</tbody></table>
    </div>`;
  if (isOwner) {
    document.getElementById("eqForm").onsubmit = async (e) => {
      e.preventDefault();
      await api("/api/equipment", { method: "POST", body: JSON.stringify(Object.fromEntries(new FormData(e.target))) });
      renderEquipment();
    };
  }
}
window.delEq = async (id) => { await api("/api/equipment/" + id, { method: "DELETE" }); renderEquipment(); };

async function renderRecords() {
  const data = await api("/api/records");
  document.getElementById("view").innerHTML = `
    <div class="panel"><h3>🗄️ Records Center</h3>
      <form id="recForm" class="form-grid">
        <select name="category"><option>IDENTITY</option><option>VEHICLE</option><option>PERSON</option><option>CRIMINAL</option><option>WANTED</option><option>EVIDENCE</option></select>
        <input name="subject_name" placeholder="Subject / Plate / File Name" required />
        <textarea name="summary" placeholder="Record Details"></textarea>
        <button class="btn-red" type="submit">Save Record</button>
      </form>
    </div>
    <div class="panel" style="margin-top:12px"><h3>Registry</h3>
      <table><thead><tr><th>Code</th><th>Category</th><th>Subject</th></tr></thead>
      <tbody>${(data.rows || []).map((r) => `<tr><td>${r.record_code}</td><td>${r.category}</td><td>${r.subject_name}</td></tr>`).join("")}</tbody></table>
    </div>`;
  document.getElementById("recForm").onsubmit = async (e) => {
    e.preventDefault();
    await api("/api/records", { method: "POST", body: JSON.stringify(Object.fromEntries(new FormData(e.target))) });
    renderRecords();
  };
}

async function renderComms() {
  const data = await api("/api/radio");
  document.getElementById("view").innerHTML = `
    <div class="radio-wrap">
      <div class="handset">
        <div class="antenna"></div>
        <div class="r-screen">
          <div style="font-size:12px;font-weight:800">راديو مكتب التحقيقات العامه</div>
          <div style="font-size:24px;font-weight:900;margin:6px 0">154.920</div>
          <div style="font-size:11px">CH-1 OPS • STANDBY</div>
        </div>
        <button class="ptt" type="button">PUSH TO TALK (PTT)</button>
      </div>
      <div class="panel"><h3>📡 Tactical Radio Feed</h3>
        <form id="radioForm" class="row" style="margin-bottom:10px">
          <input name="message" placeholder="Transmit message..." required style="flex:1" />
          <button class="btn-red" type="submit">Send</button>
        </form>
        ${(data.rows || []).map((m) => `<div style="padding:8px;border-bottom:1px solid #1d2535"><strong>${m.sender_username}</strong> [${m.channel}]: ${m.message}</div>`).join("")}
      </div>
    </div>`;
  document.getElementById("radioForm").onsubmit = async (e) => {
    e.preventDefault();
    await api("/api/radio", { method: "POST", body: JSON.stringify({ channel: "CH-1 OPS", message: new FormData(e.target).get("message") }) });
    renderComms();
  };
}

async function renderFiles() {
  const data = await api("/api/files");
  document.getElementById("view").innerHTML = `
    <div class="panel"><h3>📎 Document & File Center (Images / PDF / Audio)</h3>
      <input id="filePicker" type="file" accept="image/*,application/pdf,audio/*" />
      <button id="uploadBtn" class="btn-red" style="margin-top:10px" type="button">Upload File</button>
    </div>
    <div class="panel" style="margin-top:12px"><h3>Stored Files</h3>
      ${(data.rows || []).map((f) => `<div style="padding:10px;border-bottom:1px solid #1d2535"><strong>${f.file_name}</strong> — <a href="/api/files/${f.id}/raw" target="_blank" style="color:var(--gold)">Open / Play</a></div>`).join("")}
    </div>`;
  document.getElementById("uploadBtn").onclick = async () => {
    const file = document.getElementById("filePicker").files?.[0];
    if (!file) return;
    const base64Data = await new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(reader.result);
      reader.onerror = reject;
      reader.readAsDataURL(file);
    });
    await api("/api/files/upload", { method: "POST", body: JSON.stringify({ file_name: file.name, mime_type: file.type, base64_data: base64Data }) });
    renderFiles();
  };
}

async function renderFieldOps() {
  const data = await api("/api/field-ops");
  document.getElementById("view").innerHTML = `
    <div class="panel"><h3>🚔 Field Operations</h3>
      <form id="opForm" class="form-grid">
        <input name="sector" placeholder="Sector" required />
        <input name="objective" placeholder="Objective" required />
        <button class="btn-red" type="submit">Deploy Operation</button>
      </form>
    </div>
    <div class="panel" style="margin-top:12px"><h3>Active Operations</h3>
      <table><thead><tr><th>Code</th><th>Sector</th><th>Lead</th><th>Status</th></tr></thead>
      <tbody>${(data.rows || []).map((o) => `<tr><td>${o.op_code}</td><td>${o.sector}</td><td>${o.lead_agent}</td><td>${o.status}</td></tr>`).join("")}</tbody></table>
    </div>`;
  document.getElementById("opForm").onsubmit = async (e) => {
    e.preventDefault();
    await api("/api/field-ops", { method: "POST", body: JSON.stringify(Object.fromEntries(new FormData(e.target))) });
    renderFieldOps();
  };
}

async function renderSecurity() {
  const data = await api("/api/security/login-history");
  document.getElementById("view").innerHTML = `
    <div class="panel"><h3>🔐 Login History</h3>
      <table><thead><tr><th>User</th><th>Result</th><th>IP</th></tr></thead>
      <tbody>${(data.rows || []).map((l) => `<tr><td>${l.username}</td><td>${l.success ? "SUCCESS" : "FAILED"}</td><td>${l.ip_address || "-"}</td></tr>`).join("")}</tbody></table>
    </div>`;
}

const ROUTES = {
  directory: () => renderDirectory(document.getElementById("globalSearch").value),
  investigation: renderCases,
  reports: renderReports,
  tasks: renderTasks,
  equipment: renderEquipment,
  records: renderRecords,
  comms: renderComms,
  files: renderFiles,
  field: renderFieldOps,
  command: renderFieldOps,
  intel: renderRecords,
  academy: renderFiles,
  support: renderTasks,
  security: renderSecurity,
};

function openSection(sec) {
  if (ROUTES[sec]) return ROUTES[sec]();
  document.getElementById("view").innerHTML = `<div class="panel"><h2>${sec.toUpperCase()}</h2><p style="color:var(--muted)">Module ready.</p></div>`;
}

function connectEmergencyStream() {
  const es = new EventSource("/api/emergency/stream");
  es.onmessage = (ev) => {
    const { active } = JSON.parse(ev.data);
    clearInterval(alertInterval);
    const ov = document.getElementById("alertOverlay");
    if (!active) { ov.classList.remove("active"); return; }
    ov.classList.add("active");
    document.getElementById("alertMsg").textContent = active.message;
    document.getElementById("alertActor").textContent = "Triggered by: " + active.triggered_by_name;
    const end = new Date(active.expires_at).getTime();
    const tick = () => {
      const left = Math.max(0, Math.floor((end - Date.now()) / 1000));
      document.getElementById("alertTimer").textContent = String(Math.floor(left / 60)).padStart(2, "0") + ":" + String(left % 60).padStart(2, "0");
      if (left <= 0) { clearInterval(alertInterval); ov.classList.remove("active"); }
    };
    tick();
    alertInterval = setInterval(tick, 1000);
  };
}

(async () => {
  const me = await api("/api/auth/me");
  ME = me.user;
  document.getElementById("meInfo").innerHTML = `<strong>${ME.username}</strong> (${ME.role})<br/>${ME.badge_number} • ${ME.agent_code}`;
  document.getElementById("dutyBtn").onclick = async () => {
    const next = ME.duty_status === "ON_DUTY" ? "OFF_DUTY" : "ON_DUTY";
    await api("/api/directory/duty", { method: "PATCH", body: JSON.stringify({ duty_status: next }) });
    ME.duty_status = next;
    openSection("directory");
  };
  document.getElementById("logoutBtn").onclick = async () => {
    await api("/api/auth/logout", { method: "POST" });
    location.href = "/";
  };
  document.getElementById("toggleSide").onclick = () => document.getElementById("sidebar").classList.toggle("collapsed");
  document.getElementById("globalSearch").oninput = (e) => renderDirectory(e.target.value);
  document.getElementById("triggerAlert").onclick = async () => {
    const msg = prompt("Emergency Alert Message:", "CODE RED — ALL UNITS RESPOND");
    if (msg) await api("/api/emergency/trigger", { method: "POST", body: JSON.stringify({ message: msg }) }).catch((e) => alert(e.message));
  };
  document.getElementById("stopAlertBtn").onclick = async () => {
    await api("/api/emergency/stop", { method: "POST" }).catch((e) => alert(e.message));
  };
  document.querySelectorAll(".nav-item").forEach((b) => {
    b.onclick = () => {
      document.querySelectorAll(".nav-item").forEach((x) => x.classList.remove("active"));
      b.classList.add("active");
      openSection(b.dataset.sec);
    };
  });
  connectEmergencyStream();
  openSection("directory");
})();
