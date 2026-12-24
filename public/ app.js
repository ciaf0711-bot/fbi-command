async function uploadFileInput(file, entityType = "GENERAL", entityId = "") {
  const base64Data = await new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = reject;
    reader.readAsDataURL(file);
  });
  return api("/api/files/upload", {
    method: "POST",
    body: JSON.stringify({
      file_name: file.name,
      mime_type: file.type || "application/octet-stream",
      base64_data: base64Data,
      entity_type: entityType,
      entity_id: entityId,
    }),
  });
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

async function renderFiles() {
  const data = await api("/api/files");
  document.getElementById("view").innerHTML = `
    <div class="panel"><h3>📎 Document & File Center (Images / PDF / Audio)</h3>
      <input id="filePicker" type="file" accept="image/*,application/pdf,audio/*" />
      <button id="uploadBtn" class="btn-red" style="margin-top:10px" type="button">Upload File</button>
    </div>
    <div class="panel" style="margin-top:12px"><h3>Stored Files</h3>
      ${(data.rows || []).map((f) => `
        <div style="padding:10px;border-bottom:1px solid #1d2535">
          <strong>${f.file_name}</strong> <span style="color:var(--muted)">(${f.mime_type})</span> —
          <a href="/api/files/${f.id}/raw" target="_blank" style="color:var(--gold)">Open / Play</a>
        </div>`).join("")}
    </div>`;
  document.getElementById("uploadBtn").onclick = async () => {
    const inp = document.getElementById("filePicker");
    if (!inp.files?.[0]) return;
    await uploadFileInput(inp.files[0], "GENERAL");
    renderFiles();
  };
}

async function renderFieldOps() {
  const data = await api("/api/field-ops");
  document.getElementById("view").innerHTML = `
    <div class="panel"><h3>🚔 Field Operations</h3>
      <form id="opForm" class="form-grid">
        <input name="sector" placeholder="Sector (e.g. Downtown / Docks)" required />
        <input name="objective" placeholder="Mission Objective" required />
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

Object.assign(ROUTES, {
  reports: renderReports,
  tasks: renderTasks,
  records: renderRecords,
  files: renderFiles,
  field: renderFieldOps,
  command: renderFieldOps,
  intel: renderRecords,
  academy: renderFiles,
  support: renderTasks,
});
