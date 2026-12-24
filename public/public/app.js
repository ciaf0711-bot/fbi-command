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
  document.getElementById("badgeCard").innerHTML = `
    <div class="row"><strong style="color:var(--gold)">FEDERAL CREDENTIAL</strong>
      <span class="pill ${a.duty_status === "ON_DUTY" ? "on" : "off"}">${a.duty_status}</span>
    </div>
    <h2 style="margin:12px 0 4px">${a.full_name || a.username}</h2>
    <p style="margin:0 0 14px;color:var(--muted)">@${a.username} • ${a.division}</p>
    <div style="display:grid;gap:8px;background:#121722;padding:14px;border-radius:10px;border:1px solid #263147">
      <div>🕵🏽 <strong>Federal Badge:</strong> ${a.badge_number}</div>
      <div>📟 <strong>Agent ID:</strong> ${a.agent_code}</div>
      <div>🎖️ <strong>Rank:</strong> ${a.role}</div>
    </div>
    <button class="btn-red" style="width:100%;margin-top:14px" onclick="badgeModal.classList.remove('open')">Close</button>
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
    const f = Object.fromEntries(new FormData(e.target));
    await api("/api/cases", { method: "POST", body: JSON.stringify(f) });
    renderCases();
  };
}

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
    const f = Object.fromEntries(new FormData(e.target));
    await api("/api/radio", { method: "POST", body: JSON.stringify({ channel: "CH-1 OPS", message: f.message }) });
    renderComms();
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
  equipment: renderEquipment,
  comms: renderComms,
  security: renderSecurity,
};

function openSection(sec) {
  if (ROUTES[sec]) return ROUTES[sec]();
  document.getElementById("view").innerHTML = `<div class="panel"><h2>${sec.toUpperCase()}</h2><p style="color:var(--muted)">Module ready — linked to your FBI COMMAND workspace.</p></div>`;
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
      document.getElementById("alertTimer").textContent =
        String(Math.floor(left / 60)).padStart(2, "0") + ":" + String(left % 60).padStart(2, "0");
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
