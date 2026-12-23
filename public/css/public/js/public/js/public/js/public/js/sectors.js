async function loadCommandCenter() {
  const r = await api("/api/command-summary");
  if (!r.ok) return;
  const d = r.data;
  kpiAgents.innerText = d.active_agents;
  kpiMdt.innerText = d.mdt_count;
  kpiReports.innerText = d.reports_count;
  kpiCases.innerText = d.open_cases;
  kpiUnits.innerText = d.units_count;
  kpiRequests.innerText = d.pending_requests;
  cmdLogsTable.innerHTML = (d.logs || []).map((x) => `<tr><td>${x.actor}</td><td><span class="tag">${x.action}</span></td><td>${x.details || ""}</td></tr>`).join("");
  cmdUnitsTable.innerHTML = (d.units || []).map((u) => `<tr><td><b>${u.callsign}</b></td><td><span class="tag ${u.status === "RESPONDING" ? "st-alert" : "st-ok"}">${u.status}</span></td><td>${u.sector}</td></tr>`).join("");
}

async function loadReportsRoom(room) {
  currentRoom = room;
  const r = await api("/api/reports-v2?room=" + encodeURIComponent(room));
  if (!r.ok) { reportsFeed.innerHTML = `<div class="tag st-alert">ACCESS DENIED</div>`; return; }
  reportsFeed.innerHTML = (r.data || []).map((x) => `
    <div class="report-card">
      <div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:6px;">
        <div><b>${x.report_code}</b> — ${x.title} <span class="tag st-alert">${x.report_type}</span> <span class="tag">${x.room_key}</span></div>
        <button class="secondary" style="padding:4px 10px;font-size:11px;" onclick="openReportModal(${x.id})">Open</button>
      </div>
      <div style="font-size:11.5px;color:#94a3b8;margin-top:4px;">By: ${x.created_by} | ${new Date(x.created_at).toLocaleString()}</div>
      ${x.image_data_url ? `<img src="${x.image_data_url}" alt="Report" />` : ""}
    </div>
  `).join("") || "<div style='color:#94a3b8'>No reports.</div>";
}

async function openReportModal(id) {
  const r = await api("/api/reports-v2/" + id);
  if (!r.ok) return alert(r.data.error || "Denied");
  const x = r.data;
  modalRepTitle.innerText = `${x.report_code} — ${x.title}`;
  modalRepMeta.innerText = `Type: ${x.report_type} | Room: ${x.room_key} | Author: ${x.created_by}`;
  modalRepSummary.innerText = x.summary;
  modalRepImg.src = x.image_data_url || "";
  reportModal.classList.remove("hidden");
}

async function loadUnits() {
  const r = await api("/api/units");
  unitsData = r.ok ? r.data : [];
  unitsTable.innerHTML = unitsData.map((u) => `
    <tr>
      <td><b>${u.callsign}</b></td>
      <td><span class="tag ${u.status === "RESPONDING" ? "st-alert" : "st-ok"}">${u.status}</span></td>
      <td>${u.sector}</td>
      <td>${u.speed_mph}</td>
      <td><button class="secondary" style="padding:3px 7px;font-size:10px;" onclick="cycleUnitStatus('${u.callsign}','${u.status}')">Cycle</button></td>
    </tr>
  `).join("");
  drawUnitsMap();
}

function drawUnitsMap() {
  const c = unitMapCanvas, ctx = c.getContext("2d");
  ctx.fillStyle = "#06080d"; ctx.fillRect(0, 0, c.width, c.height);
  ctx.strokeStyle = "rgba(220,38,38,.18)";
  for (let x = 0; x < c.width; x += 60) { ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, c.height); ctx.stroke(); }
  for (let y = 0; y < c.height; y += 55) { ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(c.width, y); ctx.stroke(); }
  unitsData.forEach((u) => {
    const px = (u.x_pct / 100) * c.width, py = (u.y_pct / 100) * c.height;
    ctx.fillStyle = u.status === "RESPONDING" ? "#ef4444" : (u.status === "MOVING" ? "#f97316" : "#64748b");
    ctx.beginPath(); ctx.arc(px, py, 7, 0, Math.PI * 2); ctx.fill();
    ctx.fillStyle = "#f1f5f9"; ctx.font = "11px monospace"; ctx.fillText(`${u.callsign} [${u.status}]`, px + 10, py + 4);
  });
}

async function handleMapClick(e) {
  const callsign = unitCallsign.value.trim() || unitsData[0]?.callsign;
  if (!callsign) return;
  const rect = unitMapCanvas.getBoundingClientRect();
  await api("/api/units", "POST", {
    callsign,
    unit_type: unitType.value,
    status: unitStatus.value,
    sector: unitSector.value || "LIVE-PIN",
    speed_mph: Number(unitSpeed.value || 35),
    x_pct: Math.max(4, Math.min(96, ((e.clientX - rect.left) / rect.width) * 100)),
    y_pct: Math.max(6, Math.min(94, ((e.clientY - rect.top) / rect.height) * 100))
  });
  loadUnits();
  loadCommandCenter();
}

async function upsertUnit() {
  await api("/api/units", "POST", { callsign: unitCallsign.value, unit_type: unitType.value, status: unitStatus.value, sector: unitSector.value || "HQ", speed_mph: Number(unitSpeed.value || 0), x_pct: 50, y_pct: 50 });
  loadUnits();
}

async function cycleUnitStatus(callsign, cur) {
  const next = cur === "MOVING" ? "RESPONDING" : (cur === "RESPONDING" ? "STATIONARY" : "MOVING");
  await api("/api/units", "POST", { callsign, status: next });
  loadUnits();
}

async function loadCases() {
  const r = await api("/api/cases");
  const rows = r.data || [];
  const cols = { OPEN: [], INVESTIGATING: [], CLOSED: [] };
  rows.forEach((c) => (cols[c.status] || cols.OPEN).push(c));
  casesBoard.innerHTML = Object.entries(cols).map(([status, list]) => `
    <div class="case-col">
      <div class="panel-head"><span>${status}</span><span class="tag">${list.length}</span></div>
      ${list.map((c) => `
        <div class="case-card">
          <b>${c.case_code}</b> — ${c.title}
          <div style="font-size:11px;color:#94a3b8;margin:4px 0;">Suspect: ${c.suspect} | ${c.priority}</div>
          <select onchange="setCaseStatus(${c.id},this.value)">
            <option ${c.status === "OPEN" ? "selected" : ""}>OPEN</option>
            <option ${c.status === "INVESTIGATING" ? "selected" : ""}>INVESTIGATING</option>
            <option ${c.status === "CLOSED" ? "selected" : ""}>CLOSED</option>
          </select>
        </div>
      `).join("")}
    </div>
  `).join("");
}

async function addCase() {
  await api("/api/cases", "POST", { case_code: caseCode.value, title: caseTitle.value, suspect: caseSuspect.value, priority: casePriority.value });
  loadCases();
  loadCommandCenter();
}

async function setCaseStatus(id, status) {
  await api("/api/cases/" + id, "PATCH", { status });
  loadCases();
}

async function loadEvidence() {
  const r = await api("/api/evidence");
  evidenceCards.innerHTML = (r.data || []).map((e) => `
    <div class="evidence-card">
      <div style="display:flex;justify-content:space-between;"><b>${e.tag_code}</b><span class="tag st-ok">${e.status}</span></div>
      <div style="margin-top:6px;">${e.item_name}</div>
      <div style="font-size:11px;color:#94a3b8;margin-top:4px;">Case: ${e.case_ref || "-"}<br>Custody: ${e.custody_chain || "-"}</div>
    </div>
  `).join("") || "<div style='color:#94a3b8'>Vault empty.</div>";
}

async function addEvidence() {
  await api("/api/evidence", "POST", { tag_code: evTag.value, item_name: evItem.value, case_ref: evCase.value, custody_chain: evCustody.value });
  loadEvidence();
}

async function loadRequests() {
  const r = await api("/api/requests");
  requestsTable.innerHTML = (r.data || []).map((x) => `
    <tr>
      <td><b>${x.req_code}</b></td><td>${x.req_type}</td><td>${x.created_by}</td><td>${x.details}</td>
      <td><span class="tag ${x.status === "APPROVED" ? "st-ok" : "st-alert"}">${x.status}</span></td>
      <td><button class="secondary" style="padding:2px 6px;font-size:10px;" onclick="reviewReq(${x.id},'APPROVED')">Approve</button> <button class="danger" style="padding:2px 6px;font-size:10px;" onclick="reviewReq(${x.id},'DENIED')">Deny</button></td>
    </tr>
  `).join("");
}

async function addRequest() {
  await api("/api/requests", "POST", { req_code: reqCode.value, req_type: reqType.value, details: reqDetails.value });
  loadRequests();
  loadCommandCenter();
}

async function reviewReq(id, status) {
  await api("/api/requests/" + id, "PATCH", { status });
  loadRequests();
  loadCommandCenter();
}

async function loadNotifications() {
  const r = await api("/api/notifications");
  if (!r.ok) return;
  const list = r.data || [];
  notifCount.innerText = list.filter((x) => !x.is_read).length;
  if (document.getElementById("notifTable")) {
    notifTable.innerHTML = list.map((x) => `
      <tr>
        <td><b>${x.title}</b></td><td>${x.body}</td>
        <td><span class="tag ${x.is_read ? "" : "st-alert"}">${x.is_read ? "READ" : "UNREAD"}</span></td>
        <td><button class="secondary" style="padding:2px 7px;font-size:10px;" onclick="openTab('${x.link_tab || "command_center"}')">Open</button></td>
      </tr>
    `).join("");
  }
}

async function markAllRead() {
  await api("/api/notifications/read", "POST");
  loadNotifications();
}

async function loadUsers() {
  const r = await api("/api/users");
  if (!r.ok) return;
  usersTable.innerHTML = r.data.map((u) => `
    <tr>
      <td><b>${u.username}</b></td><td><span class="tag">${u.rank}</span></td>
      <td><span class="freq-tag">${u.radio_freq}</span></td><td>${u.current_sector || "HQ"}</td>
      <td><select onchange="setRank(${u.id},this.value)">${ALL_RANKS.map((rk) => `<option value="${rk}" ${rk === u.rank ? "selected" : ""}>${rk}</option>`).join("")}</select></td>
    </tr>
  `).join("");
}

async function addUser() {
  await api("/api/users", "POST", { username: newUser.value, password: newPass.value, full_name: newFullName.value, rank: newRank.value });
  loadUsers();
}

async function setRank(id, rank) {
  await api("/api/users/" + id, "PATCH", { rank });
  loadUsers();
}

function renderPermissionsEditor() {
  permsEditor.innerHTML = Object.keys(permissions).map((k) => `
    <div class="report-card">
      <b>${k}</b>
      <div style="display:flex;flex-wrap:wrap;gap:6px;margin-top:6px;">
        ${ALL_RANKS.map((rk) => `<label style="font-size:11px;display:inline-flex;align-items:center;gap:3px;"><input type="checkbox" data-sec="${k}" value="${rk}" ${(permissions[k] || []).includes(rk) ? "checked" : ""}/> ${rk}</label>`).join("")}
      </div>
    </div>
  `).join("");
}

async function savePermissions() {
  const next = {};
  document.querySelectorAll("#permsEditor input[type=checkbox]").forEach((cb) => {
    const s = cb.dataset.sec;
    if (!next[s]) next[s] = [];
    if (cb.checked) next[s].push(cb.value);
  });
  const r = await api("/api/permissions", "POST", { permissions: next });
  if (r.ok) { permissions = next; renderNav(); alert("Permissions saved."); }
}

async function loadLogs() {
  const r = await api("/api/logs");
  logsTable.innerHTML = (r.data || []).map((x) => `<tr><td>${new Date(x.created_at).toLocaleTimeString()}</td><td>${x.actor}</td><td><span class="tag">${x.action}</span></td><td>${x.details || ""}</td></tr>`).join("");
}

async function loadAgentsRadar() {
  const r = await api("/api/agents-radar");
  agentsList = r.ok ? r.data : [];
  dutyList.innerHTML = agentsList.map((u) => `<div class="duty-row"><div><b>${u.full_name || u.username}</b><br><small style="color:#94a3b8;">${u.current_sector || "HQ"}</small></div><span class="freq-tag">${u.radio_freq}</span></div>`).join("");
  if (document.getElementById("agentRadarTable")) {
    agentRadarTable.innerHTML = agentsList.map((u) => `<tr><td><b>${u.full_name || u.username}</b></td><td><span class="tag">${u.rank}</span></td><td><span class="freq-tag">${u.radio_freq}</span></td><td>${u.current_sector || "HQ"}</td><td>${u.coords || "-"}</td></tr>`).join("");
  }
}

async function updateMyLocation() {
  await api("/api/my-location", "POST", { current_sector: mySectorInput.value, coords: myCoordsInput.value });
  loadAgentsRadar();
}

async function toggleMyFreqVisibility() {
  const nextHide = !Boolean(me && me.hide_freq);
  const r = await api("/api/my-freq", "POST", { radio_freq: me?.radio_freq || "1.0", hide_freq: nextHide });
  if (r.ok) { me.hide_freq = nextHide; syncFreqUI(); loadAgentsRadar(); }
}

async function quickSetFreq(radio_freq) {
  const r = await api("/api/my-freq", "POST", { radio_freq, hide_freq: Boolean(me && me.hide_freq) });
  if (r.ok) { me.radio_freq = radio_freq; syncFreqUI(); loadAgentsRadar(); }
}

async function loadMinistry() {
  minTitle.innerText = "SECTOR — " + currentMinistry.toUpperCase();
  const r = await api("/api/ministries/" + currentMinistry);
  minTable.innerHTML = (r.data || []).map((x) => `<tr><td>${x.ref_code}</td><td>${x.subject}</td><td>${x.directive}</td><td>${x.created_by}</td></tr>`).join("");
}

async function addMinistry() {
  await api("/api/ministries/" + currentMinistry, "POST", { ref_code: minRef.value, subject: minSubject.value, directive: minDirective.value });
  loadMinistry();
}
