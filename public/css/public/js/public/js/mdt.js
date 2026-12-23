async function loadMdtOverview() {
  const r = await api("/api/mdt/overview");
  if (!r.ok) return;
  const users = r.data.users || [];
  const logs = r.data.logs || [];
  const mine = users.find((u) => u.username === me.username);
  if (mine) {
    myPointsVal.innerText = mine.points;
    mdtDutyBadge.innerText = mine.on_duty ? "ON DUTY" : "OFF DUTY";
    mdtDutyBadge.className = "tag " + (mine.on_duty ? "st-ok" : "st-alert");
  }
  ptTarget.innerHTML = users.map((u) => `<option value="${u.username}">${u.full_name || u.username} (${u.rank})</option>`).join("");
  mdtUsersPointsTable.innerHTML = users.map((u) => `
    <tr>
      <td><b>${u.full_name || u.username}</b></td>
      <td><span class="tag ${u.on_duty ? "st-ok" : "st-alert"}">${u.on_duty ? "IN" : "OUT"}</span></td>
      <td><b>${u.points}</b></td>
      <td>${(u.duty_seconds / 3600).toFixed(1)}h</td>
    </tr>
  `).join("");
  mdtPointsLogTable.innerHTML = logs.map((l) => `
    <tr>
      <td>${l.target_user}</td>
      <td><span class="tag ${l.delta >= 0 ? "st-ok" : "st-alert"}">${l.delta >= 0 ? "+" : ""}${l.delta}</span></td>
      <td>${l.reason || "-"}</td>
      <td>${l.actor}</td>
    </tr>
  `).join("");
}

async function mdtClock(action) {
  await api("/api/mdt/duty", "POST", { action });
  await loadMdtOverview();
  loadCommandCenter();
  loadAgentsRadar();
}

async function mdtPoints(action) {
  const r = await api("/api/mdt/points", "POST", {
    target_user: ptTarget.value,
    amount: Number(ptAmount.value || 0),
    reason: ptReason.value.trim(),
    action
  });
  if (!r.ok) return alert(r.data.error || "Forbidden");
  ptAmount.value = "";
  ptReason.value = "";
  loadMdtOverview();
  loadNotifications();
}

async function loadMdt() {
  const r = await api("/api/mdt");
  mdtTable.innerHTML = (r.data || []).map((x) => `
    <tr>
      <td><b>${x.plate_or_id}</b></td>
      <td>${x.subject_name}</td>
      <td><span class="tag ${x.warrant_status === "WANTED" ? "st-alert" : "st-ok"}">${x.warrant_status}</span></td>
      <td>${x.bolo_notes}</td>
      <td>${x.created_by}</td>
    </tr>
  `).join("");
}

async function addMdt() {
  await api("/api/mdt", "POST", {
    plate_or_id: mdtPlate.value,
    subject_name: mdtName.value,
    warrant_status: mdtWarrant.value,
    bolo_notes: mdtNotes.value
  });
  loadMdt();
  loadCommandCenter();
}

function generateReportImage(code, type, title, summary, author) {
  const c = reportCanvas, ctx = c.getContext("2d");
  ctx.fillStyle = "#06070c"; ctx.fillRect(0, 0, c.width, c.height);
  ctx.strokeStyle = "#dc2626"; ctx.lineWidth = 4; ctx.strokeRect(14, 14, c.width - 28, c.height - 28);
  ctx.fillStyle = "#dc2626"; ctx.fillRect(14, 14, c.width - 28, 68);
  ctx.fillStyle = "#ffffff"; ctx.font = "800 28px system-ui"; ctx.fillText("FBI COMMAND — OFFICIAL REPORT", 36, 58);
  ctx.fillStyle = "#fca5a5"; ctx.font = "700 18px monospace"; ctx.fillText(`TYPE: ${type}  |  CODE: ${code || "AUTO"}`, 36, 122);
  ctx.fillStyle = "#f8fafc"; ctx.font = "700 24px system-ui"; ctx.fillText(`TITLE: ${title || "Untitled Report"}`, 36, 168);
  ctx.fillStyle = "#cbd5e1"; ctx.font = "500 18px system-ui";
  const words = (summary || "").split(" ");
  let line = "", y = 218;
  for (const w of words) {
    const test = line + w + " ";
    if (ctx.measureText(test).width > c.width - 72) {
      ctx.fillText(line, 36, y);
      line = w + " ";
      y += 28;
      if (y > 370) break;
    } else line = test;
  }
  ctx.fillText(line, 36, y);
  const url = c.toDataURL("image/png");
  repPreviewWrap.classList.remove("hidden");
  repPreviewImg.src = url;
  return url;
}

async function submitReportWithImage() {
  const type = repType.value;
  const code = repCode.value || ("REP-" + Date.now().toString().slice(-4));
  const title = repTitle.value || "MDT Dispatch Report";
  const summary = repSummary.value || "";
  const imgUrl = generateReportImage(code, type, title, summary, me.username);
  const r = await api("/api/reports-v2", "POST", { report_code: code, report_type: type, title, summary, image_data_url: imgUrl });
  if (!r.ok) return alert(r.data.error || "Failed");
  alert("Routed to " + r.data.room_key);
  loadCommandCenter();
}
