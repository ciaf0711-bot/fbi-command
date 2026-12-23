let ALL_RANKS = [];
let me = null, permissions = {}, unitsData = [], agentsList = [], currentMinistry = "lspd", currentRoom = "all";
let sirenTimer = null, sirenInterval = null, audioCtx = null, sirenMuted = false, activeAlertId = null;

const NAV = [
  ["CORE", [
    ["command_center", "Command Center", "command_center"],
    ["mdt", "MDT System", "mdt"],
    ["federal_badge", "Federal Badge Builder", "reports"],
    ["reports", "Report Rooms & Archive", "reports"],
    ["tracker", "Unit Tracker Map", "tracker"],
    ["cases", "Case Management", "cases"],
    ["evidence", "Evidence Vault", "evidence"],
    ["agent_radar", "Agent Radar", "agent_radar"]
  ]],
  ["OPERATIONS", [
    ["requests", "Requests System", "requests"],
    ["notifications", "Notifications", null],
    ["logs", "Activity Logs", "logs"]
  ]],
  ["SECTORS", [
    ["min:lspd", "LSPD", "lspd"],
    ["min:swat", "SWAT", "swat"],
    ["min:cia", "CIA", "cia"],
    ["min:jd", "JD Justice", "jd"],
    ["min:esm", "ESM", "esm"]
  ]],
  ["ADMIN", [
    ["members", "Member Management", "members"],
    ["permissions", "Permissions System", "permissions"]
  ]]
];

async function api(url, method = "GET", body = null) {
  const res = await fetch(url, {
    method,
    headers: { "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : null
  });
  let data = {};
  try { data = await res.json(); } catch {}
  return { ok: res.ok, status: res.status, data };
}

function canAccess(sec) {
  if (!sec || !me) return true;
  if (me.rank === "OWNER") return true;
  return (permissions[sec] || []).includes(me.rank);
}

function renderNav() {
  sidebar.innerHTML = NAV.map(([cat, items]) => `
    <div class="nav-cat">${cat}</div>
    ${items.map(([key, label, sec]) => {
      const ok = canAccess(sec);
      return `<button class="nav-btn ${ok ? "" : "locked"}" onclick="${ok ? `selectNav('${key}')` : "alert('Access Denied')"}"><span>${label}</span><span>${ok ? "›" : "🔒"}</span></button>`;
    }).join("")}
  `).join("");
}

function toggleSidebar() { sidebar.classList.toggle("open"); }
function togglePassVisibility() { loginPass.type = loginPass.type === "password" ? "text" : "password"; }

function selectNav(key) {
  sidebar.classList.remove("open");
  if (key.startsWith("min:")) {
    currentMinistry = key.split(":")[1];
    openTab("ministry");
  } else {
    openTab(key);
  }
}

function openTab(tab) {
  document.querySelectorAll("main section").forEach((s) => s.classList.add("hidden"));
  document.getElementById("tab-" + tab)?.classList.remove("hidden");
  document.querySelector("main.content").dataset.sector = tab === "ministry" ? currentMinistry : tab;

  if (tab === "command_center") loadCommandCenter();
  if (tab === "mdt") { loadMdt(); loadMdtOverview(); }
  if (tab === "federal_badge") loadBadges();
  if (tab === "reports") loadReportsRoom(currentRoom);
  if (tab === "tracker") loadUnits();
  if (tab === "cases") loadCases();
  if (tab === "evidence") loadEvidence();
  if (tab === "requests") loadRequests();
  if (tab === "notifications") loadNotifications();
  if (tab === "members") loadUsers();
  if (tab === "permissions") renderPermissionsEditor();
  if (tab === "logs") loadLogs();
  if (tab === "agent_radar") loadAgentsRadar();
  if (tab === "ministry") loadMinistry();
}

function syncFreqUI() {
  const h = Boolean(me && me.hide_freq);
  myFreqPill.innerText = h ? "HIDDEN" : (me?.radio_freq || "1.0");
}

async function boot() {
  const meta = await api("/api/meta");
  if (meta.ok) ALL_RANKS = meta.data.ranks || [];
  const m = await api("/api/me");
  if (!m.ok) { loginView.classList.remove("hidden"); return; }

  me = m.data;
  loginView.classList.add("hidden");
  appView.classList.remove("hidden");
  dutyWidget.classList.remove("hidden");

  topUserName.innerText = me.full_name || me.username;
  topUserRank.innerText = me.rank;
  newRank.innerHTML = ALL_RANKS.map((r) => `<option value="${r}">${r}</option>`).join("");

  const opts = [];
  for (let i = 10; i <= 55; i++) {
    const f = (i / 10).toFixed(1);
    opts.push(`<option value="${f}" ${f === me.radio_freq ? "selected" : ""}>${f} MHz</option>`);
  }
  quickFreq.innerHTML = opts.join("");
  syncFreqUI();

  const p = await api("/api/permissions");
  if (p.ok) permissions = p.data;
  renderNav();

  await Promise.all([loadCommandCenter(), loadAgentsRadar(), pollAlert(), loadNotifications()]);
  setInterval(() => {
    loadAgentsRadar();
    pollAlert();
    loadNotifications();
    if (!document.getElementById("tab-tracker").classList.contains("hidden")) loadUnits();
  }, 5000);
}

async function login() {
  const r = await api("/api/login", "POST", { username: loginUser.value.trim(), password: loginPass.value });
  if (!r.ok) { loginErr.innerText = r.data.error || "Login failed"; return; }
  location.reload();
}

async function logout() {
  stopEmergencySiren();
  await api("/api/logout", "POST");
  location.reload();
}

function startEmergencySiren(remainingMs) {
  if (sirenMuted || sirenTimer) return;
  try {
    audioCtx = audioCtx || new (window.AudioContext || window.webkitAudioContext)();
    const playBeep = () => {
      if (!audioCtx || sirenMuted) return;
      const osc = audioCtx.createOscillator();
      const gain = audioCtx.createGain();
      osc.type = "sawtooth";
      osc.frequency.setValueAtTime(680, audioCtx.currentTime);
      osc.frequency.linearRampToValueAtTime(980, audioCtx.currentTime + 0.35);
      osc.frequency.linearRampToValueAtTime(680, audioCtx.currentTime + 0.7);
      gain.gain.setValueAtTime(0.08, audioCtx.currentTime);
      osc.connect(gain); gain.connect(audioCtx.destination);
      osc.start(); osc.stop(audioCtx.currentTime + 0.75);
    };
    playBeep();
    sirenInterval = setInterval(playBeep, 900);
    sirenTimer = setTimeout(stopEmergencySiren, Math.max(1000, remainingMs));
  } catch {}
}

function stopEmergencySiren() {
  if (sirenInterval) clearInterval(sirenInterval);
  if (sirenTimer) clearTimeout(sirenTimer);
  sirenInterval = null; sirenTimer = null;
}

function toggleMuteSiren() {
  sirenMuted = !sirenMuted;
  muteAlertBtn.innerText = sirenMuted ? "UNMUTE" : "MUTE";
  if (sirenMuted) stopEmergencySiren(); else pollAlert();
}

async function pollAlert() {
  const r = await api("/api/alert");
  const a = r.ok && r.data && r.data.active ? r.data : null;
  emergencyBar.classList.toggle("hidden", !a);
  if (!a) { activeAlertId = null; stopEmergencySiren(); return; }
  if (activeAlertId !== a.id) { activeAlertId = a.id; sirenMuted = false; muteAlertBtn.innerText = "MUTE"; }
  const remainMs = (new Date(a.created_at).getTime() + 10 * 60 * 1000) - Date.now();
  if (remainMs > 0) {
    const mins = Math.floor(remainMs / 60000);
    const secs = Math.floor((remainMs % 60000) / 1000);
    alertSectorTag.innerText = a.sector;
    alertText.innerText = `${a.message} (${mins}:${String(secs).padStart(2, "0")})`;
    clearAlertBtn.classList.toggle("hidden", !["OWNER", "FBI_DIRECTOR", "DEPUTY_DIRECTOR"].includes(me.rank));
    startEmergencySiren(remainMs);
  } else {
    stopEmergencySiren();
    emergencyBar.classList.add("hidden");
  }
}

async function sendEmergency() {
  await api("/api/alert", "POST", { sector: emSector.value || "HQ", message: emMsg.value || "EMERGENCY ALERT" });
  sirenMuted = false;
  pollAlert();
  loadNotifications();
}

async function clearAlert() {
  await api("/api/alert/clear", "POST");
  activeAlertId = null;
  stopEmergencySiren();
  pollAlert();
}

boot();
