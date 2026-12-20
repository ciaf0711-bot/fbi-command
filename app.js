let session = null;
const $ = (id) => document.getElementById(id);

function escapeHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function startClock() {
  const tick = () => {
    const el = $("utcClock");
    if (el) el.textContent = new Date().toISOString().slice(11, 19) + " UTC";
  };
  tick();
  setInterval(tick, 1000);
}

function setAuthError(msg) {
  const box = $("authError");
  box.textContent = msg || "";
  box.classList.toggle("hidden", !msg);
}

async function refreshData() {
  const res = await fetch("/api/data", { cache: "no-store" });
  const data = await res.json();

  $("statAgents").textContent = String(data.users.length);
  $("statCases").textContent = String(data.cases.length);

  $("rosterBody").innerHTML = data.users
    .map(
      (u) => `
      <tr>
        <td class="mono">${escapeHtml(u.callsign)}</td>
        <td>${escapeHtml(u.username)}</td>
        <td><span class="rank-pill">${escapeHtml(u.rank)}</span></td>
        <td>${escapeHtml(u.status)}</td>
      </tr>`
    )
    .join("");

  $("casesBody").innerHTML = data.cases
    .map(
      (c) => `
      <tr>
        <td class="mono">${escapeHtml(c.code)}</td>
        <td>${escapeHtml(c.summary)}</td>
        <td>${escapeHtml(c.status)}</td>
        <td class="mono">${escapeHtml(c.createdBy || "-")}</td>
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
    const username = $("loginUsername").value.trim();
    const password = $("loginPassword").value;

    try {
      const res = await fetch("/api/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password })
      });
      const data = await res.json();
      if (!res.ok) return setAuthError(data.error || "Authentication failed.");

      session = { ...data.user, password };
      $("sessionUser").textContent = session.username;
      $("sessionRank").textContent = session.rank;
      $("statRole").textContent = session.rank;

      const isOwner = session.rank === "OWNER";
      document.querySelectorAll(".owner-only").forEach((el) => el.classList.toggle("hidden", !isOwner));

      $("authView").classList.add("hidden");
      $("appView").classList.remove("hidden");
      await refreshData();
    } catch {
      setAuthError("Unable to reach server.");
    }
  });

  $("logoutBtn").addEventListener("click", () => {
    session = null;
    $("appView").classList.add("hidden");
    $("authView").classList.remove("hidden");
    $("loginPassword").value = "";
  });

  $("caseForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!session) return;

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
    await refreshData();
  });

  $("createAccountForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const msg = $("provisionMsg");
    if (!session || session.rank !== "OWNER") return;

    const res = await fetch("/api/users", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ownerUsername: session.username,
        ownerPassword: session.password,
        callsign: $("newCallsign").value.trim(),
        username: $("newUsername").value.trim(),
        password: $("newPassword").value,
        rank: $("newRank").value
      })
    });
    const data = await res.json();
    msg.textContent = res.ok ? "Account created successfully." : (data.error || "Error creating account.");
    msg.className = res.ok ? "notice" : "alert";
    if (res.ok) {
      e.target.reset();
      await refreshData();
    }
  });
}

boot();
