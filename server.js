const RANK_ORDER = ["CADET", "ANALYST", "SPECIAL_AGENT", "COMMANDER", "OWNER"];

let primaryAuth = null;
let secondaryAuth = null;
let db = null;
let configData = null;
let currentUser = null;
let currentProfile = null;

const $ = (id) => document.getElementById(id);

function startClock() {
  const tick = () => {
    const el = $("utcClock");
    if (el) el.textContent = new Date().toISOString().slice(11, 19) + " UTC";
  };
  tick();
  setInterval(tick, 1000);
}

async function loadConfig() {
  const res = await fetch("./config.json", { cache: "no-store" });
  if (!res.ok) throw new Error("Failed to load config.json");
  return res.json();
}

function initFirebase(cfg) {
  const fb = cfg.firebase;
  if (!fb || !fb.apiKey || fb.apiKey.startsWith("YOUR_")) {
    throw new Error("Update firebase credentials in config.json before deploying.");
  }

  const primaryApp = firebase.apps.length ? firebase.app() : firebase.initializeApp(fb);
  primaryAuth = primaryApp.auth();
  db = primaryApp.firestore();

  const secondaryApp =
    firebase.apps.find((a) => a.name === "SecondaryProvisioner") ||
    firebase.initializeApp(fb, "SecondaryProvisioner");
  secondaryAuth = secondaryApp.auth();
}

function setAuthError(msg) {
  const box = $("authError");
  if (!msg) {
    box.classList.add("hidden");
    box.textContent = "";
    return;
  }
  box.textContent = msg;
  box.classList.remove("hidden");
}

function resolveRank(email, docRank) {
  const allowlist = (configData?.ownerEmails || []).map((e) => e.toLowerCase());
  if (email && allowlist.includes(email.toLowerCase())) return "OWNER";
  return RANK_ORDER.includes(docRank) ? docRank : configData?.defaultRank || "CADET";
}

async function ensureUserProfile(user) {
  const ref = db.collection("agents").doc(user.uid);
  const snap = await ref.get();
  const rank = resolveRank(user.email, snap.exists ? snap.data().rank : null);

  const payload = {
    uid: user.uid,
    email: user.email,
    callsign: snap.exists && snap.data().callsign ? snap.data().callsign : user.email.split("@")[0].toUpperCase(),
    rank,
    status: "ACTIVE",
    updatedAt: firebase.firestore.FieldValue.serverTimestamp()
  };

  await ref.set(payload, { merge: true });
  return payload;
}

function applyPermissions(profile) {
  const isOwner = profile.rank === "OWNER";
  $("sessionEmail").textContent = profile.email;
  $("sessionRank").textContent = profile.rank;
  $("statRole").textContent = profile.rank;

  document.querySelectorAll(".owner-only").forEach((el) => {
    el.classList.toggle("hidden", !isOwner);
  });
}

function bindTabs() {
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const tab = btn.dataset.tab;
      if (tab === "accounts" && currentProfile?.rank !== "OWNER") return;

      document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b === btn));
      document.querySelectorAll(".tab-panel").forEach((p) => {
        p.classList.toggle("active", p.id === `tab-${tab}`);
      });
      $("tabTitle").textContent = btn.textContent.trim();
    });
  });
}

function subscribeData() {
  db.collection("agents").onSnapshot((snap) => {
    const rows = [];
    snap.forEach((doc) => rows.push(doc.data()));
    $("statAgents").textContent = String(rows.length);

    $("rosterBody").innerHTML = rows
      .map(
        (r) => `
        <tr>
          <td class="mono">${escapeHtml(r.callsign || "-")}</td>
          <td>${escapeHtml(r.email || "-")}</td>
          <td><span class="rank-pill">${escapeHtml(r.rank || "CADET")}</span></td>
          <td>${escapeHtml(r.status || "ACTIVE")}</td>
        </tr>`
      )
      .join("");
  });

  db.collection("cases")
    .orderBy("createdAt", "desc")
    .onSnapshot((snap) => {
      const rows = [];
      snap.forEach((doc) => rows.push(doc.data()));
      $("statCases").textContent = String(rows.length);

      $("casesBody").innerHTML = rows
        .map(
          (c) => `
          <tr>
            <td class="mono">${escapeHtml(c.code || "-")}</td>
            <td>${escapeHtml(c.summary || "-")}</td>
            <td>${escapeHtml(c.status || "OPEN")}</td>
          </tr>`
        )
        .join("");
    });
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function boot() {
  startClock();
  bindTabs();

  try {
    configData = await loadConfig();
    initFirebase(configData);
    $("connStatus").textContent = "ONLINE // FIREBASE";
  } catch (err) {
    $("connStatus").textContent = "CONFIG REQUIRED";
    setAuthError(err.message);
    return;
  }

  $("loginForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    setAuthError("");
    try {
      await primaryAuth.signInWithEmailAndPassword($("loginEmail").value.trim(), $("loginPassword").value);
    } catch (err) {
      setAuthError(err.message);
    }
  });

  $("logoutBtn").addEventListener("click", () => primaryAuth.signOut());

  $("caseForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!currentUser) return;
    await db.collection("cases").add({
      code: $("caseCode").value.trim().toUpperCase(),
      summary: $("caseSummary").value.trim(),
      status: "OPEN",
      createdBy: currentUser.email,
      createdAt: firebase.firestore.FieldValue.serverTimestamp()
    });
    e.target.reset();
  });

  $("createAccountForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (currentProfile?.rank !== "OWNER") return;

    const callsign = $("newCallsign").value.trim().toUpperCase();
    const email = $("newEmail").value.trim().toLowerCase();
    const password = $("newPassword").value;
    const rank = $("newRank").value;
    const msg = $("provisionMsg");

    try {
      const cred = await secondaryAuth.createUserWithEmailAndPassword(email, password);
      await db.collection("agents").doc(cred.user.uid).set({
        uid: cred.user.uid,
        email,
        callsign,
        rank,
        status: "ACTIVE",
        createdBy: currentUser.email,
        createdAt: firebase.firestore.FieldValue.serverTimestamp()
      });
      await secondaryAuth.signOut();

      msg.textContent = `Account provisioned for ${callsign} (${email}) with rank ${rank}.`;
      msg.classList.remove("hidden");
      e.target.reset();
    } catch (err) {
      msg.textContent = `Error: ${err.message}`;
      msg.classList.remove("hidden");
    }
  });

  primaryAuth.onAuthStateChanged(async (user) => {
    currentUser = user;
    if (!user) {
      currentProfile = null;
      $("appView").classList.add("hidden");
      $("authView").classList.remove("hidden");
      return;
    }

    currentProfile = await ensureUserProfile(user);
    applyPermissions(currentProfile);
    $("authView").classList.add("hidden");
    $("appView").classList.remove("hidden");
    subscribeData();
  });
}

boot();
