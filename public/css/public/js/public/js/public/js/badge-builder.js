let loadedBadgePhotoUrl = "";

document.addEventListener("change", (e) => {
  if (e.target && e.target.id === "bdgPhotoInput" && e.target.files?.[0]) {
    const reader = new FileReader();
    reader.onload = () => {
      loadedBadgePhotoUrl = reader.result;
      renderFederalBadgePreview();
    };
    reader.readAsDataURL(e.target.files[0]);
  }
});

function drawImageCover(ctx, img, x, y, w, h) {
  const ir = img.width / img.height;
  const br = w / h;
  let sx = 0, sy = 0, sw = img.width, sh = img.height;
  if (ir > br) { sw = img.height * br; sx = (img.width - sw) / 2; }
  else { sh = img.width / br; sy = (img.height - sh) / 2; }
  ctx.drawImage(img, sx, sy, sw, sh, x, y, w, h);
}

function renderFederalBadgePreview() {
  return new Promise((resolve) => {
    const canvas = document.getElementById("federalBadgeCanvas");
    const ctx = canvas.getContext("2d");
    const bg = new Image();

    const drawFields = () => {
      ctx.fillStyle = "#090d16";
      ctx.font = "900 32px system-ui, sans-serif";
      ctx.textBaseline = "middle";
      ctx.fillText((bdgFullName.value || me?.full_name || me?.username || "AGENT").toUpperCase(), 265, 488);
      ctx.fillText((bdgRank.value || me?.rank || "SPECIAL AGENT").toUpperCase(), 265, 546);
      ctx.fillText((bdgUnit.value || me?.division || "FIELD OPS").toUpperCase(), 265, 604);

      const codeVal = (bdgCode.value || "FBI-0001").toUpperCase();
      const clearanceVal = (bdgClearance.value || "FEDERAL-CLASSIFIED").toUpperCase();
      const dateVal = bdgDate.value || new Date().toISOString().slice(0, 10);

      ctx.fillStyle = "rgba(5,6,9,0.88)";
      ctx.fillRect(24, 18, canvas.width - 48, 42);
      ctx.strokeStyle = "#dc2626";
      ctx.lineWidth = 2;
      ctx.strokeRect(24, 18, canvas.width - 48, 42);
      ctx.fillStyle = "#f8fafc";
      ctx.font = "700 18px ui-monospace, monospace";
      ctx.fillText(`SERIAL: ${codeVal}   |   CLEARANCE: ${clearanceVal}   |   ISSUED: ${dateVal}`, 42, 40);

      if (loadedBadgePhotoUrl) {
        const photo = new Image();
        photo.onload = () => {
          ctx.save();
          ctx.beginPath();
          ctx.roundRect(74, 456, 118, 152, 10);
          ctx.clip();
          drawImageCover(ctx, photo, 74, 456, 118, 152);
          ctx.restore();
          resolve(canvas.toDataURL("image/png"));
        };
        photo.src = loadedBadgePhotoUrl;
      } else {
        resolve(canvas.toDataURL("image/png"));
      }
    };

    bg.onload = () => { ctx.clearRect(0, 0, canvas.width, canvas.height); ctx.drawImage(bg, 0, 0, canvas.width, canvas.height); drawFields(); };
    bg.onerror = () => { ctx.fillStyle = "#090b10"; ctx.fillRect(0, 0, canvas.width, canvas.height); drawFields(); };
    bg.src = "/assets/fbi-badge.png?v=" + Date.now();
  });
}

async function saveFederalBadge() {
  const badgeImageUrl = await renderFederalBadgePreview();
  const r = await api("/api/badges", "POST", {
    badge_code: bdgCode.value.trim(),
    full_name: bdgFullName.value.trim(),
    rank_title: bdgRank.value.trim(),
    unit_name: bdgUnit.value.trim(),
    clearance_level: bdgClearance.value,
    issued_date: bdgDate.value,
    photo_data_url: loadedBadgePhotoUrl,
    badge_image_url: badgeImageUrl
  });
  if (!r.ok) return alert(r.data.error || "Failed to save badge");
  alert("Badge issued: " + r.data.badge_code);
  loadBadges();
}

async function downloadFederalBadge() {
  const url = await renderFederalBadgePreview();
  const a = document.createElement("a");
  a.href = url;
  a.download = (bdgCode.value || "federal-badge") + ".png";
  a.click();
}

async function loadBadges() {
  if (!bdgDate.value) bdgDate.value = new Date().toISOString().slice(0, 10);
  renderFederalBadgePreview();
  const r = await api("/api/badges");
  if (!r.ok) return;
  badgesArchiveTable.innerHTML = (r.data || []).map((b) => `
    <tr>
      <td><b>${b.badge_code}</b></td>
      <td>${b.full_name}</td>
      <td>${b.rank_title}</td>
      <td>${b.unit_name}</td>
      <td><button class="secondary" style="padding:3px 8px;font-size:10px;" onclick='showArchivedBadge(${JSON.stringify(b.badge_image_url || "")},${JSON.stringify(b.badge_code)})'>View</button></td>
    </tr>
  `).join("");
}

function showArchivedBadge(imgUrl, code) {
  if (!imgUrl) return alert("No image");
  modalRepTitle.innerText = "FEDERAL BADGE — " + code;
  modalRepMeta.innerText = "Archived Federal Credentials";
  modalRepSummary.innerText = "";
  modalRepImg.src = imgUrl;
  reportModal.classList.remove("hidden");
}
