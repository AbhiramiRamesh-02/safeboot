// Core dashboard state, navigation, lab health, kill switch, and scenario seeding

const API_BASE = "/api";

let currentCaseId = null;
let currentExperimentId = null;
let allTimelineEvents = [];

document.addEventListener("DOMContentLoaded", () => {
  fetchLabHealth();
  loadCases();
  loadTopology();
  loadFragilities();
  loadAuditLog();
});

function switchTab(tabName) {
  document.querySelectorAll(".tab-btn").forEach(btn => btn.classList.remove("active"));
  document.querySelectorAll(".tab-content").forEach(c => c.classList.remove("active"));

  const targetBtn = Array.from(document.querySelectorAll(".tab-btn")).find(b => b.textContent.toLowerCase().includes(tabName));
  if (targetBtn) targetBtn.classList.add("active");

  const targetContent = document.getElementById(`tab-${tabName}`);
  if (targetContent) targetContent.classList.add("active");
}

function showModal(id) {
  document.getElementById(id).classList.add("open");
}

function closeModal(id) {
  document.getElementById(id).classList.remove("open");
}

async function fetchLabHealth() {
  try {
    const res = await fetch(`${API_BASE}/resilience/health`);
    const data = await res.json();
    const badge = document.getElementById("labHealthBadge");
    if (data.all_healthy) {
      badge.className = "badge badge-emerald";
      badge.innerHTML = '<i class="fa-solid fa-circle-check"></i> Lab Healthy';
    } else {
      badge.className = "badge badge-amber";
      badge.innerHTML = '<i class="fa-solid fa-triangle-exclamation"></i> Lab Degraded';
    }
  } catch (err) {
    console.error(err);
  }
}

async function toggleKillSwitch() {
  const btn = document.getElementById("killSwitchBtn");
  const isKill = btn.classList.contains("btn-danger");

  if (isKill) {
    if (!confirm("Engage emergency kill switch? This immediately halts all chaos experiments and restores baseline.")) return;
    const res = await fetch(`${API_BASE}/admin/kill-switch/trigger`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ reason: "Operator clicked Dashboard Kill Switch" })
    });
    const data = await res.json();
    alert(data.message);
    btn.className = "btn btn-success btn-sm";
    btn.innerHTML = '<i class="fa-solid fa-play"></i> RESET KILL SWITCH';
  } else {
    const res = await fetch(`${API_BASE}/admin/kill-switch/reset`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ reason: "Operator cleared kill switch" })
    });
    const data = await res.json();
    alert(data.message);
    btn.className = "btn btn-danger btn-sm";
    btn.innerHTML = '<i class="fa-solid fa-hand"></i> KILL SWITCH';
  }
  loadAuditLog();
  fetchLabHealth();
}

function showSeedModal() {
  showModal("seedModal");
}

async function seedScenario(key) {
  closeModal("seedModal");
  const res = await fetch(`${API_BASE}/admin/scenarios/seed/${key}`, { method: "POST" });
  const data = await res.json();
  alert(`Scenario Seeded\nCase ID: ${data.case_id}\nEvents Parsed: ${data.events_count}`);
  await loadCases();
  loadCaseDetails(data.case_id);
  loadAuditLog();
}
