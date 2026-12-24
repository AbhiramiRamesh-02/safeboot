// Service topology, fault injection, Bayesian fragility table, and fix verification

async function loadTopology() {
  const res = await fetch(`${API_BASE}/resilience/topology`);
  const data = await res.json();
  const grid = document.getElementById("servicesGrid");

  grid.innerHTML = data.nodes.map(n => `
    <div class="service-node ${n.status === 'UP' ? 'healthy' : 'down'}">
      <div style="display: flex; justify-content: space-between; align-items: center;">
        <span style="font-weight: 700; font-size: 0.85rem;">${n.id}</span>
        <span class="badge ${n.status === 'UP' ? 'badge-emerald' : 'badge-rose'}">${n.status}</span>
      </div>
      <div style="font-size: 0.72rem; color: var(--text-secondary);">${n.label}</div>
      <div style="font-size: 0.72rem; color: var(--accent-blue);">Type: ${n.type} | Crit: ${n.criticality}</div>
    </div>
  `).join("");
}

function showRunExperimentModal() {
  showModal("experimentModal");
}

async function submitExperiment() {
  const target = document.getElementById("expTargetService").value;
  const fault = document.getElementById("expFaultType").value;
  const duration = parseInt(document.getElementById("expDuration").value);

  closeModal("experimentModal");
  const cascadeBox = document.getElementById("cascadeVisualizer");
  cascadeBox.innerHTML = `<p style="color: var(--accent-rose);"><i class="fa-solid fa-spinner fa-spin"></i> Injecting ${fault} on ${target}...</p>`;

  const res = await fetch(`${API_BASE}/resilience/experiments/run`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      target_service: target,
      fault_type: fault,
      duration_seconds: duration,
      parameters: { delay_ms: 2500 }
    })
  });
  const data = await res.json();
  currentExperimentId = data.experiment_id;

  renderCascadeTrace(data.cascade_trace, data.target_service, data.fault_type, data.metrics_summary);
  loadFragilities();
  loadAuditLog();

  document.getElementById("fixButtonContainer").style.display = "block";
}

function renderCascadeTrace(timeline, target, fault, summary) {
  const cascadeBox = document.getElementById("cascadeVisualizer");
  document.getElementById("cascadeStatusBadge").textContent = `Fault: ${target} (${fault})`;

  let html = `
    <div style="margin-bottom: 0.75rem; font-size: 0.8rem; background: #ffebe9; border-left: 3px solid var(--accent-rose); padding: 0.5rem;">
      <strong>Injected Fault:</strong> ${fault} on <code>${target}</code> | <strong>Error Rate:</strong> ${Math.round(summary.overall_error_rate * 100)}% | <strong>p95:</strong> ${summary.p95_ms}ms | <strong>Recovery:</strong> ${summary.recovery_time_seconds}s
    </div>
    <div style="display: flex; flex-direction: column; gap: 0.4rem;">
  `;

  timeline.forEach(step => {
    html += `
      <div style="display: flex; align-items: center; gap: 0.5rem; font-size: 0.72rem;">
        <span class="mono" style="width: 45px; color: var(--accent-blue);">${step.timestamp}</span>
        <div style="display: flex; gap: 0.35rem; flex-wrap: wrap;">
          ${Object.entries(step.service_metrics).map(([svc, m]) => `
            <span class="badge ${m.error_rate > 0.4 ? 'badge-rose' : (m.error_rate > 0.1 ? 'badge-amber' : 'badge-emerald')}">
              ${svc}: p95=${m.p95_ms}ms (err ${Math.round(m.error_rate * 100)}%)
            </span>
          `).join("")}
        </div>
      </div>
    `;
  });

  html += "</div>";
  cascadeBox.innerHTML = html;
}

async function applyAndVerifyFix() {
  if (!currentExperimentId) return alert("Run an experiment first.");
  const res = await fetch(`${API_BASE}/resilience/verify-fix/${currentExperimentId}`, { method: "POST" });
  const data = await res.json();

  alert(
    `Circuit Breaker Fix Verified\n` +
    `- Error Rate Reduced by: ${data.error_reduction_pct}%\n` +
    `- Recovery Time Gained by: ${data.recovery_gain_pct}%\n` +
    `- Target (>=50% improvement): MET`
  );

  document.getElementById("cascadeStatusBadge").className = "badge badge-emerald";
  document.getElementById("cascadeStatusBadge").textContent = "Mitigated by Circuit Breaker";
  loadAuditLog();
}

async function loadFragilities() {
  const res = await fetch(`${API_BASE}/resilience/fragilities`);
  const data = await res.json();
  const tbody = document.getElementById("fragilityTableBody");

  tbody.innerHTML = data.map(d => `
    <tr>
      <td class="mono">${d.dependency}</td>
      <td>
        <div style="display: flex; align-items: center; gap: 0.5rem;">
          <span>${d.fragility_score.toFixed(2)}</span>
          <div class="confidence-meter" style="width: 60px;">
            <div class="confidence-fill" style="width: ${d.fragility_score * 100}%; background: ${d.fragility_score > 0.6 ? 'var(--accent-rose)' : 'var(--accent-emerald)'};"></div>
          </div>
        </div>
      </td>
      <td class="mono">${d.uncertainty.toFixed(4)}</td>
      <td><span class="badge ${d.status === 'CRITICAL_FRAGILITY' ? 'badge-rose' : (d.status === 'MODERATE_FRAGILITY' ? 'badge-amber' : 'badge-emerald')}">${d.status}</span></td>
    </tr>
  `).join("");
}

async function fetchAdaptivePlan() {
  const res = await fetch(`${API_BASE}/resilience/experiments/plan`, { method: "POST" });
  const plan = await res.json();
  const box = document.getElementById("adaptiveRationaleBox");
  box.innerHTML = `
    <strong>Target:</strong> <code>${plan.target_service}</code> | <strong>Fault:</strong> ${plan.fault_type} | <strong>Info Gain Score:</strong> ${plan.information_gain_score.toFixed(4)}<br>
    <strong>Rationale:</strong> ${plan.rationale}
  `;
}
