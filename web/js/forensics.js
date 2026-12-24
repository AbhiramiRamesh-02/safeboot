// Case loading, timeline filtering, attack graph SVG, hypotheses, sandbox, and report modal

async function loadCases() {
  const res = await fetch(`${API_BASE}/cases`);
  const cases = await res.json();
  const sel = document.getElementById("caseSelector");
  sel.innerHTML = "";

  if (cases.length === 0) {
    sel.innerHTML = "<option>No cases available</option>";
    return;
  }

  cases.forEach(c => {
    const opt = document.createElement("option");
    opt.value = c.id;
    opt.textContent = `${c.id} - ${c.title}`;
    sel.appendChild(opt);
  });

  if (!currentCaseId && cases.length > 0) {
    loadCaseDetails(cases[0].id);
  }
}

async function loadCaseDetails(caseId) {
  currentCaseId = caseId;
  document.getElementById("caseSelector").value = caseId;

  const evRes = await fetch(`${API_BASE}/cases/${caseId}/events`);
  allTimelineEvents = await evRes.json();
  renderTimeline(allTimelineEvents);

  loadHypotheses(caseId);
  loadAttackGraph(caseId);
}

function renderTimeline(events) {
  const tbody = document.getElementById("timelineTableBody");
  if (!events || events.length === 0) {
    tbody.innerHTML = '<tr><td colspan="8" style="text-align: center; color: var(--text-secondary);">No events found for this filter.</td></tr>';
    return;
  }

  tbody.innerHTML = events.map(e => `
    <tr>
      <td class="mono">${e.id}</td>
      <td class="mono">${e.timestamp}</td>
      <td><span class="badge badge-cyan">${e.source}</span></td>
      <td><span class="badge badge-emerald">${e.entity}</span></td>
      <td>${e.action}</td>
      <td><span class="badge ${e.outcome === 'SUCCESS' ? 'badge-emerald' : 'badge-rose'}">${e.outcome}</span></td>
      <td class="mono" style="font-size: 0.75rem; max-width: 280px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">${e.raw_payload}</td>
      <td class="mono">${e.evidence_id}</td>
    </tr>
  `).join("");
}

function filterTimeline() {
  const hostVal = document.getElementById("filterHost").value.toLowerCase();
  const entityVal = document.getElementById("filterEntity").value.toLowerCase();
  const outcomeVal = document.getElementById("filterOutcome").value.toUpperCase();

  const filtered = allTimelineEvents.filter(e => {
    const matchHost = !hostVal || e.source.toLowerCase().includes(hostVal);
    const matchEntity = !entityVal || e.entity.toLowerCase().includes(entityVal);
    const matchOutcome = !outcomeVal || e.outcome === outcomeVal;
    return matchHost && matchEntity && matchOutcome;
  });

  renderTimeline(filtered);
}

async function loadHypotheses(caseId) {
  const res = await fetch(`${API_BASE}/forensics/hypotheses/${caseId}`);
  const hyps = await res.json();
  const container = document.getElementById("hypothesesContainer");

  if (!hyps || hyps.length === 0) {
    container.innerHTML = '<p style="color: var(--text-secondary);">No hypotheses yet. Click Investigate Case.</p>';
    return;
  }

  container.innerHTML = hyps.map(h => `
    <div class="hypothesis-card ${h.is_leading ? 'leading' : ''}">
      <div style="display: flex; justify-content: space-between; align-items: center;">
        <span style="font-weight: 700; font-size: 0.9rem;">
          ${h.is_leading ? '[LEADING] ' : ''}${h.title}
        </span>
        <span class="badge ${h.confidence_level === 'High' ? 'badge-emerald' : (h.confidence_level === 'Medium' ? 'badge-amber' : 'badge-rose')}">
          ${h.confidence_level} (${Math.round(h.confidence_score * 100)}%)
        </span>
      </div>
      <p style="font-size: 0.8rem; color: var(--text-secondary); margin: 0.4rem 0;">${h.description}</p>
      <div class="confidence-meter">
        <div class="confidence-fill" style="width: ${h.confidence_score * 100}%;"></div>
      </div>
      <div style="display: flex; justify-content: space-between; font-size: 0.72rem; color: var(--text-secondary);">
        <span>Supporting Evidence: ${h.supporting_evidence_ids.join(', ') || 'None'}</span>
        <span>Contradictions: ${h.contradicting_evidence_ids.join(', ') || 'None'}</span>
      </div>
      ${h.revisions && h.revisions.length > 0 ? `
        <div style="margin-top: 0.5rem; padding-top: 0.5rem; border-top: 1px dashed var(--border); font-size: 0.72rem; color: var(--accent-rose);">
          <strong>Revision:</strong> ${h.revisions[h.revisions.length - 1].reason}
        </div>
      ` : ''}
    </div>
  `).join("");
}

async function loadAttackGraph(caseId) {
  const res = await fetch(`${API_BASE}/forensics/attack-graph/${caseId}`);
  const data = await res.json();
  const svg = document.getElementById("attackGraphSvg");
  svg.innerHTML = "";

  document.getElementById("graphPathCount").textContent = `Path Steps: ${data.attack_path ? data.attack_path.length : 0}`;

  const mitreSet = new Set();
  data.nodes.forEach(n => {
    if (n.mitre) mitreSet.add(`${n.mitre.id} (${n.mitre.name})`);
  });
  document.getElementById("mitreTechniquesList").textContent = "MITRE: " + (Array.from(mitreSet).join(", ") || "None");

  if (!data.nodes || data.nodes.length === 0) {
    svg.innerHTML = '<text x="50%" y="50%" fill="#57606a" text-anchor="middle">No graph data yet. Select a case and click Investigate Case.</text>';
    return;
  }

  const width = svg.clientWidth || 700;
  const height = svg.clientHeight || 400;
  const attackPathNodes = new Set(data.attack_path || []);
  const nodePositions = {};
  const total = data.nodes.length;

  data.nodes.forEach((node, idx) => {
    const x = 70 + (idx / Math.max(1, total - 1)) * (width - 140);
    const y = (height / 2) + Math.sin(idx * 1.3) * 110;
    nodePositions[node.id] = { x, y };
  });

  data.links.forEach(l => {
    const p1 = nodePositions[l.source];
    const p2 = nodePositions[l.target];
    if (p1 && p2) {
      const isPathEdge = attackPathNodes.has(l.source) && attackPathNodes.has(l.target);
      const line = document.createElementNS("http://www.w3.org/2000/svg", "line");
      line.setAttribute("x1", p1.x);
      line.setAttribute("y1", p1.y);
      line.setAttribute("x2", p2.x);
      line.setAttribute("y2", p2.y);
      line.setAttribute("stroke", isPathEdge ? "#cf222e" : "#94a3b8");
      line.setAttribute("stroke-width", isPathEdge ? "2.5" : "1.5");
      if (isPathEdge) line.setAttribute("stroke-dasharray", "4");
      svg.appendChild(line);
    }
  });

  data.nodes.forEach(node => {
    const pos = nodePositions[node.id];
    if (!pos) return;

    const isMalicious = node.is_suspicious || attackPathNodes.has(node.id);
    let color = "#0969da";
    if (node.type === "identity" || node.type === "ip") color = "#1a7f37";
    if (isMalicious) color = "#cf222e";

    const g = document.createElementNS("http://www.w3.org/2000/svg", "g");

    if (attackPathNodes.has(node.id)) {
      const halo = document.createElementNS("http://www.w3.org/2000/svg", "circle");
      halo.setAttribute("cx", pos.x);
      halo.setAttribute("cy", pos.y);
      halo.setAttribute("r", 20);
      halo.setAttribute("fill", "rgba(207, 34, 46, 0.14)");
      g.appendChild(halo);
    }

    const circle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
    circle.setAttribute("cx", pos.x);
    circle.setAttribute("cy", pos.y);
    circle.setAttribute("r", isMalicious ? 14 : 10);
    circle.setAttribute("fill", color);
    circle.setAttribute("stroke", "#ffffff");
    circle.setAttribute("stroke-width", "1.5");
    circle.style.cursor = "pointer";
    g.appendChild(circle);

    const text = document.createElementNS("http://www.w3.org/2000/svg", "text");
    text.setAttribute("x", pos.x);
    text.setAttribute("y", pos.y + 22);
    text.setAttribute("fill", "#1f2328");
    text.setAttribute("font-size", "10px");
    text.setAttribute("text-anchor", "middle");
    text.setAttribute("font-family", "monospace");
    text.textContent = (node.label || node.id).substring(0, 16);
    g.appendChild(text);

    svg.appendChild(g);
  });
}

async function runInvestigationForSelectedCase() {
  if (!currentCaseId) return alert("Select or seed a case first.");
  await fetch(`${API_BASE}/forensics/investigate/${currentCaseId}`, { method: "POST" });
  alert("Investigation completed.");
  loadCaseDetails(currentCaseId);
  loadAuditLog();
}

async function triggerContradictionFlip() {
  if (!currentCaseId) return alert("Select a case first.");
  const contraLine = prompt(
    "Enter a log line that contradicts the leading hypothesis:",
    "2026-11-10T02:14:29Z auth-gateway secops maintenance_approved: authorized_migration ticket#8841 SUCCESS"
  );
  if (!contraLine) return;

  await fetch(`${API_BASE}/forensics/hypotheses/${currentCaseId}/inject-contradiction`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ log_line: contraLine, note: "Verified SecOps maintenance ticket confirms internal authorization." })
  });
  alert("Contradiction processed. Leading hypothesis has been updated.");
  loadCaseDetails(currentCaseId);
  loadAuditLog();
}

async function runSandboxTool() {
  if (!currentCaseId) return alert("Select a case first.");
  const tool = document.getElementById("sandboxToolSelect").value;
  const outBox = document.getElementById("sandboxOutput");
  outBox.style.display = "block";
  outBox.textContent = `Executing sandboxed ${tool}...`;

  try {
    const res = await fetch(`${API_BASE}/forensics/sandbox/execute`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        case_id: currentCaseId,
        tool_name: tool,
        params: { file_path: "evidence_store", min_length: 5 }
      })
    });
    const data = await res.json();
    outBox.textContent = JSON.stringify(data, null, 2);
    loadAuditLog();
  } catch (err) {
    outBox.textContent = "Sandbox Execution Error: " + err.message;
  }
}

async function showReportModal() {
  if (!currentCaseId) return alert("Select a case first.");
  const res = await fetch(`${API_BASE}/forensics/report/${currentCaseId}`);
  const report = await res.json();

  document.getElementById("reportModalTitle").textContent = report.title;
  const content = document.getElementById("reportModalContent");

  content.innerHTML = `
    <div style="background: #ddf4ff; padding: 0.75rem; border-radius: 6px; margin-bottom: 1rem;">
      <strong>Executive Summary:</strong> ${report.executive_summary}
    </div>
    <h4 style="margin-top: 1rem; color: var(--accent-blue);">Evidence-Backed Conclusions</h4>
    <div style="display: flex; flex-direction: column; gap: 0.5rem; margin-top: 0.5rem;">
      ${report.conclusions.map(c => `
        <div style="background: var(--bg-page); padding: 0.65rem; border-radius: 6px; border-left: 3px solid var(--accent-emerald);">
          <strong>${c.statement}</strong><br>
          <span style="font-size: 0.75rem; color: var(--text-secondary);">
            Confidence: ${c.confidence_level} (${Math.round(c.confidence_score * 100)}%) |
            Cited Evidence IDs: ${c.evidence_ids.map(id => `<span class="badge badge-cyan">${id}</span>`).join(" ")}
          </span>
        </div>
      `).join("")}
    </div>
    <h4 style="margin-top: 1rem; color: var(--accent-amber);">Remediation Recommendations</h4>
    <ul style="margin-left: 1.5rem; margin-top: 0.5rem;">
      ${report.recommended_actions.map(a => `<li>${a}</li>`).join("")}
    </ul>
  `;

  showModal("reportModal");
}

async function exportReportMarkdown() {
  if (!currentCaseId) return;
  window.open(`${API_BASE}/forensics/report/${currentCaseId}/markdown`, "_blank");
}
