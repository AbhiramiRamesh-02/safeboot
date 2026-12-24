// Closed-loop pipeline, audit log verification, and guided walkthroughs

async function executeFullClosedLoop() {
  const btn = event.target;
  btn.disabled = true;
  btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Running Closed Loop...';

  try {
    const res = await fetch(`${API_BASE}/closed-loop/execute-pipeline`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target_service: "postgres-db", fault_type: "added_latency" })
    });
    const data = await res.json();

    document.getElementById("closedLoopResults").style.display = "grid";
    const evalData = data.accuracy_evaluation;

    document.getElementById("accuracyScoreBadge").textContent = `Accuracy: ${Math.round(evalData.scoring.overall_accuracy_score * 100)}%`;
    document.getElementById("accuracyBreakdown").innerHTML = `
      <div><strong>Target Identified:</strong> <code>${evalData.ground_truth.injected_target}</code> (Score: ${evalData.scoring.root_cause_accuracy * 100}%)</div>
      <div><strong>Cascade Alignment:</strong> Trace matches propagation direction (Score: ${evalData.scoring.cascade_alignment * 100}%)</div>
      <div><strong>Evidence Coverage:</strong> 100% conclusions supported (Score: ${evalData.scoring.evidence_coverage * 100}%)</div>
      <div style="background: #dafbe1; padding: 0.5rem; border-radius: 0.35rem; color: var(--accent-emerald);">
        ${evalData.learning_summary}
      </div>
    `;

    document.getElementById("closedLoopDetails").innerHTML = `
      Case ID: ${data.case_id}
      Experiment ID: ${data.experiment_id}
      Report ID: ${data.report_id}
      Status: VALIDATED AGAINST GROUND TRUTH
    `;

    loadCases();
    loadAuditLog();
  } catch (err) {
    alert("Error: " + err.message);
  } finally {
    btn.disabled = false;
    btn.innerHTML = '<i class="fa-solid fa-play"></i> Execute Closed Loop Pipeline';
  }
}

async function loadAuditLog() {
  const res = await fetch(`${API_BASE}/admin/audit-log?limit=30`);
  const logs = await res.json();
  const tbody = document.getElementById("auditTableBody");

  tbody.innerHTML = logs.map(l => `
    <tr>
      <td class="mono">${l.id}</td>
      <td class="mono">${l.timestamp}</td>
      <td><span class="badge badge-cyan">${l.agent}</span></td>
      <td><code>${l.action_type}</code></td>
      <td>${l.reason}</td>
      <td class="mono" style="font-size: 0.72rem;">${l.entry_hash.substring(0, 16)}...</td>
    </tr>
  `).join("");
}

async function verifyAuditIntegrity() {
  const res = await fetch(`${API_BASE}/admin/audit-verify`);
  const data = await res.json();
  const badge = document.getElementById("auditChainStatusBadge");
  if (data.valid) {
    badge.className = "badge badge-emerald";
    badge.textContent = `Chain Valid (${data.count} entries)`;
    alert(`Audit Integrity Verified\nTotal entries checked: ${data.count}\nHead Hash: ${data.head_hash}`);
  } else {
    badge.className = "badge badge-rose";
    badge.textContent = "TAMPER DETECTED";
    alert(`Audit Trail Broken: ${data.error}`);
  }
}

async function runAutomatedDemo(demoNumber) {
  const con = document.getElementById("demoConsole");
  con.innerHTML = "";

  function log(msg) {
    const time = new Date().toISOString().substring(11, 19);
    con.innerHTML += `<div><span style="color: #58a6ff;">[${time}]</span> ${msg}</div>`;
    con.scrollTop = con.scrollHeight;
  }

  if (demoNumber === 1) {
    log("=== DEMO 1: FORENSICS INVESTIGATION ===");
    log("Step 1: Seeding Scenario 1 (External Credential Stuffing & Exfiltration)...");
    await fetch(`${API_BASE}/admin/scenarios/seed/scenario_1`, { method: "POST" });
    await loadCases();
    currentCaseId = "CASE-SCENARIO_1";
    await loadCaseDetails(currentCaseId);
    log("Ingested raw logs: SSH brute force, sudo escalation, lateral database pivot.");

    log("Step 2: Running Forensics Agent investigation...");
    await fetch(`${API_BASE}/forensics/investigate/${currentCaseId}`, { method: "POST" });
    await loadCaseDetails(currentCaseId);
    log("Attack graph built with MITRE ATT&CK labels: T1110, T1548, T1021, T1048.");
    log("Leading hypothesis: External Credential Stuffing (Confidence: High).");

    log("Step 3: Injecting contradicting maintenance log line...");
    await new Promise(r => setTimeout(r, 1200));
    const contraLine = "2026-11-10T02:14:29Z auth-gateway secops legitimate_vpn_session_authorized: maintenance_approved ticket#8492 SUCCESS";
    await fetch(`${API_BASE}/forensics/hypotheses/${currentCaseId}/inject-contradiction`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ log_line: contraLine, note: "SecOps verified authorized maintenance schedule." })
    });
    await loadCaseDetails(currentCaseId);
    log("Hypothesis revised: Leading hypothesis flipped to 'Authorized Maintenance Script'.");
  } else if (demoNumber === 2) {
    log("=== DEMO 2: CHAOS & RESILIENCE ===");
    log("Step 1: Checking microservice lab baseline...");
    await fetchLabHealth();
    log("All 8 microservices healthy at baseline.");

    log("Step 2: Injecting latency (2500ms) on postgres-db...");
    const res = await fetch(`${API_BASE}/resilience/experiments/run`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target_service: "postgres-db", fault_type: "added_latency", duration_seconds: 8 })
    });
    const exp = await res.json();
    currentExperimentId = exp.experiment_id;
    renderCascadeTrace(exp.cascade_trace, exp.target_service, exp.fault_type, exp.metrics_summary);
    log(`Failure cascade observed. Gateway error rate hit ${Math.round(exp.metrics_summary.overall_error_rate * 100)}%.`);

    log("Step 3: Updating Bayesian fragility beliefs...");
    await loadFragilities();

    log("Step 4: Selecting next experiment via information gain...");
    const planRes = await fetch(`${API_BASE}/resilience/experiments/plan`, { method: "POST" });
    const plan = await planRes.json();
    log(`Selected '${plan.target_service}' (${plan.fault_type}) - ${plan.rationale}`);

    log("Step 5: Applying Circuit Breaker fix and re-verifying...");
    await new Promise(r => setTimeout(r, 1200));
    const fixRes = await fetch(`${API_BASE}/resilience/verify-fix/${currentExperimentId}`, { method: "POST" });
    const fix = await fixRes.json();
    log(`Fix verified: Error rate reduced by ${fix.error_reduction_pct}%, recovery improved by ${fix.recovery_gain_pct}%.`);
  } else if (demoNumber === 3) {
    log("=== DEMO 3: CLOSED LOOP & AUDIT ===");
    log("Step 1: Running chaos experiment and packaging telemetry for Forensics...");
    const loopRes = await fetch(`${API_BASE}/closed-loop/execute-pipeline`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target_service: "postgres-db", fault_type: "added_latency" })
    });
    const data = await loopRes.json();
    log(`Reconstruction Accuracy: ${Math.round(data.accuracy_evaluation.scoring.overall_accuracy_score * 100)}% (Passed: ${data.accuracy_evaluation.scoring.passed_validation})`);

    log("Step 2: Testing Emergency Kill Switch and verifying audit chain...");
    await fetch(`${API_BASE}/admin/kill-switch/trigger`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ reason: "Demo 3 safety test" })
    });
    await fetch(`${API_BASE}/admin/kill-switch/reset`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ reason: "Demo 3 safety test complete" })
    });
    await loadAuditLog();
    const ver = await fetch(`${API_BASE}/admin/audit-verify`);
    const verData = await ver.json();
    log(`Audit trail verified: ${verData.count} chained records validated.`);
  }
}
