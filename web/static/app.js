/* SecurityForge — Frontend Application */

document.addEventListener('DOMContentLoaded', () => {
  // Tab switching
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
      document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
      btn.classList.add('active');
      document.getElementById(btn.dataset.tab).classList.add('active');
      if (btn.dataset.tab === 'tab-history') loadHistory();
    });
  });

  // Scan button
  document.getElementById('btn-scan').addEventListener('click', runScan);

  // Load history on startup
  loadHistory();
});

async function runScan() {
  const code = document.getElementById('code-input').value.trim();
  const language = document.getElementById('lang-select').value;
  const btn = document.getElementById('btn-scan');
  const progressArea = document.getElementById('progress-area');
  const gradeDisplay = document.getElementById('grade-display');
  const agentCards = document.getElementById('agent-cards');

  if (!code) { alert('Paste code to scan.'); return; }

  btn.disabled = true;
  btn.textContent = 'Scanning...';
  progressArea.classList.add('visible');
  progressArea.innerHTML = '';
  gradeDisplay.classList.remove('visible');
  agentCards.innerHTML = '';

  const agentOrder = ['VulnAgent', 'DependencyAgent', 'SecretsAgent', 'ConfigAgent', 'ExploitChainAgent'];
  const agentLabels = {
    VulnAgent: 'Vulnerability Analysis',
    DependencyAgent: 'Dependency Scan',
    SecretsAgent: 'Secrets Detection',
    ConfigAgent: 'Config Security',
    ExploitChainAgent: 'Exploit Chain Analysis'
  };

  // Show progress items for all agents
  agentOrder.forEach(name => {
    const div = document.createElement('div');
    div.className = 'progress-item';
    div.id = `prog-${name}`;
    div.innerHTML = `<span class="spinner"></span> ${agentLabels[name] || name}`;
    progressArea.appendChild(div);
  });

  try {
    const response = await fetch('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code, language })
    });

    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    let currentEvent = '';
    let agentResults = {};

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });

      const lines = buffer.split('\n');
      buffer = lines.pop() || '';

      for (const line of lines) {
        if (line.startsWith('event: ')) {
          currentEvent = line.substring(7).trim();
        } else if (line.startsWith('data: ')) {
          const dataStr = line.substring(6);
          try {
            const data = JSON.parse(dataStr);
            handleSSEEvent(currentEvent, data, agentResults, agentLabels, agentCards, progressArea, gradeDisplay);
          } catch (e) { /* skip */ }
        }
      }
    }
  } catch (err) {
    console.error('Scan error:', err);
    progressArea.innerHTML += `<div class="progress-item" style="color:var(--critical)">Error: ${err.message}</div>`;
  } finally {
    btn.disabled = false;
    btn.textContent = 'Run Security Scan';
  }
}

function handleSSEEvent(event, data, agentResults, agentLabels, agentCards, progressArea, gradeDisplay) {
  if (event === 'progress') {
    const el = document.getElementById(`prog-${data.agent}`);
    if (el) {
      el.className = 'progress-item running';
      el.innerHTML = `<span class="spinner"></span> ${agentLabels[data.agent] || data.agent}`;
    }
  }

  if (event === 'agent_result') {
    const el = document.getElementById(`prog-${data.agent}`);
    if (el) {
      el.className = 'progress-item done';
      el.innerHTML = `<span class="check-icon">&#10003;</span> ${agentLabels[data.agent] || data.agent} — ${data.finding_count || data.findings?.length || 0} findings`;
    }
    agentResults[data.agent] = data;
    renderAgentCard(data, agentLabels, agentCards);
  }

  if (event === 'complete' || event === 'cached') {
    if (data.grade) renderGrade(data);
  }
}

function renderAgentCard(data, agentLabels, agentCards) {
  const card = document.createElement('div');
  card.className = 'agent-card';
  const findings = data.findings || [];
  card.innerHTML = `
    <div class="agent-card-header">
      <h3>${agentLabels[data.agent] || data.agent}</h3>
      <span class="count">${findings.length} finding${findings.length !== 1 ? 's' : ''}</span>
    </div>
    <div class="agent-card-body">
      ${findings.length === 0 ? '<div class="finding-item"><span style="color:var(--safe)">No issues detected</span></div>' : ''}
      ${findings.map(f => renderFinding(f)).join('')}
    </div>
  `;
  agentCards.appendChild(card);
}

function renderFinding(f) {
  const sevClass = `sev-${(f.severity || 'info').toLowerCase()}`;
  return `
    <div class="finding-item">
      <div class="finding-meta">
        <span class="sev-badge ${sevClass}">${esc(f.severity || 'Info')}</span>
        <span class="cvss-tag">CVSS ${Number(f.cvss_score || 0).toFixed(1)}</span>
        ${f.cwe ? `<span style="color:var(--text-dim)">${esc(f.cwe)}</span>` : ''}
      </div>
      <div class="finding-title">${esc(f.title)}</div>
      ${f.description ? `<div class="finding-desc">${esc(f.description)}</div>` : ''}
      ${f.affected_code ? `<div class="finding-code">${esc(f.affected_code)}</div>` : ''}
      ${f.remediation ? `<div class="finding-remediation">Fix: ${esc(f.remediation)}</div>` : ''}
    </div>
  `;
}

function renderGrade(data) {
  const gd = document.getElementById('grade-display');
  const gradeColors = { A: '#10b981', B: '#22d3ee', C: '#f59e0b', D: '#ef4444', F: '#ef4444' };
  const color = data.grade_color || gradeColors[data.grade] || '#9394a1';
  const sc = data.severity_counts || {};

  gd.innerHTML = `
    <div class="grade-header">
      <div class="grade-badge" style="color:${color};border-color:${color}">${data.grade}</div>
      <div class="grade-meta">
        <h2>Security Grade: ${data.grade} — Risk Score: ${data.risk_score}</h2>
        <div class="risk-bar"><div class="risk-bar-fill" style="width:${data.risk_score}%;background:${color}"></div></div>
        <div class="severity-counts" style="margin-top:0.6rem">
          ${sc.Critical ? `<span class="sev-badge sev-critical">${sc.Critical} Critical</span>` : ''}
          ${sc.High ? `<span class="sev-badge sev-high">${sc.High} High</span>` : ''}
          ${sc.Medium ? `<span class="sev-badge sev-medium">${sc.Medium} Medium</span>` : ''}
          ${sc.Low ? `<span class="sev-badge sev-low">${sc.Low} Low</span>` : ''}
          ${sc.Info ? `<span class="sev-badge sev-info">${sc.Info} Info</span>` : ''}
        </div>
      </div>
    </div>
  `;
  gd.classList.add('visible');
}

async function loadHistory() {
  const list = document.getElementById('history-list');
  try {
    const res = await fetch('/api/history');
    const json = await res.json();
    const items = json.history || [];
    if (items.length === 0) {
      list.innerHTML = '<div class="empty-state">No scan history yet. Run a scan to get started.</div>';
      return;
    }
    const gradeColors = { A: '#10b981', B: '#22d3ee', C: '#f59e0b', D: '#ef4444', F: '#ef4444' };
    list.innerHTML = items.map(item => {
      let sevCounts = {};
      try { sevCounts = JSON.parse(item.severity_counts || '{}'); } catch(e) {}
      const c = gradeColors[item.grade] || '#9394a1';
      const findingTotal = item.total_findings || 0;
      return `
        <div class="history-item">
          <div class="history-grade" style="color:${c};border-color:${c}">${item.grade}</div>
          <div class="history-info">
            <div class="lang">${esc(item.language)}</div>
            <div class="date">${new Date(item.created_at).toLocaleString()}</div>
          </div>
          <div class="history-preview">${esc(item.code_preview)}</div>
          <div class="history-findings">${findingTotal} finding${findingTotal !== 1 ? 's' : ''}</div>
        </div>
      `;
    }).join('');
  } catch (e) {
    list.innerHTML = '<div class="empty-state">Failed to load history.</div>';
  }
}

function esc(str) {
  if (!str) return '';
  const div = document.createElement('div');
  div.textContent = String(str);
  return div.innerHTML;
}
