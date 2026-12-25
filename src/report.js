import { VERSION } from './plan.js';
import { findingStrictlyVerified } from './web/strict-evidence.js';

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

export const SEVERITY_COLORS = {
  critical: '#ff4d5e',
  high: '#ff8a3d',
  medium: '#ffd166',
  low: '#4da3ff',
  info: '#9aa7b8'
};

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export function normalizeSeverity(value) {
  const raw = typeof value === 'string' ? value.trim().toLowerCase() : '';
  return SEVERITIES.includes(raw) ? raw : 'info';
}

function firstString(...values) {
  for (const value of values) {
    if (typeof value === 'string' && value.trim() !== '') {
      return value.trim();
    }
  }
  return '';
}

function targetFromState(state) {
  if (typeof state.target === 'string') {
    return state.target;
  }
  if (isPlainObject(state.target)) {
    return firstString(state.target.url, state.target.origin);
  }
  return '';
}

/**
 * Loose validation for a Revenant state JSON document. The goal is to accept
 * any state saved by the dispatcher (including minimal states with zero
 * findings) while rejecting arbitrary JSON that clearly is not a state.
 */
export function validateReportState(state) {
  if (!isPlainObject(state)) {
    throw new Error('state must be a JSON object.');
  }
  if (!targetFromState(state) && !Array.isArray(state.findings) && !isPlainObject(state.steps)) {
    throw new Error('state is missing a target URL or dispatcher data.');
  }
  return state;
}

function formatEvidence(value) {
  if (value === undefined || value === null) {
    return '';
  }
  if (typeof value === 'string') {
    return value;
  }
  if (value instanceof Error) {
    return value.message;
  }
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

function formatDateLabel(state, generatedAt) {
  const candidate = firstString(
    state.completedAt,
    state.updatedAt,
    state.createdAt,
    generatedAt,
    new Date().toISOString()
  );
  return candidate;
}

function normalizeStatus(value, fallback) {
  const raw = typeof value === 'string' ? value.trim().toLowerCase() : '';
  if (['completed', 'failed', 'blocked', 'running', 'pending', 'skipped'].includes(raw)) {
    return raw;
  }
  return fallback;
}

function stepList(state) {
  const steps = [];
  if (isPlainObject(state.steps)) {
    for (const [key, step] of Object.entries(state.steps)) {
      if (!isPlainObject(step)) {
        continue;
      }
      steps.push({
        id: firstString(step.id, key),
        title: firstString(step.title, step.id, key),
        status: normalizeStatus(step.status, 'pending'),
        summary: firstString(step.summary),
        error: firstString(step.error),
        startedAt: firstString(step.startedAt),
        finishedAt: firstString(step.finishedAt),
        findings: Array.isArray(step.findings) ? step.findings.length : 0
      });
    }
  }
  if (steps.length === 0 && Array.isArray(state.plan)) {
    for (const step of state.plan) {
      if (!isPlainObject(step)) {
        continue;
      }
      const id = firstString(step.id);
      steps.push({
        id,
        title: firstString(step.title, id),
        status: normalizeStatus(step.status, 'pending'),
        summary: firstString(step.summary),
        error: '',
        startedAt: '',
        finishedAt: '',
        findings: 0
      });
    }
  }
  return steps;
}

function findingVerification(finding) {
  const verification = isPlainObject(finding.verification) ? finding.verification : null;
  const attempts = Number.isInteger(verification?.attempts) && verification.attempts > 0
    ? verification.attempts
    : 2;
  // Strict rule: a verified badge requires raw first + second request/response
  // evidence with a proof descriptor matching both real responses.
  const verified = findingStrictlyVerified(finding);
  if (verified) {
    return { verified: true, label: `Verified ${attempts}/${attempts}` };
  }
  return { verified: false, label: 'Unverified' };
}

/**
 * Sort findings for display: severity (critical → info), then verified before
 * unverified, then non-synthetic before synthetic. Ties keep their original
 * order so the report stays deterministic.
 */
function sortFindings(findings) {
  return findings
    .map((finding, index) => ({
      finding,
      index,
      severityRank: SEVERITIES.indexOf(normalizeSeverity(finding.severity)),
      verified: findingVerification(finding).verified,
      synthetic: finding.synthetic === true
    }))
    .sort((a, b) => {
      if (a.severityRank !== b.severityRank) {
        return a.severityRank - b.severityRank;
      }
      if (a.verified !== b.verified) {
        return a.verified ? -1 : 1;
      }
      if (a.synthetic !== b.synthetic) {
        return a.synthetic ? 1 : -1;
      }
      return a.index - b.index;
    })
    .map((entry) => entry.finding);
}

function buildFindingCard(finding, index) {
  const severity = normalizeSeverity(finding.severity);
  const title = firstString(finding.title, finding.id, `Finding ${index + 1}`);
  const description = firstString(finding.description);
  const evidence = formatEvidence(
    finding.evidence !== undefined ? finding.evidence : finding.proof
  );
  const url = firstString(
    finding.url,
    finding.request?.url,
    finding.endpoint
  );
  const method = firstString(
    finding.method,
    finding.request?.method
  ).toUpperCase();
  const status = Number.isInteger(finding.status)
    ? finding.status
    : Number.isInteger(finding.responseStatus)
      ? finding.responseStatus
      : null;
  const verification = findingVerification(finding);
  const id = firstString(finding.id);
  const stepId = firstString(finding.stepId);
  const synthetic = finding.synthetic === true;

  const searchText = [
    title,
    description,
    evidence,
    url,
    method,
    id,
    stepId,
    severity
  ]
    .join(' ')
    .toLowerCase();

  const metaParts = [];
  if (method !== '') {
    metaParts.push(`<span class="meta-item"><span class="meta-label">Method</span> <code>${escapeHtml(method)}</code></span>`);
  }
  if (status !== null) {
    metaParts.push(`<span class="meta-item"><span class="meta-label">Status</span> <code>${escapeHtml(status)}</code></span>`);
  }
  if (url !== '') {
    metaParts.push(`<span class="meta-item meta-url"><span class="meta-label">URL</span> <code>${escapeHtml(url)}</code></span>`);
  }
  if (stepId !== '') {
    metaParts.push(`<span class="meta-item"><span class="meta-label">Step</span> <code>${escapeHtml(stepId)}</code></span>`);
  }

  const evidenceBlock =
    evidence !== ''
      ? `<div class="evidence-wrap">
          <div class="evidence-head">
            <span>Evidence</span>
            <button type="button" class="copy-btn no-print" data-copy aria-label="Copy evidence for ${escapeHtml(title)}">Copy</button>
          </div>
          <pre class="evidence-code" tabindex="0"><code>${escapeHtml(evidence)}</code></pre>
        </div>`
      : '';

  return `<article class="finding-card severity-${severity}" data-severity="${severity}" data-search="${escapeHtml(searchText)}">
    <div class="finding-top">
      <span class="severity-badge badge-${severity}">${escapeHtml(severity)}</span>
      <span class="verify-badge ${verification.verified ? 'verify-ok' : 'verify-no'}">${escapeHtml(verification.label)}</span>
      ${synthetic ? '<span class="synthetic-badge">Synthetic</span>' : ''}
    </div>
    <h3 class="finding-title">${escapeHtml(title)}</h3>
    ${description !== '' ? `<p class="finding-description">${escapeHtml(description)}</p>` : ''}
    ${metaParts.length > 0 ? `<div class="finding-meta">${metaParts.join('')}</div>` : ''}
    ${evidenceBlock}
  </article>`;
}

function buildVerificationRows(verifications) {
  return verifications
    .map((record, index) => {
      if (!isPlainObject(record)) {
        return '';
      }
      const verified = findingStrictlyVerified({
        verified: record.verified === true,
        verification: record
      });
      const attempts = Number.isInteger(record.attempts) ? record.attempts : 2;
      const findingId = firstString(record.findingId, record.id, `Verification ${index + 1}`);
      const checkedAt = firstString(record.checkedAt);
      const reason = firstString(record.reason);
      const evidence = Array.isArray(record.evidence)
        ? record.evidence.map((item, evidenceIndex) => {
            const text = formatEvidence(item);
            return `Request ${evidenceIndex + 1}:\n${text}`;
          }).join('\n\n')
        : formatEvidence(record.evidence);

      return `<tr>
        <td><span class="verify-badge ${verified ? 'verify-ok' : 'verify-no'}">${verified ? 'Verified' : 'Unverified'}</span></td>
        <td><code>${escapeHtml(attempts)}</code></td>
        <td>
          <div class="table-primary">${escapeHtml(findingId)}</div>
        </td>
        <td>${checkedAt !== '' ? `<code>${escapeHtml(checkedAt)}</code>` : '&mdash;'}</td>
        <td>
          ${reason !== '' ? `<div class="table-reason">${escapeHtml(reason)}</div>` : ''}
          ${evidence !== '' ? `<details class="table-evidence"><summary>Evidence</summary><pre class="evidence-code"><code>${escapeHtml(evidence)}</code></pre></details>` : '&mdash;'}
        </td>
      </tr>`;
    })
    .filter((row) => row !== '')
    .join('');
}

function buildGraphSection(graph) {
  if (!isPlainObject(graph)) {
    return '';
  }
  const rawFacts = Array.isArray(graph.facts)
    ? graph.facts.filter(isPlainObject)
    : [];
  const facts = rawFacts.filter((fact) => findingStrictlyVerified(fact));
  const intents = Array.isArray(graph.intents)
    ? graph.intents.filter(isPlainObject)
    : [];
  const hints = Array.isArray(graph.hints)
    ? graph.hints.filter(isPlainObject)
    : [];
  if (facts.length === 0 && intents.length === 0 && hints.length === 0) {
    return '';
  }
  const factItems = facts
    .map((fact) => {
      const title = firstString(fact.title, fact.id, 'Verified fact');
      const severity = normalizeSeverity(fact.severity);
      const url = firstString(fact.url);
      const evidence = firstString(fact.evidence);
      return `<li class="graph-item"><span class="graph-badge badge-${severity}">${escapeHtml(severity)}</span> <strong>${escapeHtml(title)}</strong>${url !== '' ? ` <code>${escapeHtml(url)}</code>` : ''}${evidence !== '' ? `<div class="graph-detail">${escapeHtml(evidence)}</div>` : ''}</li>`;
    })
    .join('');
  const intentItems = intents
    .map((intent) => {
      const title = firstString(intent.title, intent.direction, intent.id, 'Intent');
      const direction = firstString(intent.direction);
      const status = firstString(intent.status, 'open');
      const claimedBy = firstString(intent.claimedBy);
      const summary = firstString(intent.summary);
      return `<li class="graph-item"><span class="graph-status status-${escapeHtml(status)}">${escapeHtml(status)}</span> <strong>${escapeHtml(title)}</strong>${direction !== '' && direction !== title ? `<div class="graph-detail">${escapeHtml(direction)}</div>` : ''}${claimedBy !== '' ? `<div class="graph-detail">worker: ${escapeHtml(claimedBy)}</div>` : ''}${summary !== '' ? `<div class="graph-detail">${escapeHtml(summary)}</div>` : ''}</li>`;
    })
    .join('');
  const hintItems = hints
    .map((hint) => {
      const text = firstString(hint.text, hint.id, 'Hint');
      const source = firstString(hint.source);
      return `<li class="graph-item">${escapeHtml(text)}${source !== '' ? ` <span class="graph-detail">(${escapeHtml(source)})</span>` : ''}</li>`;
    })
    .join('');
  return `<section class="report-section" id="fact-intent-graph" aria-labelledby="graph-heading">
    <div class="section-head">
      <h2 id="graph-heading">Fact-Intent Graph</h2>
      <span class="section-count">${facts.length} verified fact${facts.length === 1 ? '' : 's'} &middot; ${intents.length} intent${intents.length === 1 ? '' : 's'} &middot; ${hints.length} hint${hints.length === 1 ? '' : 's'}</span>
    </div>
    <div class="graph-grid">
      <div class="graph-panel"><h3>Verified facts</h3>${factItems !== '' ? `<ul class="graph-list">${factItems}</ul>` : '<p class="graph-detail">No verified facts recorded.</p>'}</div>
      <div class="graph-panel"><h3>Intents</h3>${intentItems !== '' ? `<ul class="graph-list">${intentItems}</ul>` : '<p class="graph-detail">No intents recorded.</p>'}</div>
      <div class="graph-panel"><h3>Operator hints</h3>${hintItems !== '' ? `<ul class="graph-list">${hintItems}</ul>` : '<p class="graph-detail">No operator hints recorded.</p>'}</div>
    </div>
  </section>`;
}

function buildScopeBlock(state) {
  const scope =
    state && typeof state.scope === 'object' && state.scope !== null
      ? state.scope
      : null;
  const authorizationLine = firstString(
    scope?.authorizationNote,
    state?.authorizationNote,
    'AUTHORIZED LAB TESTING ONLY - use exclusively on systems you own or have written permission to test.'
  );
  if (!scope) {
    return `<p class="authorization-line"><strong>Authorization:</strong> ${escapeHtml(authorizationLine)}</p>`;
  }
  const targets = Array.isArray(scope.targets) ? scope.targets : [];
  return `<div class="scope-block" id="engagement-scope">
    <p class="authorization-line"><strong>Authorization:</strong> ${escapeHtml(authorizationLine)}</p>
    <div class="meta-row">
      <span class="meta-pill"><span class="meta-label">Engagement</span> <strong>${escapeHtml(firstString(scope.engagement, 'n/a'))}</strong></span>
      <span class="meta-pill"><span class="meta-label">Authorized by</span> <strong>${escapeHtml(firstString(scope.authorizedBy, 'n/a'))}</strong></span>
    </div>
    <p class="scope-targets"><strong>Scope targets:</strong> ${targets.length > 0 ? targets.map((t) => `<code>${escapeHtml(t)}</code>`).join(' ') : '&mdash;'}</p>
  </div>`;
}

function buildTimeline(steps) {
  return steps
    .map((step) => {
      const status = step.status;
      const meta = [];
      if (step.startedAt !== '') {
        meta.push(`Started ${escapeHtml(step.startedAt)}`);
      }
      if (step.finishedAt !== '') {
        meta.push(`Finished ${escapeHtml(step.finishedAt)}`);
      }
      meta.push(`${step.findings} finding${step.findings === 1 ? '' : 's'}`);
      const body = [];
      if (step.summary !== '') {
        body.push(`<p class="step-summary">${escapeHtml(step.summary)}</p>`);
      }
      if (step.error !== '') {
        body.push(`<p class="step-error">${escapeHtml(step.error)}</p>`);
      }
      if (body.length === 0) {
        body.push('<p class="step-summary muted">No summary was recorded for this step.</p>');
      }
      return `<details class="timeline-item step-${escapeHtml(status)}">
        <summary>
          <span class="timeline-dot dot-${escapeHtml(status)}" aria-hidden="true"></span>
          <span class="timeline-title">${escapeHtml(step.title)}</span>
          <span class="step-status status-${escapeHtml(status)}">${escapeHtml(status)}</span>
          <span class="timeline-count">${step.findings} finding${step.findings === 1 ? '' : 's'}</span>
        </summary>
        <div class="timeline-body">
          ${body.join('\n')}
          <p class="timeline-meta">${meta.join(' &middot; ')}</p>
        </div>
      </details>`;
    })
    .join('');
}

function buildSeverityBars(counts, total) {
  if (total === 0) {
    return `<div class="severity-bars">${SEVERITIES.map((severity) => `
      <div class="severity-bar-row">
        <div class="severity-bar-label"><span class="legend-dot dot-${severity}"></span>${severity}</div>
        <div class="severity-bar-track"><div class="severity-bar-fill fill-${severity}" style="width:0%"></div></div>
        <div class="severity-bar-count">0</div>
      </div>`).join('')}</div>`;
  }
  return `<div class="severity-bars">${SEVERITIES.map((severity) => {
    const count = counts[severity] ?? 0;
    const percent = Math.max(0, Math.min(100, (count / total) * 100));
    return `<div class="severity-bar-row">
      <div class="severity-bar-label"><span class="legend-dot dot-${severity}"></span>${severity}</div>
      <div class="severity-bar-track" role="img" aria-label="${severity}: ${count} of ${total} findings"><div class="severity-bar-fill fill-${severity}" style="width:${percent.toFixed(2)}%"></div></div>
      <div class="severity-bar-count">${count}</div>
    </div>`;
  }).join('')}</div>`;
}

function buildDonut(counts, total) {
  if (total === 0) {
    return `<div class="donut donut-empty" role="img" aria-label="No findings">
      <div class="donut-center"><span class="donut-total">0</span><span class="donut-label">findings</span></div>
    </div>`;
  }
  let cursor = 0;
  const stops = [];
  for (const severity of SEVERITIES) {
    const count = counts[severity] ?? 0;
    if (count === 0) {
      continue;
    }
    const start = cursor;
    cursor += (count / total) * 100;
    stops.push(`${SEVERITY_COLORS[severity]} ${start.toFixed(2)}% ${cursor.toFixed(2)}%`);
  }
  const gradient = stops.length > 0 ? `conic-gradient(${stops.join(', ')})` : 'conic-gradient(#2a3446 0% 100%)';
  return `<div class="donut" style="background:${gradient}" role="img" aria-label="Severity distribution">
    <div class="donut-center"><span class="donut-total">${total}</span><span class="donut-label">findings</span></div>
  </div>`;
}

function buildFilterButtons(counts, total) {
  const buttons = [
    `<button type="button" class="filter-btn is-active" data-filter="all" aria-pressed="true">All <span class="filter-count">${total}</span></button>`
  ];
  for (const severity of SEVERITIES) {
    buttons.push(
      `<button type="button" class="filter-btn filter-${severity}" data-filter="${severity}" aria-pressed="false">${severity} <span class="filter-count">${counts[severity] ?? 0}</span></button>`
    );
  }
  return buttons.join('\n');
}

export function generateReportHtml(state, options = {}) {
  validateReportState(state);

  const targetUrl = targetFromState(state) || '(target not recorded)';
  const engine = firstString(state.engine, 'unknown');
  const dateLabel = formatDateLabel(state, options.generatedAt);
  const rawStatus = firstString(state.status, 'completed').toLowerCase();
  const statusClass = rawStatus === 'completed' ? 'completed' : rawStatus === 'failed' ? 'failed' : 'other';
  const statusLabel = rawStatus === 'completed' ? 'Completed' : rawStatus === 'failed' ? 'Failed' : firstString(state.status, 'Completed');

  const findings = sortFindings(
    Array.isArray(state.findings) ? state.findings.filter(isPlainObject) : []
  );
  const verifications = Array.isArray(state.verifications)
    ? state.verifications.filter(isPlainObject)
    : [];
  const steps = stepList(state);

  const counts = Object.fromEntries(SEVERITIES.map((severity) => [severity, 0]));
  for (const finding of findings) {
    counts[normalizeSeverity(finding.severity)] += 1;
  }
  const totalFindings = findings.length;
  let verifiedCount = findings.filter(
    (finding) => findingVerification(finding).verified
  ).length;
  if (verifiedCount === 0 && verifications.length > 0) {
    verifiedCount = verifications.filter(
      (record) => record.verified === true || record.reproduced === true
    ).length;
  }
  const completedSteps = steps.filter((step) => step.status === 'completed').length;
  const totalSteps = steps.length;

  const summaryLine = firstString(state.summary) ||
    `${totalFindings} finding${totalFindings === 1 ? '' : 's'} across ${completedSteps}/${totalSteps} completed step${totalSteps === 1 ? '' : 's'} with ${verifiedCount} verified.`;

  const cards = findings
    .map((finding, index) => buildFindingCard(finding, index))
    .join('\n');

  const findingsContent =
    totalFindings === 0
      ? `<div class="empty-state">
          <div class="empty-mark" aria-hidden="true">&#10003;</div>
          <h3>No findings recorded</h3>
          <p>This assessment completed without recording any findings in the state file. Review the step summaries below for the work performed.</p>
        </div>`
      : cards;

  const verificationRows = buildVerificationRows(verifications);
  const verificationSection =
    verificationRows !== ''
      ? `<section class="report-section" id="verifications" aria-labelledby="verifications-heading">
          <div class="section-head">
            <h2 id="verifications-heading">Verification results</h2>
            <span class="section-count">${verifications.length} record${verifications.length === 1 ? '' : 's'}</span>
          </div>
          <div class="table-wrap">
            <table>
              <caption class="sr-only">Independent verification results for findings</caption>
              <thead>
                <tr>
                  <th scope="col">Status</th>
                  <th scope="col">Attempts</th>
                  <th scope="col">Finding</th>
                  <th scope="col">Checked</th>
                  <th scope="col">Evidence</th>
                </tr>
              </thead>
              <tbody>
                ${verificationRows}
              </tbody>
            </table>
          </div>
        </section>`
      : '';

  const graphSection = buildGraphSection(state.graph);

  const timeline = buildTimeline(steps);
  const timelineSection =
    steps.length > 0
      ? `<section class="report-section" id="steps" aria-labelledby="steps-heading">
          <div class="section-head">
            <h2 id="steps-heading">Assessment timeline</h2>
            <span class="section-count">${completedSteps}/${totalSteps} completed</span>
          </div>
          <div class="timeline">${timeline}</div>
        </section>`
      : '';

  const logo = `<svg class="logo-mark" viewBox="0 0 48 48" role="img" aria-label="Revenant logo" xmlns="http://www.w3.org/2000/svg">
        <defs>
          <linearGradient id="rvnLogoGradient" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stop-color="#6ee7ff"/>
            <stop offset="100%" stop-color="#7c5cff"/>
          </linearGradient>
        </defs>
        <path d="M24 3 42 10v12c0 10-7.2 18.4-18 23C13.2 40.4 6 32 6 22V10L24 3Z" fill="rgba(110,231,255,0.08)" stroke="url(#rvnLogoGradient)" stroke-width="2"/>
        <path d="M16 31V16h9.2c4.2 0 6.8 2.4 6.8 6 0 2.6-1.4 4.5-3.8 5.4L32 31h-5.2l-3-4.6h-2.9V31H16Zm4.9-8.2h4c1.7 0 2.6-.8 2.6-2.2s-.9-2.2-2.6-2.2h-4v4.4Z" fill="url(#rvnLogoGradient)"/>
      </svg>`;

  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark light">
<title>Revenant Report — ${escapeHtml(targetUrl)}</title>
<style>
:root {
  --bg: #070b14;
  --bg-2: #0d1424;
  --panel: rgba(17, 25, 43, 0.86);
  --panel-solid: #11192b;
  --border: rgba(148, 163, 184, 0.16);
  --border-strong: rgba(148, 163, 184, 0.28);
  --text: #e8eef8;
  --muted: #9aa7b8;
  --critical: #ff4d5e;
  --high: #ff8a3d;
  --medium: #ffd166;
  --low: #4da3ff;
  --info: #9aa7b8;
  --ok: #34d399;
  --warn: #fbbf24;
  --fail: #fb7185;
  --accent: #6ee7ff;
  --accent-2: #7c5cff;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace;
  --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
}
* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  margin: 0;
  min-height: 100vh;
  font-family: var(--sans);
  color: var(--text);
  background:
    radial-gradient(1100px 600px at 12% -8%, rgba(124, 92, 255, 0.22), transparent 60%),
    radial-gradient(900px 520px at 92% 2%, rgba(110, 231, 255, 0.16), transparent 58%),
    linear-gradient(160deg, var(--bg) 0%, var(--bg-2) 48%, #080d18 100%);
  background-attachment: fixed;
  line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}
a { color: var(--accent); }
code, pre { font-family: var(--mono); }
.sr-only {
  position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
  overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0;
}
.page { max-width: 1180px; margin: 0 auto; padding: 32px 22px 56px; }
.hero {
  position: relative;
  overflow: hidden;
  border: 1px solid var(--border);
  border-radius: 22px;
  padding: 30px 30px 26px;
  background:
    linear-gradient(135deg, rgba(124, 92, 255, 0.15), rgba(110, 231, 255, 0.07) 45%, rgba(17, 25, 43, 0.82)),
    var(--panel);
  box-shadow: 0 22px 60px rgba(0, 0, 0, 0.35);
}
.hero::after {
  content: "";
  position: absolute;
  inset: 0;
  pointer-events: none;
  background: linear-gradient(90deg, rgba(110, 231, 255, 0.35), transparent 35%);
  height: 2px;
}
.brand-row { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
.logo-mark { width: 42px; height: 42px; flex: 0 0 auto; filter: drop-shadow(0 0 12px rgba(110, 231, 255, 0.25)); }
.wordmark { font-size: 1.25rem; font-weight: 800; letter-spacing: 0.24em; text-transform: uppercase; }
.wordmark span {
  background: linear-gradient(90deg, var(--accent), #b9a7ff 60%, #fff);
  -webkit-background-clip: text; background-clip: text; color: transparent;
}
.brand-tag { margin-left: auto; font-size: 0.75rem; color: var(--muted); letter-spacing: 0.08em; text-transform: uppercase; }
.hero h1 { margin: 22px 0 8px; font-size: clamp(1.7rem, 3vw, 2.4rem); line-height: 1.15; letter-spacing: -0.02em; }
.target-line {
  display: inline-flex; align-items: center; gap: 8px; max-width: 100%;
  font-family: var(--mono); font-size: 0.95rem; color: #bfe9ff;
  background: rgba(110, 231, 255, 0.08); border: 1px solid rgba(110, 231, 255, 0.22);
  padding: 6px 12px; border-radius: 999px; overflow-wrap: anywhere;
}
.meta-row { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; margin-top: 18px; }
.meta-pill {
  display: inline-flex; align-items: center; gap: 8px; padding: 6px 12px;
  border: 1px solid var(--border); border-radius: 999px; background: rgba(7, 11, 20, 0.45);
  font-size: 0.82rem; color: var(--muted);
}
.meta-pill strong { color: var(--text); font-weight: 600; }
.status-pill { font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; font-size: 0.74rem; }
.status-pill::before { content: ""; width: 7px; height: 7px; border-radius: 50%; background: currentColor; box-shadow: 0 0 10px currentColor; }
.status-pill.status-completed { color: var(--ok); border-color: rgba(52, 211, 153, 0.35); background: rgba(52, 211, 153, 0.1); }
.status-pill.status-failed { color: var(--fail); border-color: rgba(251, 113, 133, 0.35); background: rgba(251, 113, 133, 0.1); }
.status-pill.status-other { color: var(--warn); border-color: rgba(251, 191, 36, 0.35); background: rgba(251, 191, 36, 0.1); }
.hero-summary { margin: 16px 0 0; color: #c4d0e2; max-width: 860px; }
.authorization-line { margin: 14px 0 0; color: #ffd166; font-weight: 600; }
.scope-targets { margin: 8px 0 0; color: var(--muted); font-size: 0.85rem; }
.scope-targets code { color: #bfe9ff; }
.report-section { margin-top: 30px; }
.section-head { display: flex; align-items: baseline; justify-content: space-between; gap: 12px; flex-wrap: wrap; margin-bottom: 14px; }
.section-head h2 { margin: 0; font-size: 1.2rem; letter-spacing: -0.01em; }
.section-count { color: var(--muted); font-size: 0.82rem; }
.dashboard-grid { display: grid; grid-template-columns: minmax(0, 1.55fr) minmax(260px, 0.85fr); gap: 18px; }
.panel {
  background: var(--panel); border: 1px solid var(--border); border-radius: 18px;
  padding: 20px; box-shadow: 0 14px 34px rgba(0, 0, 0, 0.22);
}
.stat-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; }
.stat-card {
  position: relative; overflow: hidden; padding: 14px 14px 13px; border-radius: 14px;
  border: 1px solid var(--border); background: rgba(7, 11, 20, 0.42);
}
.stat-card::before { content: ""; position: absolute; left: 0; top: 0; bottom: 0; width: 3px; background: var(--stat-color, var(--border-strong)); }
.stat-label { color: var(--muted); font-size: 0.72rem; letter-spacing: 0.08em; text-transform: uppercase; font-weight: 700; }
.stat-value { margin-top: 4px; font-size: 1.65rem; font-weight: 800; line-height: 1.1; font-variant-numeric: tabular-nums; }
.stat-suffix { font-size: 0.8rem; font-weight: 600; color: var(--muted); margin-left: 2px; }
.stat-card.stat-critical { --stat-color: var(--critical); }
.stat-card.stat-high { --stat-color: var(--high); }
.stat-card.stat-medium { --stat-color: var(--medium); }
.stat-card.stat-low { --stat-color: var(--low); }
.stat-card.stat-info { --stat-color: var(--info); }
.stat-card.stat-total { --stat-color: var(--accent); }
.stat-card.stat-verified { --stat-color: var(--ok); }
.stat-card.stat-steps { --stat-color: var(--accent-2); }
.stat-card.stat-critical .stat-value { color: var(--critical); }
.stat-card.stat-high .stat-value { color: var(--high); }
.stat-card.stat-medium .stat-value { color: var(--medium); }
.stat-card.stat-low .stat-value { color: var(--low); }
.stat-card.stat-info .stat-value { color: var(--info); }
.stat-card.stat-verified .stat-value { color: var(--ok); }
.stat-card.stat-steps .stat-value { color: #b9a7ff; }
.chart-panel { display: flex; align-items: center; gap: 18px; flex-wrap: wrap; }
.donut {
  position: relative; width: 132px; height: 132px; flex: 0 0 auto; border-radius: 50%;
  display: grid; place-items: center; box-shadow: inset 0 0 0 1px rgba(255,255,255,0.06), 0 0 28px rgba(110,231,255,0.08);
}
.donut::after {
  content: ""; position: absolute; inset: 17px; border-radius: 50%;
  background: #0b1220; border: 1px solid var(--border);
}
.donut-center { position: relative; z-index: 1; display: flex; flex-direction: column; align-items: center; line-height: 1.1; }
.donut-total { font-size: 1.45rem; font-weight: 800; font-variant-numeric: tabular-nums; }
.donut-label { margin-top: 4px; font-size: 0.64rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.09em; }
.severity-bars { flex: 1 1 180px; min-width: 170px; display: grid; gap: 8px; }
.severity-bar-row { display: grid; grid-template-columns: 74px minmax(0, 1fr) 24px; align-items: center; gap: 8px; font-size: 0.76rem; }
.severity-bar-label { display: inline-flex; align-items: center; gap: 6px; text-transform: capitalize; color: #cbd5e1; }
.legend-dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; flex: 0 0 auto; }
.dot-critical, .fill-critical { background: var(--critical); }
.dot-high, .fill-high { background: var(--high); }
.dot-medium, .fill-medium { background: var(--medium); }
.dot-low, .fill-low { background: var(--low); }
.dot-info, .fill-info { background: var(--info); }
.severity-bar-track { height: 7px; background: rgba(148, 163, 184, 0.12); border-radius: 999px; overflow: hidden; }
.severity-bar-fill { height: 100%; border-radius: inherit; min-width: 0; }
.severity-bar-count { text-align: right; color: var(--muted); font-variant-numeric: tabular-nums; }
.toolbar {
  display: flex; flex-wrap: wrap; gap: 12px; align-items: center; justify-content: space-between;
  padding: 14px; margin-bottom: 16px; border: 1px solid var(--border); border-radius: 16px;
  background: rgba(17, 25, 43, 0.7);
}
.filters { display: flex; flex-wrap: wrap; gap: 7px; }
.filter-btn {
  appearance: none; cursor: pointer; font: inherit; font-size: 0.78rem; font-weight: 600;
  color: #cbd5e1; background: rgba(7, 11, 20, 0.5); border: 1px solid var(--border);
  padding: 6px 11px; border-radius: 999px; text-transform: capitalize;
  transition: background 140ms ease, border-color 140ms ease, color 140ms ease, transform 140ms ease;
}
.filter-btn:hover { border-color: var(--border-strong); color: #fff; }
.filter-btn:active { transform: translateY(1px); }
.filter-btn.is-active { background: rgba(110, 231, 255, 0.14); border-color: rgba(110, 231, 255, 0.45); color: #e6faff; }
.filter-btn.filter-critical.is-active { background: rgba(255, 77, 94, 0.16); border-color: rgba(255, 77, 94, 0.5); color: #ffd7dc; }
.filter-btn.filter-high.is-active { background: rgba(255, 138, 61, 0.16); border-color: rgba(255, 138, 61, 0.5); color: #ffe3d1; }
.filter-btn.filter-medium.is-active { background: rgba(255, 209, 102, 0.14); border-color: rgba(255, 209, 102, 0.5); color: #fff1c7; }
.filter-btn.filter-low.is-active { background: rgba(77, 163, 255, 0.16); border-color: rgba(77, 163, 255, 0.5); color: #d8ebff; }
.filter-btn.filter-info.is-active { background: rgba(154, 167, 184, 0.16); border-color: rgba(154, 167, 184, 0.5); color: #eef2f7; }
.filter-count { opacity: 0.72; margin-left: 3px; font-variant-numeric: tabular-nums; }
.search-wrap { position: relative; flex: 1 1 220px; max-width: 360px; }
.search-input {
  width: 100%; font: inherit; font-size: 0.86rem; color: var(--text);
  background: rgba(7, 11, 20, 0.62); border: 1px solid var(--border);
  border-radius: 10px; padding: 9px 12px 9px 34px; outline: none;
}
.search-input::placeholder { color: #7f8da3; }
.search-input:focus { border-color: rgba(110, 231, 255, 0.55); box-shadow: 0 0 0 3px rgba(110, 231, 255, 0.12); }
.search-icon { position: absolute; left: 11px; top: 50%; transform: translateY(-50%); color: var(--muted); pointer-events: none; }
.filter-status { margin: 0 0 12px; color: var(--muted); font-size: 0.82rem; }
.finding-card {
  position: relative; border: 1px solid var(--border); border-radius: 16px;
  background: var(--panel); padding: 18px 20px 18px 22px; margin-bottom: 14px;
  box-shadow: 0 10px 26px rgba(0, 0, 0, 0.18); overflow: hidden;
  break-inside: avoid;
}
.finding-card::before { content: ""; position: absolute; left: 0; top: 0; bottom: 0; width: 4px; background: var(--severity-color, var(--info)); }
.finding-card.severity-critical { --severity-color: var(--critical); }
.finding-card.severity-high { --severity-color: var(--high); }
.finding-card.severity-medium { --severity-color: var(--medium); }
.finding-card.severity-low { --severity-color: var(--low); }
.finding-card.severity-info { --severity-color: var(--info); }
.finding-card.is-hidden { display: none; }
.finding-top { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 9px; }
.severity-badge, .verify-badge, .synthetic-badge, .step-status {
  display: inline-flex; align-items: center; gap: 5px; border-radius: 999px;
  font-size: 0.68rem; font-weight: 800; letter-spacing: 0.07em; text-transform: uppercase;
  padding: 4px 9px; border: 1px solid transparent; white-space: nowrap;
}
.badge-critical { color: #ffd7dc; background: rgba(255, 77, 94, 0.16); border-color: rgba(255, 77, 94, 0.45); }
.badge-high { color: #ffe3d1; background: rgba(255, 138, 61, 0.16); border-color: rgba(255, 138, 61, 0.45); }
.badge-medium { color: #fff1c7; background: rgba(255, 209, 102, 0.14); border-color: rgba(255, 209, 102, 0.42); }
.badge-low { color: #d8ebff; background: rgba(77, 163, 255, 0.16); border-color: rgba(77, 163, 255, 0.45); }
.badge-info { color: #eef2f7; background: rgba(154, 167, 184, 0.14); border-color: rgba(154, 167, 184, 0.4); }
.verify-ok { color: #a7f3d0; background: rgba(52, 211, 153, 0.12); border-color: rgba(52, 211, 153, 0.4); }
.verify-no { color: #fecdd3; background: rgba(251, 113, 133, 0.12); border-color: rgba(251, 113, 133, 0.36); }
.synthetic-badge { color: #cbd5e1; background: rgba(148, 163, 184, 0.12); border-color: rgba(148, 163, 184, 0.3); }
.finding-title { margin: 0 0 7px; font-size: 1.08rem; line-height: 1.3; overflow-wrap: anywhere; }
.finding-description { margin: 0 0 10px; color: #c4d0e2; font-size: 0.92rem; overflow-wrap: anywhere; }
.finding-meta { display: flex; flex-wrap: wrap; gap: 8px 16px; margin: 10px 0 0; font-size: 0.78rem; color: var(--muted); }
.meta-item { display: inline-flex; align-items: center; gap: 6px; min-width: 0; max-width: 100%; }
.meta-label { text-transform: uppercase; letter-spacing: 0.07em; font-size: 0.64rem; font-weight: 700; color: #7f8da3; }
.meta-item code { color: #d7e3f5; background: rgba(7, 11, 20, 0.5); padding: 2px 6px; border-radius: 6px; overflow-wrap: anywhere; font-size: 0.76rem; }
.meta-url { flex-basis: 100%; }
.evidence-wrap { margin-top: 13px; border: 1px solid var(--border); border-radius: 12px; overflow: hidden; background: #080d18; }
.evidence-head {
  display: flex; align-items: center; justify-content: space-between; gap: 10px;
  padding: 7px 12px; background: rgba(148, 163, 184, 0.08); border-bottom: 1px solid var(--border);
  font-size: 0.68rem; font-weight: 700; letter-spacing: 0.09em; text-transform: uppercase; color: var(--muted);
}
.copy-btn {
  appearance: none; cursor: pointer; font: inherit; font-size: 0.68rem; font-weight: 700;
  color: #bfe9ff; background: rgba(110, 231, 255, 0.09); border: 1px solid rgba(110, 231, 255, 0.3);
  border-radius: 7px; padding: 3px 9px; text-transform: none; letter-spacing: 0.02em;
}
.copy-btn:hover { background: rgba(110, 231, 255, 0.16); }
.evidence-code { margin: 0; padding: 12px 13px; overflow-x: auto; white-space: pre-wrap; overflow-wrap: anywhere; font-size: 0.79rem; line-height: 1.55; color: #cfe3f7; max-height: 340px; }
.empty-state {
  text-align: center; padding: 34px 22px; border: 1px dashed var(--border-strong);
  border-radius: 16px; background: rgba(17, 25, 43, 0.55); color: var(--muted);
}
.empty-mark { width: 42px; height: 42px; margin: 0 auto 10px; display: grid; place-items: center; border-radius: 50%; color: var(--ok); background: rgba(52, 211, 153, 0.1); border: 1px solid rgba(52, 211, 153, 0.32); font-size: 1.15rem; }
.empty-state h3 { margin: 0 0 5px; color: var(--text); font-size: 1.05rem; }
.empty-state p { margin: 0 auto; max-width: 540px; font-size: 0.9rem; }
.table-wrap { overflow-x: auto; border: 1px solid var(--border); border-radius: 16px; background: var(--panel); }
table { width: 100%; border-collapse: collapse; min-width: 760px; font-size: 0.84rem; }
th, td { padding: 11px 13px; text-align: left; vertical-align: top; border-bottom: 1px solid var(--border); }
th { color: var(--muted); font-size: 0.68rem; text-transform: uppercase; letter-spacing: 0.08em; background: rgba(148, 163, 184, 0.06); }
tbody tr:last-child td { border-bottom: 0; }
td code { font-size: 0.76rem; color: #cfe3f7; overflow-wrap: anywhere; }
.table-primary { color: var(--text); overflow-wrap: anywhere; }
.table-secondary { margin-top: 3px; color: var(--muted); font-size: 0.76rem; overflow-wrap: anywhere; }
.table-reason { color: #fecdd3; margin-bottom: 6px; overflow-wrap: anywhere; }
.table-evidence summary { cursor: pointer; color: var(--accent); font-size: 0.78rem; }
.table-evidence pre { margin-top: 8px; border: 1px solid var(--border); border-radius: 9px; background: #080d18; max-width: 420px; max-height: 220px; }
.graph-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 12px; }
.graph-panel { border: 1px solid var(--border); border-radius: 14px; background: var(--panel); padding: 14px; break-inside: avoid; }
.graph-panel h3 { margin: 0 0 9px; font-size: 0.92rem; }
.graph-list { margin: 0; padding: 0; list-style: none; display: grid; gap: 8px; }
.graph-item { font-size: 0.82rem; color: #cbd5e1; overflow-wrap: anywhere; }
.graph-detail { margin-top: 4px; color: var(--muted); font-size: 0.76rem; overflow-wrap: anywhere; }
.graph-badge, .graph-status { display: inline-block; border-radius: 999px; padding: 1px 7px; font-size: 0.66rem; font-weight: 700; text-transform: uppercase; border: 1px solid var(--border); }
.tag { font-size: 0.68rem; color: #cbd5e1; background: rgba(148, 163, 184, 0.12); border: 1px solid var(--border); border-radius: 999px; padding: 2px 8px; }
.timeline { position: relative; display: grid; gap: 8px; }
.timeline-item { border: 1px solid var(--border); border-radius: 13px; background: var(--panel); overflow: hidden; break-inside: avoid; }
.timeline-item summary {
  cursor: pointer; list-style: none; display: flex; align-items: center; gap: 10px;
  padding: 12px 14px; font-size: 0.9rem; min-height: 46px;
}
.timeline-item summary::-webkit-details-marker { display: none; }
.timeline-item summary:hover { background: rgba(148, 163, 184, 0.05); }
.timeline-item[open] summary { border-bottom: 1px solid var(--border); }
.timeline-dot { width: 9px; height: 9px; border-radius: 50%; flex: 0 0 auto; background: var(--muted); box-shadow: 0 0 9px currentColor; }
.dot-completed { background: var(--ok); color: var(--ok); }
.dot-failed { background: var(--fail); color: var(--fail); }
.dot-blocked { background: var(--warn); color: var(--warn); }
.dot-running { background: var(--accent); color: var(--accent); }
.dot-pending, .dot-skipped { background: var(--muted); color: var(--muted); }
.timeline-title { font-weight: 600; flex: 1 1 auto; overflow-wrap: anywhere; }
.step-status.status-completed { color: #a7f3d0; background: rgba(52, 211, 153, 0.12); border-color: rgba(52, 211, 153, 0.35); }
.step-status.status-failed { color: #fecdd3; background: rgba(251, 113, 133, 0.12); border-color: rgba(251, 113, 133, 0.35); }
.step-status.status-blocked { color: #fde68a; background: rgba(251, 191, 36, 0.11); border-color: rgba(251, 191, 36, 0.32); }
.step-status.status-running { color: #cffafe; background: rgba(110, 231, 255, 0.11); border-color: rgba(110, 231, 255, 0.32); }
.step-status.status-pending, .step-status.status-skipped { color: #cbd5e1; background: rgba(148, 163, 184, 0.11); border-color: rgba(148, 163, 184, 0.3); }
.timeline-count { color: var(--muted); font-size: 0.74rem; white-space: nowrap; }
.timeline-body { padding: 12px 14px 13px 33px; }
.step-summary { margin: 0; color: #c4d0e2; font-size: 0.84rem; overflow-wrap: anywhere; }
.step-summary.muted { color: var(--muted); font-style: italic; }
.step-error { margin: 8px 0 0; color: #fecdd3; font-size: 0.84rem; overflow-wrap: anywhere; }
.timeline-meta { margin: 8px 0 0; color: #7f8da3; font-size: 0.72rem; }
.report-footer { margin-top: 42px; padding-top: 18px; border-top: 1px solid var(--border); color: var(--muted); font-size: 0.78rem; }
.report-footer p { margin: 0 0 6px; }
.warning-line { color: #fbbf24; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; border-radius: 6px; }
@media (max-width: 860px) {
  .page { padding: 18px 14px 40px; }
  .hero { padding: 22px 18px 20px; border-radius: 18px; }
  .brand-tag { margin-left: 0; flex-basis: 100%; }
  .dashboard-grid { grid-template-columns: 1fr; }
  .stat-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .toolbar { align-items: stretch; }
  .search-wrap { max-width: none; flex-basis: 100%; }
}
@media (max-width: 480px) {
  .stat-grid { grid-template-columns: 1fr; }
  .finding-card { padding: 15px 14px 15px 18px; }
  .timeline-count { display: none; }
  .timeline-body { padding-left: 16px; }
}
@media print {
  :root { --text: #111827; --muted: #4b5563; --border: #d1d5db; --border-strong: #9ca3af; }
  body { background: #fff !important; color: #111827; }
  .page { max-width: none; padding: 0; }
  .hero, .panel, .finding-card, .graph-panel, .timeline-item, .table-wrap, .empty-state {
    background: #fff !important; color: #111827; box-shadow: none;
  }
  .hero { border-color: #9ca3af; }
  .wordmark span { color: #111827; background: none; -webkit-text-fill-color: #111827; }
  .target-line { color: #111827; background: #f3f4f6; border-color: #d1d5db; }
  .hero-summary, .finding-description, .step-summary, .graph-detail { color: #1f2937; }
  .finding-meta, .section-count, .timeline-count, .timeline-meta { color: #4b5563; }
  .meta-item code, td code, .evidence-code { color: #111827; background: #f9fafb; }
  .evidence-wrap, .evidence-head, .table-evidence pre { background: #f9fafb !important; border-color: #d1d5db; }
  .no-print, .toolbar { display: none !important; }
  .finding-card, .timeline-item, .graph-panel { break-inside: avoid; page-break-inside: avoid; }
  .report-section { margin-top: 20px; }
  a { color: #111827; text-decoration: underline; }
}
</style>
</head>
<body>
<div class="page">
  <header class="hero">
    <div class="brand-row">
      ${logo}
      <div class="wordmark"><span>REVENANT</span></div>
      <div class="brand-tag">Authorized security assessment</div>
    </div>
    <h1>Security Assessment Report</h1>
    <div class="target-line"><span aria-hidden="true">&#9679;</span> <span>${escapeHtml(targetUrl)}</span></div>
    <div class="meta-row">
      <span class="meta-pill"><span class="meta-label">Engine</span> <strong>${escapeHtml(engine)}</strong></span>
      <span class="meta-pill"><span class="meta-label">Date</span> <strong>${escapeHtml(dateLabel)}</strong></span>
      <span class="status-pill status-${statusClass}">${escapeHtml(statusLabel)}</span>
      <span class="meta-pill">Revenant <strong>v${escapeHtml(VERSION)}</strong></span>
    </div>
    <p class="hero-summary">${escapeHtml(summaryLine)}</p>
    ${buildScopeBlock(state)}
  </header>

  <section class="report-section" id="overview" aria-labelledby="overview-heading">
    <div class="section-head">
      <h2 id="overview-heading">Overview</h2>
      <span class="section-count">Run ${escapeHtml(firstString(state.runId, 'n/a'))}</span>
    </div>
    <div class="dashboard-grid">
      <div class="panel">
        <div class="stat-grid">
          <div class="stat-card stat-critical"><div class="stat-label">Critical</div><div class="stat-value">${counts.critical}</div></div>
          <div class="stat-card stat-high"><div class="stat-label">High</div><div class="stat-value">${counts.high}</div></div>
          <div class="stat-card stat-medium"><div class="stat-label">Medium</div><div class="stat-value">${counts.medium}</div></div>
          <div class="stat-card stat-low"><div class="stat-label">Low</div><div class="stat-value">${counts.low}</div></div>
          <div class="stat-card stat-info"><div class="stat-label">Info</div><div class="stat-value">${counts.info}</div></div>
          <div class="stat-card stat-total"><div class="stat-label">Total findings</div><div class="stat-value">${totalFindings}</div></div>
          <div class="stat-card stat-verified"><div class="stat-label">Verified</div><div class="stat-value">${verifiedCount}</div></div>
          <div class="stat-card stat-steps"><div class="stat-label">Steps completed</div><div class="stat-value">${completedSteps}<span class="stat-suffix">/${totalSteps}</span></div></div>
        </div>
      </div>
      <div class="panel chart-panel">
        ${buildDonut(counts, totalFindings)}
        ${buildSeverityBars(counts, totalFindings)}
      </div>
    </div>
  </section>

  <section class="report-section" id="findings" aria-labelledby="findings-heading">
    <div class="section-head">
      <h2 id="findings-heading">Findings</h2>
      <span class="section-count">${totalFindings} finding${totalFindings === 1 ? '' : 's'}</span>
    </div>
    <div class="toolbar no-print">
      <div class="filters" role="group" aria-label="Filter findings by severity">
        ${buildFilterButtons(counts, totalFindings)}
      </div>
      <div class="search-wrap">
        <span class="search-icon" aria-hidden="true">&#128269;</span>
        <label class="sr-only" for="finding-search">Search findings</label>
        <input id="finding-search" class="search-input" type="search" placeholder="Search findings, evidence, URLs..." autocomplete="off">
      </div>
    </div>
    <p class="filter-status no-print" id="filter-status" aria-live="polite">Showing ${totalFindings} of ${totalFindings} finding${totalFindings === 1 ? '' : 's'}</p>
    <div id="findings-list">
      ${findingsContent}
    </div>
  </section>

  ${verificationSection}
  ${graphSection}
  ${timelineSection}

  <footer class="report-footer">
    <p>Generated by Revenant v${escapeHtml(VERSION)}.</p>
    <p class="warning-line">Authorized use only: this report may contain sensitive security information. Use Revenant and its output exclusively on systems you own or have explicit written permission to test.</p>
  </footer>
</div>
<script>
(function () {
  var cards = Array.prototype.slice.call(document.querySelectorAll('.finding-card'));
  var filterButtons = Array.prototype.slice.call(document.querySelectorAll('.filter-btn'));
  var searchInput = document.getElementById('finding-search');
  var filterStatus = document.getElementById('filter-status');
  var activeFilter = 'all';

  function applyFilters() {
    var query = (searchInput && searchInput.value ? searchInput.value : '').trim().toLowerCase();
    var visible = 0;
    cards.forEach(function (card) {
      var severity = card.getAttribute('data-severity') || '';
      var haystack = card.getAttribute('data-search') || '';
      var matchesSeverity = activeFilter === 'all' || severity === activeFilter;
      var matchesQuery = query === '' || haystack.indexOf(query) !== -1;
      var show = matchesSeverity && matchesQuery;
      card.classList.toggle('is-hidden', !show);
      if (show) { visible += 1; }
    });
    if (filterStatus) {
      var label = activeFilter === 'all' ? 'finding' : activeFilter + ' finding';
      filterStatus.textContent = 'Showing ' + visible + ' of ' + cards.length + ' ' + label + (cards.length === 1 ? '' : 's');
    }
  }

  filterButtons.forEach(function (button) {
    button.addEventListener('click', function () {
      activeFilter = button.getAttribute('data-filter') || 'all';
      filterButtons.forEach(function (item) {
        var isActive = item === button;
        item.classList.toggle('is-active', isActive);
        item.setAttribute('aria-pressed', isActive ? 'true' : 'false');
      });
      applyFilters();
    });
  });

  if (searchInput) {
    searchInput.addEventListener('input', applyFilters);
  }

  function copyText(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      var area = document.createElement('textarea');
      area.value = text;
      area.setAttribute('readonly', '');
      area.style.position = 'fixed';
      area.style.opacity = '0';
      document.body.appendChild(area);
      area.select();
      try {
        document.execCommand('copy');
        resolve();
      } catch (error) {
        reject(error);
      } finally {
        document.body.removeChild(area);
      }
    });
  }

  document.addEventListener('click', function (event) {
    var button = event.target && event.target.closest ? event.target.closest('[data-copy]') : null;
    if (!button) { return; }
    var wrap = button.closest('.evidence-wrap');
    var code = wrap ? wrap.querySelector('.evidence-code') : null;
    if (!code) { return; }
    var original = button.textContent;
    copyText(code.textContent || '').then(function () {
      button.textContent = 'Copied';
      window.setTimeout(function () { button.textContent = original; }, 1400);
    }).catch(function () {
      button.textContent = 'Select manually';
    });
  });

  applyFilters();
})();
</script>
</body>
</html>
`;

  return html;
}
