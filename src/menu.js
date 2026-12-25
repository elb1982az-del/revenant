import readline from 'node:readline';
import { spawn as defaultSpawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import os from 'node:os';
import {
  appendFile,
  mkdir,
  readFile,
  writeFile
} from 'node:fs/promises';
import {
  generatePlan,
  validateTarget,
  TargetError
} from './plan.js';
import { APPROVAL_PROMPT, isApproved } from './orchestrator.js';
import { DEFAULT_STATE_PATH } from './dispatcher.js';
import { findingStrictlyVerified } from './web/strict-evidence.js';
import { createHash } from 'node:crypto';

export const MENU_CHOICES = Object.freeze([
  { key: '1', label: 'Start New Operation' },
  { key: '2', label: 'View Status' },
  { key: '3', label: 'Stop Operation' },
  { key: '4', label: 'Exit' }
]);

// Deterministic step-to-operator mapping used by the dashboard. Overlapping
// steps are intentional: each archetype derives its own progress from the
// operation steps it owns.
export const OPERATORS = Object.freeze([
  Object.freeze({ name: 'Recon', phase: 'Reconnaissance', steps: ['recon'] }),
  Object.freeze({
    name: 'Scanner',
    phase: 'Discovery',
    steps: ['recon', 'auth']
  }),
  Object.freeze({ name: 'Exploiter', phase: 'Initial Access', steps: ['exploit'] }),
  Object.freeze({ name: 'Infiltrator', phase: 'Lateral Movement', steps: ['authz'] }),
  Object.freeze({
    name: 'Exfiltrator',
    phase: 'Exfiltration',
    steps: ['exploit']
  }),
  Object.freeze({ name: 'Ghost', phase: 'Persistence', steps: ['auth'] }),
  Object.freeze({
    name: 'Coordinator',
    phase: 'C2',
    steps: ['recon', 'auth']
  }),
  Object.freeze({ name: 'Analyst', phase: 'Reporting', steps: ['proof'] })
]);

const ENGINE_NAMES = new Set(['ai', 'deepseek', 'dummy', 'web', 'exploit', 'scan']);
const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

const ANSI_PATTERN = /\x1b\[[0-9;]*m/g;
const UI = Object.freeze({
  accent: '38;5;51',
  accentAlt: '38;5;141',
  border: '38;5;37',
  title: '1;38;5;51',
  heading: '1;38;5;81',
  muted: '38;5;245',
  text: '38;5;252',
  bright: '1;38;5;231',
  green: '1;38;5;114',
  yellow: '1;38;5;220',
  red: '1;38;5;203',
  blue: '38;5;75',
  selected: '1;38;5;231;48;5;24'
});

const SEVERITY_STYLES = Object.freeze({
  critical: '1;31',
  high: '31',
  medium: '33',
  low: '34',
  info: '90'
});

const STATUS_PILLS = Object.freeze({
  RUNNING: { glyph: '●', style: '1;48;5;24;38;5;51' },
  COMPLETED: { glyph: '✓', style: '1;48;5;22;38;5;120' },
  STOPPED: { glyph: '■', style: '1;48;5;58;38;5;220' },
  FAILED: { glyph: '✕', style: '1;48;5;52;38;5;203' },
  UNKNOWN: { glyph: '○', style: '38;5;245' }
});

const OPERATOR_STATUS_STYLES = Object.freeze({
  idle: { glyph: '○', label: 'IDLE', style: '38;5;245' },
  active: { glyph: '●', label: 'ACTIVE', style: '1;36' },
  done: { glyph: '✓', label: 'DONE', style: '1;32' }
});

const MENU_ICONS = Object.freeze({
  '1': '▶',
  '2': '◈',
  '3': '■',
  '4': '⏻'
});

function paintText(code, text, color) {
  return color ? `\x1b[${code}m${text}\x1b[0m` : String(text);
}

function stripAnsi(value) {
  return String(value ?? '').replace(ANSI_PATTERN, '');
}

function visibleLength(value) {
  return Array.from(stripAnsi(value)).length;
}

function textWidth(value) {
  return Array.from(String(value ?? '')).length;
}

function sliceToWidth(value, width) {
  return Array.from(String(value ?? '')).slice(0, Math.max(0, width)).join('');
}

function sliceFromWidth(value, width) {
  return Array.from(String(value ?? '')).slice(Math.max(0, width)).join('');
}

const MIN_TERMINAL_WIDTH = 32;
const MAX_TERMINAL_WIDTH = 120;
const COMPACT_WIDTH = 72;

function normalizeWidth(value, fallback = 80) {
  const parsed =
    typeof value === 'number' ? value : Number.parseInt(String(value ?? ''), 10);
  if (!Number.isFinite(parsed)) {
    return fallback;
  }
  return Math.max(
    MIN_TERMINAL_WIDTH,
    Math.min(MAX_TERMINAL_WIDTH, Math.trunc(parsed))
  );
}

/**
 * Resolve the dashboard width from injectable IO, environment, or the
 * terminal attached to stdout, clamped to a readable 32..120 range.
 */
export function getTerminalWidth(io = {}) {
  const env = io.env ?? process.env;
  const stdout = io.stdout ?? process.stdout;
  const raw =
    io.width ??
    io.columns ??
    env?.REVENANT_WIDTH ??
    env?.COLUMNS ??
    stdout?.columns ??
    80;
  return normalizeWidth(raw);
}

function padCellAnsi(value, width) {
  const text = String(value ?? '');
  const length = visibleLength(text);
  return length >= width ? text : text + ' '.repeat(width - length);
}

function progressBar(percent, width = 10, color = false, code = UI.accent) {
  const clamped = Math.max(0, Math.min(100, Number(percent) || 0));
  const filled = Math.round((clamped / 100) * width);
  const bar = `${'▰'.repeat(filled)}${'▱'.repeat(Math.max(0, width - filled))}`;
  return paintText(code, bar, color);
}

function statusPill(status, color) {
  const key = Object.prototype.hasOwnProperty.call(STATUS_PILLS, status)
    ? status
    : 'UNKNOWN';
  const entry = STATUS_PILLS[key];
  const label = ` ${entry.glyph} ${key} `;
  return paintText(entry.style, label, color);
}

function operatorStatusPill(status, color) {
  const entry = OPERATOR_STATUS_STYLES[status] ?? OPERATOR_STATUS_STYLES.idle;
  const label = `${entry.glyph} ${entry.label}`;
  return paintText(entry.style, label, color);
}

function renderRoundedBox(title, contentLines, options = {}) {
  const color = options.color === true;
  const borderCode = options.borderCode ?? UI.border;
  const titleCode = options.titleCode ?? UI.title;
  const minContentWidth = options.minContentWidth ?? 64;
  const plainLines = contentLines
    .flatMap((line) => String(line ?? '').split('\n'))
    .map((line) => String(line ?? ''));
  const maxLineWidth = plainLines.reduce(
    (max, line) => Math.max(max, visibleLength(line)),
    0
  );
  const contentWidth = Math.max(
    minContentWidth,
    maxLineWidth,
    visibleLength(title ?? '') + 1
  );
  const lines = [];
  if (title) {
    const dashCount = Math.max(
      0,
      contentWidth - visibleLength(title) - 1
    );
    lines.push(
      paintText(borderCode, '╭─ ', color) +
        paintText(titleCode, title, color) +
        paintText(borderCode, ` ${'─'.repeat(dashCount)}╮`, color)
    );
  } else {
    lines.push(
      paintText(borderCode, `╭${'─'.repeat(contentWidth + 2)}╮`, color)
    );
  }
  for (const line of plainLines) {
    lines.push(
      paintText(borderCode, '│', color) +
        ` ${padCellAnsi(line, contentWidth)} ` +
        paintText(borderCode, '│', color)
    );
  }
  lines.push(
    paintText(borderCode, `╰${'─'.repeat(contentWidth + 2)}╯`, color)
  );
  return lines;
}

function renderRoundedTable(headers, rows, options = {}) {
  const color = options.color === true;
  const borderCode = options.borderCode ?? UI.border;
  const headerCode = options.headerCode ?? UI.title;
  const widths = headers.map((header, index) => {
    let width = visibleLength(header);
    for (const row of rows) {
      width = Math.max(width, visibleLength(row[index] ?? ''));
    }
    return width;
  });
  const borderLine = (left, middle, right, glyph) =>
    paintText(
      borderCode,
      left +
        widths.map((width) => glyph.repeat(width + 2)).join(middle) +
        right,
      color
    );
  const renderRow = (row, isHeader = false) => {
    const cells = row.map((cell, index) => {
      const padded = padCellAnsi(cell ?? '', widths[index]);
      const rendered = isHeader
        ? paintText(headerCode, padded, color)
        : padded;
      return ` ${rendered} `;
    });
    return (
      paintText(borderCode, '│', color) +
      cells.join(paintText(borderCode, '│', color)) +
      paintText(borderCode, '│', color)
    );
  };
  const lines = [borderLine('╭', '┬', '╮', '─')];
  lines.push(renderRow(headers, true));
  lines.push(borderLine('├', '┼', '┤', '─'));
  for (const row of rows) {
    lines.push(renderRow(row));
  }
  lines.push(borderLine('╰', '┴', '╯', '─'));
  return lines;
}

function joinColumns(left, right, leftWidth) {
  const pad = Math.max(0, leftWidth - visibleLength(left));
  return `${left}${' '.repeat(pad + 2)}${right}`;
}

function nowMsValue(now) {
  if (typeof now === 'function') {
    return nowMsValue(now());
  }
  if (typeof now === 'number' && Number.isFinite(now)) {
    return now;
  }
  if (now instanceof Date) {
    return now.getTime();
  }
  if (typeof now === 'string') {
    const parsed = Date.parse(now);
    if (!Number.isNaN(parsed)) {
      return parsed;
    }
  }
  return Date.now();
}

function nowIso(io = {}) {
  return new Date(nowMsValue(io.now)).toISOString();
}

function getBasePaths(io = {}) {
  const env = io.env ?? process.env;
  const home =
    typeof env?.HOME === 'string' && env.HOME.trim() !== ''
      ? env.HOME
      : os.homedir();
  const primary = path.join(home, '.revenant');
  const fallback = path.join(os.tmpdir(), 'revenant-ops');
  return { primary, fallback };
}

export function getActiveOpPath(io = {}) {
  if (typeof io.activeOpPath === 'string' && io.activeOpPath !== '') {
    return io.activeOpPath;
  }
  if (typeof io.opsDir === 'string' && io.opsDir !== '') {
    return path.join(path.dirname(io.opsDir), 'active-op.json');
  }
  return path.join(getBasePaths(io).primary, 'active-op.json');
}

export async function ensureOperationDirs(io = {}) {
  if (typeof io.opsDir === 'string' && io.opsDir !== '') {
    await mkdir(io.opsDir, { recursive: true });
    return {
      baseDir: path.dirname(io.opsDir),
      opsDir: io.opsDir,
      activePath: getActiveOpPath(io)
    };
  }
  const { primary, fallback } = getBasePaths(io);
  const candidates = [
    {
      baseDir: primary,
      opsDir: path.join(primary, 'ops'),
      activePath: path.join(primary, 'active-op.json')
    },
    {
      baseDir: fallback,
      opsDir: fallback,
      activePath: path.join(fallback, 'active-op.json')
    }
  ];
  let lastError = null;
  for (const candidate of candidates) {
    try {
      await mkdir(candidate.opsDir, { recursive: true });
      return {
        baseDir: candidate.baseDir,
        opsDir: candidate.opsDir,
        activePath:
          typeof io.activeOpPath === 'string' && io.activeOpPath !== ''
            ? io.activeOpPath
            : candidate.activePath
      };
    } catch (error) {
      lastError = error;
    }
  }
  throw lastError ?? new Error('Could not create operation directory.');
}

export async function saveActiveOperation(operation, io = {}) {
  if (!operation || typeof operation !== 'object') {
    return null;
  }
  let activePath = getActiveOpPath(io);
  if (!io.activeOpPath) {
    try {
      const dirs = await ensureOperationDirs(io);
      activePath = dirs.activePath;
    } catch {
      // fall through to configured path
    }
  }
  try {
    await mkdir(path.dirname(activePath), { recursive: true });
    await writeFile(activePath, `${JSON.stringify(operation, null, 2)}\n`, 'utf8');
  } catch {
    // A metadata write failure must not stop the menu from working.
  }
  return activePath;
}

export async function loadActiveOperation(io = {}) {
  const candidates = [];
  if (typeof io.activeOpPath === 'string' && io.activeOpPath !== '') {
    candidates.push(io.activeOpPath);
  } else if (typeof io.opsDir === 'string' && io.opsDir !== '') {
    candidates.push(getActiveOpPath(io));
  } else {
    const { primary, fallback } = getBasePaths(io);
    candidates.push(path.join(primary, 'active-op.json'));
    candidates.push(path.join(fallback, 'active-op.json'));
  }
  for (const candidate of candidates) {
    try {
      const raw = await readFile(candidate, 'utf8');
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return parsed;
      }
    } catch {
      // Try next candidate.
    }
  }
  return null;
}

export async function readStateFile(filePath) {
  if (typeof filePath !== 'string' || filePath.trim() === '') {
    return null;
  }
  try {
    const raw = await readFile(filePath, 'utf8');
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed;
    }
  } catch {
    return null;
  }
  return null;
}

function formatTargetValue(target) {
  if (typeof target === 'string' && target.trim() !== '') {
    return target.trim();
  }
  if (target && typeof target === 'object') {
    if (typeof target.url === 'string' && target.url !== '') {
      return target.url;
    }
    if (typeof target.host === 'string' && target.host !== '') {
      const port =
        target.port !== null && target.port !== undefined ? `:${target.port}` : '';
      const cidr =
        typeof target.cidr === 'string' && target.cidr !== ''
          ? ` (${target.cidr})`
          : '';
      return `${target.host}${port}${cidr}`;
    }
    if (typeof target.raw === 'string' && target.raw !== '') {
      return target.raw;
    }
  }
  return 'unknown';
}

function formatElapsed(ms) {
  if (!Number.isFinite(ms) || ms <= 0) {
    return '0s';
  }
  if (ms < 1000) {
    return `${Math.round(ms)}ms`;
  }
  const totalSeconds = ms / 1000;
  if (totalSeconds < 60) {
    return `${totalSeconds.toFixed(1)}s`;
  }
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = Math.round(totalSeconds % 60);
  return `${minutes}m ${seconds}s`;
}

function normalizeSeverityLabel(value) {
  const raw = typeof value === 'string' ? value.trim().toLowerCase() : '';
  return SEVERITY_ORDER.includes(raw) ? raw : 'info';
}

export function computeOperators(state) {
  const steps =
    state && typeof state === 'object' && state.steps && typeof state.steps === 'object'
      ? state.steps
      : {};
  return OPERATORS.map((operator) => {
    const mapped = operator.steps.map((stepId) => ({
      id: stepId,
      status:
        steps[stepId] && typeof steps[stepId].status === 'string'
          ? steps[stepId].status
          : 'pending'
    }));
    const statuses = mapped.map((entry) => entry.status);
    let status = 'idle';
    if (statuses.some((entry) => entry === 'running')) {
      status = 'active';
    } else if (
      statuses.length > 0 &&
      statuses.every((entry) =>
        ['completed', 'failed', 'blocked'].includes(entry)
      )
    ) {
      status = 'done';
    } else if (statuses.some((entry) => entry !== 'pending')) {
      status = 'active';
    }
    const completed = statuses.filter((entry) => entry === 'completed').length;
    const progress =
      statuses.length > 0 ? Math.round((completed / statuses.length) * 100) : 0;
    return {
      name: operator.name,
      phase: operator.phase,
      steps: mapped,
      status,
      completed,
      total: statuses.length,
      progress
    };
  });
}

export function computeFindingsSummary(findings) {
  const counts = {};
  for (const severity of SEVERITY_ORDER) {
    counts[severity] = 0;
  }
  let verified = 0;
  const list = Array.isArray(findings) ? findings : [];
  for (const finding of list) {
    if (!finding || typeof finding !== 'object') {
      continue;
    }
    const severity = normalizeSeverityLabel(finding.severity);
    counts[severity] += 1;
    if (findingStrictlyVerified(finding)) {
      verified += 1;
    }
  }
  return { counts, total: list.length, verified };
}

function shortHash(value) {
  return createHash('sha256')
    .update(JSON.stringify(value ?? null))
    .digest('hex')
    .slice(0, 10);
}

function exchangeProofHashes(finding) {
  const raw =
    finding?.verification && typeof finding.verification.raw === 'object'
      ? finding.verification.raw
      : {};
  const first = raw.first ?? null;
  const second = raw.second ?? null;
  return {
    first: shortHash(first),
    second: shortHash(second)
  };
}

/**
 * Extract strict two-run proof-chain rows from a state. Only findings that
 * pass `findingStrictlyVerified` are listed; model claims / verified labels
 * without two matching raw requests are never included.
 */
export function computeProofChain(state) {
  const facts =
    state && state.graph && Array.isArray(state.graph.facts)
      ? state.graph.facts
      : [];
  const findings = state && Array.isArray(state.findings) ? state.findings : [];
  const byId = new Map();
  for (const finding of [...facts, ...findings]) {
    if (!finding || typeof finding !== 'object') continue;
    if (!findingStrictlyVerified(finding)) continue;
    if (typeof finding.id === 'string' && byId.has(finding.id)) continue;
    byId.set(finding.id ?? `fact-${byId.size + 1}`, finding);
  }
  return [...byId.values()].map((finding, index) => {
    const hashes = exchangeProofHashes(finding);
    const raw = finding.verification?.raw ?? {};
    const firstMatch =
      raw.first && typeof raw.first === 'object' && raw.first.response
        ? true
        : false;
    const secondMatch =
      raw.second && typeof raw.second === 'object' && raw.second.response
        ? true
        : false;
    return {
      index: index + 1,
      id: finding.id ?? `fact-${index + 1}`,
      severity: normalizeSeverityLabel(finding.severity),
      title: String(finding.title ?? finding.id ?? 'Verified fact'),
      method: String(finding.method ?? finding.request?.method ?? 'GET').toUpperCase(),
      url: String(finding.url ?? finding.endpoint ?? finding.request?.url ?? ''),
      firstMatch,
      secondMatch,
      proofMatch: true,
      firstHash: hashes.first,
      secondHash: hashes.second
    };
  });
}

function renderScopeLines(scope, authorizationLine) {
  const lines = [];
  if (scope && typeof scope === 'object') {
    const targets = Array.isArray(scope.targets) ? scope.targets : [];
    lines.push(`Engagement: ${scope.engagement ?? '-'}`);
    lines.push(`Authorized by: ${scope.authorizedBy ?? '-'}`);
    lines.push(`Scope targets: ${targets.join(', ') || '-'}`);
  }
  const line =
    (scope && scope.authorizationNote) ||
    authorizationLine ||
    'AUTHORIZED LAB TESTING ONLY';
  lines.push(line);
  return lines;
}

/**
 * Render the proof-chain block (plain text lines) listing each verified fact.
 */
export function renderProofChain(state, options = {}) {
  const color = options.color === true;
  const width = normalizeWidth(options.width, 96);
  const chain = computeProofChain(state);
  if (chain.length === 0) {
    return [paintText(UI.muted, '  (no strictly verified facts)', color)];
  }
  const lines = [];
  for (const item of chain) {
    const status = `${item.firstMatch ? 'first ✓' : 'first ✗'} / ${
      item.secondMatch ? 'second ✓' : 'second ✗'
    } / ${item.proofMatch ? 'proof ✓' : 'proof ✗'}`;
    const head = `#${String(item.index).padStart(2, '0')} [${item.severity}] ${item.title}`;
    for (const line of wrapWithPrefix('', head, width)) {
      lines.push(paintText(UI.bright, line, color));
    }
    lines.push(
      ...wrapWithPrefix(
        '    ',
        `${item.method} ${item.url}`,
        width,
        '      '
      ).map((line) => paintText(UI.muted, line, color))
    );
    lines.push(
      ...wrapWithPrefix(
        '    ',
        `${status} · first:${item.firstHash} · second:${item.secondHash}`,
        width,
        '      '
      ).map((line) => paintText(UI.green, line, color))
    );
  }
  return lines;
}

/**
 * Render the evidence exports block (plain text lines).
 */
export function renderEvidenceExports(state, options = {}) {
  const color = options.color === true;
  const width = normalizeWidth(options.width, 96);
  const exports =
    state && state.exports && typeof state.exports === 'object'
      ? state.exports
      : options.exports && typeof options.exports === 'object'
        ? options.exports
        : state && state.exportPaths && typeof state.exportPaths === 'object'
          ? state.exportPaths
          : null;
  if (!exports) {
    return [paintText(UI.muted, '  (no evidence exports recorded)', color)];
  }
  const entries = [
    ['SARIF', exports.sarif],
    ['JSON', exports.json ?? exports.evidence],
    ['HTML', exports.html ?? exports.report]
  ].filter(([, value]) => typeof value === 'string' && value !== '');
  if (entries.length === 0) {
    return [paintText(UI.muted, '  (no evidence exports recorded)', color)];
  }
  const summary = computeFindingsSummary(
    state && Array.isArray(state.findings) ? state.findings : []
  );
  const lines = [];
  for (const [label, value] of entries) {
    lines.push(
      ...wrapWithPrefix(
        `  ${label.padEnd(5)}: `,
        value,
        width,
        '         '
      ).map((line) => paintText(UI.text, line, color))
    );
  }
  lines.push(
    paintText(
      UI.green,
      `  Verified count: ${summary.verified}`,
      color
    )
  );
  return lines;
}

function formatGraphStats(graph) {
  if (!graph || typeof graph !== 'object' || Array.isArray(graph)) {
    return '';
  }
  const facts = Array.isArray(graph.facts) ? graph.facts : [];
  const intents = Array.isArray(graph.intents) ? graph.intents : [];
  const hints = Array.isArray(graph.hints) ? graph.hints : [];
  const counts = { open: 0, claimed: 0, done: 0, blocked: 0 };
  for (const intent of intents) {
    const status = intent && typeof intent.status === 'string' ? intent.status : 'open';
    if (counts[status] !== undefined) {
      counts[status] += 1;
    }
  }
  return `Graph: ${facts.length} fact(s), ${intents.length} intent(s) (${counts.done} done, ${counts.open} open, ${counts.claimed} claimed, ${counts.blocked} blocked), ${hints.length} hint(s)`;
}

function operationStatus(state, activeOp) {
  if (activeOp && activeOp.status === 'stopped') {
    return 'STOPPED';
  }
  const raw =
    state && typeof state.status === 'string' && state.status !== ''
      ? state.status
      : activeOp && typeof activeOp.status === 'string' && activeOp.status !== ''
        ? activeOp.status
        : 'unknown';
  const normalized = raw.trim().toLowerCase();
  if (normalized === 'running') {
    return 'RUNNING';
  }
  if (normalized === 'completed') {
    return 'COMPLETED';
  }
  if (normalized === 'stopped') {
    return 'STOPPED';
  }
  if (normalized === 'failed' || normalized === 'error') {
    return 'FAILED';
  }
  return normalized.toUpperCase();
}

function operationElapsedMs(state, activeOp, currentMs) {
  const parseTime = (value) => {
    if (typeof value !== 'string' || value === '') {
      return null;
    }
    const parsed = Date.parse(value);
    return Number.isNaN(parsed) ? null : parsed;
  };
  const started =
    parseTime(state?.createdAt) ?? parseTime(activeOp?.startedAt) ?? null;
  const finished =
    parseTime(state?.completedAt) ??
    parseTime(activeOp?.finishedAt) ??
    parseTime(activeOp?.stoppedAt);
  if (started !== null && finished !== null) {
    return Math.max(0, finished - started);
  }
  if (started !== null) {
    return Math.max(0, currentMs - started);
  }
  return 0;
}

function padCell(value, width) {
  const text = String(value ?? '');
  return text.length >= width ? text : text + ' '.repeat(width - text.length);
}

function renderTable(headers, rows) {
  const widths = headers.map((header, index) => {
    let width = String(header).length;
    for (const row of rows) {
      width = Math.max(width, String(row[index] ?? '').length);
    }
    return width;
  });
  const border = `+${widths.map((width) => '-'.repeat(width + 2)).join('+')}+`;
  const renderRow = (row) =>
    `|${row.map((cell, index) => ` ${padCell(cell, widths[index])} `).join('|')}|`;
  const lines = [border, renderRow(headers), border];
  for (const row of rows) {
    lines.push(renderRow(row));
  }
  lines.push(border);
  return lines;
}

function formatRecentFindings(findings) {
  const list = Array.isArray(findings) ? findings : [];
  if (list.length === 0) {
    return ['  - none'];
  }
  const recent = list.slice(-5);
  return recent.map((finding) => {
    const severity = normalizeSeverityLabel(finding?.severity);
    const title =
      typeof finding?.title === 'string' && finding.title !== ''
        ? finding.title
        : finding?.id ?? 'Finding';
    const origin = finding?.synthetic === true ? 'synthetic' : 'observed';
    return `  - [${severity}] ${title} (${origin})`;
  });
}

function wrapText(text, width = 96) {
  const max = Math.max(1, Math.floor(Number(width) || 1));
  const normalized = String(text ?? '').replace(/\s+/g, ' ').trim();
  if (normalized === '') {
    return [''];
  }
  const lines = [];
  let current = '';
  for (const word of normalized.split(' ')) {
    let rest = word;
    while (rest !== '') {
      if (current === '') {
        if (textWidth(rest) <= max) {
          current = rest;
          rest = '';
        } else {
          lines.push(sliceToWidth(rest, max));
          rest = sliceFromWidth(rest, max);
        }
      } else if (textWidth(current) + 1 + textWidth(rest) <= max) {
        current += ` ${rest}`;
        rest = '';
      } else {
        lines.push(current);
        current = '';
      }
    }
  }
  if (current !== '') {
    lines.push(current);
  }
  return lines.length ? lines : [''];
}

/**
 * Wrap text beneath a fixed prefix. The first line accounts for the prefix
 * width and continuation lines use a small, fixed indent so long URLs and
 * evidence never overflow the assigned width.
 */
function wrapWithPrefix(prefix, text, width, indent = '  ') {
  const prefixText = String(prefix ?? '');
  const normalized = String(text ?? '').replace(/\s+/g, ' ').trim();
  if (normalized === '') {
    return [prefixText.trimEnd()];
  }
  const firstCap = Math.max(1, width - textWidth(prefixText));
  const nextCap = Math.max(1, width - textWidth(indent));
  const chunks = [];
  let current = '';
  let cap = firstCap;
  const flush = () => {
    if (current !== '') {
      chunks.push(current);
      current = '';
    }
  };
  for (const word of normalized.split(' ')) {
    let rest = word;
    while (rest !== '') {
      if (current === '') {
        if (textWidth(rest) <= cap) {
          current = rest;
          rest = '';
        } else {
          chunks.push(sliceToWidth(rest, cap));
          rest = sliceFromWidth(rest, cap);
          cap = nextCap;
        }
      } else if (textWidth(current) + 1 + textWidth(rest) <= cap) {
        current += ` ${rest}`;
        rest = '';
      } else {
        flush();
        cap = nextCap;
      }
    }
  }
  flush();
  return chunks.map((chunk, index) =>
    index === 0 ? prefixText + chunk : indent + chunk
  );
}

function compactKeyValue(label, value, width, color, valueCode = UI.text) {
  const prefix = `${label}: `;
  return wrapWithPrefix(prefix, value, width).map((line, index) => {
    if (index === 0) {
      const rest = sliceFromWidth(line, textWidth(prefix));
      return (
        paintText(UI.heading, prefix, color) +
        paintText(valueCode, rest, color)
      );
    }
    return paintText(valueCode, line, color);
  });
}

/**
 * Full observed findings with description and evidence, straight from the
 * saved state (synthetic placeholder stubs are excluded).
 */
function formatFindingsDetail(findings, options = {}) {
  const color = options.color === true;
  const width = normalizeWidth(options.width, 96);
  const prefixCols = 13; // "  Evidence : "
  const textCols = Math.max(20, width - 4 - prefixCols);
  const titleCols = Math.max(20, width - 4 - 11);
  const list = Array.isArray(findings) ? findings : [];
  const observed = list.filter(
    (finding) =>
      finding &&
      typeof finding === 'object' &&
      finding.synthetic !== true &&
      typeof finding.severity === 'string' &&
      SEVERITY_ORDER.includes(finding.severity.trim().toLowerCase())
  );
  if (observed.length === 0) {
    return [paintText(UI.muted, '  (no observed findings with evidence in this state)', color)];
  }
  const sorted = [...observed].sort((a, b) => {
    const sa = SEVERITY_ORDER.indexOf(a.severity.trim().toLowerCase());
    const sb = SEVERITY_ORDER.indexOf(b.severity.trim().toLowerCase());
    if (sa !== sb) return sa - sb;
    const va = findingStrictlyVerified(a) ? 0 : 1;
    const vb = findingStrictlyVerified(b) ? 0 : 1;
    return va - vb;
  });
  const lines = [];
  for (const finding of sorted) {
    const sev = finding.severity.trim().toLowerCase();
    const style = SEVERITY_STYLES[sev] ?? UI.text;
    const verified =
      findingStrictlyVerified(finding)
        ? paintText(UI.green, 'yes (verified)', color)
        : finding.verified === false
          ? paintText(UI.red, 'no (not reproduced)', color)
          : paintText(UI.muted, 'not recorded', color);
    const badge = paintText(style, `[${sev.toUpperCase()}]`, color);
    const title = paintText(UI.bright, String(finding.title ?? finding.id ?? 'Finding'), color);
    const rawTitle = String(finding.title ?? finding.id ?? 'Finding');
    const wrappedTitle = wrapText(rawTitle, titleCols);
    if (wrappedTitle.length > 1) {
      lines.push(
        `${badge} ${paintText(UI.bright, wrappedTitle[0], color)}`
      );
      for (const extra of wrappedTitle.slice(1)) {
        lines.push(`${' '.repeat(11)}${paintText(UI.bright, extra, color)}`);
      }
    } else {
      lines.push(`${badge} ${title}`);
    }
    const requestParts = [];
    if (finding.method) requestParts.push(String(finding.method));
    if (finding.url) requestParts.push(String(finding.url));
    if (finding.status !== undefined && finding.status !== null) {
      requestParts.push(`-> HTTP ${finding.status}`);
    }
    if (requestParts.length > 0) {
      const requestLines = wrapText(requestParts.join(' '), textCols);
      lines.push(
        `  URL      : ${paintText(UI.muted, requestLines[0], color)}`
      );
      for (const extra of requestLines.slice(1)) {
        lines.push(
          `${' '.repeat(prefixCols)}${paintText(UI.muted, extra, color)}`
        );
      }
    }
    lines.push(`  Verified : ${verified}`);
    if (typeof finding.description === 'string' && finding.description !== '') {
      const wrapped = wrapText(finding.description, textCols);
      lines.push(`  Details  : ${wrapped.join(`\n${' '.repeat(prefixCols)}`)}`);
    }
    if (typeof finding.evidence === 'string' && finding.evidence !== '') {
      const wrapped = wrapText(finding.evidence, textCols);
      const rendered = wrapped
        .map((line) => paintText(UI.text, line, color))
        .join(`\n${' '.repeat(prefixCols)}`);
      lines.push(`  Evidence : ${rendered}`);
    }
    lines.push('');
  }
  return lines;
}

function formatFindingsDetailCompact(findings, options = {}) {
  const color = options.color === true;
  const width = normalizeWidth(options.width, 80);
  const list = Array.isArray(findings) ? findings : [];
  const observed = list.filter(
    (finding) =>
      finding &&
      typeof finding === 'object' &&
      finding.synthetic !== true &&
      typeof finding.severity === 'string' &&
      SEVERITY_ORDER.includes(finding.severity.trim().toLowerCase())
  );
  if (observed.length === 0) {
    return [
      paintText(
        UI.muted,
        '(no observed findings with evidence in this state)',
        color
      )
    ];
  }
  const sorted = [...observed].sort((a, b) => {
    const sa = SEVERITY_ORDER.indexOf(a.severity.trim().toLowerCase());
    const sb = SEVERITY_ORDER.indexOf(b.severity.trim().toLowerCase());
    if (sa !== sb) return sa - sb;
    const va = findingStrictlyVerified(a) ? 0 : 1;
    const vb = findingStrictlyVerified(b) ? 0 : 1;
    return va - vb;
  });
  const blocks = [];
  for (const finding of sorted) {
    const sev = finding.severity.trim().toLowerCase();
    const style = SEVERITY_STYLES[sev] ?? UI.text;
    const badge = `[${sev.toUpperCase()}]`;
    const titlePrefix = `${badge} `;
    const title = String(finding.title ?? finding.id ?? 'Finding');
    const block = [];
    const titleLines = wrapWithPrefix(titlePrefix, title, width);
    titleLines.forEach((line, index) => {
      if (index === 0) {
        const rest = sliceFromWidth(line, textWidth(titlePrefix));
        block.push(
          paintText(style, badge, color) +
            ' ' +
            paintText(UI.bright, rest, color)
        );
      } else {
        block.push(paintText(UI.bright, line, color));
      }
    });

    const requestParts = [];
    if (finding.method) requestParts.push(String(finding.method));
    if (finding.url) requestParts.push(String(finding.url));
    if (finding.status !== undefined && finding.status !== null) {
      requestParts.push(`-> HTTP ${finding.status}`);
    }
    if (requestParts.length > 0) {
      block.push(
        ...compactKeyValue(
          'URL',
          requestParts.join(' '),
          width,
          color,
          UI.muted
        )
      );
    }

    const verifiedText =
      findingStrictlyVerified(finding)
        ? 'yes'
        : finding.verified === false
          ? 'no'
          : 'not recorded';
    const verifiedCode =
      findingStrictlyVerified(finding)
        ? UI.green
        : finding.verified === false
          ? UI.red
          : UI.muted;
    block.push(
      ...compactKeyValue('Verified', verifiedText, width, color, verifiedCode)
    );

    if (typeof finding.description === 'string' && finding.description !== '') {
      block.push(
        ...compactKeyValue('Details', finding.description, width, color, UI.text)
      );
    }
    if (typeof finding.evidence === 'string' && finding.evidence !== '') {
      block.push(
        ...compactKeyValue('Evidence', finding.evidence, width, color, UI.text)
      );
    }
    blocks.push(block);
  }
  return blocks.flatMap((block, index) => (index === 0 ? block : ['', ...block]));
}

/**
 * Compact dashboard for narrow terminals. Every rendered line is guaranteed
 * to fit within the assigned width, with at most a two-space indent.
 */
function renderCompactDashboard(context) {
  const {
    state,
    color,
    width,
    target,
    engine,
    status,
    elapsedMs,
    pid,
    findings,
    operators,
    summary
  } = context;
  const lines = [];
  const push = (...items) => {
    for (const item of items) {
      lines.push(item);
    }
  };

  const title = color
    ? paintText(UI.title, 'REVENANT // OPERATIONS', true)
    : 'Revenant Management Dashboard';
  const scope = state?.scope && typeof state.scope === 'object' ? state.scope : null;
  push(title);
  for (const line of wrapText('Authorized assessment console', width)) {
    push(paintText(UI.muted, line, color));
  }
  if (scope) {
    const scopeLines = renderScopeLines(scope, state?.authorizationNote);
    push(paintText(UI.heading, 'Engagement', color));
    for (const line of scopeLines) {
      for (const wrapped of wrapText(line, width)) {
        push(paintText(UI.text, wrapped, color));
      }
    }
  } else {
    for (const line of wrapText('AUTHORIZED LAB TESTING ONLY', width)) {
      push(paintText(UI.muted, line, color));
    }
  }
  push('');

  push(paintText(UI.heading, 'Operation', color));
  push(...compactKeyValue('Target', target, width, color, UI.text));
  push(...compactKeyValue('Engine', engine, width, color, UI.text));
  const statusStyle = (STATUS_PILLS[status] ?? STATUS_PILLS.UNKNOWN).style;
  const statusGlyph = (STATUS_PILLS[status] ?? STATUS_PILLS.UNKNOWN).glyph;
  push(
    paintText(UI.heading, 'State: ', color) +
      paintText(statusStyle, `${statusGlyph} ${status}`, color)
  );
  push(
    paintText(UI.heading, 'Elapsed: ', color) +
      paintText(UI.text, formatElapsed(elapsedMs), color)
  );
  push(
    paintText(UI.heading, 'PID: ', color) + paintText(UI.text, String(pid), color)
  );
  const graphStats = formatGraphStats(state?.graph);
  if (graphStats !== '') {
    for (const line of wrapText(graphStats, width)) {
      push(paintText(UI.text, line, color));
    }
  }
  push('');

  push(paintText(UI.heading, 'Operators', color));
  for (const operator of operators) {
    const entry =
      OPERATOR_STATUS_STYLES[operator.status] ?? OPERATOR_STATUS_STYLES.idle;
    const headPrefix = `${entry.glyph} ${operator.name} — `;
    const headLines = wrapWithPrefix(headPrefix, operator.phase, width);
    const renderedHead = headLines.map((line, index) => {
      if (index === 0) {
        const prefixWidth = textWidth(headPrefix);
        return (
          paintText(entry.style, sliceToWidth(line, prefixWidth), color) +
          paintText(UI.muted, sliceFromWidth(line, prefixWidth), color)
        );
      }
      return paintText(UI.muted, line, color);
    });

    const progressText = `${operator.progress}%`;
    const secondBaseWidth = 2 + textWidth(entry.label) + 2;
    const barSpace =
      width - secondBaseWidth - 1 - textWidth(progressText);
    const barWidth = Math.max(0, Math.min(8, barSpace));
    const barText =
      barWidth >= 2
        ? `${progressBar(operator.progress, barWidth, color, entry.style)} `
        : '';
    const singleLineWidth =
      textWidth(headPrefix) +
      textWidth(operator.phase) +
      2 +
      textWidth(entry.label) +
      2 +
      barWidth +
      (barWidth > 0 ? 1 : 0) +
      textWidth(progressText);
    const secondLine =
      '  ' +
      paintText(entry.style, entry.label, color) +
      '  ' +
      barText +
      paintText(UI.text, progressText, color);

    if (singleLineWidth <= width) {
      push(
        paintText(entry.style, `${entry.glyph} ${operator.name}`, color) +
          paintText(UI.muted, ` — ${operator.phase}`, color) +
          '  ' +
          paintText(entry.style, entry.label, color) +
          '  ' +
          barText +
          paintText(UI.text, progressText, color)
      );
    } else {
      push(...renderedHead);
      push(secondLine);
    }
  }
  push('');

  push(paintText(UI.heading, 'Findings by severity', color));
  const maxCount = Math.max(
    1,
    ...SEVERITY_ORDER.map((severity) => summary.counts[severity])
  );
  for (const severity of SEVERITY_ORDER) {
    const count = summary.counts[severity];
    const label = severity.charAt(0).toUpperCase() + severity.slice(1);
    const style = SEVERITY_STYLES[severity];
    const baseWidth = textWidth(`${label}: ${count}`);
    const barWidth = 6;
    let line =
      paintText(UI.heading, `${label}: `, color) +
      paintText(style, String(count), color);
    if (baseWidth + 1 + barWidth <= width) {
      line +=
        ' ' +
        progressBar(
          Math.round((count / maxCount) * 100),
          barWidth,
          color,
          style
        );
    }
    push(line);
  }
  push(
    paintText(UI.heading, 'Total: ', color) +
      paintText(UI.bright, String(summary.total), color)
  );
  push(
    paintText(UI.heading, 'Verified: ', color) +
      paintText(UI.green, String(summary.verified), color)
  );
  push('');

  push(paintText(UI.heading, 'Findings detail', color));
  push('');
  push(...formatFindingsDetailCompact(findings, { color, width }));
  push('');

  const proofChain = computeProofChain(state);
  if (proofChain.length > 0) {
    push(paintText(UI.heading, 'Proof chain', color));
    push('Verified facts: ' + paintText(UI.green, `${proofChain.length} / ${proofChain.length} reproduced`, color));
    push(...renderProofChain(state, { color, width }));
    push('');
  }

  const hasExports =
    (state?.exports && typeof state.exports === 'object') ||
    (state?.exportPaths && typeof state.exportPaths === 'object');
  if (hasExports) {
    push(paintText(UI.heading, 'Evidence exports', color));
    push(...renderEvidenceExports(state, { color, width }));
    push('');
  }

  push(paintText(UI.heading, 'Recent steps', color));
  const stepEntries =
    context.state?.steps && typeof context.state.steps === 'object'
      ? Object.entries(context.state.steps)
      : [];
  if (stepEntries.length === 0) {
    push(paintText(UI.muted, '  - none', color));
  } else {
    for (const [stepId, step] of stepEntries.slice(-5)) {
      const st = String(step?.status ?? 'pending');
      const glyph =
        st === 'completed'
          ? '✓'
          : st === 'failed'
            ? '✕'
            : st === 'running'
              ? '●'
              : '○';
      const style =
        st === 'completed'
          ? UI.green
          : st === 'failed'
            ? UI.red
            : st === 'running'
              ? UI.yellow
              : UI.muted;
      const prefix = `  ${glyph} `;
      const wrapped = wrapWithPrefix(prefix, `${stepId}: ${st}`, width);
      wrapped.forEach((line, index) => {
        if (index === 0) {
          push(
            paintText(style, prefix, color) +
              paintText(UI.text, sliceFromWidth(line, textWidth(prefix)), color)
          );
        } else {
          push(paintText(UI.text, line, color));
        }
      });
    }
  }

  return lines.join('\n');
}

function formatRecentSteps(state) {
  const items = [];
  if (state && Array.isArray(state.plan) && state.plan.length > 0) {
    for (const step of state.plan) {
      const status =
        state.steps?.[step.id]?.status ?? step.status ?? 'pending';
      items.push(`  - ${step.id}: ${status}`);
    }
  } else if (state && state.steps && typeof state.steps === 'object') {
    for (const [id, step] of Object.entries(state.steps)) {
      items.push(`  - ${id}: ${step?.status ?? 'pending'}`);
    }
  }
  if (items.length === 0) {
    return ['  - none'];
  }
  return items.slice(-5);
}

/**
 * Render the management dashboard as plain text with optional ANSI color.
 * Accepts either (state, options) or a single options object containing
 * { state, activeOp, now, color, statePath }.
 */
export function renderDashboard(stateOrOptions, options = {}) {
  let state = null;
  let activeOp = null;
  let color = false;
  let width = 80;
  let currentMs = nowMsValue(options.now);

  if (
    stateOrOptions &&
    typeof stateOrOptions === 'object' &&
    !Array.isArray(stateOrOptions) &&
    Object.prototype.hasOwnProperty.call(stateOrOptions, 'state') &&
    !Object.prototype.hasOwnProperty.call(stateOrOptions, 'schema') &&
    !Object.prototype.hasOwnProperty.call(stateOrOptions, 'steps')
  ) {
    state = stateOrOptions.state ?? null;
    activeOp = stateOrOptions.activeOp ?? null;
    color = stateOrOptions.color === true;
    width = normalizeWidth(
      stateOrOptions.width ?? stateOrOptions.columns ?? 80
    );
    currentMs = nowMsValue(stateOrOptions.now);
  } else {
    state = stateOrOptions ?? null;
    activeOp = options.activeOp ?? null;
    color = options.color === true;
    width = normalizeWidth(options.width ?? options.columns ?? 80);
    currentMs = nowMsValue(options.now);
  }

  const paint = (code, text) =>
    color ? `\x1b[${code}m${text}\x1b[0m` : String(text);

  const target = formatTargetValue(state?.target ?? activeOp?.target);
  const engine = state?.engine ?? activeOp?.engine ?? '-';
  const status = operationStatus(state, activeOp);
  const elapsedMs = operationElapsedMs(state, activeOp, currentMs);
  const pid =
    activeOp?.pid !== null && activeOp?.pid !== undefined
      ? activeOp.pid
      : state?.pid !== null && state?.pid !== undefined
        ? state.pid
        : '-';
  const findings = Array.isArray(state?.findings) ? state.findings : [];
  const operators = computeOperators(state);
  const summary = computeFindingsSummary(findings);

  if (width < COMPACT_WIDTH) {
    return renderCompactDashboard({
      state,
      color,
      width,
      target,
      engine,
      status,
      elapsedMs,
      pid,
      findings,
      operators,
      summary
    });
  }

  const scope = state?.scope && typeof state.scope === 'object' ? state.scope : null;
  const proofChain = computeProofChain(state);
  const hasExports =
    (state?.exports && typeof state.exports === 'object') ||
    (state?.exportPaths && typeof state.exportPaths === 'object');

  if (color) {
    const styled = [];
    styled.push(paint('1;38;5;51', 'REVENANT // OPERATIONS'));
    styled.push(paint('38;5;245', 'Authorized assessment console'));
    if (scope) {
      for (const line of renderScopeLines(scope, state?.authorizationNote)) {
        styled.push(paint('1;38;5;220', line));
      }
    }
    styled.push('');

    const opLines = [
      `${paint('1;38;5;81', 'Target ')} : ${target}`,
      `${paint('1;38;5;81', 'Engine ')} : ${engine}`,
      `${paint('1;38;5;81', 'State  ')} : ${statusPill(status, true)}`,
      `${paint('1;38;5;81', 'Elapsed')} : ${formatElapsed(elapsedMs)}`,
      `${paint('1;38;5;81', 'PID    ')} : ${pid}`
    ];
    if (scope) {
      opLines.push(
        `${paint('1;38;5;81', 'Engage.')} : ${scope.engagement ?? '-'}`
      );
      opLines.push(
        `${paint('1;38;5;81', 'Authz  ')} : ${state?.authorizationNote ?? scope.authorizationNote ?? '-'}`
      );
    }
    const graphStats = formatGraphStats(state?.graph);
    if (graphStats !== '') {
      opLines.push(`${paint('1;38;5;81', 'Graph  ')} : ${graphStats}`);
    }
    styled.push(
      ...renderRoundedBox('OPERATION', opLines, {
        color: true,
        minContentWidth: Math.max(30, Math.min(72, width - 4))
      })
    );
    styled.push('');

    const operatorRows = operators.map((operator) => [
      paintText(UI.bright, operator.name, true),
      paintText(UI.muted, operator.phase, true),
      operatorStatusPill(operator.status, true),
      `${progressBar(operator.progress, 10, true)} ${String(operator.progress).padStart(3)}%`
    ]);
    styled.push(
      ...renderRoundedTable(['Operator', 'Phase', 'Status', 'Progress'], operatorRows, {
        color: true,
        title: 'OPERATORS'
      })
    );
    styled.push('');

    const maxCount = Math.max(1, ...SEVERITY_ORDER.map((s) => summary.counts[s]));
    const severityRows = SEVERITY_ORDER.map((severity) => {
      const style = SEVERITY_STYLES[severity];
      const count = summary.counts[severity];
      const bar = progressBar(Math.round((count / maxCount) * 100), 14, true, style);
      return [
        paintText(style, severity.charAt(0).toUpperCase() + severity.slice(1), true),
        paintText(style, String(count), true),
        bar
      ];
    });
    severityRows.push([
      paintText(UI.bright, 'Total', true),
      paintText(UI.bright, String(summary.total), true),
      ''
    ]);
    styled.push(
      ...renderRoundedTable(['Severity', 'Count', 'Distribution'], severityRows, {
        color: true,
        title: 'FINDINGS BY SEVERITY'
      })
    );
    styled.push(`  ${paint(UI.green, `✓ Verified: ${summary.verified} finding(s)`)}`);
    styled.push('');

    styled.push(
      ...renderRoundedBox(
        'FINDINGS DETAIL (observed, with evidence)',
        formatFindingsDetail(findings, { color: true, width }),
        { color: true, minContentWidth: Math.max(40, Math.min(96, width - 4)) }
      )
    );
    styled.push('');

    if (proofChain.length > 0) {
      const proofLines = [
        paintText(UI.green, `Verified facts: ${proofChain.length} / ${proofChain.length} reproduced`, true),
        ...renderProofChain(state, { color: true, width })
      ];
      styled.push(
        ...renderRoundedBox('PROOF CHAIN (strict two-run)', proofLines, {
          color: true,
          minContentWidth: Math.max(40, Math.min(96, width - 4))
        })
      );
      styled.push('');
    }

    if (hasExports) {
      styled.push(
        ...renderRoundedBox(
          'EVIDENCE EXPORTS',
          renderEvidenceExports(state, { color: true, width }),
          { color: true, minContentWidth: Math.max(30, Math.min(72, width - 4)) }
        )
      );
      styled.push('');
    }

    const stepEntries = state?.steps && typeof state.steps === 'object'
      ? Object.entries(state.steps)
      : [];
    const recentStepLines = stepEntries.length
      ? stepEntries.slice(-5).map(([stepId, step]) => {
          const st = String(step?.status ?? 'pending');
          const glyph = st === 'completed' ? '✓' : st === 'failed' ? '✕' : st === 'running' ? '●' : '○';
          const style = st === 'completed' ? UI.green : st === 'failed' ? UI.red : st === 'running' ? UI.yellow : UI.muted;
          return `${paintText(style, glyph, true)} ${paintText(UI.text, String(stepId), true)} ${paintText(UI.muted, st, true)}`;
        })
      : [paint(UI.muted, '  - none')];
    styled.push(
      ...renderRoundedBox('RECENT STEPS', recentStepLines, {
        color: true,
        minContentWidth: Math.max(30, Math.min(72, width - 4))
      })
    );
    return styled.join('\n');
  }

  const lines = [];
  lines.push(paint('1;36', 'Revenant Management Dashboard'));
  lines.push('==============================');
  if (scope) {
    for (const line of renderScopeLines(scope, state?.authorizationNote)) {
      lines.push(line);
    }
  }
  lines.push('');
  lines.push(paint('1', 'Operation'));
  lines.push('---------');
  lines.push(`  Target  : ${target}`);
  lines.push(`  Engine  : ${engine}`);
  lines.push(`  State   : ${status}`);
  lines.push(`  Elapsed : ${formatElapsed(elapsedMs)}`);
  lines.push(`  PID     : ${pid}`);
  const graphStats = formatGraphStats(state?.graph);
  if (graphStats !== '') {
    lines.push(`  ${graphStats}`);
  }
  lines.push('');

  lines.push(paint('1', 'Operators'));
  lines.push('---------');
  const operatorRows = operators.map((operator) => [
    operator.name,
    operator.phase,
    operator.status,
    `${operator.completed}/${operator.total} (${operator.progress}%)`
  ]);
  lines.push(
    ...renderTable(['Operator', 'Phase', 'Status', 'Progress'], operatorRows)
  );
  lines.push('');

  lines.push(paint('1', 'Findings by severity'));
  lines.push('---------------------');
  const severityRows = SEVERITY_ORDER.map((severity) => [
    severity.charAt(0).toUpperCase() + severity.slice(1),
    String(summary.counts[severity])
  ]);
  severityRows.push(['Total', String(summary.total)]);
  lines.push(...renderTable(['Severity', 'Count'], severityRows));
  lines.push(`Verified: ${summary.verified} finding(s)`);
  lines.push('');

  lines.push(paint('1', 'Findings detail'));
  lines.push('---------------');
  lines.push(...formatFindingsDetail(findings, { color: false, width }));
  lines.push('');

  if (proofChain.length > 0) {
    lines.push(paint('1', 'Proof chain'));
    lines.push('-----------');
    lines.push(`Verified facts: ${proofChain.length} / ${proofChain.length} reproduced`);
    lines.push(...renderProofChain(state, { color: false, width }));
    lines.push('');
  }

  if (hasExports) {
    lines.push(paint('1', 'Evidence exports'));
    lines.push('----------------');
    lines.push(...renderEvidenceExports(state, { color: false, width }));
    lines.push('');
  }

  lines.push(paint('1', 'Recent findings'));
  lines.push('---------------');
  lines.push(...formatRecentFindings(findings));
  lines.push('');

  lines.push(paint('1', 'Recent steps'));
  lines.push('------------');
  lines.push(...formatRecentSteps(state));
  lines.push('');

  return lines.join('\n');
}

export const formatDashboard = renderDashboard;

function shouldUseColor(io, stream) {
  if (io.color === true) {
    return true;
  }
  if (io.color === false) {
    return false;
  }
  const env = io.env ?? process.env;
  if (env && env.NO_COLOR !== undefined) {
    return false;
  }
  return Boolean(stream && stream.isTTY === true);
}

function createLineReader(input, output, terminal) {
  const rl = readline.createInterface({
    input,
    output,
    terminal: Boolean(terminal),
    prompt: ''
  });
  const queued = [];
  const waiters = [];
  let closed = false;

  rl.on('line', (line) => {
    if (waiters.length > 0) {
      waiters.shift()(line);
    } else {
      queued.push(line);
    }
  });
  rl.on('close', () => {
    closed = true;
    while (waiters.length > 0) {
      waiters.shift()(null);
    }
  });
  rl.on('error', () => {
    closed = true;
    while (waiters.length > 0) {
      waiters.shift()(null);
    }
  });

  return {
    async question(promptText) {
      output.write(promptText);
      if (queued.length > 0) {
        return queued.shift();
      }
      if (closed) {
        return null;
      }
      return await new Promise((resolve) => {
        waiters.push(resolve);
      });
    },
    close() {
      try {
        rl.close();
      } catch {
        // ignore
      }
    }
  };
}

function isOperationRunning(activeOp) {
  return Boolean(
    activeOp &&
      typeof activeOp === 'object' &&
      activeOp.status !== 'stopped' &&
      activeOp.status !== 'completed' &&
      activeOp.status !== 'failed'
  );
}

async function stopOperation(io, activeOp) {
  const stdout = io.stdout ?? process.stdout;
  if (!isOperationRunning(activeOp)) {
    stdout.write('No active operation to stop.\n\n');
    return false;
  }
  if (activeOp.pid === null || activeOp.pid === undefined) {
    stdout.write('No active operation to stop (no PID recorded).\n\n');
    return false;
  }
  const killFn = typeof io.kill === 'function' ? io.kill : process.kill;
  const pid =
    typeof activeOp.pid === 'string' && /^\d+$/.test(activeOp.pid)
      ? Number.parseInt(activeOp.pid, 10)
      : activeOp.pid;
  let stoppedMessage = `Stopped operation${activeOp.id ? ` ${activeOp.id}` : ''} (pid ${activeOp.pid}) with SIGTERM.\n\n`;
  try {
    killFn(pid, 'SIGTERM');
  } catch (error) {
    if (error && error.code === 'ESRCH') {
      stoppedMessage = `Operation${activeOp.id ? ` ${activeOp.id}` : ''} (pid ${activeOp.pid}) was not running; marked stopped.\n\n`;
    } else {
      const message = error instanceof Error ? error.message : String(error);
      stdout.write(`Error stopping operation: ${message}\n\n`);
      return false;
    }
  }
  activeOp.status = 'stopped';
  activeOp.stoppedAt = nowIso(io);
  await saveActiveOperation(activeOp, io);
  stdout.write(stoppedMessage);
  return true;
}

function makeOperationId(io) {
  const stamp = new Date(nowMsValue(io.now))
    .toISOString()
    .replace(/[-:]/g, '')
    .replace(/\.\d+Z$/, 'Z');
  const random = Math.random().toString(36).slice(2, 8);
  return `${stamp}-${random}`;
}

async function startOperation(io, reader, { stdin, stdout, activeState }) {
  const rawTarget = await reader.question('Target (URL or host/IP/CIDR): ');
  if (rawTarget === null) {
    return { eof: true };
  }
  const targetInput = rawTarget.trim();
  let target;
  try {
    target = validateTarget(targetInput);
  } catch (error) {
    if (error instanceof TargetError) {
      stdout.write(`Invalid target: ${error.message}\n\n`);
      return { eof: false };
    }
    throw error;
  }

  const rawEngine = await reader.question('Engine [ai]: ');
  if (rawEngine === null) {
    return { eof: true };
  }
  const engine = rawEngine.trim() === '' ? 'ai' : rawEngine.trim();
  if (!ENGINE_NAMES.has(engine)) {
    stdout.write(
      `Invalid engine: ${engine} (expected ai, deepseek, dummy, web, exploit, or scan).\n\n`
    );
    return { eof: false };
  }

  stdout.write('\n');
  stdout.write(`${generatePlan(target)}\n\n`);

  const answer = await reader.question(APPROVAL_PROMPT);
  if (answer === null) {
    return { eof: true };
  }
  if (!isApproved(answer)) {
    stdout.write('Plan not approved. No operation started; no requests were sent.\n\n');
    return { eof: false };
  }

  let dirs;
  try {
    dirs = await ensureOperationDirs(io);
  } catch (error) {
    stdout.write(
      `Error: could not prepare operation directory: ${
        error instanceof Error ? error.message : String(error)
      }\n\n`
    );
    return { eof: false };
  }

  const id = makeOperationId(io);
  const statePath = path.join(dirs.opsDir, `${id}.json`);
  const logPath = path.join(dirs.opsDir, `${id}.log`);
  const startedAt = nowIso(io);
  const scriptPath = path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    '..',
    'bin',
    'revenant.js'
  );
  const args = [
    scriptPath,
    '--engine',
    engine,
    '--state',
    statePath,
    ...(io.insecure === true ? ['--insecure'] : []),
    targetInput
  ];
  const spawnFn = typeof io.spawn === 'function' ? io.spawn : defaultSpawn;
  const env = io.env ?? process.env;

  try {
    await writeFile(logPath, '', 'utf8');
  } catch {
    // Log capture is best-effort; spawning can proceed without it.
  }

  let child;
  try {
    child = spawnFn(io.execPath ?? process.execPath, args, {
      cwd: typeof io.cwd === 'string' && io.cwd !== '' ? io.cwd : process.cwd(),
      env,
      stdio: ['pipe', 'pipe', 'pipe']
    });
  } catch (error) {
    stdout.write(
      `Error: could not start operation: ${
        error instanceof Error ? error.message : String(error)
      }\n\n`
    );
    return { eof: false };
  }

  if (!child || typeof child !== 'object') {
    stdout.write('Error: could not start operation: invalid child process.\n\n');
    return { eof: false };
  }

  let logChain = Promise.resolve();
  const appendLog = (chunk) => {
    const text = Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk);
    logChain = logChain
      .then(() => appendFile(logPath, text, 'utf8'))
      .catch(() => {});
  };
  if (child.stdout && typeof child.stdout.on === 'function') {
    child.stdout.on('data', appendLog);
  }
  if (child.stderr && typeof child.stderr.on === 'function') {
    child.stderr.on('data', appendLog);
  }

  const activeOp = {
    id,
    pid: child.pid ?? null,
    target: targetInput,
    engine,
    statePath,
    logPath,
    startedAt,
    status: 'running'
  };
  activeState.current = activeOp;

  try {
    if (child.stdin && typeof child.stdin.write === 'function') {
      child.stdin.write('y\ny\n');
      if (typeof child.stdin.end === 'function') {
        child.stdin.end();
      }
    }
  } catch {
    // If stdin cannot be written, the child will exit on EOF without approval.
  }

  await saveActiveOperation(activeOp, io);

  if (typeof child.on === 'function') {
    const finishChild = (code) => {
      if (activeOp.status !== 'running') {
        return;
      }
      activeOp.status = code === 0 ? 'completed' : 'failed';
      activeOp.exitCode = code;
      activeOp.finishedAt = nowIso(io);
      saveActiveOperation(activeOp, io).catch(() => {});
    };
    child.on('exit', (code) => finishChild(code));
    child.on('close', (code) => finishChild(code));
    child.on('error', () => {
      if (activeOp.status === 'running') {
        activeOp.status = 'failed';
        activeOp.finishedAt = nowIso(io);
        saveActiveOperation(activeOp, io).catch(() => {});
      }
    });
  }

  stdout.write(
    `Operation started: ${id} (pid ${activeOp.pid ?? 'unknown'}) on ${targetInput} with engine ${engine}.\n`
  );
  stdout.write(`State: ${statePath}\nLog: ${logPath}\n\n`);
  return { eof: false };
}

async function viewStatus(io, activeState) {
  const stdout = io.stdout ?? process.stdout;
  const activeOp =
    activeState.current ?? (await loadActiveOperation(io)) ?? null;
  const statePath =
    (typeof io.statePath === 'string' && io.statePath !== ''
      ? io.statePath
      : null) ??
    activeOp?.statePath ??
    (typeof io.defaultStatePath === 'string'
      ? io.defaultStatePath
      : DEFAULT_STATE_PATH);
  const state = await readStateFile(statePath);
  stdout.write(
    `${renderDashboard({
      state,
      activeOp,
      now: nowMsValue(io.now),
      color: shouldUseColor(io, stdout),
      width: getTerminalWidth(io),
      statePath
    })}\n\n`
  );
  return activeOp;
}

/**
 * Run the interactive management menu. Returns 0 on Exit or EOF.
 */
export async function runMenu(io = {}) {
  const stdin = io.stdin ?? process.stdin;
  const stdout = io.stdout ?? process.stdout;
  const width = getTerminalWidth(io);
  const terminal = Boolean(stdin.isTTY && stdout.isTTY);
  const reader = createLineReader(stdin, stdout, terminal);
  const restored =
    io.activeOp ??
    (await loadActiveOperation(io)) ??
    null;
  const activeState = { current: restored };

  stdout.write(`${renderDashboard({
    state: null,
    activeOp: activeState.current,
    now: nowMsValue(io.now),
    color: shouldUseColor(io, stdout),
    width
  })}\n\n`);

  const color = shouldUseColor(io, stdout);
  try {
    while (true) {
      if (color) {
        const menuLines = MENU_CHOICES.map((choice) =>
          `${paintText('1;38;5;51', MENU_ICONS[choice.key], true)} ${paintText(UI.bright, `${choice.key})`, true)} ${paintText(UI.text, choice.label, true)}`
        );
        menuLines.push('');
        menuLines.push(paintText(UI.muted, 'Press 1-4, then Enter', true));
        if (width >= COMPACT_WIDTH) {
          stdout.write(
            `${renderRoundedBox('MANAGEMENT MENU', menuLines, {
              color: true,
              minContentWidth: Math.min(62, width - 4)
            }).join('\n')}\n`
          );
        } else {
          const compactMenu = [
            paintText(UI.title, 'MANAGEMENT MENU', true),
            ...menuLines
          ];
          stdout.write(`${compactMenu.join('\n')}\n`);
        }
      } else {
        stdout.write('Management Menu\n---------------\n');
        for (const choice of MENU_CHOICES) {
          stdout.write(`${choice.key}) ${choice.label}\n`);
        }
      }
      const selection = await reader.question(
        color
          ? paintText('1;38;5;51', 'Select an option [1-4]: ', true)
          : 'Select an option [1-4]: '
      );
      if (selection === null) {
        return 0;
      }
      const choice = selection.trim();

      if (choice === '1') {
        const outcome = await startOperation(io, reader, {
          stdin,
          stdout,
          activeState
        });
        if (outcome.eof) {
          return 0;
        }
        continue;
      }

      if (choice === '2') {
        await viewStatus(io, activeState);
        continue;
      }

      if (choice === '3') {
        const activeOp =
          activeState.current ?? (await loadActiveOperation(io)) ?? null;
        await stopOperation(io, activeOp);
        if (activeOp && activeState.current) {
          activeState.current = activeOp;
        }
        continue;
      }

      if (choice === '4') {
        if (isOperationRunning(activeState.current)) {
          const confirm = await reader.question(
            'Operation is running. Exit anyway? [y/N] '
          );
          if (confirm === null) {
            return 0;
          }
          if (!isApproved(confirm)) {
            stdout.write('Exit cancelled. Returning to the menu.\n\n');
            continue;
          }
        }
        stdout.write('Exiting management menu.\n');
        return 0;
      }

      stdout.write(`Invalid choice: ${choice || '(empty)'}\n\n`);
    }
  } finally {
    reader.close();
  }
}

export const createMenu = runMenu;
export const menu = runMenu;

/**
 * One-shot non-interactive status dashboard renderer.
 */
export async function showStatus(io = {}) {
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;
  const activeOp = await loadActiveOperation(io);
  const explicitStatePath =
    typeof io.statePath === 'string' && io.statePath !== ''
      ? io.statePath
      : null;

  let statePath = explicitStatePath ?? activeOp?.statePath ?? null;
  let state = null;
  if (statePath) {
    state = await readStateFile(statePath);
    if (!state && explicitStatePath) {
      stderr.write(`Error: could not read state file ${explicitStatePath}.\n`);
      return 2;
    }
  }
  if (!statePath) {
    statePath = DEFAULT_STATE_PATH;
    state = await readStateFile(statePath);
  }
  const relevantActiveOp =
    explicitStatePath &&
    activeOp &&
    activeOp.statePath &&
    activeOp.statePath !== explicitStatePath
      ? null
      : activeOp;
  stdout.write(
    `${renderDashboard({
      state,
      activeOp: relevantActiveOp,
      now: nowMsValue(io.now),
      color: shouldUseColor(io, stdout),
      width: getTerminalWidth(io),
      statePath
    })}\n`
  );
  return 0;
}

export async function stopActiveOperation(io = {}) {
  const activeOp = await loadActiveOperation(io);
  return await stopOperation(io, activeOp);
}

export default runMenu;
