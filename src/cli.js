import path from 'node:path';
import os from 'node:os';
import { randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { lstat, mkdir, readFile, readlink, symlink, unlink, writeFile } from 'node:fs/promises';
import {
  BANNER,
  VERSION,
  NO_REQUESTS_STATEMENT,
  TargetError,
  validateTarget,
  generatePlan,
  getStructuredPlan
} from './plan.js';
import {
  APPROVAL_PROMPT,
  SAVE_RUN_PROMPT,
  askForApproval,
  createPromptReader,
  outcomeMessage
} from './orchestrator.js';
import { createDummyAgent } from './agents.js';
import { createWebEngine } from './web/engine.js';
import { createExploitEngine } from './web/exploit-engine.js';
import { createScanEngine } from './web/scan-engine.js';
import { createAiEngine, DEFAULT_GOAL } from './web/ai-engine.js';
import { isLoopbackTarget } from './web/exploit.js';
import { formatPlainEnglishResults } from './web/plain-english.js';
import { DEFAULT_STATE_PATH, runDispatcher } from './dispatcher.js';
import { loadEnv } from './env.js';
import { generateReportHtml, validateReportState } from './report.js';
import { runMenu, showStatus } from './menu.js';
import {
  KALI_TOOL_NAMES,
  listKaliAdapters,
  runKaliAdapter,
  toolPlanLines
} from './tools/kali-adapters.js';
import {
  ScopeError,
  assertTargetInScope,
  loadScopeFile
} from './scope.js';
import { toSarif, toEvidenceJson } from './export.js';
import { runDemo } from './web/demo-command.js';

export const ENGINE_ALIASES = new Set([
  'ai',
  'deepseek',
  'dummy',
  'web',
  'exploit',
  'scan'
]);

export const USAGE = [
  'Usage: revenant <target> [options]',
  '       revenant <engine> <target> [options]',
  '       revenant menu | dashboard',
  '       revenant status [--state <path>] [--width <n>]',
  '       revenant dashboard --once [--state <path>] [--width <n>]',
  '       revenant report <state.json> [--out <file.html>]',
  '       revenant demo [--scope <file>] [--out-dir <dir>]',
  '       revenant export <state.json> [--sarif <path>] [--json <path>] [--out-dir <dir>]',
  '       revenant test-live <url> [--insecure]',
  '       revenant tools <target> [--tool <name[,name]>] [--timeout <ms>]',
  '       revenant install [--dry-run]',
  '       revenant help | version',
  '',
  'Preview a plain-English assessment plan for an authorized target and ask for',
  'approval before dispatching work. Targets may be http:// or https:// URLs',
  'without credentials, or bare hostnames, IPv4/IPv6 addresses, and CIDR ranges',
  'with optional :port. There is no built-in host or loopback allowlist.',
  '',
  'Quick start:',
  '  revenant https://example.test',
  '  revenant ai https://example.test --hint "focus on admin" --workers 2',
  '  revenant scan https://example.test',
  '  revenant dummy 192.0.2.10',
  '  revenant dummy 192.0.2.0/29',
  '  revenant exploit --insecure https://example.test',
  '  revenant menu',
  '  revenant demo',
  '  revenant export state/revenant-state.json --out-dir demo-out',
  '  revenant --scope examples/scope.demo.json https://example.test',
  '  revenant status --state /tmp/revenant-state.json',
  '  revenant report state/revenant-state.json --out report.html',
  '  revenant test-live https://example.test',
  '  revenant tools https://example.test --tool nikto,whatweb,nuclei',
  '  revenant install --dry-run',
  '',
  'Subcommand aliases (equivalent to --engine <name>), plus management commands:',
  '  ai, deepseek   Autonomous DeepSeek agent (ai is the default)',
  '  web            Route discovery and analysis',
  '  exploit        Deterministic probes with proof and verification',
  '  scan           Adaptive crawl, checks, and verification',
  '  dummy          Explicit offline stub with synthetic findings',
  '  menu           Interactive management menu (alias: dashboard)',
  '  dashboard      Interactive menu, or --once for a one-shot status dashboard',
  '  status         One-shot management dashboard for a state file or active op',
  '  report         Render a self-contained HTML report from a state JSON file',
  '  demo           Run the bundled 127.0.0.1 demo lab end-to-end (16 strict checks)',
  '  export         Write SARIF 2.1.0 + JSON evidence exports from a state JSON file',
  '  test-live      Run the live test suite against an authorized target URL',
  '  tools          Plan + approve + run Kali tool adapters (strict two-run evidence)',
  '',
  'Options:',
  '  --engine <name>       Engine: ai (default), deepseek, dummy, web, exploit, or scan',
  `  --state <path>        Preferred save path (never overwritten; default unique state/run-<timestamp>.json)`,
  '  --concurrency <n>     Parallel step limit, 1..8 (default: 3)',
  '  --workers <n>         Parallel AI graph workers, 1..8 (default: concurrency, else 3)',
  '  --hint <text>         Operator guidance hint for the AI graph (repeatable)',
  '  --goal <objective>    Engagement goal the AI proves with verified Facts and prove_goal',
  '  --insecure            Allow self-signed TLS (ai, deepseek, web, exploit, scan, or test-live)',
  '  --scope <file>        Engagement scope file (validated before approval/network/LLM/tool)',
  '  --out <file.html>     Output path for the report command (default: revenant-report.html)',
  '  --sarif <path>        SARIF output path for the export command',
  '  --json <path>         JSON evidence output path for the export command',
  '  --out-dir <dir>       Output directory for export (default names revenant.sarif / evidence.json)',
  '  --width <n>           Dashboard width override, 32..120 (default: terminal width)',
  '  --help                Show this help message and exit',
  '  --version             Show the version and exit',
  '',
  'Engines:',
  '  ai / deepseek  Parallel Fact-Intent Graph agents using DeepSeek tool calling.',
  '  web            HTTP route discovery plus analysis.',
  '  exploit        Probes with proof records and independent verification.',
  '  scan           Same-origin adaptive scan with verified checks.',
  '  dummy          Offline stub; performs no network activity.',
  '',
  'Hints are operator guidance stored in the shared Fact-Intent Graph; workers read',
  'the graph, discover installed Kali arsenal tools at runtime, and add only',
  'strictly verified Facts. --goal sets the engagement objective (default:',
  `"${DEFAULT_GOAL}"); workers prove it by calling prove_goal with verified Fact IDs.`,
  '--workers sets parallel graph workers; --concurrency sets dispatcher step',
  'concurrency. If --workers is omitted, concurrency (or 3) is used for AI workers.',
  '',
  'Host/network targets (hostname, IPv4/IPv6, optional port, or CIDR) run DNS',
  'recon and a quick nmap scan on the routes step and a plain-English summary on',
  'report. Every run still prints the plan preview and waits for explicit y/yes',
  'approval before sending requests or starting work, including menu operations.',
  '',
  'When DEEPSEEK_API_KEY is set, web, exploit, and scan also run the autonomous',
  'AI loop and merge its results. Any http:// or https:// URL or host target is accepted.',
  '',
  'Exit codes:',
  '  0  Help/version shown, or plan approved and all steps completed',
  '  1  Plan not approved, approval aborted at EOF, or dispatch failed/blocked',
  '  2  Usage error, invalid target, or missing engine configuration'
].join('\n');

function normalizeEngineAlias(argv) {
  if (argv.length > 0 && ENGINE_ALIASES.has(argv[0])) {
    return ['--engine', argv[0], ...argv.slice(1)];
  }
  return argv;
}

function parseArguments(argv) {
  let engine = 'ai';
  let statePath = DEFAULT_STATE_PATH;
  let statePathExplicit = false;
  let concurrency = 3;
  let workers = null;
  let hints = [];
  let goal = DEFAULT_GOAL;
  let insecure = false;
  let scopePath = null;
  let targetArg = null;

  const requireValue = (name, index, inlineValue) => {
    if (inlineValue !== undefined) {
      if (inlineValue === '') {
        return { error: `option ${name} requires a value.` };
      }
      return { value: inlineValue, nextIndex: index };
    }
    const next = argv[index + 1];
    if (next === undefined || next.startsWith('-')) {
      return { error: `option ${name} requires a value.` };
    }
    return { value: next, nextIndex: index + 1 };
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];

    if (arg.startsWith('--engine')) {
      const inline = arg.startsWith('--engine=') ? arg.slice('--engine='.length) : undefined;
      if (arg !== '--engine' && inline === undefined) {
        return { error: `unknown option: ${arg}` };
      }
      const result = requireValue('--engine', index, inline);
      if (result.error) {
        return result;
      }
      index = result.nextIndex;
      if (
        result.value !== 'ai' &&
        result.value !== 'deepseek' &&
        result.value !== 'dummy' &&
        result.value !== 'web' &&
        result.value !== 'exploit' &&
        result.value !== 'scan'
      ) {
        return {
          error: `invalid engine: ${result.value} (expected ai, deepseek, dummy, web, exploit, or scan).`
        };
      }
      engine = result.value;
      continue;
    }

    if (arg.startsWith('--state')) {
      const inline = arg.startsWith('--state=') ? arg.slice('--state='.length) : undefined;
      if (arg !== '--state' && inline === undefined) {
        return { error: `unknown option: ${arg}` };
      }
      const result = requireValue('--state', index, inline);
      if (result.error) {
        return result;
      }
      index = result.nextIndex;
      statePath = result.value;
      statePathExplicit = true;
      continue;
    }

    if (arg.startsWith('--concurrency')) {
      const inline = arg.startsWith('--concurrency=')
        ? arg.slice('--concurrency='.length)
        : undefined;
      if (arg !== '--concurrency' && inline === undefined) {
        return { error: `unknown option: ${arg}` };
      }
      const result = requireValue('--concurrency', index, inline);
      if (result.error) {
        return result;
      }
      index = result.nextIndex;
      if (!/^\d+$/.test(result.value)) {
        return {
          error: `invalid concurrency: ${result.value} (expected an integer from 1 to 8).`
        };
      }
      const parsed = Number.parseInt(result.value, 10);
      if (parsed < 1 || parsed > 8) {
        return {
          error: `invalid concurrency: ${result.value} (expected an integer from 1 to 8).`
        };
      }
      concurrency = parsed;
      continue;
    }

    if (arg.startsWith('--hint')) {
      const inline = arg.startsWith('--hint=') ? arg.slice('--hint='.length) : undefined;
      if (arg !== '--hint' && inline === undefined) {
        return { error: `unknown option: ${arg}` };
      }
      const result = requireValue('--hint', index, inline);
      if (result.error) {
        return result;
      }
      index = result.nextIndex;
      const hint = result.value.trim();
      if (hint === '') {
        return { error: 'option --hint requires a non-empty value.' };
      }
      hints.push(hint);
      continue;
    }

    if (arg.startsWith('--goal')) {
      const inline = arg.startsWith('--goal=') ? arg.slice('--goal='.length) : undefined;
      if (arg !== '--goal' && inline === undefined) {
        return { error: `unknown option: ${arg}` };
      }
      const result = requireValue('--goal', index, inline);
      if (result.error) {
        return result;
      }
      index = result.nextIndex;
      const parsedGoal = result.value.trim();
      if (parsedGoal === '') {
        return { error: 'option --goal requires a non-empty value.' };
      }
      goal = parsedGoal;
      continue;
    }

    if (arg.startsWith('--workers')) {
      const inline = arg.startsWith('--workers=') ? arg.slice('--workers='.length) : undefined;
      if (arg !== '--workers' && inline === undefined) {
        return { error: `unknown option: ${arg}` };
      }
      const result = requireValue('--workers', index, inline);
      if (result.error) {
        return result;
      }
      index = result.nextIndex;
      if (!/^\d+$/.test(result.value)) {
        return {
          error: `invalid workers: ${result.value} (expected an integer from 1 to 8).`
        };
      }
      const parsedWorkers = Number.parseInt(result.value, 10);
      if (parsedWorkers < 1 || parsedWorkers > 8) {
        return {
          error: `invalid workers: ${result.value} (expected an integer from 1 to 8).`
        };
      }
      workers = parsedWorkers;
      continue;
    }

    if (arg === '--insecure') {
      insecure = true;
      continue;
    }

    if (arg.startsWith('--scope')) {
      const inline = arg.startsWith('--scope=') ? arg.slice('--scope='.length) : undefined;
      if (arg !== '--scope' && inline === undefined) {
        return { error: `unknown option: ${arg}` };
      }
      const result = requireValue('--scope', index, inline);
      if (result.error) {
        return result;
      }
      index = result.nextIndex;
      scopePath = result.value;
      continue;
    }

    if (arg.startsWith('-')) {
      return { error: `unknown option: ${arg}` };
    }

    if (targetArg !== null) {
      return { error: 'expected exactly one target URL or host.' };
    }
    targetArg = arg;
  }

  if (
    insecure &&
    engine !== 'ai' &&
    engine !== 'deepseek' &&
    engine !== 'web' &&
    engine !== 'exploit' &&
    engine !== 'scan'
  ) {
    return {
      error:
        '--insecure is only allowed with --engine ai, deepseek, web, exploit, or scan.'
    };
  }

  if (targetArg === null) {
    return { missingTarget: true };
  }

  return {
    options: {
      engine,
      statePath,
      statePathExplicit,
      concurrency,
      workers: workers ?? concurrency,
      hints,
      goal,
      insecure,
      scopePath,
      targetArg
    }
  };
}

function progressLine(event) {
  if (event.type === 'step_started') {
    return `Started: ${event.stepId}\n`;
  }
  if (event.type === 'step_completed') {
    return `Completed: ${event.stepId}\n`;
  }
  if (event.type === 'step_failed') {
    return `Failed: ${event.stepId} (${event.error ?? 'unknown error'})\n`;
  }
  if (event.type === 'step_blocked') {
    return `Blocked: ${event.stepId}\n`;
  }
  return '';
}

function sectionHeader(title) {
  return `\n${title}\n${'-'.repeat(title.length)}\n`;
}

function stateFilenameTimestamp(date = new Date()) {
  return date.toISOString().replace(/[:.]/g, '-');
}

async function pathExists(filePath) {
  try {
    await lstat(filePath);
    return true;
  } catch (error) {
    if (error && error.code === 'ENOENT') return false;
    throw error;
  }
}

/**
 * Save a completed run to a brand-new state file. Existing files are never
 * overwritten or appended to: the write uses flag `wx` and colliding names get
 * a unique suffix. Default runs use state/run-<timestamp>.json.
 */
async function saveRunStateFile(state, { requestedPath, explicit, now = new Date() } = {}) {
  const stamp = stateFilenameTimestamp(now);
  const parsedRequested =
    typeof requestedPath === 'string' && requestedPath.trim() !== ''
      ? path.parse(requestedPath)
      : null;
  let candidate;
  if (explicit && parsedRequested) {
    candidate = requestedPath;
    if (await pathExists(candidate)) {
      candidate = path.join(
        parsedRequested.dir,
        `${parsedRequested.name}-run-${stamp}${parsedRequested.ext || '.json'}`
      );
    }
  } else {
    candidate = path.join(path.dirname(DEFAULT_STATE_PATH), `run-${stamp}.json`);
  }
  await mkdir(path.dirname(candidate), { recursive: true });
  const content = `${JSON.stringify(state, null, 2)}\n`;
  for (let attempt = 0; attempt < 100; attempt += 1) {
    try {
      await writeFile(candidate, content, { encoding: 'utf8', flag: 'wx' });
      return candidate;
    } catch (error) {
      if (!error || error.code !== 'EEXIST') {
        throw error;
      }
      const parsed = path.parse(candidate);
      candidate = path.join(
        parsed.dir,
        `${parsed.name}-${attempt + 2}${parsed.ext || '.json'}`
      );
    }
  }
  throw new Error('Could not find a unique state filename to save this run.');
}

function formatGraphSummary(graph) {
  if (!graph || typeof graph !== 'object' || Array.isArray(graph)) {
    return '';
  }
  const facts = Array.isArray(graph.facts) ? graph.facts : [];
  const intents = Array.isArray(graph.intents) ? graph.intents : [];
  const hints = Array.isArray(graph.hints) ? graph.hints : [];
  const counts = { open: 0, claimed: 0, done: 0, blocked: 0 };
  for (const intent of intents) {
    const status =
      intent && typeof intent.status === 'string' ? intent.status : 'open';
    if (counts[status] !== undefined) {
      counts[status] += 1;
    }
  }
  return `Fact-Intent Graph: ${facts.length} verified fact(s), ${intents.length} intent(s) (${counts.done} done, ${counts.open} open, ${counts.claimed} claimed, ${counts.blocked} blocked), ${hints.length} hint(s).`;
}

function formatFindingsBySeverity(findings) {
  const order = ['critical', 'high', 'medium', 'low', 'info'];
  const groups = new Map();
  for (const severity of order) {
    groups.set(severity, []);
  }
  for (const finding of findings) {
    const raw =
      typeof finding?.severity === 'string'
        ? finding.severity.trim().toLowerCase()
        : '';
    const severity = order.includes(raw) ? raw : 'info';
    groups.get(severity).push(finding);
  }

  const lines = ['Findings by severity:'];
  if (findings.length === 0) {
    lines.push('  - none');
    return lines.join('\n');
  }

  for (const severity of order) {
    const entries = groups.get(severity);
    if (entries.length === 0) {
      continue;
    }
    lines.push(`  ${severity.toUpperCase()} (${entries.length})`);
    for (const finding of entries) {
      const originNote =
        finding.synthetic === false ? 'observed' : 'synthetic';
      lines.push(
        `    - [${severity}] ${finding.title ?? finding.id} (${finding.stepId}; ${originNote})`
      );
    }
  }
  return lines.join('\n');
}

async function runInstall(argv, io) {
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;
  const env = io.env ?? process.env;
  let dryRun = false;

  for (const arg of argv) {
    if (arg === '--dry-run') {
      dryRun = true;
      continue;
    }
    if (arg === '--help' || arg === '-h') {
      stdout.write(
        'Usage: revenant install [--dry-run]\n\n' +
          'Creates a revenant launcher symlink in ~/.local/bin (no root needed).\n'
      );
      return 0;
    }
    stderr.write(`Error: unknown install option: ${arg}\n`);
    return 2;
  }

  const repoRoot = path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    '..'
  );
  const binPath = path.join(repoRoot, 'bin', 'revenant.js');
  const home = typeof env.HOME === 'string' && env.HOME.trim() !== ''
    ? env.HOME
    : os.homedir();
  const installDir = path.join(home, '.local', 'bin');
  const linkPath = path.join(installDir, 'revenant');
  const pathHint =
    'Add ~/.local/bin to PATH if needed: export PATH="$HOME/.local/bin:$PATH"';

  let binStat = null;
  try {
    binStat = await lstat(binPath);
  } catch {
    binStat = null;
  }
  if (!binStat) {
    stderr.write(
      `Error: launcher target not found at ${binPath}. Run "npm link" from the repository instead.\n`
    );
    return 1;
  }

  if (dryRun) {
    stdout.write('Install (dry run)\n');
    stdout.write('-----------------\n');
    stdout.write(`Launcher : ${linkPath}\n`);
    stdout.write(`Target   : ${binPath}\n`);
    stdout.write(`Action   : symlink ${linkPath} -> ${binPath}\n`);
    stdout.write(`${pathHint}\n`);
    stdout.write('Alternative: run "npm link" from the repository.\n');
    return 0;
  }

  try {
    await mkdir(installDir, { recursive: true });

    let existing = null;
    try {
      existing = await lstat(linkPath);
    } catch {
      existing = null;
    }

    if (existing) {
      if (existing.isSymbolicLink()) {
        const current = await readlink(linkPath);
        const resolved = path.resolve(installDir, current);
        if (resolved === binPath) {
          stdout.write(`Launcher already installed: ${linkPath} -> ${binPath}\n`);
          stdout.write(`${pathHint}\n`);
          return 0;
        }
        await unlink(linkPath);
      } else {
        stderr.write(
          `Error: ${linkPath} already exists and is not a symlink. Remove it or run "npm link" instead.\n`
        );
        return 1;
      }
    }

    await symlink(binPath, linkPath);
    stdout.write(`Installed launcher: ${linkPath} -> ${binPath}\n`);
    stdout.write(`${pathHint}\n`);
    stdout.write('Alternative: run "npm link" from the repository.\n');
    return 0;
  } catch (error) {
    stderr.write(
      `Error: could not install launcher (${error instanceof Error ? error.message : String(error)}).\n`
    );
    return 1;
  }
}

function findReportInvocation(argv) {
  if (argv.length > 0 && argv[0] === 'report') {
    return argv.slice(1);
  }
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--out') {
      index += 1;
      continue;
    }
    if (arg.startsWith('--out=')) {
      continue;
    }
    if (arg === 'report') {
      return [...argv.slice(0, index), ...argv.slice(index + 1)];
    }
    if (arg.startsWith('-')) {
      continue;
    }
    return null;
  }
  return null;
}

function parseReportArguments(argv) {
  let stateArg = null;
  let outPath = null;
  let help = false;

  const requireValue = (name, index, inlineValue) => {
    if (inlineValue !== undefined) {
      if (inlineValue === '') {
        return { error: `option ${name} requires a value.` };
      }
      return { value: inlineValue, nextIndex: index };
    }
    const next = argv[index + 1];
    if (next === undefined || next.startsWith('-')) {
      return { error: `option ${name} requires a value.` };
    }
    return { value: next, nextIndex: index + 1 };
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];

    if (arg === '--help' || arg === '-h') {
      help = true;
      continue;
    }

    if (arg.startsWith('--out')) {
      const inline = arg.startsWith('--out=') ? arg.slice('--out='.length) : undefined;
      if (arg !== '--out' && inline === undefined) {
        return { error: `unknown option: ${arg}` };
      }
      const result = requireValue('--out', index, inline);
      if (result.error) {
        return result;
      }
      index = result.nextIndex;
      outPath = result.value;
      continue;
    }

    if (arg.startsWith('-')) {
      return { error: `unknown option: ${arg}` };
    }

    if (stateArg !== null) {
      return { error: 'expected exactly one state file.' };
    }
    stateArg = arg;
  }

  return { stateArg, outPath, help };
}

async function runReport(argv, io) {
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;
  let parsed;
  try {
    parsed = parseReportArguments(argv);
  } catch (error) {
    parsed = { error: error instanceof Error ? error.message : String(error) };
  }

  if (parsed.error) {
    stderr.write(`Error: ${parsed.error}\nRun "revenant --help" for usage.\n`);
    return 2;
  }

  if (parsed.help) {
    stdout.write(
      'Usage: revenant report <state.json> [--out <file.html>]\n\n' +
        'Render a standalone, self-contained HTML report from a Revenant state file.\n' +
        'Default output: revenant-report.html in the current directory.\n'
    );
    return 0;
  }

  if (parsed.stateArg === null) {
    stderr.write('Error: missing state file.\nRun "revenant --help" for usage.\n');
    return 2;
  }

  const stateArg = parsed.stateArg;
  let raw;
  try {
    raw = await readFile(stateArg, 'utf8');
  } catch (error) {
    const code = error && typeof error === 'object' ? error.code : undefined;
    if (code === 'ENOENT') {
      stderr.write(`Error: state file not found: ${stateArg}\n`);
    } else {
      stderr.write(
        `Error: could not read state file ${stateArg}: ${error instanceof Error ? error.message : String(error)}\n`
      );
    }
    return 2;
  }

  let state;
  try {
    state = JSON.parse(raw);
  } catch (error) {
    stderr.write(
      `Error: invalid JSON in state file ${stateArg}: ${error instanceof Error ? error.message : String(error)}\n`
    );
    return 2;
  }

  let html;
  try {
    validateReportState(state);
    html = generateReportHtml(state);
  } catch (error) {
    stderr.write(
      `Error: invalid state file ${stateArg}: ${error instanceof Error ? error.message : String(error)}\n`
    );
    return 2;
  }

  const cwd = typeof io.cwd === 'string' && io.cwd !== '' ? io.cwd : process.cwd();
  const outPath = parsed.outPath
    ? path.resolve(cwd, parsed.outPath)
    : path.resolve(cwd, 'revenant-report.html');

  try {
    await mkdir(path.dirname(outPath), { recursive: true });
    await writeFile(outPath, html, 'utf8');
  } catch (error) {
    stderr.write(
      `Error: could not write report ${outPath}: ${error instanceof Error ? error.message : String(error)}\n`
    );
    return 1;
  }

  stdout.write(`HTML report written to: ${outPath}\n`);
  return 0;
}

function parseExportArguments(argv) {
  let stateArg = null;
  let sarifPath = null;
  let jsonPath = null;
  let outDir = null;
  let help = false;
  const requireValue = (name, index, inlineValue) => {
    if (inlineValue !== undefined) {
      if (inlineValue === '') return { error: `option ${name} requires a value.` };
      return { value: inlineValue, nextIndex: index };
    }
    const next = argv[index + 1];
    if (next === undefined || next.startsWith('-')) {
      return { error: `option ${name} requires a value.` };
    }
    return { value: next, nextIndex: index + 1 };
  };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--help' || arg === '-h') {
      help = true;
      continue;
    }
    if (arg.startsWith('--sarif')) {
      const inline = arg.startsWith('--sarif=') ? arg.slice('--sarif='.length) : undefined;
      if (arg !== '--sarif' && inline === undefined) return { error: `unknown option: ${arg}` };
      const result = requireValue('--sarif', index, inline);
      if (result.error) return result;
      index = result.nextIndex;
      sarifPath = result.value;
      continue;
    }
    if (arg.startsWith('--json')) {
      const inline = arg.startsWith('--json=') ? arg.slice('--json='.length) : undefined;
      if (arg !== '--json' && inline === undefined) return { error: `unknown option: ${arg}` };
      const result = requireValue('--json', index, inline);
      if (result.error) return result;
      index = result.nextIndex;
      jsonPath = result.value;
      continue;
    }
    if (arg.startsWith('--out-dir')) {
      const inline = arg.startsWith('--out-dir=') ? arg.slice('--out-dir='.length) : undefined;
      if (arg !== '--out-dir' && inline === undefined) return { error: `unknown option: ${arg}` };
      const result = requireValue('--out-dir', index, inline);
      if (result.error) return result;
      index = result.nextIndex;
      outDir = result.value;
      continue;
    }
    if (arg.startsWith('-')) {
      return { error: `unknown option: ${arg}` };
    }
    if (stateArg !== null) {
      return { error: 'expected exactly one state file.' };
    }
    stateArg = arg;
  }
  return { stateArg, sarifPath, jsonPath, outDir, help };
}

export async function runExport(argv, io = {}) {
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;
  const cwd = typeof io.cwd === 'string' && io.cwd !== '' ? io.cwd : process.cwd();
  const parsed = parseExportArguments(argv);
  if (parsed.error) {
    stderr.write(`Error: ${parsed.error}\nRun "revenant --help" for usage.\n`);
    return 2;
  }
  if (parsed.help) {
    stdout.write(
      'Usage: revenant export <state.json> [--sarif <path>] [--json <path>] [--out-dir <dir>]\n\n' +
        'Write a SARIF 2.1.0 file and a JSON evidence report from a Revenant state file.\n' +
        'Default names: revenant.sarif and evidence.json in the current directory.\n'
    );
    return 0;
  }
  if (parsed.stateArg === null) {
    stderr.write('Error: missing state file.\nRun "revenant --help" for usage.\n');
    return 2;
  }
  const stateArg = parsed.stateArg;
  let raw;
  try {
    raw = await readFile(stateArg, 'utf8');
  } catch (error) {
    const code = error && typeof error === 'object' ? error.code : undefined;
    stderr.write(
      code === 'ENOENT'
        ? `Error: state file not found: ${stateArg}\n`
        : `Error: could not read state file ${stateArg}: ${error instanceof Error ? error.message : String(error)}\n`
    );
    return 2;
  }
  let state;
  try {
    state = JSON.parse(raw);
  } catch (error) {
    stderr.write(
      `Error: invalid JSON in state file ${stateArg}: ${error instanceof Error ? error.message : String(error)}\n`
    );
    return 2;
  }
  let sarif;
  let evidence;
  try {
    // Accept either a saved state (revenant.state.v1) or a previously exported
    // evidence document (revenant.evidence.v1), reconstructing findings from the
    // redacted facts so strict verification is re-applied (never trusted blindly).
    let exportState = state;
    if (
      state &&
      typeof state === 'object' &&
      state.schema === 'revenant.evidence.v1' &&
      Array.isArray(state.facts)
    ) {
      exportState = {
        schema: 'revenant.state.v1',
        target: state.target,
        ...(state.scope ? { scope: state.scope } : {}),
        ...(state.authorizationNote ? { authorizationNote: state.authorizationNote } : {}),
        findings: state.facts.map((fact) => ({
          ...fact,
          verification: fact.verification
        })),
        graph: {
          facts: state.facts.map((fact) => ({
            ...fact,
            verification: fact.verification
          })),
          intents: [],
          hints: []
        },
        verifications: state.facts
          .filter((fact) => fact && fact.verification)
          .map((fact) => ({
            ...fact.verification,
            id: `verify-${fact.id}`,
            findingId: fact.id
          }))
      };
    }
    validateReportState(exportState);
    sarif = toSarif(exportState);
    evidence = toEvidenceJson(exportState);
  } catch (error) {
    stderr.write(
      `Error: invalid state file ${stateArg}: ${error instanceof Error ? error.message : String(error)}\n`
    );
    return 2;
  }
  const baseSarif = parsed.outDir
    ? path.resolve(cwd, parsed.outDir, 'revenant.sarif')
    : path.resolve(cwd, 'revenant.sarif');
  const baseJson = parsed.outDir
    ? path.resolve(cwd, parsed.outDir, 'evidence.json')
    : path.resolve(cwd, 'evidence.json');
  const sarifPath = parsed.sarifPath ? path.resolve(cwd, parsed.sarifPath) : baseSarif;
  const jsonPath = parsed.jsonPath ? path.resolve(cwd, parsed.jsonPath) : baseJson;
  try {
    await mkdir(path.dirname(sarifPath), { recursive: true });
    await mkdir(path.dirname(jsonPath), { recursive: true });
    await writeFile(sarifPath, `${JSON.stringify(sarif, null, 2)}\n`, 'utf8');
    await writeFile(jsonPath, `${JSON.stringify(evidence, null, 2)}\n`, 'utf8');
  } catch (error) {
    stderr.write(
      `Error: could not write exports: ${error instanceof Error ? error.message : String(error)}\n`
    );
    return 1;
  }
  stdout.write(`SARIF written to: ${sarifPath}\n`);
  stdout.write(`JSON evidence written to: ${jsonPath}\n`);
  return 0;
}

function parseTestLiveArguments(argv) {
  let url = null;
  let insecure = false;
  let help = false;

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--help' || arg === '-h') {
      help = true;
      continue;
    }
    if (arg === '--insecure') {
      insecure = true;
      continue;
    }
    if (arg.startsWith('-')) {
      return { error: `unknown option: ${arg}` };
    }
    if (url !== null) {
      return { error: 'expected exactly one target URL.' };
    }
    url = arg;
  }

  return { url, insecure, help };
}


async function runToolsCommand(argv, io, env) {
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;
  let targetArg = null;
  let toolNames = null;
  let timeoutMs = null;
  let statePath = path.join(path.dirname(DEFAULT_STATE_PATH), 'revenant-tools-state.json');
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      stdout.write(
        'Usage: revenant tools <target> [--tool <name[,name]>] [--timeout <ms>] [--state <path>]\n\n' +
          'Show a plan preview, wait for y/N approval, then run Kali tool adapters twice and\n' +
          'record a finding only when raw tool output proves it on both runs.\n\n' +
          `Adapters: ${KALI_TOOL_NAMES.join(', ')}\n`
      );
      return 0;
    }
    if (arg === '--tool' || arg.startsWith('--tool=')) {
      const value = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : argv[++i];
      if (!value) {
        stderr.write('Error: --tool requires a comma-separated adapter name list.\n');
        return 2;
      }
      toolNames = value.split(',').map((item) => item.trim().toLowerCase()).filter(Boolean);
      continue;
    }
    if (arg === '--timeout' || arg.startsWith('--timeout=')) {
      const value = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : argv[++i];
      timeoutMs = Number.parseInt(value, 10);
      if (!Number.isFinite(timeoutMs) || timeoutMs < 500) {
        stderr.write('Error: --timeout must be a number >= 500 ms.\n');
        return 2;
      }
      continue;
    }
    if (arg === '--state' || arg.startsWith('--state=')) {
      const value = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : argv[++i];
      if (!value) {
        stderr.write('Error: --state requires a path.\n');
        return 2;
      }
      statePath = value;
      continue;
    }
    if (arg.startsWith('-')) {
      stderr.write(`Error: unknown option: ${arg}\nRun "revenant --help" for usage.\n`);
      return 2;
    }
    if (targetArg !== null) {
      stderr.write('Error: expected one target.\n');
      return 2;
    }
    targetArg = arg;
  }
  if (!targetArg) {
    stderr.write('Error: revenant tools needs a target URL or host.\nRun "revenant --help" for usage.\n');
    return 2;
  }
  let target;
  try {
    target = validateTarget(targetArg);
  } catch (error) {
    stderr.write(`Error: ${error instanceof Error ? error.message : String(error)}\n`);
    return 2;
  }
  if (toolNames) {
    const unknown = toolNames.filter((name) => !KALI_TOOL_NAMES.includes(name));
    if (unknown.length > 0) {
      stderr.write(`Error: unknown tool adapter(s): ${unknown.join(', ')}\nAdapters: ${KALI_TOOL_NAMES.join(', ')}\n`);
      return 2;
    }
  }
  const selected = toolNames || [...KALI_TOOL_NAMES];
  const execOption = typeof io.execFileImpl === 'function' ? { execFileImpl: io.execFileImpl } : {};
  // Registry metadata only before approval: no which/binary probe or execFile
  // happens until the operator explicitly approves the plan.
  const adapterRows = await listKaliAdapters({
    ...execOption,
    checkAvailability: false
  });
  const selectedRows = adapterRows.filter((row) => selected.includes(row.name));

  stdout.write(`${BANNER}\n\n`);
  stdout.write('Target\n------\n');
  if (target.kind === 'host') {
    stdout.write(`  Host   : ${target.host} (network)\n`);
  } else {
    stdout.write(`  URL    : ${target.url}\n`);
  }
  stdout.write(`\n${generatePlan(target)}\n\n`);
  stdout.write('Tool adapters (raw output + second run verification required)\n');
  stdout.write('-------------------------------------------------------------\n');
  stdout.write(`${toolPlanLines(selectedRows).join('\n')}\n\n`);
  stdout.write('No tool has been run yet. Approval is required before any adapter executes.\n\n');

  const decision = await askForApproval({ stdin: io.stdin ?? process.stdin, stdout });
  stdout.write('\n');
  if (decision !== true) {
    stdout.write(`${outcomeMessage(decision)}\n`);
    return 1;
  }
  if (typeof io.env === 'undefined' && typeof io.envPath !== 'undefined') {
    loadEnv({ env, envPath: io.envPath });
  }

  const results = [];
  const findings = [];
  for (const name of selected) {
    stdout.write(`… ${name}: running (two bounded runs; availability checked after approval)\n`);
    const result = await runKaliAdapter(name, target, {
      ...execOption,
      ...(timeoutMs !== null ? { timeoutMs } : {}),
      ...(io.toolOptions && typeof io.toolOptions === 'object' ? io.toolOptions : {})
    });
    results.push({
      name,
      available: result.available !== false,
      skipped: result.skipped === true,
      error: result.error || null,
      reason: result.reason || null,
      exitCode: result.exitCode ?? null,
      findings: result.findings?.length ?? 0,
      dropped: result.dropped ?? []
    });
    for (const finding of result.findings || []) findings.push(finding);
    if (result.error) stdout.write(`  ! ${result.error}\n`);
    if (result.reason) stdout.write(`  - ${result.reason}\n`);
    if (result.findings?.length) {
      stdout.write(`  + ${result.findings.length} verified finding(s) from raw tool output (2/2 runs)\n`);
    }
  }

  stdout.write('\nFindings\n--------\n');
  if (findings.length === 0) {
    stdout.write('No tool finding was proven by two matching raw tool runs.\n');
  } else {
    for (const finding of findings) {
      stdout.write(`  [${finding.severity}] ${finding.title}\n`);
      stdout.write(`    tool     : ${finding.tool}\n`);
      stdout.write(`    evidence : ${finding.evidence}\n`);
      stdout.write(`    verified : ${finding.verified === true ? 'yes (raw tool output reproduced on second run)' : 'no'}\n`);
    }
  }
  const verifiedCount = findings.filter((finding) => finding.verified === true).length;
  stdout.write(`\nTotal tool findings: ${findings.length}; verified reproducible: ${verifiedCount}.\n`);
  try {
    await mkdir(path.dirname(statePath), { recursive: true });
    await writeFile(
      statePath,
      `${JSON.stringify(
        {
          schema: 'revenant.tools.v1',
          target,
          createdAt: new Date().toISOString(),
          adapters: results,
          findings,
          verified: verifiedCount,
          total: findings.length
        },
        null,
        2
      )}\n`,
      'utf8'
    );
    stdout.write(`Tool state saved to: ${statePath}\n`);
  } catch (error) {
    stderr.write(`Warning: could not write tool state: ${error instanceof Error ? error.message : String(error)}\n`);
  }
  return 0;
}

async function runTestLive(argv, io) {
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;
  const env = io.env ?? process.env;
  const parsed = parseTestLiveArguments(argv);

  if (parsed.error) {
    stderr.write(`Error: ${parsed.error}\nRun "revenant --help" for usage.\n`);
    return 2;
  }

  if (parsed.help) {
    stdout.write(
      'Usage: revenant test-live <url> [--insecure]\n\n' +
        'Run the live test suite (test/live.test.js) against an authorized target URL.\n' +
        'Sets REVENANT_LIVE_URL to the URL, and REVENANT_LIVE_INSECURE=1 with --insecure.\n'
    );
    return 0;
  }

  if (parsed.url === null) {
    stderr.write(
      'Error: missing URL for test-live.\nRun "revenant --help" for usage.\n'
    );
    return 2;
  }

  let target;
  try {
    target = validateTarget(parsed.url);
  } catch (error) {
    if (error instanceof TargetError) {
      stderr.write(`Error: ${error.message}\n`);
      return 2;
    }
    throw error;
  }
  if (target.kind !== 'url') {
    stderr.write('Error: test-live requires an http:// or https:// URL.\n');
    return 2;
  }

  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const liveTestPath = path.join(repoRoot, 'test', 'live.test.js');
  const childEnv = { ...env, REVENANT_LIVE_URL: parsed.url.trim() };
  if (parsed.insecure) {
    childEnv.REVENANT_LIVE_INSECURE = '1';
  } else {
    delete childEnv.REVENANT_LIVE_INSECURE;
  }

  const spawnFn = typeof io.spawn === 'function' ? io.spawn : spawn;

  return await new Promise((resolve) => {
    let settled = false;
    const finish = (code) => {
      if (!settled) {
        settled = true;
        resolve(code);
      }
    };

    let child;
    try {
      child = spawnFn(process.execPath, ['--test', liveTestPath], {
        stdio: 'inherit',
        env: childEnv
      });
    } catch (error) {
      stderr.write(
        `Error: could not start live test suite: ${error instanceof Error ? error.message : String(error)}\n`
      );
      finish(1);
      return;
    }

    if (!child || typeof child.on !== 'function') {
      stderr.write('Error: could not start live test suite: invalid child process.\n');
      finish(1);
      return;
    }

    child.on('error', (error) => {
      stderr.write(
        `Error: could not start live test suite: ${error instanceof Error ? error.message : String(error)}\n`
      );
      finish(1);
    });
    child.on('close', (code, signal) => {
      if (typeof code === 'number') {
        finish(code);
      } else {
        if (signal) {
          stderr.write(`Error: live test suite terminated by signal ${signal}.\n`);
        }
        finish(1);
      }
    });
  });
}

function mergeAgentResults(deterministicResult, aiResult) {
  const deterministic =
    deterministicResult && typeof deterministicResult === 'object'
      ? deterministicResult
      : {};
  const ai = aiResult && typeof aiResult === 'object' ? aiResult : {};

  const findings = [];
  const seenFindingIds = new Set();
  for (const finding of [
    ...(Array.isArray(deterministic.findings) ? deterministic.findings : []),
    ...(Array.isArray(ai.findings) ? ai.findings : [])
  ]) {
    if (!finding || typeof finding !== 'object' || Array.isArray(finding)) {
      continue;
    }
    if (typeof finding.id === 'string' && finding.id !== '') {
      if (seenFindingIds.has(finding.id)) {
        continue;
      }
      seenFindingIds.add(finding.id);
    }
    findings.push(finding);
  }

  const verifications = [
    ...(Array.isArray(deterministic.verifications)
      ? deterministic.verifications
      : []),
    ...(Array.isArray(ai.verifications) ? ai.verifications : [])
  ];

  const summary = [
    typeof deterministic.summary === 'string' ? deterministic.summary.trim() : '',
    typeof ai.summary === 'string' ? ai.summary.trim() : ''
  ]
    .filter((part) => part !== '')
    .join(' ');

  const graph =
    ai.graph && typeof ai.graph === 'object' && !Array.isArray(ai.graph)
      ? ai.graph
      : deterministic.graph &&
          typeof deterministic.graph === 'object' &&
          !Array.isArray(deterministic.graph)
        ? deterministic.graph
        : undefined;

  return {
    summary,
    findings,
    ...(graph !== undefined ? { graph } : {}),
    verifications
  };
}

function createHybridAgent(deterministicAgent, aiAgent) {
  return async function hybridAgent(context) {
    const deterministicResult = await deterministicAgent(context);
    if (context?.step?.id !== 'report' && context?.step?.id !== 'proof') {
      return deterministicResult;
    }
    try {
      const aiResult = await aiAgent(context);
      return mergeAgentResults(deterministicResult, aiResult);
    } catch (error) {
      // A model/network failure must never discard deterministic exploit
      // findings and raw verification evidence already collected.
      const message =
        error instanceof Error ? error.message : String(error);
      const baseSummary =
        typeof deterministicResult?.summary === 'string'
          ? deterministicResult.summary
          : '';
      return {
        ...(deterministicResult && typeof deterministicResult === 'object'
          ? deterministicResult
          : {}),
        summary: `${baseSummary} AI report unavailable (${message}); deterministic results preserved.`.trim()
      };
    }
  };
}

function parseManagementArguments(argv) {
  let statePath = null;
  let once = false;
  let insecure = false;
  let help = false;
  let width = null;
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--once') {
      once = true;
      continue;
    }
    if (arg === '--insecure') {
      insecure = true;
      continue;
    }
    if (arg === '--help' || arg === '-h') {
      help = true;
      continue;
    }
    if (arg.startsWith('--width')) {
      const inline = arg.startsWith('--width=') ? arg.slice('--width='.length) : undefined;
      if (arg !== '--width' && inline === undefined) {
        return { error: `unknown option: ${arg}` };
      }
      if (inline !== undefined) {
        if (inline === '') {
          return { error: 'option --width requires a value.' };
        }
        width = inline;
        continue;
      }
      const next = argv[index + 1];
      if (next === undefined || next.startsWith('-')) {
        return { error: 'option --width requires a value.' };
      }
      width = next;
      index += 1;
      continue;
    }
    if (arg.startsWith('--state')) {
      const inline = arg.startsWith('--state=') ? arg.slice('--state='.length) : undefined;
      if (arg !== '--state' && inline === undefined) {
        return { error: `unknown option: ${arg}` };
      }
      if (inline !== undefined) {
        if (inline === '') {
          return { error: 'option --state requires a value.' };
        }
        statePath = inline;
        continue;
      }
      const next = argv[index + 1];
      if (next === undefined || next.startsWith('-')) {
        return { error: 'option --state requires a value.' };
      }
      statePath = next;
      index += 1;
      continue;
    }
    if (arg.startsWith('-')) {
      return { error: `unknown option: ${arg}` };
    }
    if (statePath !== null) {
      return { error: 'expected at most one state file.' };
    }
    statePath = arg;
  }
  return { statePath, once, insecure, help, width };
}

async function runStatusCommand(argv, io, { onceOnly = false } = {}) {
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;
  const parsed = parseManagementArguments(argv);
  if (parsed.error) {
    stderr.write(`Error: ${parsed.error}\nRun "revenant --help" for usage.\n`);
    return 2;
  }
  if (parsed.help) {
    stdout.write(
      'Usage: revenant status [--state <path>] [--width <n>]\n' +
        '       revenant dashboard --once [--state <path>] [--width <n>]\n\n' +
        'Print the one-shot management dashboard for a state file or the active operation.\n' +
        'The dashboard adapts to the terminal width; --width or REVENANT_WIDTH overrides it.\n'
    );
    return 0;
  }
  if (onceOnly && !parsed.once) {
    return 2;
  }
  return await showStatus({
    ...io,
    stdout,
    stderr,
    ...(parsed.statePath !== null ? { statePath: parsed.statePath } : {}),
    ...(parsed.width !== null ? { width: parsed.width } : {})
  });
}

/**
 * Run the CLI with injectable streams for testing.
 * Returns the process exit code.
 */
export async function run(argv, io = {}) {
  const stdin = io.stdin ?? process.stdin;
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;
  const env = io.env ?? process.env;

  if (argv.length > 0 && argv[0] === 'menu') {
    const parsed = parseManagementArguments(argv.slice(1));
    if (parsed.error) {
      stderr.write(`Error: ${parsed.error}\nRun "revenant --help" for usage.\n`);
      return 2;
    }
    if (parsed.help) {
      stdout.write(
        'Usage: revenant menu [--width <n>]\n       revenant dashboard [--width <n>]\n\n' +
          'Interactive management menu: start an operation (with plan approval), view status, stop it, or exit.\n' +
          'The dashboard adapts to the terminal width; --width or REVENANT_WIDTH overrides it.\n'
      );
      return 0;
    }
    return await runMenu({
      ...io,
      stdin,
      stdout,
      stderr,
      env,
      ...(parsed.statePath !== null ? { statePath: parsed.statePath } : {}),
      ...(parsed.width !== null ? { width: parsed.width } : {}),
      ...(parsed.insecure ? { insecure: true } : {})
    });
  }

  if (argv.length > 0 && argv[0] === 'dashboard') {
    const rest = argv.slice(1);
    if (rest.includes('--once')) {
      return await runStatusCommand(
        rest.filter((arg) => arg !== '--once'),
        { ...io, stdout, stderr, env },
        { onceOnly: false }
      );
    }
    const parsed = parseManagementArguments(rest);
    if (parsed.error) {
      stderr.write(`Error: ${parsed.error}\nRun "revenant --help" for usage.\n`);
      return 2;
    }
    if (parsed.help) {
      stdout.write(
        'Usage: revenant dashboard [--once] [--state <path>] [--width <n>]\n\n' +
          'Without --once, opens the interactive management menu (same as menu).\n' +
          'With --once, prints the one-shot status dashboard.\n' +
          'The dashboard adapts to the terminal width; --width or REVENANT_WIDTH overrides it.\n'
      );
      return 0;
    }
    return await runMenu({
      ...io,
      stdin,
      stdout,
      stderr,
      env,
      ...(parsed.statePath !== null ? { statePath: parsed.statePath } : {}),
      ...(parsed.width !== null ? { width: parsed.width } : {}),
      ...(parsed.insecure ? { insecure: true } : {})
    });
  }

  if (argv.length > 0 && argv[0] === 'status') {
    return await runStatusCommand(argv.slice(1), { ...io, stdout, stderr, env });
  }

  const reportArgs = findReportInvocation(argv);
  if (reportArgs !== null) {
    return runReport(reportArgs, { ...io, stdout, stderr });
  }

  if (
    argv.length === 1 &&
    (argv[0] === '--help' || argv[0] === 'help')
  ) {
    stdout.write(`${USAGE}\n`);
    return 0;
  }

  if (
    argv.length === 1 &&
    (argv[0] === '--version' || argv[0] === 'version')
  ) {
    stdout.write(`revenant ${VERSION}\n`);
    return 0;
  }

  if (argv.length > 0 && argv[0] === 'install') {
    return runInstall(argv.slice(1), { ...io, stdout, stderr, env });
  }

  if (argv.length > 0 && argv[0] === 'demo') {
    return await runDemo(argv.slice(1), { ...io, stdout, stderr, env });
  }

  if (argv.length > 0 && argv[0] === 'export') {
    return await runExport(argv.slice(1), { ...io, stdout, stderr });
  }

  if (argv.length > 0 && argv[0] === 'test-live') {
    return runTestLive(argv.slice(1), { ...io, stdout, stderr, env });
  }

  if (argv.length > 0 && argv[0] === 'tools') {
    return await runToolsCommand(argv.slice(1), { ...io, stdout, stderr, env }, env);
  }

  if (argv.length === 0) {
    stderr.write('Error: missing target URL or host.\nRun "revenant --help" for usage.\n');
    return 2;
  }

  let parsedArgs;
  try {
    parsedArgs = parseArguments(normalizeEngineAlias(argv));
  } catch (error) {
    parsedArgs = { error: error instanceof Error ? error.message : String(error) };
  }

  if (parsedArgs.missingTarget) {
    stderr.write('Error: missing target URL or host.\nRun "revenant --help" for usage.\n');
    return 2;
  }

  if (parsedArgs.error) {
    stderr.write(`Error: ${parsedArgs.error}\nRun "revenant --help" for usage.\n`);
    return 2;
  }

  const {
    engine,
    statePath,
    statePathExplicit,
    concurrency,
    workers,
    hints,
    goal,
    insecure,
    scopePath,
    targetArg
  } = parsedArgs.options;

  let target;
  try {
    target = validateTarget(targetArg);
  } catch (error) {
    if (error instanceof TargetError) {
      stderr.write(`Error: ${error.message}\n`);
      return 2;
    }
    throw error;
  }

  // Validate any engagement scope file BEFORE approval/network/LLM/tool activity.
  const cwd = typeof io.cwd === 'string' && io.cwd !== '' ? io.cwd : process.cwd();
  let scope = null;
  if (scopePath) {
    try {
      scope = await loadScopeFile(path.resolve(cwd, scopePath));
      assertTargetInScope(scope, target);
    } catch (error) {
      if (error instanceof ScopeError) {
        stderr.write(`Error: ${error.message}\n`);
        return 2;
      }
      throw error;
    }
  }

  stdout.write(`${BANNER}\n\n`);
  stdout.write('Target\n------\n');
  if (target.kind === 'host') {
    stdout.write(`  Host   : ${target.host} (network)\n`);
    if (target.port !== null && target.port !== undefined) {
      stdout.write(`  Port   : ${target.port}\n`);
    }
    if (target.cidr) {
      stdout.write(`  CIDR   : ${target.cidr}\n`);
    }
  } else {
    stdout.write(`  URL    : ${target.url}\n`);
    stdout.write(`  Origin : ${target.origin}\n`);
  }
  stdout.write('\n');
  stdout.write(`${generatePlan(target, scope ? { scope } : {})}\n\n`);
  if (scope) {
    stdout.write(`Authorization: ${scope.authorizationNote}\n`);
  }
  if (hints.length > 0) {
    stdout.write(`Hints (${hints.length}):\n`);
    for (const hint of hints) {
      stdout.write(`  - ${hint}\n`);
    }
  } else {
    stdout.write('Hints (0): none\n');
  }
  stdout.write(`Goal: ${goal}\n`);
  stdout.write(`AI workers: ${workers} (parallel fact-intent graph)\n\n`);

  const prompts = createPromptReader({ stdin, stdout });
  const decision = await prompts.ask(APPROVAL_PROMPT);

  stdout.write('\n');

  if (decision !== true) {
    prompts.close();
    if (decision === false) {
      stdout.write(`${outcomeMessage(false)}\n`);
      return 1;
    }
    stdout.write(`${outcomeMessage(null)}\n`);
    return 1;
  }

  if (io.env === undefined) {
    loadEnv({
      env,
      ...(io.envPath !== undefined ? { envPath: io.envPath } : {})
    });
  } else if (io.envPath !== undefined) {
    loadEnv({ env, envPath: io.envPath });
  }

  const isHostTarget = target.kind === 'host';
  if (
    (engine === 'deepseek' || engine === 'ai') &&
    !isHostTarget &&
    (typeof env.DEEPSEEK_API_KEY !== 'string' ||
      env.DEEPSEEK_API_KEY.trim() === '')
  ) {
    prompts.close();
    stderr.write(
      'Error: DEEPSEEK_API_KEY is missing. Set it in .env or the environment, or use --engine dummy for the offline proof.\n'
    );
    return 2;
  }

  const resolveModel = () =>
    (typeof env.DEEPSEEK_MODEL === 'string' && env.DEEPSEEK_MODEL.trim()) ||
    (typeof env.REVENANT_MODEL === 'string' && env.REVENANT_MODEL.trim()) ||
    undefined;

  let agent;
  try {
    if (engine === 'dummy') {
      agent = createDummyAgent();
    } else if (engine === 'web' || engine === 'exploit' || engine === 'scan') {
      const engineOptions = { insecureTls: insecure === true };
      let deterministicAgent;
      if (engine === 'web') {
        deterministicAgent = createWebEngine(engineOptions);
      } else if (engine === 'exploit') {
        deterministicAgent = createExploitEngine(engineOptions);
      } else {
        deterministicAgent = createScanEngine(engineOptions);
      }

      const rawKey = env.DEEPSEEK_API_KEY;
      if (
        (typeof io.aiAgent === 'function') ||
        (typeof rawKey === 'string' && rawKey.trim() !== '')
      ) {
        const autonomousAgent =
          typeof io.aiAgent === 'function'
            ? io.aiAgent
            : createAiEngine({
                apiKey: rawKey.trim(),
                model: resolveModel(),
                insecureTls: insecure === true,
                fetchImpl: io.fetchImpl ?? io.fetch,
                env,
                hints,
                goal,
                workers,
                concurrency,
                ...(typeof io.execFileImpl === 'function'
                  ? { execFileImpl: io.execFileImpl }
                  : {}),
                ...(typeof io.httpRequestImpl === 'function'
                  ? { httpRequestImpl: io.httpRequestImpl }
                  : {}),
                ...(typeof io.listKaliAdaptersImpl === 'function'
                  ? { listKaliAdaptersImpl: io.listKaliAdaptersImpl }
                  : {}),
                ...(io.aiEngineOptions && typeof io.aiEngineOptions === 'object'
                  ? io.aiEngineOptions
                  : {})
              });
        agent = createHybridAgent(deterministicAgent, autonomousAgent);
      } else {
        agent = deterministicAgent;
      }
    } else if (engine === 'ai' || engine === 'deepseek') {
      const rawKey = env.DEEPSEEK_API_KEY;
      const apiKey =
        typeof rawKey === 'string' ? rawKey.trim() : '';
      if (isHostTarget && apiKey === '') {
        // Host/network targets use deterministic DNS + nmap recon and
        // plain-English reporting, so no AI key or model call is required.
        agent = createDummyAgent();
      } else {
        const model = resolveModel();
        agent = createAiEngine({
          apiKey,
          model,
          insecureTls: insecure === true,
          fetchImpl: io.fetchImpl ?? io.fetch,
          env,
          hints,
          goal,
          workers,
          concurrency,
          ...(typeof io.execFileImpl === 'function'
            ? { execFileImpl: io.execFileImpl }
            : {}),
          ...(typeof io.httpRequestImpl === 'function'
            ? { httpRequestImpl: io.httpRequestImpl }
            : {}),
          ...(typeof io.listKaliAdaptersImpl === 'function'
            ? { listKaliAdaptersImpl: io.listKaliAdaptersImpl }
            : {}),
          ...(env.REVENANT_AI_MAX_TOOLS !== undefined
            ? { maxToolCalls: env.REVENANT_AI_MAX_TOOLS }
            : {}),
          ...(io.aiEngineOptions && typeof io.aiEngineOptions === 'object'
            ? io.aiEngineOptions
            : {})
        });
      }
    }
  } catch (error) {
    prompts.close();
    stderr.write(`Error: ${error instanceof Error ? error.message : String(error)}\n`);
    return 2;
  }

  stdout.write(`${outcomeMessage(true)}\n\n`);
  stdout.write('Dispatcher\n----------\n');
  stdout.write(`  engine=${engine}\n`);
  stdout.write(`  concurrency=${concurrency}\n`);
  stdout.write('  state=(unsaved; you will be asked to save at the end)\n');
  if (
    (engine === 'ai' ||
      engine === 'deepseek' ||
      engine === 'web' ||
      engine === 'exploit' ||
      engine === 'scan') &&
    insecure
  ) {
    stdout.write(
      '  Warning: TLS verification disabled by --insecure; use only with authorized targets.\n'
    );
  }
  stdout.write('\n');

  let result;
  const workingStatePath = path.join(
    os.tmpdir(),
    `revenant-progress-${process.pid}-${randomUUID()}.json`
  );
  try {
    result = await runDispatcher({
      target,
      plan: getStructuredPlan(),
      agent,
      statePath: workingStatePath,
      concurrency,
      engine,
      goal,
      onEvent: (event) => {
        const line = progressLine(event);
        if (line) {
          stdout.write(line);
        }
      }
    });
  } catch (error) {
    await unlink(workingStatePath).catch(() => {});
    prompts.close();
    stderr.write(`Error: ${error instanceof Error ? error.message : String(error)}\n`);
    return 1;
  }

  const { state, success } = result;
  if (scope) {
    state.scope = scope;
    state.authorizationNote = scope.authorizationNote;
  }
  const counts = { completed: 0, failed: 0, blocked: 0 };
  for (const step of Object.values(state.steps)) {
    if (counts[step.status] !== undefined) {
      counts[step.status] += 1;
    }
  }

  stdout.write(sectionHeader('Results'));
  stdout.write(
    `Final counts: ${counts.completed} completed, ${counts.failed} failed, ${counts.blocked} blocked. ` +
      `Findings: ${state.findings.length}.\n\n`
  );
  stdout.write(`${formatFindingsBySeverity(state.findings)}\n`);
  if (state.graph && typeof state.graph === 'object' && !Array.isArray(state.graph)) {
    stdout.write(`\n${formatGraphSummary(state.graph)}\n`);
  }
  stdout.write(sectionHeader('Plain-English results:'));
  stdout.write(`${formatPlainEnglishResults(state)}\n`);

  const saveDecision = await prompts.ask(SAVE_RUN_PROMPT);
  prompts.close();
  let savedStatePath = null;
  if (saveDecision === true) {
    try {
      savedStatePath = await saveRunStateFile(state, {
        requestedPath: statePath,
        explicit: statePathExplicit === true
      });
      stdout.write(`\nState saved to: ${savedStatePath}\n`);
    } catch (error) {
      await unlink(workingStatePath).catch(() => {});
      stderr.write(
        `Error: could not save state: ${
          error instanceof Error ? error.message : String(error)
        }\n`
      );
      return 1;
    }
  } else {
    stdout.write('\nRun not saved. State discarded; no state file was written.\n');
  }
  await unlink(workingStatePath).catch(() => {});

  stdout.write('\nNext steps\n----------\n');
  if (savedStatePath) {
    stdout.write('  - Review the findings above and confirm evidence in the saved state file.\n');
    stdout.write('  - Remediate confirmed issues, then re-run with a fresh --state path.\n');
  } else {
    stdout.write('  - Review the findings above; this run was not saved.\n');
    stdout.write('  - Re-run and answer yes to the save prompt if you want a state file.\n');
  }

  return success ? 0 : 1;
}

export { APPROVAL_PROMPT, NO_REQUESTS_STATEMENT, DEFAULT_STATE_PATH };
