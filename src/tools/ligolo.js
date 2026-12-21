import { spawn as defaultSpawn } from 'node:child_process';
import { mkdir, readFile, writeFile, appendFile, open } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { randomBytes } from 'node:crypto';

/**
 * First-class `ligolo` worker tool for the post-exploitation stages
 * (lateral/exfil/c2).
 *
 * The tool manages long-running `ligolo-ng proxy` and `ligolo-ng agent`
 * processes through the `/usr/bin/ligolo-ng` wrapper:
 *   ligolo-ng <agent|proxy> [flags]
 * The wrapper execs the real binary in argv form; we always call it via
 * spawn/execFile with an argument array (never a shell), validate every user
 * supplied addr/host:port strictly, detach the long-running process so tool
 * calls return immediately, record the pid and a log file under a per-run
 * directory, and kill every tracked child on run stop.
 */

export const LIGOLO_BINARY = 'ligolo-ng';
export const DEFAULT_PROXY_ADDR = '127.0.0.1:11601';
export const MAX_STATUS_LOG_LINES = 40;
export const MAX_LOG_LINE_CHARS = 400;

export const LIGOLO_ACTIONS = Object.freeze([
  'start_proxy',
  'stop_proxy',
  'status',
  'start_agent',
  'stop_agent',
  'command'
]);

const HOST_LABEL = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
const SHELL_META = /[\s\x00-\x1f\x7f;|&$`<>\\'"()*?{}!]/;

function parsePort(raw) {
  if (!/^\d{1,5}$/.test(raw)) return null;
  const port = Number.parseInt(raw, 10);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return port;
}

function isHostname(value) {
  if (typeof value !== 'string' || value === '' || value.length > 253) return false;
  const trimmed = value.endsWith('.') ? value.slice(0, -1) : value;
  if (trimmed === '') return false;
  return trimmed.split('.').every((label) => HOST_LABEL.test(label));
}

/**
 * Validate an `<addr|host>:<port>` value (IPv4, hostname, or `[IPv6]:port`).
 * Rejects anything with whitespace, shell metacharacters, credentials, or an
 * out-of-range port. Returns `{ ok: true, value }` or `{ ok: false, error }`.
 */
export function validateHostPort(raw, label = 'addr') {
  if (typeof raw !== 'string' || raw.trim() === '') {
    return { ok: false, error: `${label} must be a non-empty <host>:<port> string.` };
  }
  const value = raw.trim();
  if (value.startsWith('-')) {
    return { ok: false, error: `${label} must not start with "-".` };
  }
  if (SHELL_META.test(value)) {
    return { ok: false, error: `${label} contains disallowed whitespace or shell characters.` };
  }
  if (value.includes('@')) {
    return { ok: false, error: `${label} must not contain credentials.` };
  }

  if (value.startsWith('[')) {
    const match = /^\[([^\]]+)\]:(\d{1,5})$/.exec(value);
    if (!match || !match[1].includes(':')) {
      return { ok: false, error: `${label} must be a valid <host>:<port>.` };
    }
    const port = parsePort(match[2]);
    if (port === null) {
      return { ok: false, error: `${label} has an invalid port.` };
    }
    return { ok: true, value };
  }

  const colon = value.lastIndexOf(':');
  if (colon <= 0 || value.indexOf(':') !== colon) {
    return { ok: false, error: `${label} must be a valid <host>:<port>.` };
  }
  const host = value.slice(0, colon);
  const port = parsePort(value.slice(colon + 1));
  if (port === null) {
    return { ok: false, error: `${label} has an invalid port.` };
  }
  const ipv4 = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host);
  if (ipv4) {
    const octets = host.split('.').map((part) => Number.parseInt(part, 10));
    if (octets.some((octet) => octet > 255)) {
      return { ok: false, error: `${label} has an invalid IPv4 address.` };
    }
  } else if (!isHostname(host)) {
    return { ok: false, error: `${label} has an invalid host.` };
  }
  return { ok: true, value };
}

/** Build the exact argv passed to the ligolo-ng wrapper for a mode. */
export function buildLigoloArgv({ mode, addr = DEFAULT_PROXY_ADDR, ignoreCert = false } = {}) {
  if (mode === 'proxy') {
    return ['proxy', '-daemon', '-nobanner', '-selfcert', '-laddr', addr];
  }
  if (mode === 'agent') {
    const argv = ['agent', '-connect', addr];
    if (ignoreCert === true) argv.push('-ignore-cert');
    return argv;
  }
  throw new Error(`Unknown ligolo mode: ${String(mode)}`);
}

function shellQuote(value) {
  const text = String(value);
  if (/^[A-Za-z0-9_./:@\[\]-]+$/.test(text)) return text;
  return `'${text.replace(/'/g, `'\\''`)}'`;
}

export function formatLigoloCommand(argv) {
  return [LIGOLO_BINARY, ...argv].map(shellQuote).join(' ');
}

function readLogTailSync(logFile, maxLines = MAX_STATUS_LOG_LINES) {
  if (!logFile) return [];
  try {
    const text = readFileSync(logFile, 'utf8');
    const lines = text.split(/\r?\n/).filter((line) => line.trim() !== '');
    return lines
      .slice(-Math.max(1, maxLines))
      .map((line) =>
        line.length > MAX_LOG_LINE_CHARS
          ? `${line.slice(0, MAX_LOG_LINE_CHARS - 3)}...`
          : line
      );
  } catch {
    return [];
  }
}

function defaultIsAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error?.code === 'EPERM';
  }
}

function defaultKill(pid, signal) {
  try {
    process.kill(pid, signal);
    return true;
  } catch {
    return false;
  }
}

/**
 * Create a ligolo controller bound to a per-run directory. All side-effecting
 * dependencies are injectable for offline tests (spawnImpl, isAliveImpl,
 * killImpl, runDir, binary, now, waitImpl).
 */
export function createLigoloController({
  runDir,
  binary = LIGOLO_BINARY,
  spawnImpl = defaultSpawn,
  isAliveImpl = defaultIsAlive,
  killImpl = defaultKill,
  now = () => Date.now(),
  waitImpl = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  stopWaitMs = 150,
  defaultProxyAddr = DEFAULT_PROXY_ADDR
} = {}) {
  if (typeof runDir !== 'string' || runDir.trim() === '') {
    throw new Error('ligolo controller requires a run directory.');
  }
  const runDirectory = path.join(runDir, 'ligolo');
  const children = new Map(); // role ('proxy'|'agent') -> record
  const trackedPids = new Set(); // every spawned pid for cleanup
  const commandHistory = [];
  const state = {
    proxyAddr: defaultProxyAddr
  };
  let dirReady = false;

  async function ensureDir() {
    if (dirReady) return;
    await mkdir(runDirectory, { recursive: true });
    dirReady = true;
  }

  function pidAlive(pid) {
    return isAliveImpl(pid) === true;
  }

  function logPathFor(role) {
    return path.join(runDirectory, `${role}.log`);
  }

  function pidPathFor(role) {
    return path.join(runDirectory, `${role}.pid`);
  }

  async function spawnRole(role, argv, { label }) {
    await ensureDir();
    const logFile = logPathFor(role);
    const pidFile = pidPathFor(role);
    const command = formatLigoloCommand(argv);
    commandHistory.push({ at: now(), label, command, args: [...argv] });

    // Create/truncate the log file and obtain a writable fd for stdio.
    const outFd = await open(logFile, 'w');
    let child;
    try {
      child = spawnImpl(binary, argv, {
        detached: true,
        stdio: ['ignore', outFd.fd, outFd.fd],
        windowsHide: true,
        env: { ...process.env, NO_COLOR: '1', CLICOLOR: '0' }
      });
    } catch (error) {
      await outFd.close().catch(() => {});
      return {
        error: `Failed to spawn ligolo-ng ${role}: ${
          error instanceof Error ? error.message : String(error)
        }`
      };
    }
    await outFd.close().catch(() => {});

    if (!child || !Number.isInteger(child.pid) || child.pid <= 0) {
      return { error: `Failed to spawn ligolo-ng ${role}: no pid returned.` };
    }

    // Detach so the parent tool call returns immediately and the child is not
    // tied to the Node process lifetime; errors must never crash the run.
    if (typeof child.unref === 'function') {
      try {
        child.unref();
      } catch {
        // ignore
      }
    }
    if (typeof child.on === 'function') {
      child.on('error', () => {});
    }

    const pid = child.pid;
    const record = {
      role,
      pid,
      logFile,
      pidFile,
      command,
      args: [...argv],
      startedAt: new Date(now()).toISOString(),
      child
    };
    children.set(role, record);
    trackedPids.add(pid);
    try {
      await writeFile(pidFile, `${pid}\n`, 'utf8');
      await appendFile(logFile, `[liga-start] ${new Date(now()).toISOString()} ${command}\n`, 'utf8');
    } catch {
      // pid/log bookkeeping is best-effort; the record stays in memory
    }
    return {
      ok: true,
      action: role === 'proxy' ? 'start_proxy' : 'start_agent',
      role,
      pid,
      logFile,
      pidFile,
      command,
      args: [...argv]
    };
  }

  async function stopRole(role, action) {
    const record = children.get(role);
    const pidFile = pidPathFor(role);
    let pid = record?.pid ?? null;
    if (pid === null) {
      // Fall back to the persisted pid file so stop works across restarts.
      try {
        const raw = (await readFile(pidFile, 'utf8')).trim();
        const parsed = Number.parseInt(raw, 10);
        if (Number.isInteger(parsed) && parsed > 0) pid = parsed;
      } catch {
        return { ok: true, action, role, stopped: false, pid: null, detail: `No ${role} is running.` };
      }
    }
    if (!pidAlive(pid)) {
      children.delete(role);
      trackedPids.delete(pid);
      return { ok: true, action, role, stopped: false, pid, detail: `${role} ${pid} is not running.` };
    }
    killImpl(pid, 'SIGTERM');
    let stopped = false;
    const deadline = now() + stopWaitMs;
    while (now() <= deadline) {
      if (!pidAlive(pid)) {
        stopped = true;
        break;
      }
      if (typeof waitImpl === 'function') {
        await waitImpl(10);
      } else {
        break;
      }
    }
    if (!stopped && pidAlive(pid)) {
      killImpl(pid, 'SIGKILL');
      stopped = !pidAlive(pid);
    }
    if (stopped) {
      children.delete(role);
      trackedPids.delete(pid);
    }
    return {
      ok: true,
      action,
      role,
      stopped,
      pid,
      detail: stopped
        ? `Stopped ${role} process ${pid}.`
        : `Sent stop signal to ${role} process ${pid}.`
    };
  }

  function status() {
    const proxy = children.get('proxy') ?? null;
    const agent = children.get('agent') ?? null;
    const proxyPid = proxy?.pid ?? null;
    const agentPid = agent?.pid ?? null;
    const proxyRunning = proxyPid !== null && pidAlive(proxyPid);
    const agentRunning = agentPid !== null && pidAlive(agentPid);
    const proxyLog = proxy?.logFile ?? logPathFor('proxy');
    const agentLog = agent?.logFile ?? logPathFor('agent');
    return {
      ok: true,
      action: 'status',
      proxy: {
        running: proxyRunning,
        pid: proxyPid,
        addr: state.proxyAddr,
        logFile: proxyLog,
        lastLogLines: readLogTailSync(proxyLog)
      },
      agent: {
        running: agentRunning,
        pid: agentPid,
        logFile: agentLog,
        lastLogLines: readLogTailSync(agentLog)
      },
      proxyAddr: state.proxyAddr,
      commands: commandHistory.slice(-10).map((entry) => entry.command)
    };
  }

  function commandInfo(args) {
    const action = typeof args?.action === 'string' ? args.action : '';
    const requestedMode =
      action === 'start_agent' || action === 'stop_agent'
        ? 'agent'
        : args?.mode === 'agent'
          ? 'agent'
          : 'proxy';
    const suppliedAddr = args?.addr ?? args?.connect ?? args?.laddr;
    const addrValidation = validateHostPort(
      suppliedAddr ?? state.proxyAddr,
      args?.addr !== undefined ? 'addr' : args?.connect !== undefined ? 'connect' : 'addr'
    );
    if (!addrValidation.ok) {
      return { error: addrValidation.error };
    }
    const proxyAddrValidation = validateHostPort(
      args?.proxyAddr ?? (requestedMode === 'proxy' ? addrValidation.value : state.proxyAddr),
      'proxyAddr'
    );
    if (!proxyAddrValidation.ok) {
      return { error: proxyAddrValidation.error };
    }
    const ignoreCert = args?.ignoreCert === true || args?.ignore_cert === true;
    const proxyArgv = buildLigoloArgv({ mode: 'proxy', addr: proxyAddrValidation.value });
    const agentAddr =
      requestedMode === 'agent' ? addrValidation.value : proxyAddrValidation.value;
    const agentArgv = buildLigoloArgv({
      mode: 'agent',
      addr: agentAddr,
      ignoreCert
    });
    const entry = {
      at: now(),
      label: 'command',
      proxy: formatLigoloCommand(proxyArgv),
      agent: formatLigoloCommand(agentArgv),
      proxyArgv,
      agentArgv
    };
    commandHistory.push({
      at: entry.at,
      label: 'command',
      command: `${entry.proxy} ; ${entry.agent}`,
      args: [...proxyArgv]
    });
    return {
      ok: true,
      action: 'command',
      executed: false,
      proxy: entry.proxy,
      agent: entry.agent,
      proxyArgv,
      agentArgv,
      detail: 'Exact ligolo-ng commands for a manual pivot (no process started).'
    };
  }

  async function execute(args) {
    if (!args || typeof args !== 'object' || Array.isArray(args)) {
      return { error: 'ligolo arguments must be an object.' };
    }
    const action = typeof args.action === 'string' ? args.action.trim().toLowerCase() : '';
    if (!LIGOLO_ACTIONS.includes(action)) {
      return {
        error: `ligolo action must be one of: ${LIGOLO_ACTIONS.join(', ')}.`
      };
    }

    if (action === 'status') {
      return status();
    }
    if (action === 'command') {
      return commandInfo(args);
    }
    if (action === 'start_proxy') {
      const addrValidation = validateHostPort(
        args.addr ?? state.proxyAddr,
        'addr'
      );
      if (!addrValidation.ok) return { error: addrValidation.error };
      const existing = children.get('proxy');
      if (existing && pidAlive(existing.pid)) {
        return {
          ok: true,
          action,
          alreadyRunning: true,
          role: 'proxy',
          pid: existing.pid,
          logFile: existing.logFile,
          pidFile: existing.pidFile,
          command: existing.command
        };
      }
      state.proxyAddr = addrValidation.value;
      const argv = buildLigoloArgv({ mode: 'proxy', addr: addrValidation.value });
      return spawnRole('proxy', argv, { label: action });
    }
    if (action === 'stop_proxy') {
      return stopRole('proxy', action);
    }
    if (action === 'start_agent') {
      let connectValue;
      if (args.addr !== undefined || args.connect !== undefined) {
        const validation = validateHostPort(args.addr ?? args.connect, 'addr');
        if (!validation.ok) return { error: validation.error };
        connectValue = validation.value;
      } else {
        // Default: connect to the tracked proxy address (configured or started).
        const proxyRecord = children.get('proxy');
        const laddrIndex = proxyRecord ? proxyRecord.args.indexOf('-laddr') : -1;
        connectValue =
          proxyRecord && laddrIndex >= 0 && proxyRecord.args[laddrIndex + 1]
            ? proxyRecord.args[laddrIndex + 1]
            : state.proxyAddr;
      }
      if (args.ignoreCert !== undefined && typeof args.ignoreCert !== 'boolean') {
        return { error: 'ligolo ignoreCert must be a boolean.' };
      }
      const ignoreCert = args.ignoreCert === true || args.ignore_cert === true;
      const existing = children.get('agent');
      if (existing && pidAlive(existing.pid)) {
        return {
          ok: true,
          action,
          alreadyRunning: true,
          role: 'agent',
          pid: existing.pid,
          logFile: existing.logFile,
          pidFile: existing.pidFile,
          command: existing.command
        };
      }
      const argv = buildLigoloArgv({
        mode: 'agent',
        addr: connectValue,
        ignoreCert
      });
      return spawnRole('agent', argv, { label: action });
    }
    if (action === 'stop_agent') {
      return stopRole('agent', action);
    }
    return { error: `Unsupported ligolo action: ${action}` };
  }

  /** Kill every tracked child process (called on run stop / finally). */
  function cleanup() {
    const results = [];
    for (const pid of [...trackedPids]) {
      if (pidAlive(pid)) {
        killImpl(pid, 'SIGTERM');
        results.push({ pid, signal: 'SIGTERM' });
      }
      trackedPids.delete(pid);
    }
    for (const [role, record] of children) {
      record.child = null;
      children.delete(role);
    }
    return results;
  }

  return {
    execute,
    cleanup,
    status,
    remoteDir: runDirectory,
    getProxyAddr: () => state.proxyAddr,
    trackedPids: () => [...trackedPids]
  };
}

export function defaultLigoloRunDir({ stateDir = null, now = () => Date.now() } = {}) {
  const base =
    typeof stateDir === 'string' && stateDir.trim() !== ''
      ? stateDir
      : path.join(os.tmpdir(), 'revenant');
  const stamp = new Date(now()).toISOString().replace(/[:.]/g, '-');
  return path.join(base, `ligolo-run-${stamp}-${randomBytes(3).toString('hex')}`);
}

export default createLigoloController;
