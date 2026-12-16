import { execFile as defaultExecFile } from 'node:child_process';
import dns from 'node:dns';
import { createHash } from 'node:crypto';
import { isIP } from 'node:net';

export const NETWORK_SCAN_TYPES = Object.freeze({
  quick: Object.freeze(['-F', '-T4']),
  standard: Object.freeze(['--top-ports', '1000', '-T3']),
  full: Object.freeze(['-p', '-']),
  stealth: Object.freeze(['--top-ports', '100', '-T1'])
});

export const DEFAULT_SCAN_TYPE = 'quick';
export const DEFAULT_DNS_TIMEOUT_MS = 5000;
export const DEFAULT_SCAN_TIMEOUT_MS = 120000;
export const DEFAULT_MAX_OUTPUT_BYTES = 512 * 1024;
const MAX_RECORDS = 100;
const MAX_PORTS = 500;
const MAX_EVIDENCE_LENGTH = 500;

function shortHash(value) {
  return createHash('sha256').update(String(value)).digest('hex').slice(0, 12);
}

function trimText(value, max = MAX_EVIDENCE_LENGTH) {
  const text = String(value ?? '').replace(/[\r\n]+/g, ' ').trim();
  return text.length > max ? `${text.slice(0, max - 3)}...` : text;
}

function validateToolHost(host, { allowCidr = false } = {}) {
  if (typeof host !== 'string') {
    return null;
  }
  const value = host.trim();
  if (value === '' || value.startsWith('-')) {
    return null;
  }
  const allowed = allowCidr
    ? /^[A-Za-z0-9._:[\]/-]+$/
    : /^[A-Za-z0-9._:[\]-]+$/;
  if (!allowed.test(value)) {
    return null;
  }
  return value;
}

function execFileResult(execFileImpl, command, args, options) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (result) => {
      if (!settled) {
        settled = true;
        resolve(result);
      }
    };
    try {
      const child = execFileImpl(command, args, options, (error, stdout, stderr) => {
        done({ error: error ?? null, stdout: stdout ?? '', stderr: stderr ?? '' });
      });
      if (child && typeof child.on === 'function') {
        child.on('error', (error) => {
          done({ error, stdout: '', stderr: '' });
        });
      }
    } catch (error) {
      done({ error, stdout: '', stderr: '' });
    }
  });
}

function errorMessage(error, stderr) {
  if (error && typeof error === 'object') {
    if (error.code === 'ENOENT') {
      return 'command not installed or not on PATH';
    }
    if (error.killed) {
      return 'command timed out';
    }
    if (typeof error.message === 'string' && error.message.trim() !== '') {
      return error.message.trim();
    }
  }
  const text = String(stderr ?? '').trim();
  return text !== '' ? text : 'command failed';
}

function dnsFinding(host, type, value, raw) {
  const evidence = trimText(raw);
  const description = `DNS lookup for ${host} returned ${type} record ${value}.`;
  return {
    id: `net-dns-${shortHash(`${host}|${type}|${value}`)}`,
    category: 'network',
    kind: 'dns-record',
    title: `DNS ${type} record for ${host}`,
    severity: 'info',
    description,
    evidence,
    synthetic: false,
    source: 'network',
    host,
    recordType: type,
    value
  };
}

function classifyRecord(line) {
  const value = line.trim();
  if (value === '') {
    return null;
  }
  const family = isIP(value);
  const type = family === 4 ? 'A' : family === 6 ? 'AAAA' : 'CNAME';
  return { type, value, raw: line.trim() };
}

/**
 * Resolve DNS records for a host using `dig +short` when available, falling
 * back to Node's dns.promises resolver. Never invokes a shell.
 */
export async function dnsLookup(hostInput, options = {}) {
  const host = validateToolHost(hostInput);
  if (!host) {
    return {
      host: String(hostInput ?? ''),
      available: false,
      records: [],
      findings: [],
      error: 'Invalid host for DNS lookup.'
    };
  }

  if (isIP(host) === 4 || isIP(host) === 6) {
    const type = isIP(host) === 4 ? 'A' : 'AAAA';
    const records = [{ type, value: host, raw: host }];
    return {
      host,
      available: true,
      records,
      findings: records.map((record) =>
        dnsFinding(host, record.type, record.value, record.raw)
      ),
      error: null
    };
  }

  const execFileImpl =
    typeof options.execFileImpl === 'function' ? options.execFileImpl : defaultExecFile;
  const timeoutMs =
    Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
      ? Math.floor(options.timeoutMs)
      : DEFAULT_DNS_TIMEOUT_MS;
  const dnsPromises = options.dnsPromises ?? dns.promises;

  const { error, stdout, stderr } = await execFileResult(
    execFileImpl,
    'dig',
    ['+short', host],
    {
      timeout: timeoutMs,
      maxBuffer: 64 * 1024,
      encoding: 'utf8',
      killSignal: 'SIGKILL'
    }
  );

  if (!error) {
    const records = [];
    for (const line of String(stdout).split(/\r?\n/).slice(0, MAX_RECORDS)) {
      if (line.trim() === '' || line.trim().startsWith(';')) {
        continue;
      }
      const record = classifyRecord(line);
      if (record) {
        records.push(record);
      }
    }
    return {
      host,
      available: true,
      records,
      findings: records.map((record) =>
        dnsFinding(host, record.type, record.value, record.raw)
      ),
      error: null
    };
  }

  if (error && error.code === 'ENOENT') {
    const records = [];
    let lastError = null;
    for (const [method, type] of [
      ['resolve4', 'A'],
      ['resolve6', 'AAAA']
    ]) {
      if (typeof dnsPromises?.[method] !== 'function') {
        continue;
      }
      try {
        const values = await dnsPromises[method](host);
        if (Array.isArray(values)) {
          for (const value of values) {
            if (records.length < MAX_RECORDS && typeof value === 'string' && value.trim() !== '') {
              records.push({ type, value: value.trim(), raw: value.trim() });
            }
          }
        }
      } catch (lookupError) {
        lastError = lookupError;
      }
    }
    const findings = records.map((record) =>
      dnsFinding(host, record.type, record.value, record.raw)
    );
    return {
      host,
      available: true,
      records,
      findings,
      error:
        records.length === 0 && lastError
          ? `dig unavailable and DNS resolution failed: ${
              lastError instanceof Error ? lastError.message : String(lastError)
            }`
          : null
    };
  }

  return {
    host,
    available: true,
    records: [],
    findings: [],
    error: `DNS lookup failed: ${errorMessage(error, stderr)}`
  };
}

const INTERESTING_PORTS = new Set([
  21, 22, 23, 25, 110, 111, 135, 139, 143, 389, 445, 512, 513, 514, 1433,
  1521, 2049, 2375, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 9200, 11211,
  27017
]);

const INTERESTING_SERVICES = /^(?:ftp|telnet|smtp|pop3|imap|microsoft-ds|netbios-ssn|ms-wbt-server|vnc|redis|mongodb|mysql|postgresql|ms-sql-s|memcached|docker|elasticsearch|rpcbind|nfs|ldap)/i;

function isInterestingService(port, service, version) {
  if (INTERESTING_PORTS.has(port)) {
    return true;
  }
  if (INTERESTING_SERVICES.test(service)) {
    return true;
  }
  // Version banners for cleartext admin/login services are worth a closer look.
  return /\b(?:telnet|ftp|vnc|rdp|smb|mysql|postgres|redis|mongo|memcached)\b/i.test(
    `${service} ${version}`
  );
}

/**
 * Parse plain nmap output into observed network findings.
 */
export function parseNmapOutput(output, host = 'target') {
  const findings = [];
  const seen = new Set();
  const lines = String(output ?? '').split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed === '') {
      continue;
    }
    const match = /^(\d{1,5})\/(tcp|udp)\s+open\s+(\S+)(?:\s+(.*))?$/i.exec(
      trimmed
    );
    if (!match) {
      continue;
    }
    const port = Number.parseInt(match[1], 10);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      continue;
    }
    const protocol = match[2].toLowerCase();
    const key = `${port}/${protocol}`;
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    const service = match[3];
    const version = (match[4] ?? '').trim();
    const severity = isInterestingService(port, service, version)
      ? 'medium'
      : 'info';
    const evidence = trimText(trimmed);
    const versionNote = version !== '' ? ` (${version})` : '';
    findings.push({
      id: `net-port-${shortHash(`${host}|${key}`)}`,
      category: 'network',
      kind: 'open-port',
      title: `Open ${port}/${protocol} ${service} on ${host}`,
      severity,
      description: `nmap directly observed port ${port}/${protocol} open on ${host} running ${service}${versionNote}.`,
      evidence,
      synthetic: false,
      source: 'network',
      host,
      port,
      protocol,
      service,
      ...(version !== '' ? { version } : {})
    });
    if (findings.length >= MAX_PORTS) {
      break;
    }
  }
  return findings;
}

export function buildNmapArgs(host, scanType = DEFAULT_SCAN_TYPE) {
  const base = NETWORK_SCAN_TYPES[scanType];
  if (!base) {
    return null;
  }
  return [...base, '-sV', '--open', host];
}

/**
 * Run nmap via execFile (no shell) with bounded timeout/output and parse open
 * ports/services into observed findings. Missing nmap returns a clear error.
 */
export async function portScan(hostInput, options = {}) {
  const host = validateToolHost(hostInput, { allowCidr: true });
  const scanType =
    typeof options.scanType === 'string' && options.scanType.trim() !== ''
      ? options.scanType.trim().toLowerCase()
      : DEFAULT_SCAN_TYPE;

  if (!host) {
    return {
      host: String(hostInput ?? ''),
      scanType,
      available: false,
      findings: [],
      output: '',
      error: 'Invalid host for network scan.'
    };
  }
  if (!NETWORK_SCAN_TYPES[scanType]) {
    return {
      host,
      scanType,
      available: false,
      findings: [],
      output: '',
      error: `Unknown scan type: ${scanType} (expected quick, standard, full, or stealth).`
    };
  }

  const execFileImpl =
    typeof options.execFileImpl === 'function' ? options.execFileImpl : defaultExecFile;
  const timeoutMs =
    Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
      ? Math.floor(options.timeoutMs)
      : DEFAULT_SCAN_TIMEOUT_MS;
  const maxOutputBytes =
    Number.isFinite(options.maxOutputBytes) && options.maxOutputBytes > 0
      ? Math.floor(options.maxOutputBytes)
      : DEFAULT_MAX_OUTPUT_BYTES;
  const args = buildNmapArgs(host, scanType);

  const { error, stdout, stderr } = await execFileResult(
    execFileImpl,
    'nmap',
    args,
    {
      timeout: timeoutMs,
      maxBuffer: maxOutputBytes,
      encoding: 'utf8',
      killSignal: 'SIGKILL'
    }
  );

  let output = typeof stdout === 'string' ? stdout : String(stdout ?? '');
  if (Buffer.byteLength(output, 'utf8') > maxOutputBytes) {
    output = Buffer.from(output, 'utf8').subarray(0, maxOutputBytes).toString('utf8');
  }
  const findings = parseNmapOutput(output, host);

  if (error) {
    if (error.code === 'ENOENT') {
      return {
        host,
        scanType,
        available: false,
        findings: [],
        output: '',
        error: 'nmap is not installed or not on PATH; network port scan skipped.'
      };
    }
    return {
      host,
      scanType,
      available: true,
      findings,
      output,
      error: `nmap scan failed: ${errorMessage(error, stderr)}`
    };
  }

  return {
    host,
    scanType,
    available: true,
    findings,
    output,
    error: null
  };
}

/**
 * Human-readable plain-English summary of network findings.
 */
export function summarizeNetworkFindings(findings, target = {}) {
  const list = Array.isArray(findings)
    ? findings.filter((finding) => finding && typeof finding === 'object')
    : [];
  const label = target.host || target.raw || target.cidr || 'the network target';
  if (list.length === 0) {
    return `Network assessment for ${label} completed; no DNS records or open ports were observed.`;
  }
  const lines = list.map((finding) => {
    const title = finding.title ?? finding.id ?? 'Network observation';
    const description =
      typeof finding.description === 'string' ? finding.description : '';
    const evidence =
      typeof finding.evidence === 'string' && finding.evidence !== ''
        ? finding.evidence
        : 'No additional evidence recorded.';
    return `- ${title}: ${description} Evidence: ${evidence}`;
  });
  return [
    `Network assessment for ${label} observed ${list.length} finding(s):`,
    ...lines
  ].join('\n');
}

/**
 * Run DNS lookup plus a quick nmap scan for a host/CIDR target and combine
 * the observed findings.
 */
export async function networkRecon(target, options = {}) {
  const host =
    typeof target === 'string'
      ? target
      : target?.host ?? target?.raw ?? '';
  const scanHost =
    typeof target === 'object' && target?.cidr ? target.cidr : host;
  const dns = await dnsLookup(host, options);
  const scan = await portScan(scanHost, options);
  const findings = [...dns.findings, ...scan.findings];
  const parts = [
    `Network recon on ${host} completed: ${dns.records.length} DNS record(s) and ${scan.findings.length} open port(s) observed.`
  ];
  if (dns.error) {
    parts.push(`DNS note: ${dns.error}`);
  }
  if (scan.error) {
    parts.push(`Scan note: ${scan.error}`);
  }
  return {
    summary: parts.join(' '),
    findings,
    dns,
    scan
  };
}

export function createNetworkReconAgent(options = {}) {
  return async function networkReconAgent(context) {
    const target = context?.target ?? {};
    const result = await networkRecon(target, options);
    return { summary: result.summary, findings: result.findings };
  };
}

function collectNetworkFindings(context) {
  const findings = [];
  const seen = new Set();
  for (const prerequisite of Array.isArray(context?.prerequisites)
    ? context.prerequisites
    : []) {
    if (!prerequisite || !Array.isArray(prerequisite.findings)) {
      continue;
    }
    for (const finding of prerequisite.findings) {
      if (!finding || typeof finding !== 'object' || Array.isArray(finding)) {
        continue;
      }
      if (finding.category !== 'network' && finding.source !== 'network') {
        continue;
      }
      const key =
        typeof finding.id === 'string' && finding.id !== ''
          ? finding.id
          : JSON.stringify([finding.title, finding.evidence]);
      if (seen.has(key)) {
        continue;
      }
      seen.add(key);
      findings.push({ ...finding });
    }
  }
  return findings;
}

export function createNetworkReportAgent() {
  return async function networkReportAgent(context) {
    const target = context?.target ?? {};
    const findings = collectNetworkFindings(context);
    return {
      summary: summarizeNetworkFindings(findings, target),
      findings
    };
  };
}

export { validateToolHost };
