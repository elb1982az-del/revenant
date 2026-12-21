import { execFile as defaultExecFile } from 'node:child_process';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import {
  computeStrictVerification,
  proofInResponse,
  redactText
} from '../web/strict-evidence.js';

const TOOL_TIMEOUT_MS = 20000;
const TOOL_MAX_BUFFER = 2 * 1024 * 1024;
const DEFAULT_WORDLIST = [
  'admin',
  'login',
  'robots.txt',
  '.env',
  'config.json',
  'backup.zip',
  '.git/HEAD',
  'server-status',
  'api',
  'api/users',
  'api/config',
  'health',
  'status'
];

const ANSI_RE = /\x1b\[[0-9;]*[A-Za-z]/g;
const stripAnsi = (value) => String(value ?? '').replace(ANSI_RE, '');
const short = (value, max = 240) => {
  const text = stripAnsi(value).replace(/\s+/g, ' ').trim();
  return text.length > max ? text.slice(0, max) : text;
};

export function normalizeToolTarget(target) {
  if (!target || typeof target !== 'object') {
    return null;
  }
  if (typeof target.url === 'string' && target.url.trim() !== '') {
    let parsed;
    try {
      parsed = new URL(target.url.trim());
    } catch {
      return null;
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    const host = parsed.hostname.replace(/^\[|\]$/g, '');
    return {
      kind: 'url',
      url: parsed.href,
      origin: parsed.origin,
      host,
      port: parsed.port ? Number(parsed.port) : parsed.protocol === 'https:' ? 443 : 80,
      protocol: parsed.protocol.replace(':', ''),
      hostHeader: parsed.host
    };
  }
  if (typeof target.host === 'string' && target.host.trim() !== '') {
    const rawHost = target.host.trim();
    const host = rawHost.replace(/^\[|\]$/g, '');
    const port = Number.isInteger(target.port) ? target.port : null;
    const protocol = port === 443 ? 'https' : 'http';
    const hostPort = port ? `${rawHost}:${port}` : rawHost;
    return {
      kind: 'host',
      host,
      port,
      cidr: typeof target.cidr === 'string' ? target.cidr : null,
      protocol,
      origin: `${protocol}://${hostPort}`,
      url: `${protocol}://${hostPort}/`,
      hostHeader: hostPort
    };
  }
  return null;
}

function isIpLike(host) {
  return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.includes(':');
}

function jsonLines(output) {
  const rows = [];
  for (const rawLine of stripAnsi(output).split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line.startsWith('{') && !line.startsWith('[')) continue;
    try {
      rows.push({ line, value: JSON.parse(line) });
    } catch {
      // not json
    }
  }
  return rows;
}

function findingCandidate(line, title, severity, description, extra = {}) {
  const proof = short(line, 240);
  if (!proof) return null;
  return {
    title,
    severity,
    description,
    proof,
    evidence: short(line, 300),
    ...extra
  };
}

function parseLines(output, matcher, makeFinding, limit = 12) {
  const findings = [];
  for (const rawLine of stripAnsi(output).split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const match = matcher(line);
    if (!match) continue;
    const finding = makeFinding(line, match);
    if (finding) findings.push(finding);
    if (findings.length >= limit) break;
  }
  return findings;
}

export const KALI_ADAPTERS = {
  nikto: {
    name: 'nikto',
    binary: 'nikto',
    description: 'Web server scanner (misconfigurations, dangerous files, headers)',
    timeoutMs: 30000,
    async buildArgs(info) {
      return ['-h', info.url, '-nointeractive', '-ask', 'no'];
    },
    parse(output) {
      return parseLines(
        output,
        (line) => /^\+[ \t]+(?!(?:Target IP|Target Host|Target Port|Target Name|Start Time|End Time|Number of hosts|Platform)\b)/i.test(line),
        (line) => findingCandidate(
          line,
          `nikto: ${short(line.replace(/^\+\s*/, ''), 120)}`,
          /OSVDB|CVE-|XSS|SQL|inject|traversal|exposed|allowed/i.test(line) ? 'medium' : 'low',
          'Nikto reported this web server observation in raw tool output.',
          { cwe: /XSS/i.test(line) ? 'CWE-79' : 'CWE-200' }
        )
      );
    }
  },

  sqlmap: {
    name: 'sqlmap',
    binary: 'sqlmap',
    description: 'SQL injection detection and DBMS fingerprinting',
    timeoutMs: 35000,
    async buildArgs(info) {
      return [
        '-u', info.url,
        '--batch',
        '--smart',
        '--level=1',
        '--risk=1',
        '--timeout=8',
        '--retries=0',
        '--threads=2',
        '--disable-coloring'
      ];
    },
    parse(output) {
      const findings = [];
      const lines = stripAnsi(output).split(/\r?\n/);
      const params = [];
      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (/^Parameter:\s*.+/i.test(line)) {
          params.push(short(line, 200));
        }
      }
      const types = [];
      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (/^Type:\s*.+/i.test(line)) types.push(short(line, 200));
      }
      for (const proof of params) {
        findings.push({
          title: `sqlmap: SQL injection parameter ${proof.replace(/^Parameter:\s*/i, '')}`,
          severity: 'high',
          description: `sqlmap identified an injectable parameter (${types.slice(0, 4).join('; ') || 'type truncated'}).`,
          proof,
          cwe: 'CWE-89',
          evidence: [proof, ...types.slice(0, 4)].join(' | ')
        });
      }
      return findings.slice(0, 6);
    }
  },

  whatweb: {
    name: 'whatweb',
    binary: 'whatweb',
    description: 'Web technology fingerprinting',
    timeoutMs: 15000,
    async buildArgs(info) {
      return ['--no-errors', '--color=never', '--max-threads=2', '-a', '1', info.url];
    },
    parse(output) {
      return parseLines(
        output,
        (line) => /\s\[[0-9]{3}(?:\s+[^\]]*)?\]/i.test(line) || /\bHTTPServer\[/i.test(line),
        (line) => findingCandidate(
          line,
          `whatweb: technology fingerprint ${short(line, 100)}`,
          'info',
          'WhatWeb reported observed web technology fingerprint data.',
          { cwe: null }
        ),
        6
      );
    }
  },

  wpscan: {
    name: 'wpscan',
    binary: 'wpscan',
    description: 'WordPress vulnerability scanner',
    timeoutMs: 30000,
    async buildArgs(info) {
      return [
        '--url', info.url,
        '--no-banner',
        '--disable-tls-checks',
        '--random-user-agent',
        '--max-threads', '2',
        '--format', 'json'
      ];
    },
    parse(output) {
      const findings = [];
      const text = stripAnsi(output).trim();
      let data = null;
      try {
        data = JSON.parse(text);
      } catch {
        data = null;
      }
      if (data && typeof data === 'object') {
        const interesting = Array.isArray(data.interesting_findings)
          ? data.interesting_findings
          : [];
        for (const item of interesting.slice(0, 8)) {
          if (!item || typeof item !== 'object') continue;
          const label = short(item.to_s || item.title || item.url || 'interesting finding', 160);
          if (!label || !text.includes(label)) continue;
          findings.push({
            title: `wpscan: ${label}`,
            severity: 'medium',
            description: 'WPScan reported an interesting finding for the WordPress target.',
            proof: label,
            cwe: 'CWE-200',
            evidence: label
          });
        }
        for (const plugin of Object.values(data.plugins || {})) {
          const vulns = Array.isArray(plugin?.vulnerabilities) ? plugin.vulnerabilities : [];
          for (const vuln of vulns.slice(0, 6)) {
            const title = short(vuln?.title || '', 200);
            if (!title || !text.includes(title)) continue;
            findings.push({
              title: `wpscan vulnerability: ${title}`,
              severity: 'high',
              description: 'WPScan reported a known vulnerability in a discovered WordPress component.',
              proof: title,
              cwe: 'CWE-1395',
              evidence: title
            });
          }
        }
      }
      if (findings.length === 0) {
        return parseLines(
          output,
          (line) => /^\[!\]|^\+ /i.test(line),
          (line) => findingCandidate(
            line,
            `wpscan: ${short(line.replace(/^\[!\]|^\+/, ''), 120)}`,
            'medium',
            'WPScan reported an observation in raw output.',
            { cwe: 'CWE-200' }
          ),
          6
        );
      }
      return findings.slice(0, 10);
    }
  },

  ffuf: {
    name: 'ffuf',
    binary: 'ffuf',
    description: 'Fast web content discovery (directories/files)',
    timeoutMs: 20000,
    needsWordlist: true,
    async buildArgs(info, options, ctx) {
      return [
        '-u', `${info.origin}/FUZZ`,
        '-w', ctx.wordlistPath,
        '-mc', '200,204,301,302,307,401,403',
        '-t', '10',
        '-rate', '20',
        '-timeout', '5',
        '-s',
        '-json'
      ];
    },
    parse(output) {
      const findings = [];
      for (const row of jsonLines(output)) {
        const v = row.value;
        if (!v || typeof v !== 'object') continue;
        const status = Number(v.status);
        if (!Number.isInteger(status) || status < 200 || status >= 500) continue;
        const url = String(v.url || v.input?.FUZZ || '');
        const line = short(row.line, 300);
        const stableMatch =
          row.line.match(/"url"\s*:\s*"[^"]*"/) ||
          row.line.match(/"status"\s*:\s*\d+/);
        const proof = stableMatch ? stableMatch[0] : line;
        let discoveredPath = short(v.input?.FUZZ || url, 100);
        try {
          discoveredPath = new URL(url).pathname || discoveredPath;
        } catch {
          // keep raw value
        }
        findings.push({
          title: `ffuf: HTTP ${status} ${discoveredPath}`,
          severity: status === 200 ? 'low' : 'info',
          description: 'ffuf discovered a web path from the bounded wordlist.',
          proof,
          cwe: 'CWE-200',
          evidence: line,
          url
        });
        if (findings.length >= 12) break;
      }
      return findings;
    }
  },

  gobuster: {
    name: 'gobuster',
    binary: 'gobuster',
    description: 'Directory/file discovery',
    timeoutMs: 20000,
    needsWordlist: true,
    async buildArgs(info, options, ctx) {
      return ['dir', '-u', `${info.origin}/`, '-w', ctx.wordlistPath, '-q', '-t', '10', '--timeout', '5s', '-k'];
    },
    parse(output) {
      return parseLines(
        output,
        (line) => /^\/\S+.*\(Status:\s*\d{3}\)/i.test(line),
        (line) => findingCandidate(
          line,
          `gobuster: ${short(line, 120)}`,
          'low',
          'Gobuster discovered a path within the bounded wordlist.',
          { cwe: 'CWE-200' }
        ),
        12
      );
    }
  },

  dirb: {
    name: 'dirb',
    binary: 'dirb',
    description: 'Web content scanner',
    timeoutMs: 20000,
    needsWordlist: true,
    async buildArgs(info, options, ctx) {
      return [info.origin, ctx.wordlistPath, '-S', '-r', '-z'];
    },
    parse(output) {
      return parseLines(
        output,
        (line) => /^\+ /.test(line) && /CODE:\s*\d{3}/i.test(line),
        (line) => findingCandidate(
          line,
          `dirb: ${short(line.replace(/^\+\s*/, ''), 120)}`,
          'low',
          'dirb discovered a path within the bounded wordlist.',
          { cwe: 'CWE-200' }
        ),
        12
      );
    }
  },

  hydra: {
    name: 'hydra',
    binary: 'hydra',
    description: 'Online credential testing (requires explicit username/userlist and password/passwordlist options)',
    timeoutMs: 25000,
    async buildArgs(info, options) {
      const service = typeof options.service === 'string' && options.service.trim()
        ? options.service.trim()
        : 'http-get';
      const username = typeof options.username === 'string' ? options.username.trim() : '';
      const password = typeof options.password === 'string' ? options.password : '';
      const userList = typeof options.userlist === 'string' ? options.userlist.trim() : '';
      const passList = typeof options.passwordlist === 'string' ? options.passwordlist.trim() : '';
      if ((!username && !userList) || (!password && !passList)) {
        return {
          skip: true,
          reason: 'hydra requires explicit username/userlist and password/passwordlist options; no credential brute force was run automatically.'
        };
      }
      const args = [];
      if (username) args.push('-l', username);
      else args.push('-L', userList);
      if (password) args.push('-p', password);
      else args.push('-P', passList);
      args.push('-t', '4', '-f', '-V', `${service}://${info.hostHeader}`);
      return args;
    },
    parse(output) {
      return parseLines(
        output,
        (line) => /\bhost:\s*\S+\s+login:\s*\S+/i.test(line),
        (line) => {
          const match = /host:\s*(\S+)\s+login:\s*(\S+)/i.exec(line);
          const proof = match ? `host: ${match[1]} login: ${match[2]}` : short(line, 160);
          return {
            title: `hydra: valid credentials found for ${match ? match[2] : 'account'}`,
            severity: 'high',
            description: 'Hydra reported a successful login (password value redacted).',
            proof,
            cwe: 'CWE-307',
            evidence: proof
          };
        },
        4
      );
    }
  },

  nuclei: {
    name: 'nuclei',
    binary: 'nuclei',
    description: 'Template-driven vulnerability scanner',
    timeoutMs: 35000,
    async buildArgs(info) {
      return [
        '-u', info.url,
        '-jsonl',
        '-silent',
        '-no-color',
        '-timeout', '10',
        '-retries', '0',
        '-rate-limit', '20',
        '-severity', 'low,medium,high,critical'
      ];
    },
    parse(output) {
      const findings = [];
      for (const row of jsonLines(output)) {
        const v = row.value;
        if (!v || typeof v !== 'object') continue;
        const templateId = String(v['template-id'] || v.templateID || 'template');
        const infoObj = v.info && typeof v.info === 'object' ? v.info : {};
        const severity = String(infoObj.severity || 'medium').toLowerCase();
        const matchedAt = String(v['matched-at'] || v.matched || v.url || '');
        const line = short(row.line, 300);
        const stableMatch = row.line.match(/"(?:matched-at|template-id)"\s*:\s*"[^"]*"/);
        const proofInLine = stableMatch ? stableMatch[0] : short(`"template-id":"${templateId}"`, 200);
        const name = short(infoObj.name || templateId, 120);
        findings.push({
          title: `nuclei: ${name}${matchedAt ? ` at ${short(matchedAt, 100)}` : ''}`,
          severity: ['critical', 'high', 'medium', 'low', 'info'].includes(severity) ? severity : 'medium',
          description: `Nuclei matched template ${templateId} on the target.`,
          proof: proofInLine,
          cwe: Array.isArray(infoObj.classification?.['cwe-id']) && infoObj.classification['cwe-id'][0]
            ? String(infoObj.classification['cwe-id'][0])
            : 'CWE-200',
          evidence: line,
          url: matchedAt
        });
        if (findings.length >= 10) break;
      }
      return findings;
    }
  },

  subfinder: {
    name: 'subfinder',
    binary: 'subfinder',
    description: 'Passive subdomain enumeration',
    timeoutMs: 20000,
    async buildArgs(info) {
      if (isIpLike(info.host)) {
        return { skip: true, reason: 'subfinder requires a domain name, not an IP address.' };
      }
      return ['-d', info.host, '-silent', '-timeout', '10', '-max-time', '12'];
    },
    parse(output, ctx) {
      return parseLines(
        output,
        (line) => /^[A-Za-z0-9_*-]+(?:\.[A-Za-z0-9_*-]+)+$/.test(line),
        (line) => findingCandidate(
          line,
          `subfinder: subdomain ${short(line, 120)}`,
          'info',
          'Subfinder discovered a subdomain from passive sources.',
          { cwe: null }
        ),
        15
      );
    }
  },

  httpx: {
    name: 'httpx',
    binary: 'httpx',
    description: 'HTTP probing, status/title/technology fingerprint',
    timeoutMs: 15000,
    async buildArgs(info) {
      return [
        '-u', info.url,
        '-silent',
        '-json',
        '-status-code',
        '-title',
        '-tech-detect',
        '-web-server',
        '-timeout', '8',
        '-retries', '0'
      ];
    },
    parse(output) {
      const findings = [];
      for (const row of jsonLines(output)) {
        const v = row.value;
        if (!v || typeof v !== 'object') continue;
        const status = Number(v.status_code ?? v.statusCode ?? 0);
        const url = String(v.url || v.input || '');
        const title = short(v.title || '', 80);
        const tech = Array.isArray(v.tech) ? v.tech.slice(0, 6).join(', ') : String(v.tech || '');
        const line = short(row.line, 300);
        const stableMatch = row.line.match(/"(?:url|input)"\s*:\s*(?:"[^"]*"|\{[^}]*\})/);
        const proof = stableMatch ? stableMatch[0] : line;
        findings.push({
          title: `httpx: HTTP ${status} ${short(url, 120)}${title ? ` — ${title}` : ''}`,
          severity: 'info',
          description: `httpx observed HTTP ${status}${title ? ` with title "${title}"` : ''}${tech ? `; technologies: ${tech}` : ''}.`,
          proof,
          cwe: null,
          evidence: line,
          url
        });
        if (findings.length >= 6) break;
      }
      if (findings.length === 0) {
        return parseLines(
          output,
          (line) => /^https?:\/\//.test(line),
          (line) => findingCandidate(
            line,
            `httpx: ${short(line, 120)}`,
            'info',
            'httpx observed an HTTP response.',
            { cwe: null }
          ),
          4
        );
      }
      return findings;
    }
  },

  katana: {
    name: 'katana',
    binary: 'katana',
    description: 'Web crawler and endpoint discovery',
    timeoutMs: 20000,
    async buildArgs(info) {
      return ['-u', info.url, '-silent', '-d', '1', '-timeout', '8', '-jsonl', '-no-color', '-jc'];
    },
    parse(output) {
      const findings = [];
      const seen = new Set();
      for (const row of jsonLines(output)) {
        const v = row.value;
        if (!v || typeof v !== 'object') continue;
        const endpoint = String(v.endpoint || v.url || v.request?.endpoint || '');
        if (!endpoint || seen.has(endpoint)) continue;
        seen.add(endpoint);
        const line = short(row.line, 300);
        const stableMatch = row.line.match(/"(?:endpoint|url)"\s*:\s*"[^"]*"/);
        const proof = stableMatch ? stableMatch[0] : line;
        findings.push({
          title: `katana: crawled endpoint ${short(endpoint, 120)}`,
          severity: 'info',
          description: 'Katana crawled/discovered a same-scope endpoint.',
          proof,
          cwe: null,
          evidence: line,
          url: endpoint
        });
        if (findings.length >= 12) break;
      }
      if (findings.length === 0) {
        return parseLines(
          output,
          (line) => /^https?:\/\//.test(line),
          (line) => findingCandidate(
            line,
            `katana: crawled endpoint ${short(line, 120)}`,
            'info',
            'Katana discovered an endpoint.',
            { cwe: null }
          ),
          12
        );
      }
      return findings;
    }
  },

  dnsx: {
    name: 'dnsx',
    binary: 'dnsx',
    description: 'DNS resolution and record probing',
    timeoutMs: 15000,
    async buildArgs(info) {
      return ['-d', info.host, '-a', '-resp', '-silent'];
    },
    parse(output) {
      return parseLines(
        output,
        (line) => /\b(?:A|AAAA|CNAME|MX|NS|TXT)\b/i.test(line) || /\[[0-9a-f:.]+\]/i.test(line),
        (line) => findingCandidate(
          line,
          `dnsx: DNS record ${short(line, 120)}`,
          'info',
          'dnsx resolved a DNS record for the target host.',
          { cwe: null }
        ),
        12
      );
    }
  },

  tlsx: {
    name: 'tlsx',
    binary: 'tlsx',
    description: 'TLS certificate and configuration probing',
    timeoutMs: 15000,
    async buildArgs(info) {
      return ['-u', info.host, '-silent', '-json'];
    },
    parse(output) {
      const findings = [];
      for (const row of jsonLines(output)) {
        const v = row.value;
        if (!v || typeof v !== 'object') continue;
        const host = short(v.host || v.input || '', 100);
        const port = v.port ? `:${v.port}` : '';
        const line = short(row.line, 300);
        const cert = v.certificate || v.subject_cn || v.subjectAN || '';
        const stableMatch = row.line.match(/"(?:host|input)"\s*:\s*"[^"]*"/);
        const proof = stableMatch ? stableMatch[0] : line;
        findings.push({
          title: `tlsx: TLS observation for ${host}${port}`,
          severity: 'info',
          description: `tlsx observed TLS data${cert ? `: ${short(cert, 120)}` : ''}.`,
          proof,
          cwe: null,
          evidence: line
        });
        if (findings.length >= 6) break;
      }
      return findings;
    }
  },

  amass: {
    name: 'amass',
    binary: 'amass',
    description: 'Subdomain and asset enumeration',
    timeoutMs: 25000,
    async buildArgs(info) {
      if (isIpLike(info.host)) {
        return { skip: true, reason: 'amass requires a domain name, not an IP address.' };
      }
      return ['enum', '-passive', '-d', info.host, '-timeout', '10', '-silent'];
    },
    parse(output, ctx) {
      return parseLines(
        output,
        (line) => /^[A-Za-z0-9_*-]+(?:\.[A-Za-z0-9_*-]+)+$/.test(line),
        (line) => findingCandidate(
          line,
          `amass: asset ${short(line, 120)}`,
          'info',
          'Amass enumerated a domain asset.',
          { cwe: null }
        ),
        15
      );
    }
  },

  masscan: {
    name: 'masscan',
    binary: 'masscan',
    description: 'Fast bounded port scan of common ports',
    timeoutMs: 20000,
    async buildArgs(info) {
      const host = info.cidr || info.host;
      return [
        host,
        '-p', '80,443,8080,8443,22,3306,5432,6379',
        '--rate', '1000',
        '--wait', '2',
        '-oL', '-'
      ];
    },
    parse(output) {
      return parseLines(
        output,
        (line) => /^open\s+tcp\s+\d+\s+/i.test(line),
        (line) => findingCandidate(
          line,
          `masscan: ${short(line, 120)}`,
          'info',
          'Masscan observed an open TCP port on the authorized target.',
          { cwe: null }
        ),
        20
      );
    }
  },

  searchsploit: {
    name: 'searchsploit',
    binary: 'searchsploit',
    description: 'Local Exploit-DB search',
    timeoutMs: 15000,
    async buildArgs(info, options) {
      const query =
        typeof options.query === 'string' && options.query.trim() !== ''
          ? options.query.trim()
          : info.host;
      if (query.startsWith('-')) {
        return { skip: true, reason: 'searchsploit query must not start with "-".' };
      }
      return ['-j', query];
    },
    parse(output) {
      const text = stripAnsi(output).trim();
      let data = null;
      try {
        data = JSON.parse(text);
      } catch {
        data = null;
      }
      const findings = [];
      const results = data && Array.isArray(data.RESULTS_EXPLOIT)
        ? data.RESULTS_EXPLOIT
        : [];
      for (const item of results.slice(0, 8)) {
        const title = short(item?.Title || '', 160);
        if (!title || !text.includes(title)) continue;
        const edb = String(item?.['EDB-ID'] || item?.EDBID || '');
        findings.push({
          title: `searchsploit: ${title}${edb ? ` (EDB-${edb})` : ''}`,
          severity: 'medium',
          description: 'Exploit-DB has a local exploit entry matching the search query.',
          proof: title,
          cwe: null,
          evidence: `${title}${edb ? ` | EDB-ID ${edb}` : ''}`
        });
      }
      return findings;
    }
  },

  msfconsole: {
    name: 'msfconsole',
    binary: 'msfconsole',
    description: 'Metasploit Framework module search',
    timeoutMs: 40000,
    async buildArgs(info, options) {
      const query =
        typeof options.query === 'string' && options.query.trim() !== ''
          ? options.query.trim()
          : info.host;
      if (query.startsWith('-') || /[;|&`$<>"\\]/.test(query)) {
        return { skip: true, reason: 'msfconsole query contains disallowed characters.' };
      }
      return ['-q', '-n', '-x', `search ${query}; exit`];
    },
    parse(output) {
      return parseLines(
        output,
        (line) => /^\s*\d+\s+(?:exploit|auxiliary|post|custom)\/\S+/i.test(line),
        (line) => findingCandidate(
          line,
          `msfconsole: ${short(line, 120)}`,
          'medium',
          'Metasploit Framework search returned a matching module.',
          { cwe: null }
        ),
        10
      );
    }
  },

  // ligolo-ng is a long-running tunneling tool for post-exploitation
  // (lateral/exfil/c2). It is exposed as a first-class `ligolo` worker tool
  // (start_proxy/stop_proxy/start_agent/stop_agent/status/command) rather than
  // run twice by the generic Kali adapter runner, so this entry advertises its
  // runtime availability and how to call it without producing tool findings.
  'ligolo-ng': {
    name: 'ligolo-ng',
    binary: 'ligolo-ng',
    description:
      'Tunneling/pivoting (ligolo-ng proxy/agent): use the ligolo tool with action start_proxy, stop_proxy, start_agent, stop_agent, status, or command',
    timeoutMs: 5000,
    mode: 'managed',
    async buildArgs(info) {
      return {
        skip: true,
        reason:
          'ligolo-ng is a long-running tunnel managed by the first-class ligolo worker tool (start_proxy/start_agent/status/command).'
      };
    },
    parse() {
      return [];
    }
  }
};

export const KALI_TOOL_NAMES = Object.freeze(Object.keys(KALI_ADAPTERS));

function toolTimeout(adapter, options) {
  const requested = Number(options?.timeoutMs);
  if (Number.isFinite(requested) && requested >= 500) {
    return Math.min(Math.max(Math.floor(requested), 500), 120000);
  }
  return adapter.timeoutMs || TOOL_TIMEOUT_MS;
}

function execTool(execFileImpl, binary, args, timeoutMs) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };
    let child;
    try {
      child = execFileImpl(
        binary,
        args,
        {
          timeout: timeoutMs,
          maxBuffer: TOOL_MAX_BUFFER,
          windowsHide: true,
          env: { ...process.env, NO_COLOR: '1', CLICOLOR: '0' }
        },
        (error, stdout, stderr) => {
          const out = typeof stdout === 'string' ? stdout : stdout ? String(stdout) : '';
          const err = typeof stderr === 'string' ? stderr : stderr ? String(stderr) : '';
          let exitCode = 0;
          let timedOut = false;
          let errorMessage = null;
          let code = null;
          if (error) {
            code = error.code ?? null;
            errorMessage = error.message || String(error);
            timedOut = error.killed === true || error.signal === 'SIGTERM' || /ETIMEDOUT/i.test(errorMessage);
            if (typeof error.code === 'number') exitCode = error.code;
            else if (typeof error.status === 'number') exitCode = error.status;
            else exitCode = 1;
          }
          done({
            exitCode,
            code,
            timedOut,
            errorMessage,
            stdout: out,
            stderr: err,
            spawnError: code && typeof code === 'string' ? code : null
          });
        }
      );
    } catch (error) {
      done({
        exitCode: 1,
        code: error?.code ?? null,
        timedOut: false,
        errorMessage: error instanceof Error ? error.message : String(error),
        stdout: '',
        stderr: '',
        spawnError: error?.code ?? 'EXEC_ERROR'
      });
    }
    if (child && child.stdin && typeof child.stdin.end === 'function') {
      try {
        child.stdin.end();
      } catch {
        // ignore stdin close errors
      }
    }
    if (child && typeof child.on === 'function') {
      child.on('error', (error) => {
        done({
          exitCode: 1,
          code: error?.code ?? null,
          timedOut: false,
          errorMessage: error instanceof Error ? error.message : String(error),
          stdout: '',
          stderr: '',
          spawnError: error?.code ?? 'EXEC_ERROR'
        });
      });
    }
  });
}

async function checkInstalled(execFileImpl, binary) {
  const result = await execTool(execFileImpl, 'which', [binary], 4000);
  return {
    installed: result.exitCode === 0 && result.stdout.trim() !== '',
    path: result.stdout.trim().split(/\r?\n/)[0] || null
  };
}

export async function listKaliAdapters({ execFileImpl, checkAvailability = true } = {}) {
  const execImpl = typeof execFileImpl === 'function' ? execFileImpl : defaultExecFile;
  const rows = [];
  for (const name of KALI_TOOL_NAMES) {
    const adapter = KALI_ADAPTERS[name];
    let installed = null;
    let pathValue = null;
    if (checkAvailability) {
      const status = await checkInstalled(execImpl, adapter.binary);
      installed = status.installed;
      pathValue = status.path;
    }
    rows.push({
      name,
      binary: adapter.binary,
      description: adapter.description,
      installed,
      path: pathValue
    });
  }
  return rows;
}

function normalizeOutputText(name, run) {
  let text = [run.stdout, run.stderr].filter(Boolean).join('\n');
  text = stripAnsi(text);
  text = redactText(text);
  if (name === 'hydra') {
    text = text.replace(/(password:\s*)\S+/gi, '$1[REDACTED]');
  }
  return text;
}

function redactArgsForEvidence(name, args) {
  if (name !== 'hydra') return [...args];
  const safe = [];
  for (let i = 0; i < args.length; i += 1) {
    safe.push(args[i]);
    if (args[i] === '-p' && i + 1 < args.length) {
      safe.push('[REDACTED]');
      i += 1;
    }
  }
  return safe;
}

function makeRunExchange(info, adapter, args, run, output) {
  const status =
    run.exitCode === 0
      ? 200
      : Number.isInteger(run.exitCode) && run.exitCode > 0
        ? 400 + Math.min(99, run.exitCode)
        : 500;
  return {
    request: {
      method: 'TOOL',
      url: `tool://${adapter.name}/${encodeURIComponent(info.url || info.host)}`,
      headers: {
        'x-tool': adapter.name,
        'x-tool-binary': adapter.binary,
        'x-tool-args': JSON.stringify(args)
      }
    },
    response: {
      status,
      headers: {
        'x-tool': adapter.name,
        'x-tool-exit-code': String(run.exitCode),
        'x-tool-timed-out': run.timedOut ? 'true' : 'false',
        'content-type': 'text/plain'
      },
      body: output
    }
  };
}

function shortHash(value) {
  return Buffer.from(String(value)).toString('hex').slice(0, 10);
}

/**
 * Run one Kali tool adapter. The tool is executed twice with identical bounded
 * arguments (after approval); a finding is recorded only when the SAME proof
 * snippet appears in the raw output of BOTH runs.
 */
export async function runKaliAdapter(name, target, options = {}) {
  const adapter = KALI_ADAPTERS[name];
  if (!adapter) {
    return {
      name,
      available: false,
      error: `Unknown Kali tool adapter: ${name}`,
      findings: [],
      output: ''
    };
  }
  if (adapter.mode === 'managed') {
    return {
      name: adapter.name,
      available: true,
      skipped: true,
      reason:
        adapter.description ||
        `${adapter.name} is managed by a first-class worker tool.`,
      findings: [],
      output: ''
    };
  }
  const info = normalizeToolTarget(target);
  if (!info) {
    return {
      name,
      available: false,
      error: 'A valid http(s) URL or host target is required.',
      findings: [],
      output: ''
    };
  }
  const execImpl =
    typeof options.execFileImpl === 'function' ? options.execFileImpl : defaultExecFile;

  const installed = await checkInstalled(execImpl, adapter.binary);
  if (!installed.installed) {
    return {
      name,
      available: false,
      error: `${adapter.name} is not installed or not on PATH; adapter skipped.`,
      findings: [],
      output: ''
    };
  }

  let tempDir = null;
  let wordlistPath = null;
  if (adapter.needsWordlist) {
    if (typeof options.wordlist === 'string' && options.wordlist.trim() !== '') {
      wordlistPath = options.wordlist.trim();
    } else {
      tempDir = await mkdtemp(path.join(os.tmpdir(), 'revenant-words-'));
      wordlistPath = path.join(tempDir, 'paths.txt');
      await writeFile(wordlistPath, `${DEFAULT_WORDLIST.join('\n')}\n`, 'utf8');
    }
  }

  try {
    const ctx = { info, wordlistPath, tempDir };
    const built = await adapter.buildArgs(info, options, ctx);
    if (built && typeof built === 'object' && built.skip === true) {
      return {
        name: adapter.name,
        available: true,
        skipped: true,
        reason: built.reason || 'adapter skipped',
        findings: [],
        output: ''
      };
    }
    const args = Array.isArray(built) ? built.map((item) => String(item)) : [];
    const timeoutMs = toolTimeout(adapter, options);
    const run1 = await execTool(execImpl, adapter.binary, args, timeoutMs);
    if (run1.spawnError === 'ENOENT') {
      return {
        name: adapter.name,
        available: false,
        error: `${adapter.name} is not installed or not on PATH; adapter skipped.`,
        findings: [],
        output: ''
      };
    }
    const output1 = normalizeOutputText(adapter.name, run1);
    const firstCandidates =
      typeof adapter.parse === 'function' ? adapter.parse(output1, ctx) : [];
    if (!Array.isArray(firstCandidates) || firstCandidates.length === 0) {
      return {
        name: adapter.name,
        available: true,
        findings: [],
        output: output1.slice(0, 6000),
        exitCode: run1.exitCode,
        note: run1.timedOut
          ? `${adapter.name} timed out after ${timeoutMs}ms`
          : `${adapter.name} produced no parsed proof lines.`
      };
    }

    const run2 = await execTool(execImpl, adapter.binary, args, timeoutMs);
    const output2 = normalizeOutputText(adapter.name, run2);
    const safeArgs = redactArgsForEvidence(adapter.name, args);
    const firstExchange = makeRunExchange(info, adapter, safeArgs, run1, output1);
    const secondExchange = makeRunExchange(info, adapter, safeArgs, run2, output2);
    const findings = [];
    const dropped = [];
    const seenTitles = new Set();

    for (const candidate of firstCandidates) {
      if (!candidate || typeof candidate.proof !== 'string' || candidate.proof === '') {
        continue;
      }
      const proof = { type: 'body-includes', snippet: candidate.proof };
      const firstMatch = proofInResponse(proof, firstExchange.response);
      const secondMatch = proofInResponse(proof, secondExchange.response);
      if (!firstMatch.matched || !secondMatch.matched) {
        dropped.push({
          title: candidate.title,
          proof: candidate.proof,
          reason: !secondMatch.matched
            ? 'Second tool run did not reproduce the raw proof snippet.'
            : 'Proof was not present in first raw output.'
        });
        continue;
      }
      const verification = computeStrictVerification({
        first: firstExchange,
        second: secondExchange,
        proof
      });
      if (!verification.verified) {
        dropped.push({
          title: candidate.title,
          proof: candidate.proof,
          reason: verification.reason || 'Strict tool verification failed.'
        });
        continue;
      }
      const title =
        typeof candidate.title === 'string' && candidate.title.trim() !== ''
          ? candidate.title.trim()
          : `${adapter.name} finding`;
      if (seenTitles.has(title)) continue;
      seenTitles.add(title);
      const id = `tool-${adapter.name}-${shortHash(candidate.proof)}`;
      const targetUrl = info.url || `${info.protocol}://${info.host}`;
      const finding = {
        id,
        title,
        severity: candidate.severity || 'info',
        description:
          candidate.description ||
          `${adapter.name} raw output provided reproducible proof.`,
        evidence: `[${adapter.name}] exit=${run1.exitCode}; proof: ${candidate.evidence || candidate.proof}`,
        target: targetUrl,
        url: candidate.url || targetUrl,
        method: 'TOOL',
        status: verification.raw.first.response.status,
        source: 'tool',
        tool: adapter.name,
        command: { binary: adapter.binary, args: safeArgs },
        proof: { observed: candidate, matched_snippet: candidate.proof },
        raw_evidence: verification.raw.first,
        verified: true,
        verification,
        synthetic: false,
        confirmed: true,
        ...(candidate.cwe ? { cwe: candidate.cwe } : {})
      };
      findings.push(finding);
    }

    return {
      name: adapter.name,
      available: true,
      findings,
      dropped,
      output: output1.slice(0, 6000),
      exitCode: run1.exitCode,
      timeoutMs,
      runs: 2,
      proof: {
        raw_output_first: output1.slice(0, 8000),
        raw_output_second: output2.slice(0, 8000)
      }
    };
  } finally {
    if (tempDir) {
      await rm(tempDir, { recursive: true, force: true }).catch(() => {});
    }
  }
}

export function toolPlanLines(rows) {
  return rows.map((row) => {
    const status = row.installed === false ? 'MISSING' : row.installed === true ? 'installed' : 'adapter';
    return `  ${row.name.padEnd(12)} ${status.padEnd(9)} ${row.description}`;
  });
}
