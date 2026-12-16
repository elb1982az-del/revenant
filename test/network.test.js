import test from 'node:test';
import assert from 'node:assert/strict';
import {
  validateTarget,
  generatePlan,
  TargetError
} from '../src/plan.js';
import {
  NETWORK_SCAN_TYPES,
  buildNmapArgs,
  dnsLookup,
  parseNmapOutput,
  portScan,
  networkRecon,
  createNetworkReconAgent,
  createNetworkReportAgent,
  summarizeNetworkFindings
} from '../src/net/recon.js';
import { formatPlainEnglishResults } from '../src/web/plain-english.js';
import { createDummyAgent } from '../src/agents.js';
import { createWebEngine } from '../src/web/engine.js';
import { createExploitEngine } from '../src/web/exploit-engine.js';
import { createScanEngine } from '../src/web/scan-engine.js';
import { createAiEngine } from '../src/web/ai-engine.js';

function callbackExecFileStub(handler) {
  const calls = [];
  const execFile = (command, args, options, callback) => {
    calls.push({ command, args, options });
    const outcome = handler(command, args, options) ?? {};
    queueMicrotask(() => {
      if (outcome.throwError) {
        callback(outcome.throwError, '', '');
        return;
      }
      callback(
        outcome.error ?? null,
        outcome.stdout ?? '',
        outcome.stderr ?? ''
      );
    });
    return { on() {} };
  };
  return { execFile, calls };
}

function enoent(command) {
  const error = new Error(`${command} ENOENT`);
  error.code = 'ENOENT';
  return error;
}

const NMAP_SAMPLE = `Starting Nmap 7.94 ( https://nmap.org )
Nmap scan report for example.test (192.0.2.10)
Host is up (0.0100s latency).
Not shown: 997 filtered tcp ports (no-response)
PORT     STATE SERVICE     VERSION
22/tcp   open  ssh         OpenSSH 8.9p1 Ubuntu 3ubuntu0.1 (Ubuntu Linux; protocol 2.0)
80/tcp   open  http        nginx 1.24.0
443/tcp  open  https       nginx 1.24.0
3306/tcp open  mysql       MySQL 8.0.35
9999/tcp filtered unknown
Service detection performed.
`;

test('validateTarget accepts URLs, bare hosts, IPs, ports, IPv6, and CIDRs', () => {
  const url = validateTarget('https://example.test/path?x=1&y=2');
  assert.equal(url.kind, 'url');
  assert.equal(url.url, 'https://example.test/path?x=1&y=2');
  assert.equal(url.origin, 'https://example.test');
  assert.equal(url.protocol, 'https:');

  assert.deepEqual(validateTarget('example.test'), {
    kind: 'host',
    host: 'example.test',
    port: null,
    cidr: null,
    raw: 'example.test'
  });
  assert.deepEqual(validateTarget('192.0.2.10:8443'), {
    kind: 'host',
    host: '192.0.2.10',
    port: 8443,
    cidr: null,
    raw: '192.0.2.10:8443'
  });
  assert.deepEqual(validateTarget('[2001:db8::1]:443'), {
    kind: 'host',
    host: '2001:db8::1',
    port: 443,
    cidr: null,
    raw: '[2001:db8::1]:443'
  });
  assert.deepEqual(validateTarget('2001:db8::1'), {
    kind: 'host',
    host: '2001:db8::1',
    port: null,
    cidr: null,
    raw: '2001:db8::1'
  });
  assert.deepEqual(validateTarget('192.0.2.0/29'), {
    kind: 'host',
    host: '192.0.2.0',
    port: null,
    cidr: '192.0.2.0/29',
    raw: '192.0.2.0/29'
  });
  assert.deepEqual(validateTarget('2001:db8::/32'), {
    kind: 'host',
    host: '2001:db8::',
    port: null,
    cidr: '2001:db8::/32',
    raw: '2001:db8::/32'
  });
});

test('validateTarget rejects unsafe, credentialed, and invalid targets', () => {
  for (const input of [
    '',
    '   ',
    '-example.test',
    'example.test;id',
    'example.test|id',
    '192.0.2.10 && id',
    'user@example.test',
    'https://user:pass@example.test',
    'https://example.test;id',
    'ftp://example.test',
    'javascript:alert(1)',
    'example.test:99999',
    'example.test:abc',
    '[2001:db8::1',
    '192.0.2.0/33',
    '2001:db8::/129',
    '192.0.2.0/29/1'
  ]) {
    assert.throws(
      () => validateTarget(input),
      TargetError,
      `expected rejection: ${JSON.stringify(input)}`
    );
  }
});

test('generatePlan prints non-URL host and CIDR targets clearly', () => {
  const plan = generatePlan(validateTarget('192.0.2.10'));
  assert.match(plan, /^Target: 192\.0\.2\.10 \(network\)$/m);
  assert.ok(plan.includes('No requests have been sent.'));

  const cidrPlan = generatePlan(validateTarget('192.0.2.0/29'));
  assert.match(cidrPlan, /^Target: 192\.0\.2\.0 \(network\)$/m);
  assert.match(cidrPlan, /^CIDR: 192\.0\.2\.0\/29$/m);
});

test('dnsLookup parses dig +short records into observed network findings', async () => {
  const stub = callbackExecFileStub((command, args) => {
    assert.equal(command, 'dig');
    assert.deepEqual(args, ['+short', 'example.test']);
    return { stdout: '192.0.2.10\n2001:db8::10\nwww.example.test.\n' };
  });
  const result = await dnsLookup('example.test', {
    execFileImpl: stub.execFile,
    timeoutMs: 1000
  });
  assert.equal(result.error, null);
  assert.equal(result.available, true);
  assert.deepEqual(
    result.records.map((record) => [record.type, record.value]),
    [
      ['A', '192.0.2.10'],
      ['AAAA', '2001:db8::10'],
      ['CNAME', 'www.example.test.']
    ]
  );
  assert.equal(result.findings.length, 3);
  for (const finding of result.findings) {
    assert.equal(finding.category, 'network');
    assert.equal(finding.source, 'network');
    assert.equal(finding.synthetic, false);
    assert.equal(finding.severity, 'info');
    assert.equal(finding.kind, 'dns-record');
    assert.equal(finding.evidence, finding.value);
  }
  assert.equal(stub.calls.length, 1);
  assert.equal(stub.calls[0].options.timeout, 1000);
});

test('dnsLookup falls back to dns.promises when dig is unavailable', async () => {
  const stub = callbackExecFileStub(() => ({ error: enoent('dig') }));
  const result = await dnsLookup('example.test', {
    execFileImpl: stub.execFile,
    dnsPromises: {
      async resolve4() {
        return ['192.0.2.10'];
      },
      async resolve6() {
        return ['2001:db8::10'];
      }
    }
  });
  assert.equal(result.error, null);
  assert.deepEqual(
    result.records.map((record) => [record.type, record.value]),
    [
      ['A', '192.0.2.10'],
      ['AAAA', '2001:db8::10']
    ]
  );
  assert.equal(result.findings.length, 2);
  assert.ok(result.findings.every((finding) => finding.synthetic === false));

  const ipResult = await dnsLookup('192.0.2.10', { execFileImpl: stub.execFile });
  assert.equal(ipResult.records[0].type, 'A');
  assert.equal(ipResult.findings.length, 1);

  const invalid = await dnsLookup('--help', { execFileImpl: stub.execFile });
  assert.equal(invalid.available, false);
  assert.match(invalid.error, /Invalid host/i);
});

test('parseNmapOutput turns open ports and services into observed findings', () => {
  const findings = parseNmapOutput(NMAP_SAMPLE, 'example.test');
  assert.equal(findings.length, 4);
  const ssh = findings.find((finding) => finding.port === 22);
  assert.equal(ssh.category, 'network');
  assert.equal(ssh.source, 'network');
  assert.equal(ssh.synthetic, false);
  assert.equal(ssh.kind, 'open-port');
  assert.equal(ssh.protocol, 'tcp');
  assert.equal(ssh.service, 'ssh');
  assert.match(ssh.version, /OpenSSH/);
  assert.equal(ssh.severity, 'medium');
  assert.equal(
    ssh.evidence,
    '22/tcp   open  ssh         OpenSSH 8.9p1 Ubuntu 3ubuntu0.1 (Ubuntu Linux; protocol 2.0)'
  );

  const https = findings.find((finding) => finding.port === 443);
  assert.equal(https.severity, 'info');
  assert.equal(https.service, 'https');
  assert.equal(findings.some((finding) => finding.port === 9999), false);
});

test('buildNmapArgs and portScan use safe execFile argv for each profile', async () => {
  assert.deepEqual(NETWORK_SCAN_TYPES.quick, ['-F', '-T4']);
  assert.deepEqual(buildNmapArgs('192.0.2.10', 'quick'), [
    '-F',
    '-T4',
    '-sV',
    '--open',
    '192.0.2.10'
  ]);
  assert.deepEqual(buildNmapArgs('example.test', 'standard'), [
    '--top-ports',
    '1000',
    '-T3',
    '-sV',
    '--open',
    'example.test'
  ]);
  assert.deepEqual(buildNmapArgs('192.0.2.0/29', 'full'), [
    '-p',
    '-',
    '-sV',
    '--open',
    '192.0.2.0/29'
  ]);
  assert.deepEqual(buildNmapArgs('example.test', 'stealth'), [
    '--top-ports',
    '100',
    '-T1',
    '-sV',
    '--open',
    'example.test'
  ]);
  assert.equal(buildNmapArgs('example.test', 'bogus'), null);

  const stub = callbackExecFileStub((command, args, options) => {
    assert.equal(command, 'nmap');
    assert.deepEqual(args, ['-F', '-T4', '-sV', '--open', '192.0.2.10']);
    assert.equal(options.timeout, 5000);
    assert.equal(options.maxBuffer, 64 * 1024);
    return { stdout: NMAP_SAMPLE };
  });
  const result = await portScan('192.0.2.10', {
    scanType: 'quick',
    execFileImpl: stub.execFile,
    timeoutMs: 5000,
    maxOutputBytes: 64 * 1024
  });
  assert.equal(result.error, null);
  assert.equal(result.available, true);
  assert.equal(result.scanType, 'quick');
  assert.equal(result.findings.length, 4);
  assert.equal(stub.calls.length, 1);

  const unknown = await portScan('192.0.2.10', {
    scanType: 'turbo',
    execFileImpl: stub.execFile
  });
  assert.match(unknown.error, /Unknown scan type/i);
  assert.equal(stub.calls.length, 1);
});

test('portScan returns a clear error instead of crashing when nmap is missing', async () => {
  const stub = callbackExecFileStub(() => ({ error: enoent('nmap') }));
  const result = await portScan('192.0.2.10', {
    execFileImpl: stub.execFile
  });
  assert.equal(result.available, false);
  assert.deepEqual(result.findings, []);
  assert.match(result.error, /nmap is not installed/i);

  const badHost = await portScan('-T4', { execFileImpl: stub.execFile });
  assert.equal(badHost.available, false);
  assert.match(badHost.error, /Invalid host/i);
});

test('networkRecon combines DNS and scan findings and reports them in plain English', async () => {
  const bob = callbackExecFileStub((command, args) => {
    if (command === 'dig') {
      assert.deepEqual(args, ['+short', 'example.test']);
      return { stdout: '192.0.2.10\n' };
    }
    assert.equal(command, 'nmap');
    assert.ok(args.includes('-F'));
    assert.ok(args.includes('-T4'));
    return { stdout: NMAP_SAMPLE };
  });
  const result = await networkRecon(
    { kind: 'host', host: 'example.test', port: null, cidr: null, raw: 'example.test' },
    { execFileImpl: bob.execFile }
  );
  assert.equal(result.findings.length, 5);
  assert.ok(result.findings.every((finding) => finding.synthetic === false));
  assert.ok(result.findings.every((finding) => finding.source === 'network'));
  assert.match(result.summary, /1 DNS record\(s\) and 4 open port\(s\) observed/);

  const routeAgent = createNetworkReconAgent({ execFileImpl: bob.execFile });
  const routeResult = await routeAgent({
    target: { kind: 'host', host: 'example.test', port: null, cidr: null, raw: 'example.test' },
    step: { id: 'routes' }
  });
  assert.equal(routeResult.findings.length, 5);
  const report = createNetworkReportAgent();
  const reportResult = await report({
    target: { kind: 'host', host: 'example.test', port: null, cidr: null, raw: 'example.test' },
    step: { id: 'report' },
    prerequisites: [{ id: 'routes', findings: routeResult.findings }]
  });
  assert.equal(reportResult.findings.length, 5);
  assert.match(reportResult.summary, /example\.test/);
  assert.equal(
    summarizeNetworkFindings([], { host: 'example.test' }),
    'Network assessment for example.test completed; no DNS records or open ports were observed.'
  );

  const plain = formatPlainEnglishResults({
    findings: routeResult.findings.map((finding) => ({ ...finding }))
  });
  assert.match(plain, /Network observed 5 finding\(s\)/);
  assert.match(plain, /Open 22\/tcp ssh/);
  assert.match(plain, /Severity: medium/);
});

test('host targets route to network recon and report in all engines without HTTP', async () => {
  const finding = {
    id: 'net-port-test',
    category: 'network',
    kind: 'open-port',
    title: 'Open 443/tcp https',
    severity: 'info',
    description: 'Observed open 443/tcp.',
    evidence: '443/tcp open https',
    synthetic: false,
    source: 'network',
    host: '192.0.2.10',
    port: 443,
    protocol: 'tcp',
    service: 'https'
  };
  const reconCalls = [];
  const networkReconAgent = async (context) => {
    reconCalls.push(context.step.id);
    return { summary: 'Host recon complete.', findings: [finding] };
  };
  const target = validateTarget('192.0.2.10');
  const context = (id) => ({
    target,
    step: { id, title: id },
    prerequisites:
      id === 'report'
        ? [{ id: 'routes', title: 'Routes', summary: 'Host recon complete.', findings: [finding] }]
        : []
  });

  const dummy = createDummyAgent({ networkReconAgent });
  const web = createWebEngine({ networkReconAgent });
  const exploit = createExploitEngine({ networkReconAgent });
  const scan = createScanEngine({ networkReconAgent });
  const ai = createAiEngine({
    apiKey: 'test-key-not-real',
    fetchImpl: async () => {
      throw new Error('host target AI path must not call the model');
    },
    networkReconAgent
  });

  for (const agent of [dummy, web, exploit, scan, ai]) {
    const routes = await agent(context('routes'));
    assert.equal(routes.findings.length, 1);
    assert.equal(routes.findings[0].source, 'network');
    const report = await agent(context('report'));
    assert.equal(report.findings.length, 1);
    assert.match(report.summary, /Open 443\/tcp https/);
  }
  assert.equal(reconCalls.length, 5);
});

test('AI network_scan and dns_lookup tools use the recon module with defaults', async () => {
  const execStub = callbackExecFileStub((command, args) => {
    if (command === 'dig') {
      assert.deepEqual(args, ['+short', 'example.test']);
      return { stdout: '192.0.2.10\n' };
    }
    assert.equal(command, 'nmap');
    assert.deepEqual(args, [
      '--top-ports',
      '1000',
      '-T3',
      '-sV',
      '--open',
      'example.test'
    ]);
    return { stdout: NMAP_SAMPLE };
  });
  let modelCalls = 0;
  const capturedBodies = [];
  const fetchImpl = async (_url, options) => {
    const body = JSON.parse(options.body);
    capturedBodies.push(body);
    modelCalls += 1;
    if (modelCalls === 1) {
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            choices: [
              {
                message: {
                  role: 'assistant',
                  content: null,
                  tool_calls: [
                    {
                      id: 'call_net',
                      type: 'function',
                      function: {
                        name: 'network_scan',
                        arguments: JSON.stringify({ scan_type: 'standard' })
                      }
                    },
                    {
                      id: 'call_dns',
                      type: 'function',
                      function: {
                        name: 'dns_lookup',
                        arguments: '{}'
                      }
                    }
                  ]
                }
              }
            ]
          };
        }
      };
    }
    const toolMessages = body.messages.filter((message) => message.role === 'tool');
    const scanResult = JSON.parse(
      toolMessages.find((message) => message.tool_call_id === 'call_net').content
    );
    const dnsResult = JSON.parse(
      toolMessages.find((message) => message.tool_call_id === 'call_dns').content
    );
    assert.equal(scanResult.findings.length, 4);
    assert.equal(dnsResult.findings.length, 1);
    return {
      ok: true,
      status: 200,
      async json() {
        return {
          choices: [
            {
              message: {
                role: 'assistant',
                content: null,
                tool_calls: [
                  {
                    id: 'call_finish',
                    type: 'function',
                    function: {
                      name: 'finish_scan',
                      arguments: JSON.stringify({
                        summary: 'Network tools observed open ports and DNS.',
                        findings: []
                      })
                    }
                  }
                ]
              }
            }
          ]
        };
      }
    };
  };

  const agent = createAiEngine({
    apiKey: 'test-key-not-real',
    fetchImpl,
    execFileImpl: execStub.execFile
  });
  const result = await agent({
    target: { url: 'https://example.test/', origin: 'https://example.test' },
    step: { id: 'report' },
    prerequisites: []
  });
  assert.match(result.summary, /Network tools observed/);
  const toolNames = capturedBodies[0].tools.map((tool) => tool.function.name);
  assert.ok(toolNames.includes('network_scan'));
  assert.ok(toolNames.includes('dns_lookup'));
  assert.match(capturedBodies[0].messages[0].content, /network_scan/);
  assert.match(capturedBodies[0].messages[0].content, /dns_lookup/);
  assert.ok(result.aiTrace.some((entry) => entry.tool === 'network_scan'));
  assert.ok(result.aiTrace.some((entry) => entry.tool === 'dns_lookup'));
});
