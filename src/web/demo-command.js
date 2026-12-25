/**
 * `revenant demo` command: one-command demo lab run.
 *
 * Starts the bundled 127.0.0.1 lab on a free port, runs the 16 checks with two
 * fresh raw requests each (strict verification), renders the polished
 * dashboard, writes HTML + SARIF + JSON evidence exports, stops the lab, and
 * reports the measured summary with elapsed seconds.
 */
import path from 'node:path';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { randomUUID } from 'node:crypto';
import { startDemoLab } from '../../examples/demo-lab.mjs';
import { runDemoChecks } from './demo-runner.js';
import { findingStrictlyVerified } from './strict-evidence.js';
import { renderDashboard } from '../menu.js';
import { generateReportHtml } from '../report.js';
import { toSarif, toEvidenceJson } from '../export.js';
import {
  ScopeError,
  assertTargetInScope,
  loadScopeFile,
  normalizeScope
} from '../scope.js';
import { getStructuredPlan } from '../plan.js';
import { STATE_SCHEMA } from '../dispatcher.js';

const REPO_ROOT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '..',
  '..'
);

function demoScopeForPort(port, baseScope = null) {
  const scope = baseScope
    ? normalizeScope(baseScope)
    : normalizeScope({
        schema: 'revenant.scope.v1',
        engagement: 'Local lab demo',
        authorizedBy: 'Lab owner',
        authorizationNote:
          'Authorized lab testing only - local loopback demo target.',
        targets: ['127.0.0.1', 'example.test']
      });
  // Resolve the actual free port into the loopback scope automatically.
  const targets = ['http://127.0.0.1:' + port, '127.0.0.1', ...scope.targets.filter((t) => t !== '127.0.0.1' && !/^http:\/\/127\.0\.0\.1/.test(t))];
  return {
    ...scope,
    targets: [...new Set(targets)]
  };
}

export async function runDemo(argv = [], io = {}) {
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;
  const cwd = typeof io.cwd === 'string' && io.cwd !== '' ? io.cwd : process.cwd();
  let scopePath = null;
  let outDir = path.join(cwd, 'demo-out');
  let width = typeof io.width === 'number' ? io.width : undefined;
  let color = io.color === true;

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--help' || arg === '-h') {
      stdout.write(
        'Usage: revenant demo [--scope <file>] [--out-dir <dir>] [--width <n>]\n\n' +
          'Start the bundled 127.0.0.1 demo lab, run 16 real checks with strict two-run\n' +
          'verification, render the dashboard, write evidence exports, and stop the lab.\n'
      );
      return 0;
    }
    if (arg === '--scope' || arg.startsWith('--scope=')) {
      const value = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : argv[++index];
      if (!value) {
        stderr.write('Error: --scope requires a path.\n');
        return 2;
      }
      scopePath = value;
      continue;
    }
    if (arg === '--out-dir' || arg.startsWith('--out-dir=')) {
      const value = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : argv[++index];
      if (!value) {
        stderr.write('Error: --out-dir requires a path.\n');
        return 2;
      }
      outDir = path.resolve(cwd, value);
      continue;
    }
    if (arg === '--width' || arg.startsWith('--width=')) {
      const value = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : argv[++index];
      const parsed = Number.parseInt(value, 10);
      if (!Number.isFinite(parsed)) {
        stderr.write('Error: --width requires a number.\n');
        return 2;
      }
      width = parsed;
      continue;
    }
    if (arg === '--color') {
      color = true;
      continue;
    }
    if (arg === '--no-color') {
      color = false;
      continue;
    }
    stderr.write(`Error: unknown demo option: ${arg}\nRun "revenant --help" for usage.\n`);
    return 2;
  }

  // Validate the bundled/operator scope BEFORE starting the lab or any request.
  let providedScope = null;
  if (scopePath) {
    try {
      providedScope = await loadScopeFile(path.resolve(cwd, scopePath));
    } catch (error) {
      stderr.write(`Error: ${error instanceof Error ? error.message : String(error)}\n`);
      return 2;
    }
  } else {
    try {
      const bundled = path.join(REPO_ROOT, 'examples', 'scope.demo.json');
      const raw = await readFile(bundled, 'utf8');
      const parsed = JSON.parse(raw);
      // Replace the placeholder PORT entry with a host-only check; the real
      // port is resolved below once the lab binds.
      const withoutPortPlaceholder = {
        ...parsed,
        targets: (parsed.targets || [])
          .filter((t) => t !== 'http://127.0.0.1:PORT')
      };
      providedScope = normalizeScope(withoutPortPlaceholder);
    } catch {
      providedScope = null;
    }
  }

  const startedMs = Date.now();
  const lab = await startDemoLab({ port: 0 });
  let exitCode = 0;
  try {
    const scope = demoScopeForPort(lab.port, providedScope);
    const targetUrl = `${lab.url}/`;
    try {
      assertTargetInScope(scope, { kind: 'url', url: targetUrl, origin: lab.url });
    } catch (error) {
      stderr.write(`Error: ${error instanceof Error ? error.message : String(error)}\n`);
      await lab.close();
      return 2;
    }

    const now = () => new Date().toISOString();
    const createdAt = now();
    const result = await runDemoChecks(lab.url, {
      ...(typeof io.transport === 'function' ? { transport: io.transport } : {}),
      ...(typeof io.secondResponseOverride === 'function'
        ? { secondResponseOverride: io.secondResponseOverride }
        : {})
    });

    const verifiedFindings = result.findings.filter((finding) =>
      findingStrictlyVerified(finding)
    );
    const graphFacts = verifiedFindings.map((finding) => ({
      ...finding,
      stage: 'exploit'
    }));

    const demoStages = new Set(['recon', 'auth', 'exploit', 'authz', 'proof']);
    const plan = getStructuredPlan()
      .filter((step) => demoStages.has(step.id))
      .map((step) => ({
        id: step.id,
        title: step.title,
        dependsOn: [...step.dependsOn].filter((dep) => demoStages.has(dep)),
        status: 'completed'
      }));
    const demoSteps = Object.fromEntries(
      plan.map((step) => [
        step.id,
        { id: step.id, title: step.title, status: 'completed', findings: [], verifications: [] }
      ])
    );

    const completedAt = now();
    const state = {
      schema: STATE_SCHEMA,
      runId: randomUUID(),
      target: {
        kind: 'url',
        url: targetUrl,
        origin: lab.url,
        protocol: 'http:'
      },
      engine: 'demo',
      scope,
      authorizationNote: scope.authorizationNote,
      status: 'completed',
      createdAt,
      updatedAt: completedAt,
      completedAt,
      plan,
      steps: demoSteps,
      findings: result.findings,
      graph: {
        facts: graphFacts,
        intents: [],
        hints: [],
        workers: []
      },
      verifications: result.verifications,
      telemetry: {
        elapsedMs: result.elapsedMs,
        checks: result.findings.length,
        verified: verifiedFindings.length,
        strictTwoRunProof: true
      }
    };

    // Render and write evidence exports.
    await mkdir(outDir, { recursive: true });
    const sarifPath = path.join(outDir, 'revenant.sarif');
    const jsonPath = path.join(outDir, 'evidence.json');
    const htmlPath = path.join(outDir, 'report.html');
    const generatedAt = completedAt;
    const sarif = toSarif(state, { generatedAt });
    const evidence = toEvidenceJson(state, { generatedAt });
    const html = generateReportHtml(state, { generatedAt });

    state.exports = {
      sarif: sarifPath,
      json: jsonPath,
      html: htmlPath
    };

    await writeFile(sarifPath, `${JSON.stringify(sarif, null, 2)}\n`, 'utf8');
    await writeFile(jsonPath, `${JSON.stringify(evidence, null, 2)}\n`, 'utf8');
    await writeFile(htmlPath, html, 'utf8');
    await lab.close();

    const elapsedMs = Date.now() - startedMs;
    const elapsedSeconds = (elapsedMs / 1000).toFixed(2);

    // Final polished demo view (header + dashboard + proof chain + exports).
    const dashWidth = width ?? 104;
    const dashboard = renderDashboard(state, {
      width: dashWidth,
      color,
      now: Date.now()
    });

    stdout.write('REVENANT DEMO // AUTHORIZED LAB TESTING ONLY\n');
    stdout.write(`Engagement : ${scope.engagement}\n`);
    stdout.write(`Target     : ${targetUrl}\n`);
    stdout.write(`Scope      : ${scope.targets.join(', ')}\n`);
    stdout.write(`Status     : completed (lab stopped)\n`);
    stdout.write(`Elapsed    : ${elapsedSeconds}s\n\n`);
    stdout.write(`${dashboard}\n`);
    stdout.write(
      `${result.findings.length} real bugs · ${verifiedFindings.length} reproduced · strict two-run proof · ${elapsedSeconds}s\n`
    );

    if (typeof io.onDemoComplete === 'function') {
      await io.onDemoComplete({ state, outputs: state.exports, elapsedMs });
    }
    return exitCode;
  } catch (error) {
    stderr.write(`Error: ${error instanceof Error ? error.message : String(error)}\n`);
    exitCode = 1;
    return exitCode;
  } finally {
    try {
      await lab.close();
    } catch {
      // already closed
    }
  }
}
