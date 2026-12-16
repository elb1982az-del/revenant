// Build a real state against the bundled local demo server and render the
// committed sample HTML report at docs/sample-report.html.
import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { validateTarget, getStructuredPlan } from '../src/plan.js';
import { createScanEngine } from '../src/web/scan-engine.js';
import { runDispatcher } from '../src/dispatcher.js';
import { generateReportHtml, normalizeSeverity } from '../src/report.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const demoServerPath = path.join(repoRoot, 'examples', 'demo-server.mjs');
const outputPath = path.join(repoRoot, 'docs', 'sample-report.html');

function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.unref();
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      const port = typeof address === 'object' && address ? address.port : 0;
      server.close(() => resolve(port));
    });
  });
}

function startDemoServer(port) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [demoServerPath, String(port)], {
      stdio: ['ignore', 'pipe', 'pipe']
    });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error('Timed out waiting for examples/demo-server.mjs to start.'));
    }, 10000);

    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
      if (stdout.includes(`http://127.0.0.1:${port}/`)) {
        clearTimeout(timer);
        resolve(child);
      }
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });
    child.on('error', (error) => {
      clearTimeout(timer);
      reject(error);
    });
    child.on('exit', (code) => {
      clearTimeout(timer);
      if (!stdout.includes(`http://127.0.0.1:${port}/`)) {
        reject(
          new Error(
            `Demo server exited early with code ${code}${stderr ? `: ${stderr.trim()}` : ''}`
          )
        );
      }
    });
  });
}

async function main() {
  const port = await getFreePort();
  const server = await startDemoServer(port);
  const stateDir = await mkdtemp(path.join(tmpdir(), 'revenant-report-proof-'));
  const statePath = path.join(stateDir, 'state.json');

  try {
    const target = validateTarget(`http://127.0.0.1:${port}/`);
    const result = await runDispatcher({
      target,
      plan: getStructuredPlan(),
      agent: createScanEngine(),
      statePath,
      engine: 'scan'
    });
    const state = JSON.parse(await readFile(statePath, 'utf8'));
    const html = generateReportHtml(state, { generatedAt: state.completedAt ?? state.updatedAt });
    await writeFile(outputPath, html, 'utf8');

    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const finding of state.findings) {
      counts[normalizeSeverity(finding?.severity)] += 1;
    }
    process.stdout.write(
      `${JSON.stringify({
        ok: true,
        output: path.relative(repoRoot, outputPath),
        target: target.url,
        engine: state.engine,
        status: state.status,
        stepsCompleted: Object.values(state.steps).filter((step) => step.status === 'completed').length,
        findings: state.findings.length,
        verifications: Array.isArray(state.verifications) ? state.verifications.length : 0,
        severities: counts,
        success: result.success
      })}\n`
    );
  } finally {
    server.kill('SIGTERM');
    await rm(stateDir, { recursive: true, force: true });
  }
}

main().catch((error) => {
  process.stderr.write(
    `report-proof failed: ${error instanceof Error ? error.message : String(error)}\n`
  );
  process.exitCode = 1;
});
