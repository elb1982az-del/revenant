import { startLocalHttpsServer } from '../test/fixtures/local-https-server.js';
import { createReconAgent } from '../src/web/recon.js';
import { createAnalysisAgent } from '../src/web/analysis.js';

const REQUIRED_ENDPOINT_TYPES = ['rest', 'openapi', 'graphql', 'websocket', 'login'];
const REQUIRED_PLAYBOOK_IDS = [
  'rest.openapi.authz',
  'rest.input-validation',
  'graphql.schema-authz',
  'websocket.handshake-origin',
  'login.session',
  'transport.tls-headers'
];

async function main() {
  const fixture = await startLocalHttpsServer();
  let failure = null;
  let proof = null;

  try {
    const target = {
      url: `${fixture.url}/`,
      origin: fixture.url
    };

    const recon = createReconAgent({ insecureTls: true });
    const reconResult = await recon({
      target,
      step: {
        id: 'routes',
        title: 'Route and asset inventory',
        description:
          'map in-scope pages, routes, and referenced assets into a review checklist.'
      },
      prerequisites: [
        {
          id: 'baseline',
          title: 'Baseline and technology review',
          summary: 'Synthetic baseline summary.',
          findings: []
        }
      ]
    });

    const analysis = createAnalysisAgent();
    const analysisResult = await analysis({
      target,
      step: {
        id: 'report',
        title: 'Findings and reporting',
        description:
          'consolidate observations, assign severity, document evidence, and prepare remediation guidance.'
      },
      prerequisites: [
        {
          id: 'routes',
          title: 'Route and asset inventory',
          summary: reconResult.summary,
          findings: reconResult.findings
        }
      ]
    });

    const discoveredEndpointTypes = REQUIRED_ENDPOINT_TYPES.filter(
      (type) => Array.isArray(reconResult.endpoints[type]) && reconResult.endpoints[type].length > 0
    );
    const playbookIds = analysisResult.playbooks.map((playbook) => playbook.id);

    proof = {
      ok: true,
      endpoints: reconResult.endpoints,
      discoveredEndpointTypes,
      playbooks: playbookIds,
      reconFindings: reconResult.findings.length,
      analysisFindings: analysisResult.findings.length
    };

    const missingEndpoints = REQUIRED_ENDPOINT_TYPES.filter(
      (type) => !discoveredEndpointTypes.includes(type)
    );
    const missingPlaybooks = REQUIRED_PLAYBOOK_IDS.filter(
      (id) => !playbookIds.includes(id)
    );
    const nonGet = fixture.requests.filter((request) => request.method !== 'GET');
    if (missingEndpoints.length > 0) {
      failure = `Missing endpoint types: ${missingEndpoints.join(', ')}`;
    } else if (missingPlaybooks.length > 0) {
      failure = `Missing playbooks: ${missingPlaybooks.join(', ')}`;
    } else if (nonGet.length > 0) {
      failure = `Unexpected non-GET requests: ${nonGet
        .map((request) => `${request.method} ${request.path}`)
        .join(', ')}`;
    }
  } finally {
    await fixture.close();
  }

  if (failure) {
    process.stderr.write(`web-proof failed: ${failure}\n`);
    process.exitCode = 1;
    return;
  }

  process.stdout.write(`${JSON.stringify(proof)}\n`);
}

main().catch((error) => {
  process.stderr.write(
    `web-proof failed: ${error instanceof Error ? error.message : String(error)}\n`
  );
  process.exitCode = 1;
});
