import { createDummyAgent } from '../agents.js';
import { createReconAgent } from './recon.js';
import { createAnalysisAgent } from './analysis.js';
import { createNetworkReconAgent, createNetworkReportAgent } from '../net/recon.js';

function isHostTarget(target) {
  return Boolean(
    target &&
      (target.kind === 'host' ||
        (typeof target.host === 'string' &&
          typeof target.url !== 'string' &&
          typeof target.origin !== 'string'))
  );
}

export function createWebEngine({
  reconAgent,
  analysisAgent,
  fallbackAgent,
  insecureTls = false,
  timeoutMs,
  maxBytes,
  maxRequests,
  aiAgent,
  networkReconAgent,
  networkReportAgent
} = {}) {
  const recon =
    typeof reconAgent === 'function'
      ? reconAgent
      : createReconAgent({
          insecureTls,
          ...(timeoutMs !== undefined ? { timeoutMs } : {}),
          ...(maxBytes !== undefined ? { maxBytes } : {}),
          ...(maxRequests !== undefined ? { maxRequests } : {}),
          ...(aiAgent !== undefined ? { aiAgent } : {})
        });

  const analysis =
    typeof analysisAgent === 'function'
      ? analysisAgent
      : createAnalysisAgent(aiAgent !== undefined ? { aiAgent } : {});

  const fallback =
    typeof fallbackAgent === 'function' ? fallbackAgent : createDummyAgent();
  const networkRoute =
    typeof networkReconAgent === 'function'
      ? networkReconAgent
      : createNetworkReconAgent();
  const networkReport =
    typeof networkReportAgent === 'function'
      ? networkReportAgent
      : createNetworkReportAgent();

  return async function webEngineAgent(context) {
    const stepId = context?.step?.id;
    if (isHostTarget(context?.target)) {
      if (stepId === 'routes' || stepId === 'recon') {
        return networkRoute(context);
      }
      if (stepId === 'report' || stepId === 'proof') {
        return networkReport(context);
      }
      return fallback(context);
    }
    if (stepId === 'routes' || stepId === 'recon') {
      return recon(context);
    }
    if (stepId === 'report' || stepId === 'proof') {
      return analysis(context);
    }
    return fallback(context);
  };
}
