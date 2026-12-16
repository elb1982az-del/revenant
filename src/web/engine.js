import { createDummyAgent } from '../agents.js';
import { createReconAgent } from './recon.js';
import { createAnalysisAgent } from './analysis.js';

export function createWebEngine({
  reconAgent,
  analysisAgent,
  fallbackAgent,
  insecureTls = false,
  timeoutMs,
  maxBytes,
  maxRequests,
  aiAgent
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

  return async function webEngineAgent(context) {
    const stepId = context?.step?.id;
    if (stepId === 'routes') {
      return recon(context);
    }
    if (stepId === 'report') {
      return analysis(context);
    }
    return fallback(context);
  };
}
