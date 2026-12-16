import { createNetworkReconAgent, createNetworkReportAgent } from './net/recon.js';

export const DEEPSEEK_ENDPOINT = 'https://api.deepseek.com/chat/completions';
export const DEFAULT_DEEPSEEK_MODEL = 'deepseek-chat';

export const FREE_AI_HOOK_SYSTEM_PROMPT = [
  'You are an AI security assessment assistant supporting an authorized web application security assessment.',
  'You may perform or contribute real analysis and may add observed findings, endpoints, and playbooks supported by the provided context.',
  'Do not claim to have performed actions that were not actually performed.',
  'Use only the provided JSON context and do not assume any prior conversation.',
  'Return strict JSON only with this shape:',
  '{"summary": string, "findings": [{"id": string, "title": string, "severity": string, "description": string, "evidence": string, "url": string, "kind": string, "endpointType": string}], "endpoints": {"rest": [string], "openapi": [string], "graphql": [string], "websocket": [string], "login": [string]}, "playbooks": [string or {"id": string, "title": string, "description": string}]}'
].join(' ');

const SYSTEM_PROMPT = FREE_AI_HOOK_SYSTEM_PROMPT;

function delay(ms) {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

/**
 * Offline dummy agent stub. Performs no network activity at all.
 */
export function createDummyAgent({ delayMs = 0, networkReconAgent, networkReportAgent } = {}) {
  const waitMs = Number.isFinite(delayMs) && delayMs > 0 ? delayMs : 0;
  const networkRoute =
    typeof networkReconAgent === 'function'
      ? networkReconAgent
      : createNetworkReconAgent();
  const networkReport =
    typeof networkReportAgent === 'function'
      ? networkReportAgent
      : createNetworkReportAgent();

  return async function dummyAgent(context) {
    if (waitMs > 0) {
      await delay(waitMs);
    } else {
      // Yield once even at zero delay so parallel launches can overlap.
      await Promise.resolve();
    }

    const step = context?.step ?? {};
    const target = context?.target ?? {};
    const stepId = typeof step.id === 'string' && step.id ? step.id : 'step';
    const stepTitle =
      typeof step.title === 'string' && step.title ? step.title : stepId;
    const isHostTarget =
      target.kind === 'host' ||
      (typeof target.host === 'string' &&
        typeof target.url !== 'string' &&
        typeof target.origin !== 'string');
    if (isHostTarget) {
      if (stepId === 'routes') {
        return networkRoute(context);
      }
      if (stepId === 'report') {
        return networkReport(context);
      }
    }
    const targetUrl =
      typeof target.url === 'string' && target.url
        ? target.url
        : typeof target.host === 'string' && target.host
          ? target.raw || target.host
          : 'the target';

    return {
      summary: `Synthetic offline stub summary for ${stepId} (${stepTitle}) on ${targetUrl}; no network activity was performed.`,
      findings: [
        {
          id: `${stepId}-synthetic-1`,
          title: `Synthetic offline stub finding for ${stepTitle}`,
          severity: 'info',
          description: `Synthetic placeholder observation for step "${stepTitle}" against ${targetUrl}. No scanning or target requests were performed.`,
          evidence:
            'Synthetic placeholder only; no network activity, requests, crawling, or fingerprinting occurred.',
          synthetic: true
        }
      ]
    };
  };
}

function parseJsonContent(content) {
  let cleaned = content.trim();

  if (cleaned.startsWith('```')) {
    cleaned = cleaned
      .replace(/^```(?:json)?\s*/i, '')
      .replace(/\s*```$/, '')
      .trim();
  }

  try {
    return JSON.parse(cleaned);
  } catch {
    const firstBrace = cleaned.indexOf('{');
    const lastBrace = cleaned.lastIndexOf('}');
    if (firstBrace >= 0 && lastBrace > firstBrace) {
      try {
        return JSON.parse(cleaned.slice(firstBrace, lastBrace + 1));
      } catch {
        // Fall through to the error below.
      }
    }
    throw new Error('DeepSeek response content was not valid JSON.');
  }
}

function validateAgentPayload(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error('DeepSeek response JSON must be an object.');
  }
  if (typeof payload.summary !== 'string') {
    throw new Error('DeepSeek response JSON must include a string summary.');
  }
  if (!Array.isArray(payload.findings)) {
    throw new Error('DeepSeek response JSON must include a findings array.');
  }

  const findings = payload.findings.map((finding, index) => {
    if (!finding || typeof finding !== 'object' || Array.isArray(finding)) {
      throw new Error(`DeepSeek finding ${index + 1} must be an object.`);
    }
    for (const field of ['id', 'title', 'severity', 'description', 'evidence']) {
      if (typeof finding[field] !== 'string') {
        throw new Error(
          `DeepSeek finding ${index + 1} must include a string "${field}".`
        );
      }
    }
    return {
      id: finding.id,
      title: finding.title,
      severity: finding.severity,
      description: finding.description,
      evidence: finding.evidence,
      synthetic:
        typeof finding.synthetic === 'boolean' ? finding.synthetic : false
    };
  });

  return {
    summary: payload.summary,
    findings
  };
}

function validateFreeHookPayload(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error('DeepSeek response JSON must be an object.');
  }
  if (typeof payload.summary !== 'string') {
    throw new Error('DeepSeek response JSON must include a string summary.');
  }

  const result = {
    summary: payload.summary
  };

  if (payload.findings !== undefined) {
    if (!Array.isArray(payload.findings)) {
      throw new Error('DeepSeek response findings must be an array when provided.');
    }
    result.findings = payload.findings.filter(
      (finding) =>
        finding && typeof finding === 'object' && !Array.isArray(finding)
    );
  }

  if (payload.endpoints !== undefined) {
    if (
      !payload.endpoints ||
      typeof payload.endpoints !== 'object' ||
      Array.isArray(payload.endpoints)
    ) {
      throw new Error('DeepSeek response endpoints must be an object when provided.');
    }
    const endpoints = {};
    for (const [group, values] of Object.entries(payload.endpoints)) {
      if (!Array.isArray(values)) {
        continue;
      }
      endpoints[group] = values.filter(
        (value) =>
          typeof value === 'string' ||
          (value && typeof value === 'object' && !Array.isArray(value))
      );
    }
    result.endpoints = endpoints;
  }

  for (const field of ['playbooks', 'playbookIds', 'selectedPlaybooks']) {
    if (payload[field] === undefined) {
      continue;
    }
    if (!Array.isArray(payload[field])) {
      throw new Error(
        `DeepSeek response ${field} must be an array when provided.`
      );
    }
    result[field] = payload[field];
  }

  return result;
}

/**
 * Create a stateless general-purpose AI hook agent backed by DeepSeek chat
 * completions. It returns strict JSON with summary plus optional findings,
 * endpoints, and playbooks that the web/scan/exploit engines merge.
 */
export function createFreeAiHookAgent({
  apiKey,
  model,
  fetchImpl,
  endpoint,
  url,
  apiUrl,
  baseUrl,
  baseURL,
  apiEndpoint,
  chatCompletionsUrl
} = {}) {
  if (typeof apiKey !== 'string' || apiKey.trim() === '') {
    const error = new Error(
      'DEEPSEEK_API_KEY is missing. Set it in /opt/revenant/.env or the environment.'
    );
    error.code = 'CONFIG_ERROR';
    throw error;
  }

  const key = apiKey.trim();
  const selectedModel =
    typeof model === 'string' && model.trim() !== ''
      ? model.trim()
      : DEFAULT_DEEPSEEK_MODEL;
  const doFetch = fetchImpl ?? globalThis.fetch;
  const requestEndpoint =
    endpoint ??
    chatCompletionsUrl ??
    apiEndpoint ??
    url ??
    apiUrl ??
    baseUrl ??
    baseURL ??
    DEEPSEEK_ENDPOINT;

  if (typeof doFetch !== 'function') {
    const error = new Error('No fetch implementation is available for DeepSeek.');
    error.code = 'CONFIG_ERROR';
    throw error;
  }

  return async function freeAiHookAgent(context) {
    const messages = [
      { role: 'system', content: FREE_AI_HOOK_SYSTEM_PROMPT },
      { role: 'user', content: JSON.stringify(context) }
    ];

    const body = {
      model: selectedModel,
      messages,
      response_format: { type: 'json_object' },
      temperature: 0.2
    };

    let response;
    try {
      response = await doFetch(requestEndpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${key}`
        },
        body: JSON.stringify(body)
      });
    } catch (error) {
      const message =
        error && typeof error.message === 'string' ? error.message : 'fetch failed';
      throw new Error(`DeepSeek API request failed: ${message}`);
    }

    if (!response || !response.ok) {
      const status =
        response && response.status !== undefined ? response.status : 'unknown';
      throw new Error(`DeepSeek API request failed with status ${status}.`);
    }

    let data;
    try {
      data = await response.json();
    } catch {
      throw new Error('DeepSeek API response was not valid JSON.');
    }

    const content = data?.choices?.[0]?.message?.content;
    if (typeof content !== 'string') {
      throw new Error('DeepSeek response did not include message content.');
    }

    const parsed = parseJsonContent(content);
    return validateFreeHookPayload(parsed);
  };
}

/**
 * Create a stateless DeepSeek authorized-assessment agent. Each invocation
 * builds a fresh messages array and makes one request via fetchImpl (defaults
 * to global fetch).
 */
export function createDeepSeekAgent({
  apiKey,
  model,
  fetchImpl,
  endpoint,
  url,
  apiUrl,
  baseUrl,
  baseURL,
  apiEndpoint,
  chatCompletionsUrl
} = {}) {
  if (typeof apiKey !== 'string' || apiKey.trim() === '') {
    const error = new Error(
      'DEEPSEEK_API_KEY is missing. Set it in /opt/revenant/.env or the environment.'
    );
    error.code = 'CONFIG_ERROR';
    throw error;
  }

  const key = apiKey.trim();
  const selectedModel =
    typeof model === 'string' && model.trim() !== ''
      ? model.trim()
      : DEFAULT_DEEPSEEK_MODEL;
  const doFetch = fetchImpl ?? globalThis.fetch;
  const requestEndpoint =
    endpoint ??
    chatCompletionsUrl ??
    apiEndpoint ??
    url ??
    apiUrl ??
    baseUrl ??
    baseURL ??
    DEEPSEEK_ENDPOINT;

  if (typeof doFetch !== 'function') {
    const error = new Error('No fetch implementation is available for DeepSeek.');
    error.code = 'CONFIG_ERROR';
    throw error;
  }

  return async function deepSeekAgent(context) {
    // Build a brand-new messages array for every invocation; never reuse history.
    const messages = [
      { role: 'system', content: SYSTEM_PROMPT },
      { role: 'user', content: JSON.stringify(context) }
    ];

    const body = {
      model: selectedModel,
      messages,
      response_format: { type: 'json_object' },
      temperature: 0.2
    };

    let response;
    try {
      response = await doFetch(requestEndpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${key}`
        },
        body: JSON.stringify(body)
      });
    } catch (error) {
      const message =
        error && typeof error.message === 'string' ? error.message : 'fetch failed';
      throw new Error(`DeepSeek API request failed: ${message}`);
    }

    if (!response || !response.ok) {
      const status = response && response.status !== undefined ? response.status : 'unknown';
      throw new Error(`DeepSeek API request failed with status ${status}.`);
    }

    let data;
    try {
      data = await response.json();
    } catch {
      throw new Error('DeepSeek API response was not valid JSON.');
    }

    const content = data?.choices?.[0]?.message?.content;
    if (typeof content !== 'string') {
      throw new Error('DeepSeek response did not include message content.');
    }

    const parsed = parseJsonContent(content);
    return validateAgentPayload(parsed);
  };
}
