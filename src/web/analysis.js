import {
  isPlainObject,
  normalizeAiFinding
} from './ai-merge.js';

const CLEAN_FINDING_FIELDS = [
  'id',
  'category',
  'endpointType',
  'kind',
  'title',
  'severity',
  'url',
  'method',
  'status',
  'confidence',
  'evidence',
  'description',
  'synthetic',
  'source'
];

export function cleanFindingForAi(finding) {
  const clean = {};
  if (!finding || typeof finding !== 'object') {
    return clean;
  }
  for (const field of CLEAN_FINDING_FIELDS) {
    if (finding[field] !== undefined) {
      clean[field] = finding[field];
    }
  }
  return clean;
}

function collectPrerequisiteFindings(context) {
  const prerequisites = Array.isArray(context?.prerequisites)
    ? context.prerequisites
    : [];
  const findings = [];
  for (const prerequisite of prerequisites) {
    if (!prerequisite || !Array.isArray(prerequisite.findings)) {
      continue;
    }
    for (const finding of prerequisite.findings) {
      if (finding && typeof finding === 'object' && !Array.isArray(finding)) {
        findings.push(finding);
      }
    }
  }
  return findings;
}

export function createAnalysisAgent({ aiAgent } = {}) {
  return async function analysisAgent(context) {
    const rawTarget = context?.target ?? {};
    const rawStep = context?.step ?? {};
    const target = {
      url: typeof rawTarget.url === 'string' ? rawTarget.url : '',
      origin: typeof rawTarget.origin === 'string' ? rawTarget.origin : ''
    };
    const step = {
      id: typeof rawStep.id === 'string' && rawStep.id ? rawStep.id : 'report',
      title:
        typeof rawStep.title === 'string' && rawStep.title
          ? rawStep.title
          : 'Findings and reporting',
      description: typeof rawStep.description === 'string' ? rawStep.description : ''
    };

    const findings = collectPrerequisiteFindings(context);
    const buildDeterministicSummary = () =>
      findings.length === 0
        ? 'No prerequisite findings were available for analysis.'
        : `Collected ${findings.length} prerequisite finding(s) for analysis.`;
    let summary = buildDeterministicSummary();
    const aiFindings = [];

    if (typeof aiAgent === 'function') {
      const aiContext = {
        target: { url: target.url, origin: target.origin },
        step: {
          id: step.id,
          title: step.title,
          description: step.description
        },
        findings: findings.map(cleanFindingForAi)
      };

      const aiResult = await aiAgent(aiContext);

      if (isPlainObject(aiResult)) {
        if (Array.isArray(aiResult.findings)) {
          const seenFindingIds = new Set();
          for (let index = 0; index < aiResult.findings.length; index += 1) {
            const normalized = normalizeAiFinding(aiResult.findings[index], {
              index,
              targetUrl: target.url || target.origin,
              source: 'ai',
              forceSource: true,
              defaultCategory: 'ai',
              defaultKind: 'ai',
              defaultSeverity: 'info',
              idPrefix: 'ai-analysis'
            });
            if (!normalized || seenFindingIds.has(normalized.id)) {
              continue;
            }
            seenFindingIds.add(normalized.id);
            aiFindings.push(normalized);
          }
        }

        if (
          typeof aiResult.summary === 'string' &&
          aiResult.summary.trim() !== ''
        ) {
          summary = aiResult.summary.trim();
        } else {
          summary = buildDeterministicSummary();
        }
      }
    }

    return {
      summary,
      findings: aiFindings
    };
  };
}
