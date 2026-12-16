import { PLAYBOOKS, getPlaybook, selectPlaybooks } from '../playbooks.js';
import {
  isPlainObject,
  normalizeAiFinding
} from './ai-merge.js';

const CLEAN_FINDING_FIELDS = [
  'id',
  'category',
  'endpointType',
  'kind',
  'playbookId',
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

function cleanFindingForAi(finding) {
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

function mergeAiPlaybooks(selectedPlaybooks, aiResult) {
  const playbooks = selectedPlaybooks.map((playbook) => ({
    ...playbook,
    appliesTo: [...playbook.appliesTo]
  }));
  const seenIds = new Set(playbooks.map((playbook) => playbook.id));

  for (const field of ['playbooks', 'playbookIds', 'selectedPlaybooks']) {
    const requested = aiResult[field];
    if (!Array.isArray(requested)) {
      continue;
    }
    for (const candidate of requested) {
      let id = '';
      let provided = {};
      if (typeof candidate === 'string') {
        id = candidate.trim();
      } else if (isPlainObject(candidate)) {
        id = typeof candidate.id === 'string' ? candidate.id.trim() : '';
        provided = candidate;
      }
      if (id === '' || seenIds.has(id)) {
        continue;
      }
      const catalog = getPlaybook(id);
      const title =
        typeof provided.title === 'string' && provided.title.trim() !== ''
          ? provided.title.trim()
          : catalog?.title ?? id;
      const description =
        typeof provided.description === 'string' &&
        provided.description.trim() !== ''
          ? provided.description.trim()
          : catalog?.description ??
            `AI-suggested assessment playbook for ${id}.`;
      const appliesTo = Array.isArray(provided.appliesTo)
        ? provided.appliesTo.filter((entry) => typeof entry === 'string')
        : catalog
          ? [...catalog.appliesTo]
          : [];
      const reason =
        typeof provided.reason === 'string' && provided.reason.trim() !== ''
          ? provided.reason.trim()
          : catalog
            ? `Suggested by AI analysis for ${id}.`
            : `AI analysis proposed assessment playbook ${id}.`;
      seenIds.add(id);
      playbooks.push({
        id,
        title,
        description,
        appliesTo,
        reason
      });
    }
  }

  return playbooks;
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
    const selected = selectPlaybooks(findings, target);
    let playbooks = selected.map((playbook) => ({
      id: playbook.id,
      title: playbook.title,
      description: playbook.description,
      appliesTo: [...playbook.appliesTo],
      reason: playbook.reason
    }));

    let summary;
    const buildDeterministicSummary = () => {
      if (playbooks.length === 0) {
        return 'No assessment playbooks were selected from the available prerequisite findings.';
      }
      return `Selected ${playbooks.length} assessment playbook(s): ${playbooks
        .map((playbook) => `${playbook.id} (${playbook.title})`)
        .join(', ')}.`;
    };
    summary = buildDeterministicSummary();

    const aiFindings = [];

    if (typeof aiAgent === 'function') {
      const aiContext = {
        target: { url: target.url, origin: target.origin },
        step: {
          id: step.id,
          title: step.title,
          description: step.description
        },
        findings: findings.map(cleanFindingForAi),
        catalog: PLAYBOOKS.map((playbook) => ({
          id: playbook.id,
          title: playbook.title,
          appliesTo: [...playbook.appliesTo]
        }))
      };

      const aiResult = await aiAgent(aiContext);

      if (isPlainObject(aiResult)) {
        playbooks = mergeAiPlaybooks(playbooks, aiResult);

        if (Array.isArray(aiResult.findings)) {
          const seenFindingIds = new Set(
            playbooks.map((playbook) => `playbook-${playbook.id}`)
          );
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

    const playbookFindings = playbooks.map((playbook) => ({
      id: `playbook-${playbook.id}`,
      category: 'playbook',
      endpointType: 'playbook',
      kind: 'playbook-selection',
      playbookId: playbook.id,
      title: playbook.title,
      severity: 'info',
      description: playbook.description,
      evidence: playbook.reason,
      synthetic: false,
      source: 'analysis'
    }));

    return {
      summary,
      findings: [...playbookFindings, ...aiFindings],
      playbooks
    };
  };
}
