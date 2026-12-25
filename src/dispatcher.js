import { mkdir, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { PlanError, validatePlan } from './plan.js';

export const STATE_SCHEMA = 'revenant.state.v1';
export const DEFAULT_STATE_PATH = fileURLToPath(
  new URL('../state/revenant-state.json', import.meta.url)
);
export const DEFAULT_CONCURRENCY = 3;

function normalizeNow(now) {
  if (typeof now !== 'function') {
    return () => new Date().toISOString();
  }
  return () => {
    const value = now();
    if (typeof value === 'string') {
      return value;
    }
    if (value instanceof Date) {
      return value.toISOString();
    }
    if (typeof value === 'number') {
      return new Date(value).toISOString();
    }
    return String(value);
  };
}

function normalizeConcurrency(concurrency) {
  const value = concurrency === undefined ? DEFAULT_CONCURRENCY : concurrency;
  if (!Number.isInteger(value) || value < 1 || value > 8) {
    throw new PlanError('Concurrency must be an integer between 1 and 8.');
  }
  return value;
}

function cloneFindings(findings) {
  return findings.map((finding) => ({ ...finding }));
}

function normalizeAgentResult(result, stepId) {
  if (!result || typeof result !== 'object' || Array.isArray(result)) {
    throw new Error('Agent result must be an object with summary and findings.');
  }
  const graph =
    result.graph === undefined
      ? undefined
      : result.graph &&
          typeof result.graph === 'object' &&
          !Array.isArray(result.graph)
        ? JSON.parse(JSON.stringify(result.graph))
        : (() => {
            throw new Error('Agent result graph must be an object when provided.');
          })();
  if (result.findings !== undefined && !Array.isArray(result.findings)) {
    throw new Error('Agent result must include a findings array.');
  }
  if (!Array.isArray(result.findings) && !graph) {
    throw new Error('Agent result must include a findings array.');
  }
  const rawFindings = Array.isArray(result.findings)
    ? result.findings
    : Array.isArray(graph?.facts)
      ? graph.facts
      : [];

  const summary = typeof result.summary === 'string' ? result.summary : '';
  const findings = rawFindings.map((finding, index) => {
    if (!finding || typeof finding !== 'object' || Array.isArray(finding)) {
      throw new Error(`Agent finding ${index + 1} must be an object.`);
    }
    return {
      ...finding,
      id:
        typeof finding.id === 'string' && finding.id !== ''
          ? finding.id
          : `${stepId}-finding-${index + 1}`,
      stepId,
      synthetic: typeof finding.synthetic === 'boolean' ? finding.synthetic : false
    };
  });

  let verifications = [];
  if (result.verifications !== undefined) {
    if (!Array.isArray(result.verifications)) {
      throw new Error('Agent result verifications must be an array when provided.');
    }
    verifications = result.verifications.map((verification, index) => {
      if (
        !verification ||
        typeof verification !== 'object' ||
        Array.isArray(verification)
      ) {
        throw new Error(`Agent verification ${index + 1} must be an object.`);
      }
      const copy = { ...verification };
      if (Array.isArray(copy.evidence)) {
        copy.evidence = [...copy.evidence];
      }
      return copy;
    });
  }

  let aiTrace;
  const rawTrace = Array.isArray(result.aiTrace)
    ? result.aiTrace
    : Array.isArray(result.trace)
      ? result.trace
      : null;
  if (rawTrace) {
    aiTrace = rawTrace
      .filter((entry) => entry && typeof entry === 'object' && !Array.isArray(entry))
      .map((entry) => ({ ...entry }));
  }

  let telemetry;
  if (
    result.telemetry !== undefined &&
    result.telemetry !== null &&
    typeof result.telemetry === 'object' &&
    !Array.isArray(result.telemetry)
  ) {
    telemetry = { ...result.telemetry };
  }
  let goalProof;
  if (
    result.goalProof !== undefined &&
    result.goalProof !== null &&
    typeof result.goalProof === 'object' &&
    !Array.isArray(result.goalProof)
  ) {
    goalProof = JSON.parse(JSON.stringify(result.goalProof));
  }
  const goal =
    typeof result.goal === 'string' && result.goal.trim() !== ''
      ? result.goal.trim()
      : typeof telemetry?.goal === 'string' && telemetry.goal.trim() !== ''
        ? telemetry.goal.trim()
        : undefined;
  const activeStage =
    typeof result.activeStage === 'string' && result.activeStage.trim() !== ''
      ? result.activeStage.trim()
      : typeof telemetry?.activeStage === 'string' && telemetry.activeStage.trim() !== ''
        ? telemetry.activeStage.trim()
        : undefined;
  const stageHistory = Array.isArray(telemetry?.stageHistory)
    ? telemetry.stageHistory.map((entry) => ({ ...entry }))
    : undefined;

  if (graph && Array.isArray(graph.facts)) {
    for (const fact of graph.facts) {
      if (!fact || typeof fact !== 'object' || Array.isArray(fact)) {
        continue;
      }
      if (!fact.verification || typeof fact.verification !== 'object') {
        continue;
      }
      const derivedId = `verify-${fact.id}`;
      const already = verifications.some(
        (record) =>
          record.id === derivedId ||
          (record.findingId && fact.id && record.findingId === fact.id)
      );
      if (!already) {
        verifications.push({
          ...fact.verification,
          id: derivedId,
          findingId: fact.id,
          ...(fact.tool ? { tool: fact.tool } : {})
        });
      }
    }
  }

  return {
    summary,
    findings,
    ...(graph !== undefined ? { graph } : {}),
    verifications,
    ...(aiTrace !== undefined ? { aiTrace } : {}),
    ...(telemetry !== undefined ? { telemetry } : {}),
    ...(goal !== undefined ? { goal } : {}),
    ...(goalProof !== undefined ? { goalProof } : {}),
    ...(activeStage !== undefined ? { activeStage } : {}),
    ...(stageHistory !== undefined ? { stageHistory } : {})
  };
}

function isHostTarget(target) {
  return Boolean(
    target &&
      typeof target === 'object' &&
      (target.kind === 'host' ||
        (typeof target.host === 'string' &&
          typeof target.url !== 'string' &&
          typeof target.origin !== 'string'))
  );
}

function snapshotTarget(target) {
  if (isHostTarget(target)) {
    return {
      kind: 'host',
      host: target.host,
      port: target.port ?? null,
      cidr: target.cidr ?? null,
      raw: target.raw ?? target.host
    };
  }
  return {
    kind: target.kind ?? 'url',
    url: target.url,
    origin: target.origin,
    ...(typeof target.protocol === 'string' ? { protocol: target.protocol } : {})
  };
}

function contextTarget(snapshot) {
  if (snapshot.kind === 'host') {
    return {
      kind: 'host',
      host: snapshot.host,
      port: snapshot.port,
      cidr: snapshot.cidr,
      raw: snapshot.raw
    };
  }
  return { url: snapshot.url, origin: snapshot.origin };
}

/**
 * Run the dependency-aware parallel dispatcher.
 */
export async function runDispatcher({
  target,
  plan,
  agent,
  statePath = DEFAULT_STATE_PATH,
  concurrency,
  engine = 'dummy',
  goal,
  now,
  onEvent
} = {}) {
  validatePlan(plan);
  const maxConcurrency = normalizeConcurrency(concurrency);

  if (typeof agent !== 'function') {
    throw new TypeError('A dispatcher agent function is required.');
  }
  const hostTarget = isHostTarget(target);
  if (
    !target ||
    typeof target !== 'object' ||
    (hostTarget
      ? typeof target.host !== 'string' || target.host.trim() === ''
      : typeof target.url !== 'string' || typeof target.origin !== 'string')
  ) {
    throw new TypeError(
      'A validated target with url and origin, or a host target, is required.'
    );
  }

  const timestamp = normalizeNow(now);
  const resolvedStatePath = statePath || DEFAULT_STATE_PATH;
  const planById = new Map(plan.map((step) => [step.id, step]));
  const planSteps = plan.map((step) => ({
    id: step.id,
    title: typeof step.title === 'string' ? step.title : step.id,
    description: typeof step.description === 'string' ? step.description : '',
    dependsOn: [...(step.dependsOn ?? [])]
  }));

  const createdAt = timestamp();
  const state = {
    schema: STATE_SCHEMA,
    runId: randomUUID(),
    target: snapshotTarget(target),
    engine,
    ...(typeof goal === 'string' && goal.trim() !== '' ? { goal: goal.trim() } : {}),
    concurrency: maxConcurrency,
    createdAt,
    updatedAt: createdAt,
    completedAt: null,
    status: 'running',
    plan: planSteps.map((step) => ({
      id: step.id,
      title: step.title,
      dependsOn: [...step.dependsOn],
      status: 'pending'
    })),
    steps: {},
    findings: [],
    graph: null,
    goalProof: null,
    activeStage: null,
    stageHistory: [],
    verifications: [],
    events: [],
    aiTrace: [],
    aiTelemetry: null
  };

  for (const step of planSteps) {
    state.steps[step.id] = {
      id: step.id,
      title: step.title,
      status: 'pending',
      startedAt: null,
      finishedAt: null,
      summary: null,
      findings: [],
      graph: null,
      verifications: [],
      aiTrace: [],
      telemetry: null,
      error: null,
      prerequisites: []
    };
  }

  const reverseDependencies = new Map(planSteps.map((step) => [step.id, []]));
  for (const step of planSteps) {
    for (const dep of new Set(step.dependsOn)) {
      reverseDependencies.get(dep).push(step.id);
    }
  }
  // Preserve plan order in reverse dependency lists for deterministic blocking.
  for (const [dep, dependents] of reverseDependencies) {
    dependents.sort(
      (a, b) => planSteps.findIndex((s) => s.id === a) - planSteps.findIndex((s) => s.id === b)
    );
  }

  let writeChain = Promise.resolve();
  let writeError = null;
  let tempCounter = 0;

  function persist() {
    const snapshot = `${JSON.stringify(state, null, 2)}\n`;
    writeChain = writeChain.then(async () => {
      try {
        await mkdir(path.dirname(resolvedStatePath), { recursive: true });
        const tempPath = `${resolvedStatePath}.${process.pid}.${tempCounter}.tmp`;
        tempCounter += 1;
        await writeFile(tempPath, snapshot, 'utf8');
        await rename(tempPath, resolvedStatePath);
      } catch (error) {
        if (!writeError) {
          writeError = error;
        }
      }
    });
    return writeChain;
  }

  function emit(type, stepId, extra = {}) {
    const at = timestamp();
    const event = { at, type, stepId, ...extra };
    state.events.push(event);
    state.updatedAt = at;
    if (typeof onEvent === 'function') {
      onEvent(event);
    }
    return event;
  }

  function setPlanStepStatus(stepId, status) {
    const planStep = state.plan.find((item) => item.id === stepId);
    if (planStep) {
      planStep.status = status;
    }
  }

  function blockDependents(failedStepId) {
    const visited = new Set([failedStepId]);
    const queue = [failedStepId];
    const toBlock = [];

    while (queue.length > 0) {
      const current = queue.shift();
      for (const dependentId of reverseDependencies.get(current) ?? []) {
        if (visited.has(dependentId)) {
          continue;
        }
        visited.add(dependentId);
        queue.push(dependentId);
        if (state.steps[dependentId].status === 'pending') {
          toBlock.push(dependentId);
        }
      }
    }

    for (const stepId of toBlock) {
      const finishedAt = timestamp();
      const stepState = state.steps[stepId];
      stepState.status = 'blocked';
      stepState.finishedAt = finishedAt;
      stepState.error = `Blocked because prerequisite ${failedStepId} failed.`;
      setPlanStepStatus(stepId, 'blocked');
      emit('step_blocked', stepId, { blockedBy: failedStepId });
    }
  }

  const active = new Set();
  let pumping = false;
  let finalized = false;
  let resolveCompletion;
  let rejectCompletion;

  const completion = new Promise((resolve, reject) => {
    resolveCompletion = resolve;
    rejectCompletion = reject;
  });

  function buildContext(step) {
    const prerequisites = step.dependsOn.map((depId) => {
      const dependencyState = state.steps[depId];
      return {
        id: dependencyState.id,
        title: dependencyState.title,
        summary: dependencyState.summary,
        findings: cloneFindings(dependencyState.findings)
      };
    });

    return {
      target: contextTarget(state.target),
      step: {
        id: step.id,
        title: step.title,
        description: step.description
      },
      ...(state.goal ? { goal: state.goal } : {}),
      prerequisites
    };
  }

  function launch(stepId) {
    const step = planById.get(stepId);
    const description = planSteps.find((item) => item.id === stepId).description;
    const stepState = state.steps[stepId];
    const startedAt = timestamp();
    const context = buildContext({
      id: stepId,
      title: step.title ?? stepId,
      description,
      dependsOn: step.dependsOn ?? []
    });

    stepState.status = 'running';
    stepState.startedAt = startedAt;
    stepState.finishedAt = null;
    stepState.summary = null;
    stepState.findings = [];
    stepState.graph = null;
    stepState.verifications = [];
    stepState.aiTrace = [];
    stepState.telemetry = null;
    stepState.error = null;
    stepState.prerequisites = context.prerequisites.map((prerequisite) => ({
      ...prerequisite,
      findings: cloneFindings(prerequisite.findings)
    }));
    setPlanStepStatus(stepId, 'running');
    emit('step_started', stepId);
    persist();

    const task = (async () => {
      try {
        const result = await agent(context);
        const normalized = normalizeAgentResult(result, stepId);
        const finishedAt = timestamp();

        stepState.status = 'completed';
        stepState.finishedAt = finishedAt;
        stepState.summary = normalized.summary;
        stepState.findings = normalized.findings;
        stepState.graph =
          normalized.graph !== undefined ? normalized.graph : null;
        stepState.verifications = normalized.verifications;
        if (normalized.aiTrace !== undefined) {
          stepState.aiTrace = normalized.aiTrace.map((entry) => ({
            ...entry,
            stepId
          }));
          for (const entry of normalized.aiTrace) {
            state.aiTrace.push({ ...entry, stepId });
          }
          if (state.aiTrace.length > 200) {
            state.aiTrace = state.aiTrace.slice(-200);
          }
        }
        if (normalized.telemetry !== undefined) {
          stepState.telemetry = { ...normalized.telemetry };
          state.aiTelemetry = { ...normalized.telemetry, stepId };
        }
        if (normalized.goal !== undefined && !state.goal) {
          state.goal = normalized.goal;
        }
        if (normalized.goalProof !== undefined) {
          state.goalProof = JSON.parse(JSON.stringify(normalized.goalProof));
        }
        if (normalized.activeStage !== undefined) {
          state.activeStage = normalized.activeStage;
        }
        if (Array.isArray(normalized.stageHistory) && normalized.stageHistory.length > 0) {
          state.stageHistory = normalized.stageHistory.map((entry) => ({ ...entry }));
        }
        stepState.error = null;
        setPlanStepStatus(stepId, 'completed');
        for (const finding of normalized.findings) {
          if (
            typeof finding.id === 'string' &&
            finding.id !== '' &&
            state.findings.some((existing) => existing.id === finding.id)
          ) {
            continue;
          }
          state.findings.push({
            ...finding,
            stepId,
            synthetic: finding.synthetic
          });
        }
        if (normalized.graph !== undefined) {
          state.graph = JSON.parse(JSON.stringify(normalized.graph));
        }
        for (const verification of normalized.verifications) {
          state.verifications.push({
            ...verification,
            ...(Array.isArray(verification.evidence)
              ? { evidence: [...verification.evidence] }
              : {}),
            stepId
          });
        }
        emit('step_completed', stepId, {
          summary: normalized.summary,
          findingsCount: normalized.findings.length
        });
        persist();
      } catch (error) {
        const finishedAt = timestamp();
        const message = error instanceof Error ? error.message : String(error);
        stepState.status = 'failed';
        stepState.finishedAt = finishedAt;
        stepState.summary = null;
        stepState.findings = [];
        stepState.graph = null;
        stepState.verifications = [];
        stepState.error = message;
        setPlanStepStatus(stepId, 'failed');
        emit('step_failed', stepId, { error: message });
        blockDependents(stepId);
        persist();
      }
    })();

    let tracked;
    tracked = task.finally(() => {
      active.delete(tracked);
      pump();
    });
    active.add(tracked);
  }

  function finalize() {
    if (finalized) {
      return;
    }
    finalized = true;
    const allCompleted = planSteps.every(
      (step) => state.steps[step.id].status === 'completed'
    );
    const anyBad = planSteps.some(
      (step) =>
        state.steps[step.id].status === 'failed' ||
        state.steps[step.id].status === 'blocked'
    );
    state.status = allCompleted && !anyBad ? 'completed' : 'failed';
    state.completedAt = timestamp();
    state.updatedAt = state.completedAt;
    persist();
    resolveCompletion();
  }

  function pump() {
    if (pumping || finalized) {
      return;
    }
    pumping = true;
    try {
      while (active.size < maxConcurrency) {
        const nextStep = planSteps.find(
          (step) =>
            state.steps[step.id].status === 'pending' &&
            step.dependsOn.every((depId) => state.steps[depId]?.status === 'completed')
        );
        if (!nextStep) {
          break;
        }
        launch(nextStep.id);
      }

      if (active.size === 0) {
        const pending = planSteps.filter(
          (step) => state.steps[step.id].status === 'pending'
        );
        if (pending.length > 0) {
          // Defensive: any remaining pending step cannot run, so block it cleanly.
          for (const step of pending) {
            const finishedAt = timestamp();
            state.steps[step.id].status = 'blocked';
            state.steps[step.id].finishedAt = finishedAt;
            state.steps[step.id].error = 'Blocked because prerequisites did not complete.';
            setPlanStepStatus(step.id, 'blocked');
            emit('step_blocked', step.id, {});
          }
          persist();
        }
        finalize();
      }
    } catch (error) {
      rejectCompletion(error);
    } finally {
      pumping = false;
    }
  }

  // Persist the initial state promptly, then start scheduling.
  persist();
  pump();

  try {
    await completion;
    await writeChain;
  } catch (error) {
    throw error;
  }

  if (writeError) {
    throw writeError;
  }

  return {
    state,
    statePath: resolvedStatePath,
    success: state.status === 'completed'
  };
}
