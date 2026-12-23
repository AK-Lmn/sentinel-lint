/**
 * Workflow model for GitHub Actions files.
 *
 * Built on the shared YAML reader, so a step reads the same however it is
 * written: block or flow style, quoted, escaped or explicit keys, anchors and
 * aliases. Every part keeps its position in the source file.
 *
 * Pure module: no file system, process or network access.
 */

import { EMPTY_SCOPE, describeExpression, findExpressions, nestScope } from './expressions.mjs';
import { mapEntries, readYaml, resolveNode, scalarNode, scalarOffset, visitEntries } from './yaml-reader.mjs';

export const MAX_WORKFLOW_LINES = 200000;
export const MAX_WORKFLOW_CHARACTERS = 2000000;
// An alias runs the same script again in another step. Its env can differ, so
// every use is analyzed, up to this many characters in one file.
const MAX_REPEATED_CHARACTERS = 4_000_000;
const MODEL_CACHE_SIZE = 32;

const PULL_REQUEST_TARGET = 'pull_request_target';
const UNREADABLE_TEXT = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u0084\u0086-\u009f\ufffe\uffff]/;

export function workflowLines(text) {
  return String(text).split('\n').map((line) => (line.endsWith('\r') ? line.slice(0, -1) : line));
}

function inputText(input) {
  return Array.isArray(input) ? input.join('\n') : String(input);
}

/** Text of a scalar node plus segments that map offsets back to the file. */
function scalarSource(yaml, node) {
  if (node === null) return { text: '', segments: [], node: null, yaml };
  return {
    text: node.value,
    node,
    yaml,
    get segments() {
      return node.runs.map((run) => ({ start: run.start, end: run.end, ...yaml.position(run.source) }));
    },
  };
}

/** Map an offset in decoded scalar text back to its repository position. */
export function sourcePositionAt(source, offset) {
  if (source.node === null || source.node === undefined) return { line: 1, column: 1 };
  return source.yaml.position(scalarOffset(source.node, offset));
}

/**
 * Extract GitHub expressions from text or from a scalar source.
 */
export function extractExpressions(source) {
  if (typeof source === 'string') return findExpressions(source);
  return findExpressions(source.text).map((found) => ({ ...found, ...sourcePositionAt(source, found.start) }));
}

function firstText(node) {
  return node.runs.length === 0 ? node.start : scalarOffset(node, 0);
}

function readNamedValues(yaml, node) {
  const map = resolveNode(node);
  if (map === null || map.kind !== 'map') return [];
  const values = [];
  for (const entry of map.entries) {
    const key = scalarNode(entry.key);
    const value = scalarNode(entry.value);
    if (key === null || key.value === '' || value === null) continue;
    const source = scalarSource(yaml, value);
    const keyPosition = yaml.position(entry.key.start);
    const valuePosition = yaml.position(entry.value.start);
    values.push({
      name: key.value,
      value: value.value,
      ...keyPosition,
      valueLine: valuePosition.line,
      valueColumn: valuePosition.column,
      expressions: extractExpressions(source),
    });
  }
  return values;
}

function lastScalar(entries) {
  return entries.length === 0 ? null : scalarNode(entries[entries.length - 1].value);
}

function scalarText(node) {
  return node === null || node.style === 'empty' ? null : node.value;
}

function readDefaultsShell(node) {
  for (const defaults of mapEntries(node, 'defaults')) {
    for (const run of mapEntries(defaults.value, 'run')) {
      const shell = scalarText(lastScalar(mapEntries(run.value, 'shell')));
      if (shell !== null && shell !== '') return shell;
    }
  }
  return null;
}

function readRunsOn(node) {
  const labels = [];
  const add = (value) => {
    const resolved = resolveNode(value);
    if (resolved === null) return;
    if (resolved.kind === 'scalar' && resolved.value !== '') labels.push(resolved.value.trim().toLowerCase());
    else if (resolved.kind === 'seq') resolved.items.forEach((item) => scalarNode(item) !== null && add(item));
    else if (resolved.kind === 'map') mapEntries(resolved, 'labels').forEach((entry) => add(entry.value));
  };
  mapEntries(node, 'runs-on').forEach((entry) => add(entry.value));
  return labels;
}

function readRun(yaml, entry) {
  const node = scalarNode(entry.value);
  if (node === null) return null;
  const keyPosition = yaml.position(entry.key.start);
  const start = yaml.position(firstText(node));
  const source = scalarSource(yaml, node);
  return {
    keyLine: keyPosition.line,
    keyColumn: keyPosition.column,
    startLine: start.line,
    endLine: yaml.position(node.end).line,
    column: start.column,
    text: node.value,
    block: node.style === 'literal' || node.style === 'folded',
    node,
    source,
    get segments() {
      return source.segments;
    },
  };
}

function hasDuplicates(values) {
  return new Set(values.map((value) => value.name)).size < values.length;
}

function readStep(yaml, item, context) {
  const step = resolveNode(item);
  if (step === null || step.kind !== 'map') return null;
  const runs = mapEntries(step, 'run');
  const env = mapEntries(step, 'env').flatMap((entry) => readNamedValues(yaml, entry.value));
  const usesEntries = mapEntries(step, 'uses');
  const usesNode = lastScalar(usesEntries);
  const uses = scalarText(usesNode);
  const usesPosition = uses === null ? null : yaml.position(firstText(usesNode));
  return {
    jobName: context.jobName ?? null,
    startLine: yaml.position(item.start).line,
    endLine: yaml.position(step.end).line,
    env,
    scope: nestScope(context.scope, env),
    run: runs.length === 0 ? null : readRun(yaml, runs[0]),
    runNodes: runs.map((entry) => scalarNode(entry.value)).filter((node) => node !== null),
    uses: uses === null ? null : uses.trim(),
    usesLine: usesPosition?.line ?? null,
    usesColumn: usesPosition?.column ?? null,
    githubScripts: readGithubScripts(step, uses),
    with: mapEntries(step, 'with').flatMap((entry) => readNamedValues(yaml, entry.value)),
    shell: scalarText(lastScalar(mapEntries(step, 'shell'))),
    jobShell: context.jobShell ?? null,
    workflowShell: context.workflowShell ?? null,
    runsOn: context.runsOn ?? [],
    duplicateRun: runs.length > 1,
    duplicateEnv: hasDuplicates(env),
  };
}

const GITHUB_SCRIPT_RE = /^actions\/github-script(?:@|$)/i;

/** JavaScript that actions/github-script runs. Input names have no case. */
function readGithubScripts(step, uses) {
  if (uses === null || !GITHUB_SCRIPT_RE.test(uses.trim())) return [];
  return mapEntries(step, 'with')
    .flatMap((inputs) => mapEntries(inputs.value, 'script'))
    .map((entry) => scalarNode(entry.value))
    .filter((node) => node !== null);
}

function permissionEntry(yaml, entry, scope, jobName) {
  return {
    scope,
    jobName,
    ...yaml.position(entry.key.start),
    value: (scalarText(scalarNode(entry.value)) ?? '').trim(),
    valueColumn: yaml.position(entry.value.start).column,
  };
}

function readTriggers(yaml, node) {
  const found = [];
  const check = (candidate) => {
    const scalar = scalarNode(candidate);
    if (scalar?.value.trim().toLowerCase() === PULL_REQUEST_TARGET) found.push(yaml.position(firstText(scalar)));
  };
  const value = resolveNode(node);
  if (value === null || value.kind === 'scalar') check(node);
  else if (value.kind === 'seq') value.items.forEach(check);
  else value.entries.forEach((entry) => check(entry.key));
  return found;
}

/** Read every part of a workflow or composite action once. */
function buildModel(text) {
  const yaml = readYaml(text, { maxCharacters: MAX_WORKFLOW_CHARACTERS, maxLines: MAX_WORKFLOW_LINES });
  const diagnostics = [];
  let limited = yaml.truncated;
  // Aliases can repeat one step list many times, so expansion is bounded by
  // the size of the file instead of by what it asks for.
  let stepBudget = 1000 + Math.ceil(text.length / 4);
  let repeatBudget = MAX_REPEATED_CHARACTERS;
  const readScripts = new Set();

  const steps = [];
  const jobs = [];
  const permissions = [];
  const triggers = [];
  let topLevelPermissions = false;

  function addSteps(entries, context) {
    for (const entry of entries) {
      const list = resolveNode(entry.value);
      if (list === null || list.kind !== 'seq') continue;
      for (const item of list.items) {
        if (stepBudget <= 0 || repeatBudget <= 0) {
          limited = true;
          return;
        }
        stepBudget -= 1;
        const step = readStep(yaml, item, context);
        if (step === null) continue;
        steps.push(step);
        for (const node of [...step.runNodes, ...step.githubScripts]) {
          if (readScripts.has(node)) repeatBudget -= node.value.length;
          else readScripts.add(node);
        }
      }
    }
  }

  let fileScope = EMPTY_SCOPE;
  for (const root of [...yaml.documents, ...yaml.strays]) {
    if (root.kind !== 'map') continue;
    for (const entry of mapEntries(root, 'permissions')) {
      topLevelPermissions = true;
      permissions.push(permissionEntry(yaml, entry, 'workflow', null));
    }
    for (const entry of mapEntries(root, 'on')) triggers.push(...readTriggers(yaml, entry.value));

    const scope = nestScope(EMPTY_SCOPE, mapEntries(root, 'env').flatMap((entry) => readNamedValues(yaml, entry.value)));
    if (fileScope === EMPTY_SCOPE) fileScope = scope;
    const workflowShell = readDefaultsShell(root);
    for (const jobsEntry of mapEntries(root, 'jobs')) {
      const jobsNode = resolveNode(jobsEntry.value);
      if (jobsNode === null || jobsNode.kind !== 'map') continue;
      for (const job of jobsNode.entries) {
        const jobName = scalarNode(job.key)?.value ?? '';
        const own = mapEntries(job.value, 'permissions');
        for (const entry of own) permissions.push(permissionEntry(yaml, entry, 'job', jobName));
        jobs.push({ name: jobName, ...yaml.position(job.key.start), hasPermissions: own.length > 0 });
        addSteps(mapEntries(job.value, 'steps'), {
          jobName,
          jobShell: readDefaultsShell(job.value),
          workflowShell,
          runsOn: readRunsOn(job.value),
          scope: nestScope(scope, mapEntries(job.value, 'env').flatMap((entry) => readNamedValues(yaml, entry.value))),
        });
      }
    }
    for (const runs of mapEntries(root, 'runs')) addSteps(mapEntries(runs.value, 'steps'), { workflowShell, scope });
    addSteps(mapEntries(root, 'steps'), { workflowShell, scope });
  }

  const runs = [];
  const uses = [];
  visitEntries(yaml, (entry) => {
    const key = scalarNode(entry.key)?.value.toLowerCase();
    if (key !== 'run' && key !== 'uses') return;
    const node = scalarNode(entry.value);
    if (node === null || (node.style === 'empty' && key === 'run')) return;
    if (key === 'run') runs.push({ entry, node, alias: entry.value.kind === 'alias' && entry.value.target !== null });
    else {
      const start = yaml.position(firstText(node));
      const broken = yaml.errors.some((error) => error.line === start.line);
      uses.push({ ...start, spec: broken || UNREADABLE_TEXT.test(node.value) || node.value.trim() === '' ? null : node.value.trim() });
    }
  });

  if (limited) {
    diagnostics.push({
      code: 'workflow-parser-work-limit',
      message: 'workflow parser input limit reached; later workflow content was not analyzed',
    });
  }
  for (const error of yaml.errors.slice(0, 1)) {
    diagnostics.push({ code: 'yaml-syntax', message: `not valid YAML at line ${error.line}, column ${error.column}: ${error.message}; the rest was still read` });
  }
  return { yaml, steps, jobs, permissions, topLevelPermissions, triggers, runs, uses, scope: fileScope, diagnostics };
}

const models = new Map();

/** Workflow model for a file, shared by all rules that look at it. */
export function readWorkflow(input) {
  const text = inputText(input);
  let model = models.get(text);
  if (model === undefined) {
    model = buildModel(text);
    if (models.size >= MODEL_CACHE_SIZE) models.delete(models.keys().next().value);
    models.set(text, model);
  }
  return model;
}

/** Report reader limits and syntax errors through a rule context. */
export function reportWorkflowDiagnostics(ctx, model) {
  for (const diagnostic of model.diagnostics) {
    ctx.diagnostic?.(diagnostic.code, ctx.path === null ? diagnostic.message : `${ctx.path}: ${diagnostic.message}`);
  }
}

/** Positional step records for workflow jobs and composite action steps. */
export function indexWorkflowSteps(input) {
  const model = readWorkflow(input);
  const steps = [...model.steps];
  if (model.diagnostics.length > 0) Object.defineProperty(steps, 'diagnostics', { value: model.diagnostics, enumerable: false });
  return steps;
}

/** Declarations of the pull_request_target trigger in the workflow `on` value. */
export function collectPullRequestTargetTriggers(input) {
  return readWorkflow(input).triggers;
}

/**
 * Workflow level and job level permissions. A step input named permissions is
 * not a token permissions declaration.
 */
export function collectPermissionEntries(input) {
  return readWorkflow(input).permissions;
}

/** Describe every expression in one decoded script, once per distinct meaning. */
export function describeScript(node, scope) {
  node.expressions ??= findExpressions(node.value).map((found) => ({
    ...found,
    // Only an expression that reads env can mean something else in another step.
    readsEnv: /env/i.test(found.text),
    described: null,
  }));
  return node.expressions.map((found) => {
    if (found.readsEnv) return { ...found, described: describeExpression(found.text, scope) };
    found.described ??= describeExpression(found.text);
    return found;
  });
}

function firstShellWord(shell) {
  const words = String(shell).trim().split(/\s+/);
  let index = 0;
  const name = () => (words[index] ?? '').replace(/\\/g, '/').split('/').pop().toLowerCase();
  // "/usr/bin/env bash {0}" and "sudo -E bash {0}" still run the script in bash.
  while (index < words.length - 1 && (name() === 'env' || name() === 'sudo' || (index > 0 && /^-|=/.test(words[index])))) index += 1;
  return name();
}

const POSIX_LIKE_SHELLS = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh']);

/**
 * Resolve the effective shell for a step and report whether POSIX analysis is
 * in scope. Unspecified shells are analyzed unless every static runs-on label
 * is Windows-only.
 */
export function posixShellScope(step) {
  const explicit = step.shell ?? step.jobShell ?? step.workflowShell;
  if (explicit !== null && explicit !== undefined && String(explicit).trim() !== '') {
    const shell = firstShellWord(explicit);
    return { shell, posix: POSIX_LIKE_SHELLS.has(shell), explicit: true };
  }
  const runsOn = Array.isArray(step.runsOn) ? step.runsOn : [];
  const exclusivelyWindows = runsOn.length > 0 && runsOn.every((label) => String(label).toLowerCase().includes('windows'));
  return { shell: null, posix: !exclusivelyWindows, explicit: false };
}
