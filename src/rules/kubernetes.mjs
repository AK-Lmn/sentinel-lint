/**
 * Adapter: Kubernetes manifests and Helm charts.
 *
 * Manifests go through the shared YAML reader, so block, flow, JSON, quoted and
 * aliased forms are the same setting. A Helm template is read with its
 * {{ actions }} blanked out, because it is not valid YAML before rendering.
 */

import { defineRule } from '../rule-api.mjs';
import { YAML_TRUE_WORDS, readYamlFile } from './yaml-file.mjs';
import { lowerWord, readYaml, resolveNode, scalarNode, scalarOffset, visitEntries } from './yaml-reader.mjs';

const DOCS = 'docs/rules.md#';
const KUBERNETES_GLOBS = ['k8s', 'manifests', 'deploy', 'charts'].flatMap((directory) => [
  `**/${directory}/**/*.yaml`,
  `**/${directory}/**/*.yml`,
]);
const MAX_FINDINGS_PER_FILE = 100;

// Every container can merge the same long chain of mappings.
const MAX_MERGE_STEPS = 1_000_000;
const BOOLEAN_TAGS = new Set(['!!bool', '!<tag:yaml.org,2002:bool>']);
const PRIVILEGED_FLAG_RE = /(?:^|[\s"',[])(--privileged)(?:=(?:true|t|1))?(?=$|[\s"',\]])/gi;

/**
 * Replace every {{ action }} and keep all offsets. One that stands alone, or
 * alone behind a key, becomes blank. Inside other text it becomes plain text.
 */
function maskHelmActions(text) {
  let out = '';
  let copied = 0;
  for (let open = text.indexOf('{{'); open !== -1; open = text.indexOf('{{', copied)) {
    const close = text.indexOf('}}', open + 2);
    if (close === -1) break;
    const end = close + 2;
    const lead = text.slice(copied, open);
    const before = lead.slice(lead.lastIndexOf('\n') + 1);
    const beforeText = before.trimEnd();
    const after = /^[ \t]*(?:#[^\n]*)?(?:\r?\n|$)/.test(text.slice(end, end + 200));
    const alone = after && (beforeText === '' || (beforeText.length < before.length && beforeText.endsWith(':')));
    out += text.slice(copied, open) + text.slice(open, end).replace(/[^\r\n]/g, alone ? ' ' : 'x');
    copied = end;
  }
  return out + text.slice(copied);
}

/**
 * The entries called `privileged` that count for a mapping. Its own entry
 * replaces those that come in through `<<` merge keys. `index` keeps what is
 * known about a mapping, so a large one is read once.
 */
function privilegedSettings(node, index) {
  const found = [];
  const visited = new Set();
  const queue = [node];
  for (let next = 0; next < queue.length; next += 1) {
    const map = resolveNode(queue[next]);
    if (map === null || visited.has(map)) continue;
    visited.add(map);
    if (map.kind === 'seq' && next > 0) for (const item of map.items) queue.push(item);
    if (map.kind !== 'map') continue;
    let known = index.get(map);
    if (known === undefined) {
      known = { settings: [], merges: [] };
      for (const entry of map.entries) {
        const name = scalarNode(entry.key)?.value;
        if (name === 'privileged') known.settings.push(entry);
        else if (name === '<<') known.merges.push(entry.value);
      }
      index.set(map, known);
    }
    found.push(...known.settings);
    if (next === 0 && found.length > 0) break;
    for (const source of known.merges) queue.push(source);
  }
  return { found, steps: queue.length };
}

/** Every string of a command, each one once however often an alias names it. */
function scalarsOf(node, visited) {
  const found = [];
  const queue = [node];
  for (let index = 0; index < queue.length; index += 1) {
    const value = resolveNode(queue[index]);
    if (value === null || visited.has(value)) continue;
    visited.add(value);
    if (value.kind === 'scalar') found.push(value);
    else if (value.kind === 'seq') for (const item of value.items) queue.push(item);
  }
  return found;
}

/** Offsets of the --privileged flags in one argument, without shell comments. */
function privilegedFlags(node) {
  const offsets = [];
  let start = 0;
  for (const line of node.value.split('\n')) {
    for (const flag of line.matchAll(PRIVILEGED_FLAG_RE)) {
      const index = flag.index + flag[0].indexOf('--');
      if (/(?:^|\s)#/.test(line.slice(0, index))) break;
      offsets.push(scalarOffset(node, start + index));
      break;
    }
    start += line.length + 1;
  }
  return offsets;
}

export const privilegedContainerRule = defineRule({
  id: 'k8s/privileged-container',
  title: 'Kubernetes container runs in privileged mode',
  category: 'k8s',
  severity: 'critical',
  cwe: 'CWE-250',
  owasp: ['A05:2021-Security Misconfiguration'],
  docsUrl: `${DOCS}k8sprivileged-container`,
  rationale:
    'A privileged container has nearly all capabilities of the node, including access to its devices. A compromised workload can leave the container and take over the node and the other pods on it.',
  fix: 'Remove privileged: true or the --privileged flag. Set allowPrivilegeEscalation: false, drop all capabilities and add back only the ones the workload needs.',
  appliesTo: KUBERNETES_GLOBS,
  check(ctx) {
    const manifest = readYamlFile(ctx);
    // Comments can hold braces too, so a file that is valid as it stands is
    // also read without treating them as template actions.
    const readings = manifest.errors.length === 0 || !ctx.text.includes('{{') ? [manifest] : [];
    if (ctx.text.includes('{{')) readings.push(readYaml(maskHelmActions(ctx.text)));
    if (readings.some((yaml) => yaml.truncated)) {
      ctx.diagnostic?.('yaml-work-limit', `${ctx.path}: YAML reader limit reached; later content was not analyzed`);
    }

    const findings = [];
    const seen = new Set();
    const add = (yaml, offset, message) => {
      if (seen.has(offset) || findings.length >= MAX_FINDINGS_PER_FILE) return;
      seen.add(offset);
      findings.push({ ...yaml.position(offset), message });
    };
    const index = new Map();
    let steps = 0;
    for (const yaml of readings) {
      const contexts = new Set();
      const commands = new Set();
      visitEntries(yaml, (entry) => {
        const name = scalarNode(entry.key)?.value;
        if (name === 'securityContext') {
          const context = resolveNode(entry.value);
          if (contexts.has(context) || steps > MAX_MERGE_STEPS) return;
          contexts.add(context);
          const settings = privilegedSettings(context, index);
          steps += settings.steps;
          for (const setting of settings.found) {
            const value = scalarNode(setting.value);
            // Kubernetes rejects a quoted "true", unless a tag makes it a boolean.
            if (value === null || (value.style !== 'plain' && !BOOLEAN_TAGS.has(value.tag)) || !YAML_TRUE_WORDS.has(lowerWord(value))) continue;
            add(yaml, scalarOffset(scalarNode(setting.key), 0), 'This securityContext sets privileged: true. Remove it and grant only the capabilities the workload needs.');
          }
        } else if (name === 'command' || name === 'args') {
          for (const node of scalarsOf(entry.value, commands)) {
            for (const offset of privilegedFlags(node)) {
              add(yaml, offset, 'This container command passes --privileged. Remove the flag and grant only the capabilities the workload needs.');
            }
          }
        }
      });
    }
    if (steps > MAX_MERGE_STEPS) {
      ctx.diagnostic?.('yaml-work-limit', `${ctx.path}: too many merged settings; later containers were not checked`);
    }
    return findings;
  },
});

export const kubernetesRules = Object.freeze([privilegedContainerRule]);
