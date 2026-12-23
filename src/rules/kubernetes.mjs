/**
 * Adapter: Kubernetes manifests and Helm charts.
 *
 * Manifests go through the shared YAML reader, so block, flow, JSON, quoted and
 * aliased forms are the same setting. A Helm template is read with its
 * {{ actions }} blanked out, because it is not valid YAML before rendering.
 */

import { defineRule } from '../rule-api.mjs';
import { YAML_TRUE_WORDS, readYamlFile } from './yaml-file.mjs';
import { readYaml, resolveNode, scalarNode, scalarOffset, visitEntries } from './yaml-reader.mjs';

const DOCS = 'docs/rules.md#';
const KUBERNETES_GLOBS = ['k8s', 'manifests', 'deploy', 'charts'].flatMap((directory) => [
  `**/${directory}/**/*.yaml`,
  `**/${directory}/**/*.yml`,
]);
const MAX_FINDINGS_PER_FILE = 100;

// Merge keys can repeat a large mapping in every container.
const MAX_SETTINGS = 2_000_000;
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

/** Entries of a mapping with those of its `<<` merge keys, which come second. */
function mappingEntries(node) {
  const own = [];
  const merged = [];
  const visited = new Set();
  const queue = [node];
  for (let index = 0; index < queue.length; index += 1) {
    const map = resolveNode(queue[index]);
    if (map === null || visited.has(map)) continue;
    visited.add(map);
    if (map.kind === 'seq' && index > 0) for (const item of map.items) queue.push(item);
    if (map.kind !== 'map') continue;
    for (const entry of map.entries) {
      if (scalarNode(entry.key)?.value === '<<') queue.push(entry.value);
      else (index === 0 ? own : merged).push(entry);
    }
  }
  // A key of the mapping itself replaces the merged one.
  const names = new Set(own.map((entry) => scalarNode(entry.key)?.value));
  return [...own, ...merged.filter((entry) => !names.has(scalarNode(entry.key)?.value))];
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

    const findings = [];
    const seen = new Set();
    const add = (yaml, offset, message) => {
      if (seen.has(offset) || findings.length >= MAX_FINDINGS_PER_FILE) return;
      seen.add(offset);
      findings.push({ ...yaml.position(offset), message });
    };
    let settings = 0;
    for (const yaml of readings) {
      const contexts = new Set();
      const commands = new Set();
      visitEntries(yaml, (entry) => {
        const name = scalarNode(entry.key)?.value;
        if (name === 'securityContext') {
          const context = resolveNode(entry.value);
          if (contexts.has(context) || settings > MAX_SETTINGS) return;
          contexts.add(context);
          const entries = mappingEntries(context);
          settings += entries.length;
          for (const setting of entries) {
            const value = scalarNode(setting.value);
            if (scalarNode(setting.key)?.value !== 'privileged' || value === null) continue;
            // Kubernetes rejects a quoted "true", it is not a boolean.
            if (value.style !== 'plain' || !YAML_TRUE_WORDS.has(value.value.trim().toLowerCase())) continue;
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
    if (settings > MAX_SETTINGS) {
      ctx.diagnostic?.('yaml-work-limit', `${ctx.path}: too many merged settings; later containers were not checked`);
    }
    return findings;
  },
});

export const kubernetesRules = Object.freeze([privilegedContainerRule]);
