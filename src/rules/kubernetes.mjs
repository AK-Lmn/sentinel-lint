/**
 * Adapter: Kubernetes manifests and Helm charts.
 *
 * Manifests go through the shared YAML reader, so block, flow, JSON, quoted and
 * aliased forms are the same setting. A Helm template is read with its
 * {{ actions }} blanked out, because it is not valid YAML before rendering.
 */

import { defineRule } from '../rule-api.mjs';
import { reportFindingLimit } from './helpers.mjs';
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
const STRING_TAGS = new Set(['!', '!!str', '!<tag:yaml.org,2002:str>']);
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
 * Looks up settings by name. The own entry of a mapping replaces those that
 * come in through `<<` merge keys. What is known about a mapping is kept, so a
 * large one is read once. `steps` counts the work, `limited` says that it ended.
 */
function settingReader(names) {
  const index = new Map();
  const reader = { steps: 0, limited: false, find };

  function fieldsOf(map) {
    let fields = index.get(map);
    if (fields === undefined) {
      fields = new Map();
      for (const entry of map.entries) {
        const name = scalarNode(entry.key)?.value;
        if (name !== '<<' && !names.has(name)) continue;
        if (fields.has(name)) fields.get(name).push(entry);
        else fields.set(name, [entry]);
      }
      index.set(map, fields);
    }
    return fields;
  }

  function find(node, name) {
    const found = [];
    const visited = new Set();
    const queue = [node];
    for (let next = 0; next < queue.length; next += 1) {
      if (reader.steps > MAX_MERGE_STEPS) {
        reader.limited = true;
        return found;
      }
      reader.steps += 1;
      const map = resolveNode(queue[next]);
      if (map === null || visited.has(map)) continue;
      visited.add(map);
      if (map.kind === 'seq' && next > 0) for (const item of map.items) queue.push(item);
      if (map.kind !== 'map') continue;
      const fields = fieldsOf(map);
      for (const entry of fields.get(name) ?? []) found.push(entry);
      if (next === 0 && found.length > 0) break;
      for (const entry of fields.get('<<') ?? []) queue.push(entry.value);
    }
    reader.steps += found.length;
    return found;
  }
  return reader;
}

const manifests = new WeakMap();

/**
 * The YAML trees of a manifest. Comments can hold braces too, so a file that is
 * valid as it stands is also read without treating them as template actions.
 */
function readManifest(ctx) {
  const manifest = readYamlFile(ctx);
  let readings = manifests.get(ctx.file);
  if (readings === undefined) {
    const helm = ctx.text.includes('{{');
    readings = manifest.errors.length === 0 || !helm ? [manifest] : [];
    if (helm) readings.push(readYaml(maskHelmActions(ctx.text)));
    manifests.set(ctx.file, readings);
  }
  if (readings.some((yaml) => yaml.truncated)) {
    ctx.diagnostic?.('yaml-work-limit', `${ctx.path}: YAML reader limit reached; later content was not analyzed`);
  }
  return readings;
}

/** Kubernetes rejects a quoted "true", unless a tag makes it a boolean. */
function isTrue(value) {
  return value !== null && (value.style === 'plain' ? !STRING_TAGS.has(value.tag) : BOOLEAN_TAGS.has(value.tag)) && YAML_TRUE_WORDS.has(lowerWord(value));
}

/** Collects one finding for each place in the file, up to the limit. */
function findingList(ctx) {
  const findings = [];
  const seen = new Set();
  const add = (yaml, offset, message) => {
    if (seen.has(offset)) return;
    seen.add(offset);
    if (findings.length < MAX_FINDINGS_PER_FILE) findings.push({ ...yaml.position(offset), message });
    else reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
  };
  return { findings, add };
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
    const { findings, add } = findingList(ctx);
    const settings = settingReader(new Set(['privileged']));
    for (const yaml of readManifest(ctx)) {
      const contexts = new Set();
      const commands = new Set();
      visitEntries(yaml, (entry) => {
        const name = scalarNode(entry.key)?.value;
        if (name === 'securityContext') {
          const context = resolveNode(entry.value);
          if (contexts.has(context)) return;
          contexts.add(context);
          for (const setting of settings.find(context, 'privileged')) {
            if (!isTrue(scalarNode(setting.value))) continue;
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
    if (settings.limited) {
      ctx.diagnostic?.('yaml-work-limit', `${ctx.path}: too many merged settings; later containers were not checked`);
    }
    return findings;
  },
});

const HOST_NAMESPACE_KEYS = ['hostNetwork', 'hostPID', 'hostIPC'];
// Where the pod spec sits in each kind that carries one.
const POD_SPEC_PATHS = new Map([
  ['Pod', ['spec']],
  ['PodTemplate', ['template', 'spec']],
  ['Deployment', ['spec', 'template', 'spec']],
  ['StatefulSet', ['spec', 'template', 'spec']],
  ['DaemonSet', ['spec', 'template', 'spec']],
  ['ReplicaSet', ['spec', 'template', 'spec']],
  ['ReplicationController', ['spec', 'template', 'spec']],
  ['Job', ['spec', 'template', 'spec']],
  ['CronJob', ['spec', 'jobTemplate', 'spec', 'template', 'spec']],
]);
export const hostNetworkEnabledRule = defineRule({
  id: 'k8s/host-network-enabled',
  title: 'Kubernetes pod shares a host namespace',
  category: 'k8s',
  severity: 'error',
  cwe: 'CWE-250',
  owasp: ['A05:2021-Security Misconfiguration'],
  docsUrl: `${DOCS}k8shost-network-enabled`,
  rationale:
    'A pod that shares the network, PID or IPC namespace of its node can reach services bound to the node, or see and interact with processes outside the pod. A compromised workload gets a much wider path to the node and its other pods.',
  fix: 'Remove hostNetwork, hostPID and hostIPC or set them to false. Expose ports through a Service and keep node level access to workloads that need it.',
  appliesTo: KUBERNETES_GLOBS,
  check(ctx) {
    const { findings, add } = findingList(ctx);
    const settings = settingReader(new Set(['kind', 'items', ...HOST_NAMESPACE_KEYS, ...[...POD_SPEC_PATHS.values()].flat()]));
    const kindsOf = (object) => settings.find(object, 'kind').map((entry) => scalarNode(entry.value)?.value);

    /** Every different value below the names of a path. */
    function follow(object, path) {
      let nodes = new Set([resolveNode(object)]);
      for (const name of path) {
        const next = new Set();
        for (const node of nodes) for (const entry of settings.find(node, name)) next.add(resolveNode(entry.value));
        nodes = next;
      }
      return nodes;
    }

    for (const yaml of readManifest(ctx)) {
      const checked = new Set();
      const checkObject = (object, kinds) => {
        for (const kind of new Set(kinds)) {
          const path = POD_SPEC_PATHS.get(kind);
          if (path === undefined) continue;
          for (const spec of follow(object, path)) {
            if (checked.has(spec)) continue;
            checked.add(spec);
            for (const key of HOST_NAMESPACE_KEYS) {
              for (const setting of settings.find(spec, key)) {
                if (!isTrue(scalarNode(setting.value))) continue;
                add(yaml, scalarNode(setting.key).start, `This pod spec sets ${key}: true and shares that namespace with the node. Remove it or set it to false.`);
              }
            }
          }
        }
      };
      // The rest of a document after a syntax error is still the same object.
      let parts = [];
      const endDocument = () => {
        // Each kind once: a broken file can have very many parts.
        const kinds = [...new Set(parts.flatMap(kindsOf))];
        for (const part of parts) {
          checkObject(part, kinds);
          if (!kinds.includes('List')) continue;
          for (const list of follow(part, ['items'])) {
            if (list?.kind !== 'seq') continue;
            for (const item of new Set(list.items.map(resolveNode))) checkObject(item, kindsOf(item));
          }
        }
        parts = [];
      };
      for (const document of yaml.documents) {
        if (document.continued !== true) endDocument();
        parts.push(document);
      }
      endDocument();
    }
    if (settings.limited) {
      ctx.diagnostic?.('yaml-work-limit', `${ctx.path}: too many repeated settings; later pods were not checked`);
    }
    return findings;
  },
});

export const kubernetesRules = Object.freeze([privilegedContainerRule, hostNetworkEnabledRule]);
