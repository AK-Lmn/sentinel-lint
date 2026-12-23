/**
 * Inputs that made an earlier version run for minutes. The sizes are small and
 * the limit is wide, so only a scan that is not linear can fail here.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { scanTree } from './helpers.mjs';

const SIZE = 200_000;
const LIMIT_MS = 20_000;
const fill = (text) => text.repeat(Math.ceil(SIZE / text.length));
const HEAD = 'on: issue_comment\npermissions: {}\njobs:\n  a:\n    steps:\n';

const INPUTS = {
  'blanks in an instruction file': ['CLAUDE.md', `${fill(' ')}x\n`],
  'many downloads in an instruction file': ['CLAUDE.md', `${fill('curl ')}\n`],
  'open expressions': ['.github/workflows/a.yml', `${HEAD}      - run: |\n          ${fill('${{ ')}\n`],
  'open flow lists': ['.github/workflows/a.yml', `on: push\nx: ${fill('[')}`],
  'one large script used many times': [
    '.github/workflows/a.yml',
    `${HEAD}      - run: &x |\n          ${fill('${{ github.event.issue.title }} ')}\n${'      - run: *x\n'.repeat(SIZE / 20)}`,
  ],
  'aliases': ['.github/workflows/a.yml', `${HEAD}      - run: &x a\n${fill('      - run: *x\n')}`],
  'template actions': ['k8s/a.yaml', `a: ${fill('{{ x }} ')}\n`],
  'nested aliases': ['k8s/a.yaml', `x0: &x0 [a]\n${Array.from({ length: 150 }, (_, i) => `x${i + 1}: &x${i + 1} [${`*x${i}, `.repeat(9)}]\n`).join('')}args: *x150\n`],
  'one context used many times': ['k8s/a.yaml', `x: &x {${fill('a: 1, ')}}\n${'---\nsecurityContext: {<<: *x}\n'.repeat(3000)}`],
  'downloads in a Dockerfile': ['Dockerfile', `FROM a\nRUN ${fill('curl ')}\n`],
  'nested exec calls': ['a.js', `child_process ${fill('exec(')}`],
  'eval calls': ['a.js', fill('eval(')],
  'placeholder tokens': ['a.txt', fill(`AKIA${'A'.repeat(16)} example `)],
  'open JSON lists': ['mcp.json', fill('[')],
};

for (const [name, [file, text]] of Object.entries(INPUTS)) {
  test(`stays fast: ${name}`, async (t) => {
    const started = process.cpuUsage();
    await scanTree(t, { [file]: text });
    const used = process.cpuUsage(started);
    assert.ok((used.user + used.system) / 1000 < LIMIT_MS);
  });
}
