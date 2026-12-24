/**
 * Every generated script in which a real bash uses the title as more than data
 * has to be reported. COMPARISON_SCRIPTS and COMPARISON_SEED run other scripts.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import process from 'node:process';
import { analyzeShellTaint } from '../src/rules/expression-taint.mjs';
import { generate, shownByBash } from './shell-scripts.mjs';

const SCRIPTS = Number(process.env.COMPARISON_SCRIPTS ?? 160);
const SEED = Number(process.env.COMPARISON_SEED ?? 1);

const probe = spawnSync('bash', ['-c', 'echo $BASH_VERSION'], { encoding: 'utf8' });
const skip = process.platform === 'win32' || probe.error !== undefined || probe.status !== 0 ? 'needs bash' : false;

test('every script in which bash runs, splits or opens the title is reported', { skip }, async () => {
  const scripts = generate(SCRIPTS, SEED);
  const shown = await shownByBash(scripts);
  // A comparison that shows nothing would pass without a check.
  assert.ok(shown.size > SCRIPTS / 4, `bash showed only ${shown.size} of ${SCRIPTS}`);
  const missed = [...shown].filter(([script]) => analyzeShellTaint(script, [{ name: 'T', sourceEnv: 'T' }]).events.length === 0);
  assert.deepEqual(missed.map(([script, title]) => ({ script, title })), []);
});
