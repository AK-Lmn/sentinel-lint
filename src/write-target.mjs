/**
 * Where a write to a path ends up.
 *
 * A scanned folder can hold links that somebody else made. The system follows
 * a link before it applies the ".." after it, so a path can only be checked by
 * following it one name at a time. Shared by the CLI and the GitHub Action.
 */

import { promises as fs } from 'node:fs';
import path from 'node:path';

// What Linux allows for one path.
const MAX_LINKS = 40;

/**
 * Follow every link of an absolute path, also one to a file that does not
 * exist yet.
 * @param {string} file
 * @returns {Promise<string | null>} The real path, or null for a loop of links.
 */
export async function writeTarget(file) {
  let current = path.parse(file).root;
  const names = splitPath(file.slice(current.length)).reverse();
  let links = 0;
  while (names.length > 0) {
    const name = names.pop();
    if (name === '' || name === '.') continue;
    if (name === '..') {
      current = path.dirname(current);
      continue;
    }
    const located = path.join(current, name);
    const target = await fs.readlink(located).catch(() => null);
    if (target === null) {
      current = located;
      continue;
    }
    links += 1;
    if (links > MAX_LINKS) return null;
    const { root } = path.parse(target);
    if (path.isAbsolute(target)) current = root;
    names.push(...splitPath(path.isAbsolute(target) ? target.slice(root.length) : target).reverse());
  }
  return current;
}

function splitPath(text) {
  return text.split(path.sep === '\\' ? /[\\/]/ : '/');
}
