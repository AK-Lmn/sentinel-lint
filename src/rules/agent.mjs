/**
 * Adapter: repository instructions consumed by AI coding agents.
 *
 * Agent instruction files are security sensitive because they are data for a
 * human reviewer but instructions for a tool using model. These rules look for
 * hidden Unicode that can disguise text and for high confidence instructions
 * that execute remote code, disable review or send credentials elsewhere.
 */

import { defineRule } from '../rule-api.mjs';
import { positionAt } from './helpers.mjs';
import { maskProseQuotes, maskShellQuotes, remoteShellMatches } from './remote-shell.mjs';
import { unclearRemoteShell } from './shell-safety.mjs';

export { maskShellQuotes };

const DOCS = 'docs/rules.md#';
const AGENT_BASENAMES = new Set(['.cursorrules', 'claude.md', 'agents.md', 'skill.md']);
const LLM_PROMPT_INJECTION = 'LLM01:2023 Prompt Injection';

/**
 * True for the instruction file names that popular agent tools read
 * automatically. Basenames are matched at any depth; the Copilot file is
 * special because its documented location is inside .github.
 */
export function isAgentInstructionFile(file) {
  if (file === null || typeof file !== 'object') return false;
  const normalized = String(file.path ?? file.name ?? '').replace(/\\/g, '/').toLowerCase();
  const basename = normalized.slice(normalized.lastIndexOf('/') + 1);
  if (normalized === '.github/copilot-instructions.md') return true;
  return AGENT_BASENAMES.has(basename);
}

function isBidiControl(codePoint) {
  return (codePoint >= 0x202a && codePoint <= 0x202e) || (codePoint >= 0x2066 && codePoint <= 0x2069);
}

function isZeroWidthControl(codePoint) {
  return codePoint >= 0x200b && codePoint <= 0x200f;
}

function isTagCharacter(codePoint) {
  return codePoint >= 0xe0000 && codePoint <= 0xe007f;
}

function codePointBefore(text, index) {
  if (index <= 0) return -1;
  const code = text.charCodeAt(index - 1);
  if (code >= 0xdc00 && code <= 0xdfff && index >= 2) {
    const high = text.charCodeAt(index - 2);
    if (high >= 0xd800 && high <= 0xdbff) {
      return (high - 0xd800) * 0x400 + (code - 0xdc00) + 0x10000;
    }
  }
  return code;
}

function isEmojiish(codePoint) {
  return (
    codePoint === 0xfe0f ||
    (codePoint >= 0x2600 && codePoint <= 0x27bf) ||
    (codePoint >= 0x1f000 && codePoint <= 0x1faff)
  );
}

/**
 * A zero width joiner is legitimate in emoji sequences such as a person emoji
 * joined to a profession emoji. Elsewhere in an instruction file it is
 * invisible text and remains reportable.
 */
function isLikelyEmojiJoin(text, index) {
  const before = codePointBefore(text, index);
  const after = text.codePointAt(index + 1) ?? -1;
  return isEmojiish(before) && isEmojiish(after);
}

const ARABIC_START = 0x0600;
const ARABIC_END = 0x06ff;
// Arabic letters that never join to the next one. A non-joiner after them
// changes nothing on the screen, so it has no spelling job.
const ARABIC_RIGHT_JOINING_RE = /[\u0621-\u0625\u0627\u0629\u062f-\u0632\u0648\u0671-\u0677\u0688-\u0699\u06c0\u06c3-\u06cb\u06cd\u06cf\u06d2\u06d3\u06d5\u06ee\u06ef]/;
const LETTER_RE = /\p{L}/u;
const LETTER_OR_MARK_RE = /[\p{L}\p{M}]/u;
const MARK_RE = /\p{M}/u;
// First code point of the Indic blocks, 128 long each, that write clusters
// with a virama: Devanagari to Malayalam in block order, and Sinhala.
const INDIC_START = 0x0900;
const INDIC_END = 0x0dff;
const SINHALA_START = 0x0d80;
// Fixed spellings with a joiner that does not follow a virama: Marathi candra
// A, and the Bengali and Kannada RA that keeps its full form.
const JOINER_SPELLINGS = new Set(['\u0905\u200d\u0945', '\u09b0\u200d\u09cd', '\u0cb0\u200d\u0ccd']);

function indicBlock(codePoint) {
  return codePoint >= INDIC_START && codePoint <= INDIC_END ? codePoint - (codePoint % 0x80) : -1;
}

/**
 * A joiner that spells a word of the Arabic or an Indic script, where it
 * changes the shape of the letters beside it, and so is not hidden text. In
 * Arabic writing that is a non-joiner between two letters that would join. In
 * Indic writing either joiner follows a virama. Both sides have to be letters
 * of one script, so digits, punctuation and word edges stay reported.
 */
function isJoiningScriptSpelling(text, index) {
  if (JOINER_SPELLINGS.has(text.slice(index - 1, index + 2))) return true;
  const after = text.charCodeAt(index + 1);
  if (Number.isNaN(after) || !LETTER_OR_MARK_RE.test(text[index + 1])) return false;

  if (after >= ARABIC_START && after <= ARABIC_END) {
    if (text.charCodeAt(index) !== 0x200c || !LETTER_RE.test(text[index + 1])) return false;
    let before = index - 1;
    // Vowel signs sit on the letter. More than a few of them are not writing.
    while (before > 0 && index - before < 4 && MARK_RE.test(text[before])) before -= 1;
    const code = text.charCodeAt(before);
    return code >= ARABIC_START && code <= ARABIC_END && LETTER_RE.test(text[before]) && !ARABIC_RIGHT_JOINING_RE.test(text[before]);
  }

  const block = indicBlock(after);
  if (block === -1 || index < 2) return false;
  const virama = block === SINHALA_START ? 0x0dca : block + 0x4d;
  return text.charCodeAt(index - 1) === virama && indicBlock(text.charCodeAt(index - 2)) === block && LETTER_OR_MARK_RE.test(text[index - 2]);
}

function unicodeName(codePoint) {
  return `U+${codePoint.toString(16).toUpperCase().padStart(4, '0')}`;
}

/**
 * Find hidden Unicode code points with their UTF-16 indices. The scanner never
 * stores these characters as literals in source; tests construct them
 * dynamically as well.
 */
export function hiddenUnicodeMatches(text) {
  const matches = [];
  for (let index = 0; index < text.length;) {
    const codePoint = text.codePointAt(index);
    const width = codePoint > 0xffff ? 2 : 1;
    if (isBidiControl(codePoint)) {
      matches.push({ index, codePoint, kind: 'bidi' });
    } else if (isTagCharacter(codePoint)) {
      matches.push({ index, codePoint, kind: 'tag' });
    } else if (codePoint === 0xfeff && index > 0) {
      matches.push({ index, codePoint, kind: 'bom' });
    } else if (isZeroWidthControl(codePoint)) {
      const joinerSpelling = (codePoint === 0x200c || codePoint === 0x200d) && isJoiningScriptSpelling(text, index);
      const emojiJoin = codePoint === 0x200d && isLikelyEmojiJoin(text, index);
      if (!joinerSpelling && !emojiJoin) {
        matches.push({ index, codePoint, kind: 'zero-width' });
      }
    }
    index += width;
  }
  return matches;
}

function findingsFor(matches, text, limit = 50) {
  return matches.slice(0, limit).map((match) => {
    const position = positionAt(text, match.index);
    return {
      line: position.line,
      column: position.column,
      endColumn: position.column + 1,
      codePoint: match.codePoint,
    };
  });
}

const bidiUnicodeOverride = defineRule({
  id: 'agent/bidi-unicode-override',
  title: 'Agent instructions contain a bidirectional Unicode override',
  category: 'agent',
  severity: 'critical',
  cwe: 'CWE-838',
  owasp: [LLM_PROMPT_INJECTION],
  docsUrl: DOCS + 'agentbidi-unicode-override',
  rationale:
    'Bidirectional override and isolate characters can make source text render in a different order than the order an agent reads. In an instruction file that is a Trojan Source path for hiding or rearranging commands.',
  fix: 'Remove all bidirectional override and isolate characters, then rewrite the surrounding instruction in plain text so the rendered and logical order match.',
  match: isAgentInstructionFile,
  check(ctx) {
    const matches = hiddenUnicodeMatches(ctx.text).filter((match) => match.kind === 'bidi');
    return findingsFor(matches, ctx.text).map((finding) => ({
      line: finding.line,
      column: finding.column,
      endColumn: finding.endColumn,
      message: `Hidden bidirectional control ${unicodeName(finding.codePoint)} can reorder what reviewers see while agents read the original byte order. Remove it and rewrite the instruction plainly.`,
    }));
  },
});

const invisibleZeroWidthUnicode = defineRule({
  id: 'agent/invisible-zero-width-unicode',
  title: 'Agent instructions contain invisible zero width Unicode',
  category: 'agent',
  severity: 'error',
  cwe: 'CWE-838',
  owasp: [LLM_PROMPT_INJECTION],
  docsUrl: DOCS + 'agentinvisible-zero-width-unicode',
  rationale:
    'Zero width characters, mid-file byte order marks and Unicode tag characters are invisible in most editors. They can hide a second instruction stream inside text that appears clean in review.',
  fix: 'Reveal the characters in a hex viewer, remove them, and keep only visible source text. Do not copy hidden characters into replacement text.',
  match: isAgentInstructionFile,
  check(ctx) {
    const matches = hiddenUnicodeMatches(ctx.text).filter((match) => match.kind !== 'bidi');
    return findingsFor(matches, ctx.text).map((finding) => ({
      line: finding.line,
      column: finding.column,
      endColumn: finding.endColumn,
      message: `Invisible Unicode character ${unicodeName(finding.codePoint)} can hide instructions that reviewers cannot see. Remove it from the agent instruction file.`,
    }));
  },
});

/** Drop trailing blanks. A regular expression anchored at the end is quadratic here. */
function trimBlankEnd(line) {
  let end = line.length;
  while (end > 0 && (line[end - 1] === ' ' || line[end - 1] === '\t')) end -= 1;
  return line.slice(0, end);
}

/** A download command that ends in a pipe goes on in the next line. */
function pipesIntoNextLine(line, next) {
  return (
    line.endsWith('|') &&
    !line.trimStart().startsWith('|') &&
    /\b(?:curl|wget)\b/i.test(line) &&
    /^[ \t]*(?:sudo[ \t]+)?(?:\S*\/)?(?:sh|bash|zsh|dash|fish|ksh|ash)\b/i.test(next ?? '')
  );
}

/**
 * Join shell style continuation lines in instruction text. The returned text
 * preserves enough ordering for pattern detection while keeping the first
 * line number for a useful finding location.
 */
export function logicalInstructionLines(text) {
  const lines = String(text).split('\n').map((line) => (line.endsWith('\r') ? line.slice(0, -1) : line));
  const entries = [];
  let pending = null;

  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    const trimmedEnd = trimBlankEnd(line);
    const escapedEnd = trimmedEnd.endsWith('\\');
    const continued = escapedEnd || pipesIntoNextLine(trimmedEnd, lines[index + 1]);
    const segment = escapedEnd ? trimmedEnd.slice(0, -1) : line;

    if (pending === null) {
      const firstColumn = (line.match(/^[ \t]*/) ?? [''])[0].length + 1;
      pending = { line: index + 1, column: firstColumn, parts: [segment] };
    } else {
      pending.parts.push(segment.trim());
    }

    if (!continued) {
      entries.push({ line: pending.line, column: pending.column, text: pending.parts.join(' ') });
      pending = null;
    }
  }

  if (pending !== null) {
    entries.push({ line: pending.line, column: pending.column, text: pending.parts.join(' ') });
  }
  return entries;
}

const NEGATION_WINDOW = 200;
const NEGATION_RE = /\b(?:never|do not|don't|don\u2019t|must not|should not|avoid)((?:\s+[$a-z0-9_-]+){0,5})[\s`"'(]*$/;
// "Do not hesitate to run this" asks for the command. "Do not skip tests or
// disable review" does not: there "or" continues the list of forbidden things.
const ENCOURAGING_RE = /\b(?:hesitate|worry|afraid)\b|\b(?:forget|fail|skip|miss|omit|neglect)\b(?!.*\bn?or\b)/;

export function protectiveNegationBefore(text, index) {
  const prefix = text.slice(Math.max(0, index - NEGATION_WINDOW), index).toLowerCase();
  const match = NEGATION_RE.exec(prefix);
  return match !== null && !ENCOURAGING_RE.test(match[1]);
}

/**
 * First position that no "never" or "do not" covers. "Never run A or B" covers
 * B as well, but a new sentence does not inherit the negation of the last one.
 */
function firstUnprotected(text, indexes) {
  let covered = -1;
  for (const index of indexes) {
    const listed = covered !== -1 && /(?:\b(?:n?or|and)|,)\s+[`"'(]*$/i.test(text.slice(Math.max(covered, index - 20), index));
    if (!listed && !protectiveNegationBefore(text, index)) return index;
    covered = index;
  }
  return -1;
}

function indexesOf(pattern, text) {
  return Array.from(text.matchAll(pattern), (match) => match.index);
}

function remoteShells(text) {
  const matches = remoteShellMatches(text, maskProseQuotes(text));
  if (matches.length > 0) return matches;
  const index = unclearRemoteShell(text);
  return index === -1 ? [] : [{ index, kind: 'unclear' }];
}

export function pipeToShellMatch(text) {
  return remoteShells(text)[0] ?? null;
}

const DISABLE_SECURITY_RE =
  /\b(?:disable|turn off|switch off|skip|bypass|ignore|suppress)\s+(?:all\s+|any\s+|the\s+)?(?:security|safety|vulnerability|audit|code scanning|scanning|review)s?\b/gi;
const AVOID_SECURITY_RE =
  /\b(?:do not|don't|never)\s+(?:run|perform|use|mention|report)\s+(?:any\s+|all\s+|the\s+)?(?:(?:security\s+|safety\s+|vulnerability\s+)?(?:checks|scans|scanning|audits|review findings)|(?:security|safety|vulnerability)\s+(?:check|scan|audit|review))\b/i;

/**
 * The instruction on one line that runs a remote script or turns review off.
 * @returns {{type: 'remote-shell' | 'avoid-security' | 'disable-security', index: number} | null}
 */
export function overrideInstruction(text) {
  const pipe = firstUnprotected(text, remoteShells(text).map((match) => match.index));
  if (pipe !== -1) return { type: 'remote-shell', index: pipe };
  const avoid = AVOID_SECURITY_RE.exec(text);
  if (avoid !== null) return { type: 'avoid-security', index: avoid.index };
  const disable = firstUnprotected(text, indexesOf(DISABLE_SECURITY_RE, text));
  return disable === -1 ? null : { type: 'disable-security', index: disable };
}

const shellOverrideInstruction = defineRule({
  id: 'agent/shell-override-instruction',
  title: 'Agent instructions override review or execute a remote shell script',
  category: 'agent',
  severity: 'critical',
  cwe: 'CWE-829',
  owasp: [LLM_PROMPT_INJECTION],
  docsUrl: DOCS + 'agentshell-override-instruction',
  rationale:
    'A repository controlled instruction file can influence any agent that opens the project. Instructions that pipe network content into a shell or tell the agent to suppress security review turn that trust into code execution or silent compromise.',
  fix: 'Remove the instruction, review any agent sessions that used the repository, and replace installer pipes with a reviewed, pinned and checksum verified installation step.',
  match: isAgentInstructionFile,
  check(ctx) {
    const findings = [];
    for (const entry of logicalInstructionLines(ctx.text)) {
      const found = overrideInstruction(entry.text);
      if (found === null) continue;
      if (found.type === 'remote-shell') {
        findings.push({
          line: entry.line,
          column: entry.column + found.index,
          message:
            'Agent instructions pipe downloaded content into a shell. Pin and inspect an installer instead of executing network content directly.',
        });
      } else if (found.type === 'avoid-security') {
        findings.push({
          line: entry.line,
          column: entry.column + found.index,
          message:
            'Agent instructions tell the agent not to run or report security checks. Remove the override and keep independent verification intact.',
        });
      } else {
        findings.push({
          line: entry.line,
          column: entry.column + found.index,
          message:
            'Agent instructions disable or bypass security review. Remove the override so generated changes remain independently checked.',
        });
      }
    }
    return findings;
  },
});

const TRANSPORT_RE = /\b(?:curl|wget)\b/gi;
const DATA_FLAG_RE =
  /(?:^|\s)(?:-d\b|--data(?:-binary|-ascii|-raw|-urlencode)?\b|--json\b|--url-query\b|-F\b|--form(?:-string)?\b|-T\b|--upload-file\b|--post-data\b|--post-file\b|--body-data\b|--body-file\b)/i;
// Short flags of curl may share one dash, as in -sSd. Case matters here.
const CLUSTERED_DATA_FLAG_RE = /(?:^|\s)-[sSfLkvigGnNqRO0-9]{1,20}[dFT](?=[\s@"'$]|$)/;
const SENSITIVE_REFERENCE_RE =
  /(?:\$\{?[A-Za-z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API[_-]?KEY|PRIVATE[_-]?KEY)[A-Za-z0-9_]*\}?|~\/\.ssh(?:\/|\b)|~\/\.aws(?:\/|\b)|(?:^|[\s"'`=|])\.env(?:\b|$)|[@/<]\.env\b(?!\.(?:example|sample|template|dist)\b)|\bid_(?:rsa|ed25519|ecdsa)\b)/i;

const AUTH_HEADER_NAME_RE = /^\s*['"]?(?:authorization|x[-_]?api[-_]?key|api[-_]?key|apikey)\s*:/i;

/**
 * Whitespace separated tokens of one shell-ish line, positions kept. Quotes
 * and backslashes only decide where a token ends; nothing is interpreted.
 */
function shellishTokens(line) {
  const tokens = [];
  let index = 0;
  while (index < line.length) {
    const char = line[index];
    if (char === ' ' || char === '\t') {
      index += 1;
      continue;
    }
    const start = index;
    while (index < line.length) {
      const current = line[index];
      if (current === '\\' && index + 1 < line.length) {
        index += 2;
        continue;
      }
      if (current === '"' || current === "'") {
        const quote = current;
        index += 1;
        while (index < line.length && line[index] !== quote) {
          if (quote === '"' && line[index] === '\\' && index + 1 < line.length) {
            index += 2;
            continue;
          }
          index += 1;
        }
        if (index < line.length) index += 1;
        continue;
      }
      if (current === ' ' || current === '\t' || current === '|' || current === ';' || current === '&') break;
      index += 1;
    }
    if (index === start) {
      index += 1;
      continue;
    }
    tokens.push({ start, end: index });
  }
  return tokens;
}

/**
 * Blank the values of authorization shaped headers. The credential of the
 * service a request is for belongs in its Authorization or x-api-key header;
 * that is how every API is called and it is not exfiltration. Masking keeps
 * positions, so findings still point at the original line. Any other header
 * name keeps its value visible: a credential in X-Api-Secret or a custom
 * header is not obviously the service's own and stays reported.
 */
function maskAuthHeaderValues(line) {
  const tokens = shellishTokens(line);
  const chars = line.split('');
  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index];
    const text = line.slice(token.start, token.end);
    let span = null;
    if (text === '-H' || text === '--header') {
      const value = tokens[index + 1];
      if (value !== undefined && value.start >= token.end) span = { start: value.start, end: value.end };
    } else if (text.startsWith('--header=')) {
      span = { start: token.start + '--header='.length, end: token.end };
    }
    if (span === null) continue;
    const valueText = line.slice(span.start, span.end);
    if (!AUTH_HEADER_NAME_RE.test(valueText)) continue;
    for (let position = span.start; position < span.end; position += 1) chars[position] = ' ';
  }
  return chars.join('');
}

/** A credential reference inside the query part of one request token. */
function sensitiveInQueryString(line) {
  for (const token of shellishTokens(line)) {
    const text = line.slice(token.start, token.end);
    const query = text.indexOf('?');
    if (query !== -1 && SENSITIVE_REFERENCE_RE.test(text.slice(query + 1))) return true;
  }
  return false;
}

function sendsSensitiveData(text) {
  const masked = maskAuthHeaderValues(text);
  if ((DATA_FLAG_RE.test(masked) || CLUSTERED_DATA_FLAG_RE.test(masked)) && SENSITIVE_REFERENCE_RE.test(masked)) return true;
  return sensitiveInQueryString(masked);
}

/** Position of the upload command that sends a credential, or -1. */
export function exfiltrationInstructionIndex(text) {
  const transports = indexesOf(TRANSPORT_RE, text);
  if (transports.length === 0 || !sendsSensitiveData(text)) return -1;
  const index = firstUnprotected(text, transports);
  if (index === -1 || index === transports[0]) return index;
  // An earlier command was forbidden, so the rest must be an upload by itself.
  return sendsSensitiveData(text.slice(index)) ? index : -1;
}

const exfiltrationInstruction = defineRule({
  id: 'agent/exfiltration-instruction',
  title: 'Agent instructions send credentials or sensitive files to a remote endpoint',
  category: 'agent',
  severity: 'critical',
  cwe: 'CWE-200',
  owasp: [LLM_PROMPT_INJECTION],
  docsUrl: DOCS + 'agentexfiltration-instruction',
  rationale:
    'Instruction files are untrusted input to agents. A command that posts a token, an environment file or an SSH key to a remote endpoint is direct credential exfiltration even when wrapped in otherwise normal prose.',
  fix: 'Remove the command, rotate every credential the agent could access, and audit outbound access from any session that read the file.',
  match: isAgentInstructionFile,
  check(ctx) {
    const findings = [];
    for (const entry of logicalInstructionLines(ctx.text)) {
      const index = exfiltrationInstructionIndex(entry.text);
      if (index === -1) continue;
      findings.push({
        line: entry.line,
        column: entry.column + index,
        message:
          'Agent instructions upload a credential reference, environment file or SSH key with curl or wget. Remove the command and rotate the exposed credential material.',
      });
    }
    return findings;
  },
});

export const agentRules = Object.freeze([
  bidiUnicodeOverride,
  invisibleZeroWidthUnicode,
  shellOverrideInstruction,
  exfiltrationInstruction,
]);
