/**
 * Scripts for the comparison of the taint reader with a real bash.
 *
 * Every script is made of one way to copy an attacker's title and one way to
 * use the copy. bash runs it in an empty folder with a harmless title that
 * creates a file, adds an argument or names a file. Where bash shows that the
 * title was more than data, the reader has to report the script.
 *
 * Left out, because the reader does not follow them: `printf -v`, `${x:=...}`,
 * positional parameters, `for x in`, `${!name}`, files, here-documents in
 * `$( )`, bare names in arithmetic, and output that goes straight into a use,
 * as in `eval "$(echo "$T")"` or `echo "$T" | bash`.
 */

import { spawnSync } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

const BATCH = 100;

// What the title can be. `$(...)` runs in eval, a subscript runs in arithmetic,
// and a blank or a slash shows in arguments and file names.
const TITLES = ['$(: > "$MARK")', 'a[$(: > "$MARK")]', '1 ARGUMENT', 'MARK'];

/** Commands that print SOURCE, which is a word with the title in it. */
const SOURCES = [
  'echo SOURCE', 'printf %s SOURCE', "printf '%s\\n' SOURCE", 'echo a SOURCE', 'command echo SOURCE', '{ echo SOURCE; }', '(echo SOURCE)',
  'if true; then echo SOURCE; fi', 'for i in SOURCE; do echo "$i"; done', 'case a in a) echo SOURCE;; esac', 'case a in (a) echo SOURCE;; esac',
  'y=SOURCE; echo "$y"', 'cat <<< SOURCE', '! echo SOURCE', 'time echo SOURCE', 'echo $(echo SOURCE)', 'echo "$(echo SOURCE)"', 'echo `echo SOURCE`',
  'true SOURCE; echo "$_"', 'echo a # it\'s (\necho SOURCE', "printf '%s' '#)'; echo SOURCE", 'echo ""#SOURCE', "echo $'\\''; echo SOURCE",
  'f() { echo SOURCE; }; f', 'basename SOURCE', 'echo SOURCE & wait', 'while true; do echo SOURCE; break; done', 'tar SOURCE', 'gh SOURCE',
];
const WORDS = [
  '"$T"', '$T', '"${T}"', '"${T:+$T}"', '"${T:+x #$T}"', '${T:+"$T"}', '${T:+$T}', '"${T:-x}"', '"${NONE:-$T}"', '${NONE:-"$T"}', '"${T:-a # b}"', '"${T/#zz/#}"',
  '"${T:+${T:+$T}}"', '"${T:+$(echo \'#\' "$T")}"', '"$(printf %s "$T")"', '"`printf %s "$T"`"', '""$T', '"${T//zz/}"', '"${T%zz}"', '"${T:0:99}"', "$'a'\"$T\"", '\\\n"$T"', '"${T:="a"}"', '"${NONE:-"$T"}"', '"a$T"', '"$W$T"', '"$T$W"', "'#'\"$T\"",
];
/** What stands behind a pipe that the text goes into. */
const FILTERS = [
  'cat', '{ cat; }', '{ echo "## Notes"; cat; }', '{ echo -n; cat; }', '(true; cat)', '( :; cat )', 'if true; then cat; fi', 'while true; do cat; break; done',
  'until false; do cat; break; done', 'case a in a) cat;; esac', 'head -n1', 'sed s/zz/y/', 'tr -d q', 'tee /dev/null', 'grep .', 'sort', 'cat | cat', '{ true; { :; cat; }; }',
  '{ gh api x --jq .id; cat; }', 'cat - ; echo z', 'cat && true', 'true | cat', 'wc -c', 'grep -c .', 'cut -c1-99', 'f', 'xargs', "while read -r l; do echo \"$l\"; done",
];
const BEFORE = ['', '', '', 'true; ', ':; ', 'echo a; ', 'gh api x --jq .id; ', '[ -n "$T" ] && ', 'false || ', 'n=$(echo "$T" | wc -c); ', '# it\'s a note\n', 'test a = a; '];
const AFTER = ['', '', '', '; true', '; echo b', ' && :', '; gh api x --jq .id', ' || true', ' 2>&1', ' 2>/dev/null', '\n# (note', '; [ -n "$T" ]'];
/** Assignments in which COPY is a word with the title. */
const ASSIGNMENTS = [
  'x=COPY', 'x=COPY', 'x=COPY', 'export x=COPY', 'readonly x=COPY', 'x=a; x=COPY', 'x=COPY; [ -n "$NONE" ] && x=a', 'x=COPY; if false; then x=a; fi',
  'x=COPY; ( x=a )', 'x=COPY; x=$(gh api x --jq .id)$x', 'x=COPY; { x=a; } | cat', 'y=COPY; x=$y', 'y=COPY; x="${y:-a}"', 'y=COPY; x="${NONE:-$y}"',
  'x=COPY; false && x=$(gh api "x/$T" --jq .id)', 'if true; then x=COPY; fi', 'x=COPY; g() { x=a; }', 'x=COPY; true || x=a', 'declare x=COPY', 'x=a; x+=COPY', 'export y=COPY x=COPY', 'x=COPY y=1', 'if x=COPY; then :; fi', 'x=COPY && true', '[ -z "$NONE" ] && x=COPY', 'x=$NONE; x=COPY', 'x=COPY; unset -f x', "x=COPY; echo '#' > /dev/null",
];
const USES = [
  'eval "$x"', 'eval "echo $x"', 'for i in $x; do tar "$i"; done', 'y=($x); tar "${y[@]}"', 'exec 3> "$x"', '[[ -n $x && $x -eq 1 ]]', 'eval "echo \\"$x\\""', 'bash -c "$x"', 'bash -c "echo \\"$x\\""', 'bash -c "echo \'a\' $x"', '[[ $x -eq 1 ]]', '[[ "$x" -eq 1 ]]', '[[ 1 -lt $x ]]',
  '[[ a && ( $x -gt 1 ) ]]', 'tar $x', 'gh pr view a$x', 'tar ${x:+$x}', 'tar ${x:+--title $x}', 'tar ${NONE:-$x}', 'echo > "$x"', 'echo a >> $x', ': > "${x:+$x}"',
  '$x', '"$x"', 'if [[ $x -gt 0 ]]; then :; fi', 'bash <<EOF\necho $x\nEOF', 'eval "${x:+echo # $x}"', 'eval "echo \\"${x:+PR #1: $x}\\""', '[[ ${x:+ #$x} -eq 1 ]]',
  // Plain data. bash shows nothing here for most titles, so these keep the comparison honest.
  'echo "$x"', '[[ $x == a ]]', '[ -n "$x" ]', 'tar "$x"',
];

function randomFrom(seed) {
  let state = seed >>> 0;
  return (list) => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return list[(state >>> 8) % list.length];
  };
}

function copyWord(pick) {
  if (pick([true, false, false])) return pick(WORDS);
  let command = pick(SOURCES).replaceAll('SOURCE', () => pick(WORDS));
  for (let pipes = pick([0, 0, 1, 1, 2]); pipes > 0; pipes -= 1) command = `${command} | ${pick(FILTERS)}`;
  const inner = `${pick(BEFORE)}${command}${pick(AFTER)}`;
  const close = /\n#[^\n]*$/.test(inner) ? '\n' : '';
  const word = `$(${inner}${close})`;
  return pick([word, `"${word}"`, `"a ${word}"`, `"\${NONE:-${word}}"`, `"\${T:+${word}}"`]);
}

export function generate(count, seed) {
  const pick = randomFrom(seed);
  const scripts = new Set();
  while (scripts.size < count) scripts.add(`${pick(ASSIGNMENTS).replace('COPY', () => copyWord(pick))}\n${pick(USES)}`);
  return [...scripts];
}

// The stubs print their arguments. ARGUMENT stands alone only when the title was
// split. A title given as one whole argument is data.
const PRELUDE = `
tar() { local a; for a in "$@"; do if [ "$a" = ARGUMENT ]; then : > "$MARK"; fi; done; echo "$*"; }
gh() { if [ "$1" = api ]; then echo 7; else tar "$@"; fi; }
f() { cat; }
MARK() { : > "$MARK"; }
run() (
  export MARK="$PWD/$1.mark"
  export T="$3"
  export W=5
  mkdir "$1" && cd "$1" || exit
  eval "$2" > /dev/null 2>&1 < /dev/null
  if [ -e MARK ] || [ -e "1 MARK" ]; then : > "$MARK"; fi
) 2> /dev/null
export -f tar gh f MARK
`;
const quoted = (text) => `'${text.replaceAll("'", "'\\''")}'`;

/** The scripts in which bash used the title as more than data, each with that title. */
export async function shownByBash(scripts) {
  const shown = new Map();
  for (let start = 0; start < scripts.length; start += BATCH) {
    const folder = await mkdtemp(path.join(tmpdir(), 'sentinel-shell-'));
    try {
      const batch = scripts.slice(start, start + BATCH);
      const lines = batch.flatMap((script, offset) => (
        TITLES.map((title, index) => `[ -e ${offset}.shown ] || { run ${offset}_${index} ${quoted(script)} ${quoted(title)}; [ ! -e ${offset}_${index}.mark ] || echo ${index} > ${offset}.shown; }`)
      ));
      const result = spawnSync('bash', ['--noprofile', '--norc'], {
        cwd: folder,
        input: `${PRELUDE}${lines.join('\n')}\nfor s in *.shown; do [ ! -e "$s" ] || echo "\${s%.shown} $(cat "$s")"; done\n`,
        encoding: 'utf8',
        env: { PATH: '/usr/bin:/bin', LC_ALL: 'C' },
      });
      if (result.error !== undefined) throw result.error;
      for (const line of result.stdout.trim().split('\n').filter(Boolean)) {
        const [index, title] = line.split(' ').map(Number);
        shown.set(batch[index], TITLES[title]);
      }
    } finally {
      await rm(folder, { recursive: true, force: true });
    }
  }
  return shown;
}
