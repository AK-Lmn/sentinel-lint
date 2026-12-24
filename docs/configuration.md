# Configuration

Put a `.sentinelrc.json` at the scan root, or pass `--config`. Comments and trailing
commas are accepted.

```json
{
  "failOn": "warning",
  "include": [],
  "exclude": ["vendor/**", "tests/fixtures/**"],
  "rules": {
    "repo/missing-security-policy": "off",
    "actions/unpinned-action": "error"
  },
  "plugins": ["./tools/sentinel/team-rules.mjs"],
  "trustedActions": ["example-org/example-action"],
  "trustedNonRootImages": ["images.example.com/team/"],
  "trustedArtifactOnlyScratchStages": ["artifacts"],
  "trustedActionsLockEnforcement": false,
  "maxFileSize": 1048576,
  "maxFiles": 20000
}
```

Rule values are `info`, `warning`, `error`, `critical` or `off`. Unknown rule
ids and unknown top level keys produce diagnostics instead of being ignored
silently. `trustedActions` is a narrow owner or repository prefix allowlist for
`actions/unpinned-action`; prefer a full commit SHA and use the allowlist only
for a deliberate exception. `trustedNonRootImages` is the matching deliberate
exception list for image families whose documented tag contract runs without
root. Entries are exact repositories, or namespaces only when they end in `/`,
and Docker tags remain case sensitive. The built in distroless prefix is
already recognized and every tag still needs lowercase `nonroot` as a whole
component. Tag inference never applies when a digest selects the image.
`trustedActionsLockEnforcement` is false by default because the scanner cannot
prove from repository contents that the hosting platform enforces
`.github/workflows/actions.lock`. It is operator policy, not repository policy:
when a config file inside the scan root sets it true, the scanner ignores that
value and emits a warning. Symlinks are resolved before making that decision,
and enforcement stays off if the scanner cannot resolve the config location.
Enable it only through a config file outside the scan root, or through a direct
scan API caller that has verified the external enforcement. Otherwise a valid
lockfile never suppresses an unpinned-action warning. `trustedArtifactOnlyScratchStages` is the explicit opt in for final scratch
stages that are only artifact exports; it names exact stage aliases and still
requires file-transfer-only content with a cross-stage copy proven through a
numeric stage index. Named stage references are not proof because a Docker
named build context can override them. Setting a rule
itself to `off` remains the broad opt out.

## Failing a build

| Code | Meaning |
| ---- | ------- |
| 0 | Scan completed, no finding reached the fail threshold |
| 1 | At least one finding reached the fail threshold |
| 2 | Usage error, missing path or invalid configuration |
| 3 | Unexpected internal error |
| 4 | No finding reached the threshold, but the scan is incomplete |

By default the threshold is `warning`. `--fail-on critical` makes the command
advisory for errors but blocking for critical findings, and with
`--fail-on off` neither findings nor an incomplete scan fail the command. Usage
and internal errors still do.

## Incomplete scans

A scan is incomplete when a finding could be missing:

- more than `maxFiles` files, more than a million files and folders in total, or
  folders deeper than 32 levels
- a file or folder that cannot be read
- a workflow, action, Dockerfile, Compose file, Kubernetes manifest, agent
  instruction file, MCP manifest, `package.json` or `.npmrc` that is larger than `maxFileSize`
- one of those names as a symbolic link to a file that the scan did not read
- a rule or plugin that failed, or a file that is too large or too deeply nested for a rule
- a file that goes over a work limit, for example one that repeats a large block through YAML aliases or holds many quotes or lists that never close. For workflows there is also a limit on what all files of a scan together repeat through aliases

The reports name every reason, `summary.complete` is `false` in JSON and
`executionSuccessful` is `false` in SARIF. To get a complete scan, raise the
limit or put paths that you do not want to check into `exclude`. Files that
are excluded, binary files and other large files do not make a scan incomplete.

Security relevant files are read before all others, so `maxFiles` never hides
them behind ordinary files. Folders such as `node_modules`, `dist`, `build` and
`vendor` are skipped, except below `.github`, where only `.git` and
`node_modules` are.

A symbolic link is never followed. When `CLAUDE.md` or another file in the list
above is a link to a file that the same scan already read, the rules see that
text under both names. A `.github` or `.github/workflows` that is itself a link to
a folder is not followed and not reported, so scan the folder it points to.

## Inline suppression

```js
// sentinel-ignore-next-line
const parsed = eval(document); // documented exception

const parsed = eval(document); // sentinel-ignore-line repo/dangerous-eval

// sentinel-ignore-file repo/dangerous-html-sink -- generated template
```

A marker with no rule ids suppresses every rule for its target. Text after
`--` is a human reason and is ignored, so a sentence that mentions a rule id
cannot accidentally widen a suppression.
