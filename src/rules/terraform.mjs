import { defineRule } from '../rule-api.mjs';

const DOCS = 'docs/rules.md#';

const PUBLIC_ACL_VALUES = [
  'public-read',
  'public-read-write',
  'website',
];

function isCommentLine(line) {
  const trimmed = line.trim();
  return trimmed.startsWith('#') || trimmed.startsWith('//');
}

function braceChange(line) {
  let change = 0;
  let quote = null;
  let escaped = false;

  for (const char of line) {
    if (escaped) {
      escaped = false;
      continue;
    }

    if (char === '\\' && quote !== null) {
      escaped = true;
      continue;
    }

    if (quote !== null) {
      if (char === quote) quote = null;
      continue;
    }

    if (char === '"' || char === "'") {
      quote = char;
    } else if (char === '{') {
      change += 1;
    } else if (char === '}') {
      change -= 1;
    }
  }

  return change;
}

function findPublicAcl(line) {
  const assignment = line.indexOf('acl');

  if (assignment === -1) return null;

  const equals = line.indexOf('=', assignment + 3);

  if (equals === -1) return null;

  const value = line.slice(equals + 1).trim();
  const quote = value[0];

  if (quote !== '"' && quote !== "'") return null;

  const closingQuote = value.indexOf(quote, 1);

  if (closingQuote === -1) return null;

  const acl = value.slice(1, closingQuote);

  if (!PUBLIC_ACL_VALUES.includes(acl)) return null;

  return {
    value: acl,
    column: equals + 2 + line.slice(equals + 1).indexOf(quote),
  };
}

function hasDisabledPublicAclBlock(line) {
  const assignment = line.indexOf('block_public_acls');

  if (assignment === -1) return false;

  const equals = line.indexOf(
    '=',
    assignment + 'block_public_acls'.length
  );

  if (equals === -1) return false;

  return line.slice(equals + 1).trim().startsWith('false');
}

const publicBucketAcl = defineRule({
  id: 'terraform/public-bucket-acl',
  title: 'S3 bucket allows a public ACL',
  category: 'terraform',
  severity: 'critical',
  cwe: 'CWE-732',
  docsUrl: DOCS + 'terraformpublic-bucket-acl',
  rationale:
    'Public S3 bucket ACLs can expose stored objects to unauthorized users. Public access can lead to unintended disclosure of sensitive data.',
  fix:
    'Remove the public ACL and use private bucket access. Enable S3 Block Public Access settings and grant access only through explicitly authorized policies.',
  appliesTo: ['**/*.tf'],
  check(ctx) {
    const findings = [];
    const lines = ctx.lines;

    let publicAccessBlockDepth = null;
    let depth = 0;

    for (let index = 0; index < lines.length; index += 1) {
      const line = lines[index];

      if (isCommentLine(line)) continue;

      const resourceStart =
        line.includes('resource "aws_s3_bucket_public_access_block"') &&
        line.includes('{');

      if (resourceStart) {
        publicAccessBlockDepth = depth + braceChange(line);
      }

      const aclMatch = findPublicAcl(line);

      if (aclMatch !== null) {
        findings.push({
          line: index + 1,
          column: aclMatch.column,
          message:
            `S3 bucket ACL "${aclMatch.value}" grants public access. Remove the public ACL and keep the bucket private.`,
        });
      }

      if (
        publicAccessBlockDepth !== null &&
        depth >= publicAccessBlockDepth &&
        hasDisabledPublicAclBlock(line)
      ) {
        const column = line.indexOf('block_public_acls') + 1;

        findings.push({
          line: index + 1,
          column,
          message:
            'S3 public access block disables blocking public ACLs. Set block_public_acls to true.',
        });
      }

      depth += braceChange(line);

      if (
        publicAccessBlockDepth !== null &&
        depth < publicAccessBlockDepth
      ) {
        publicAccessBlockDepth = null;
      }
    }

    return findings;
  },
});

export const terraformRules = Object.freeze([publicBucketAcl]);