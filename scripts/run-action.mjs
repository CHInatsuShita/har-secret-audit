#!/usr/bin/env node
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ALL_CATEGORIES, HarValidationError, auditCapture } from '../src/auditor.mjs';

const IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  '.next',
  '.nuxt',
  'dist',
  'build',
  'coverage',
  '.cache',
  '.turbo',
  '.venv',
  'venv',
  '__pycache__',
  '.idea',
  '.vscode',
]);

const ENV_TEMPLATE_SUFFIX_RE = /(?:\.example|\.sample|\.template|\.dist|\.defaults)$/i;
const MAX_SUMMARY_FILES = 100;
const MAX_SUMMARY_FINDINGS = 30;

export function parseBooleanInput(rawValue, name, defaultValue) {
  if (rawValue === undefined || rawValue === null) {
    return defaultValue;
  }
  const normalized = String(rawValue).trim().toLowerCase();
  if (!normalized) {
    return defaultValue;
  }
  if (['true', '1', 'yes', 'on'].includes(normalized)) {
    return true;
  }
  if (['false', '0', 'no', 'off'].includes(normalized)) {
    return false;
  }
  throw new Error(`Invalid boolean value for input "${name}": "${rawValue}" (expected true or false)`);
}

export function parseTargetPaths(rawPath) {
  const normalized = String(rawPath ?? '.');
  const parts = normalized
    .split(/\r?\n/)
    .map((entry) => entry.trim())
    .filter(Boolean);
  return parts.length > 0 ? parts : ['.'];
}

export function isAutoDiscoveredTargetFile(fileName) {
  const base = path.basename(String(fileName || ''));
  const lower = base.toLowerCase();
  if (lower.endsWith('.har')) {
    return true;
  }
  const isEnvLike =
    lower === '.env' ||
    lower.startsWith('.env.') ||
    lower.endsWith('.env') ||
    lower.includes('.env.');
  if (isEnvLike) {
    return !ENV_TEMPLATE_SUFFIX_RE.test(lower);
  }
  return false;
}

function toPosixRelative(filePath, cwd) {
  const rel = path.relative(cwd, filePath);
  if (!rel) {
    return path.basename(filePath);
  }
  return rel.split(path.sep).join('/');
}

async function walkDirectory(dirPath, discovered) {
  const entries = await fs.readdir(dirPath, { withFileTypes: true });
  entries.sort((a, b) => a.name.localeCompare(b.name));

  for (const entry of entries) {
    if (entry.isSymbolicLink()) {
      continue;
    }
    const fullPath = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      if (IGNORED_DIRS.has(entry.name)) {
        continue;
      }
      await walkDirectory(fullPath, discovered);
    } else if (entry.isFile() && isAutoDiscoveredTargetFile(entry.name)) {
      discovered.push(fullPath);
    }
  }
}

export async function discoverTargetFiles(rawPath, cwd = process.cwd()) {
  const targetInputs = parseTargetPaths(rawPath);
  const seen = new Set();
  const files = [];

  for (const target of targetInputs) {
    const resolved = path.resolve(cwd, target);
    let stat;
    try {
      stat = await fs.stat(resolved);
    } catch (err) {
      throw new Error(`Target path "${target}" does not exist or is unreadable: ${err.message}`);
    }

    if (stat.isFile()) {
      if (!seen.has(resolved)) {
        seen.add(resolved);
        files.push(resolved);
      }
    } else if (stat.isDirectory()) {
      const found = [];
      await walkDirectory(resolved, found);
      for (const filePath of found) {
        if (!seen.has(filePath)) {
          seen.add(filePath);
          files.push(filePath);
        }
      }
    } else {
      throw new Error(`Target path "${target}" is neither a regular file nor a directory`);
    }
  }

  files.sort((a, b) => toPosixRelative(a, cwd).localeCompare(toPosixRelative(b, cwd)));
  return files;
}

export function escapeMarkdownCell(value) {
  return String(value ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/`/g, "'")
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\r?\n/g, ' ');
}

function escapeAnnotationProperty(value) {
  return String(value ?? '')
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A')
    .replace(/:/g, '%3A')
    .replace(/,/g, '%2C');
}

function escapeAnnotationMessage(value) {
  return String(value ?? '')
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

function formatLocation(finding) {
  let prefix = 'Root';
  if (finding.entryIndex !== null && finding.entryIndex !== undefined) {
    prefix = `Entry #${finding.entryIndex + 1}`;
  } else if (finding.lineNumber !== null && finding.lineNumber !== undefined) {
    prefix = `Line ${finding.lineNumber}`;
  }
  const loc = String(finding.location || '');
  return loc.startsWith(prefix) ? loc : `${prefix} · ${loc}`;
}

export function formatGithubOutput(outputs) {
  return [
    `secrets-found=${outputs.secretsFound}`,
    `files-scanned=${outputs.filesScanned}`,
    `status=${outputs.status}`,
    '',
  ].join('\n');
}

export function buildStepSummaryMarkdown(summary) {
  const {
    status,
    targetPath,
    filesScanned,
    secretsFound,
    uniqueSecrets,
    failOnSecrets,
    redactIps,
    fileResults,
    categoryCounts,
    errors,
  } = summary;

  const isPass = status === 'pass';
  const badge = isPass ? 'PASS ✅' : 'FAIL ❌';
  const lines = [
    `## 🔒 HAR Secret Audit — ${badge}`,
    '',
    '| Metric | Value |',
    '| :--- | :--- |',
    `| **Status** | \`${status}\` |`,
    `| **Target Path** | \`${escapeMarkdownCell(targetPath)}\` |`,
    `| **Files Scanned** | \`${filesScanned}\` |`,
    `| **Secrets Found** | \`${secretsFound}\` (\`${uniqueSecrets}\` unique across scanned files) |`,
    `| **Fail on Secrets** | \`${failOnSecrets}\` |`,
    `| **Redact IPs** | \`${redactIps}\` |`,
    '',
  ];

  if (errors.length > 0) {
    lines.push('### Validation / Read Errors', '');
    lines.push('| File | Error |', '| :--- | :--- |');
    for (const item of errors) {
      lines.push(`| \`${escapeMarkdownCell(item.file)}\` | ${escapeMarkdownCell(item.message)} |`);
    }
    lines.push('');
  }

  if (fileResults.length === 0 && errors.length === 0) {
    lines.push(
      `No \`.har\` or \`.env\` files were found under \`${escapeMarkdownCell(targetPath)}\`.`,
      '',
    );
  } else if (fileResults.length > 0) {
    lines.push('### Scanned Files', '');
    lines.push(
      '| File | Format | Verdict | Findings | Unique | SHA-256 |',
      '| :--- | :--- | :--- | ---: | ---: | :--- |',
    );
    for (const item of fileResults.slice(0, MAX_SUMMARY_FILES)) {
      const verdict = item.report.clean ? '✅ CLEAN' : '❌ SECRETS DETECTED';
      const shortHash = `${item.report.sha256.slice(0, 12)}…`;
      lines.push(
        `| \`${escapeMarkdownCell(item.relativePath)}\` | \`${escapeMarkdownCell(item.report.format.toUpperCase())}\` | ${verdict} | ${item.report.stats.totalFindings} | ${item.report.stats.uniqueSecrets} | \`${shortHash}\` |`,
      );
    }
    if (fileResults.length > MAX_SUMMARY_FILES) {
      lines.push(
        '',
        `_Showing first ${MAX_SUMMARY_FILES} of ${fileResults.length} scanned files._`,
      );
    }
    lines.push('');
  }

  const activeCategories = Object.entries(categoryCounts)
    .filter(([, count]) => count > 0)
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));

  if (activeCategories.length > 0) {
    lines.push('### Findings by Category', '');
    lines.push('| Category | Count |', '| :--- | ---: |');
    for (const [category, count] of activeCategories) {
      lines.push(`| \`${escapeMarkdownCell(category)}\` | ${count} |`);
    }
    lines.push('');
  }

  const allFindings = [];
  for (const item of fileResults) {
    for (const finding of item.report.findings) {
      allFindings.push({ relativePath: item.relativePath, finding });
    }
  }

  if (allFindings.length > 0) {
    lines.push('### Masked Findings Preview (Raw Secrets Never Printed)', '');
    lines.push(
      '| File | Location | Rule | Masked Preview | Placeholder |',
      '| :--- | :--- | :--- | :--- | :--- |',
    );
    for (const { relativePath, finding } of allFindings.slice(0, MAX_SUMMARY_FINDINGS)) {
      const location = formatLocation(finding);
      const masked = `\`${escapeMarkdownCell(finding.maskedPreview)}\` (${finding.rawLength} chars)`;
      lines.push(
        `| \`${escapeMarkdownCell(relativePath)}\` | \`${escapeMarkdownCell(location)}\` | ${escapeMarkdownCell(finding.ruleName)} | ${masked} | \`${escapeMarkdownCell(finding.placeholder)}\` |`,
      );
    }
    if (allFindings.length > MAX_SUMMARY_FINDINGS) {
      lines.push(
        '',
        `_Showing first ${MAX_SUMMARY_FINDINGS} of ${allFindings.length} masked findings._`,
      );
    }
    lines.push('');
  }

  lines.push(
    '> Scrub captures locally before sharing (`npx har-secret-audit <file> --sanitize --out clean.har`) or inspect visual before/after diffs offline in [HarScrub](https://harscrub.pages.dev) ([ZeroUpload Studio](https://zeroupload-hub.pages.dev)).',
    '',
  );

  return lines.join('\n');
}

export async function runAction({
  env = process.env,
  cwd = process.cwd(),
  stdout = process.stdout,
  stderr = process.stderr,
} = {}) {
  const majorNodeVersion = Number.parseInt(process.versions.node.split('.')[0], 10);
  if (Number.isFinite(majorNodeVersion) && majorNodeVersion < 20) {
    stderr.write(`Error: HAR Secret Audit requires Node.js >= 20 (detected v${process.versions.node}).\n`);
    return { exitCode: 2, outputs: { secretsFound: 0, filesScanned: 0, status: 'fail' }, summaryMarkdown: '' };
  }

  let targetPathRaw;
  let failOnSecrets;
  let redactIps;
  let writeSummary;

  try {
    targetPathRaw = String(env.INPUT_PATH ?? '.').trim() || '.';
    failOnSecrets = parseBooleanInput(env.INPUT_FAIL_ON_SECRETS, 'fail-on-secrets', true);
    redactIps = parseBooleanInput(env.INPUT_REDACT_IPS, 'redact-ips', false);
    writeSummary = parseBooleanInput(env.INPUT_WRITE_SUMMARY, 'write-summary', true);
  } catch (err) {
    stderr.write(`::error::${escapeAnnotationMessage(err.message)}\n`);
    return { exitCode: 2, outputs: { secretsFound: 0, filesScanned: 0, status: 'fail' }, summaryMarkdown: '' };
  }

  let files;
  try {
    files = await discoverTargetFiles(targetPathRaw, cwd);
  } catch (err) {
    const outputs = { secretsFound: 0, filesScanned: 0, status: 'fail' };
    if (env.GITHUB_OUTPUT) {
      await fs.appendFile(env.GITHUB_OUTPUT, formatGithubOutput(outputs), 'utf8');
    }
    stderr.write(`::error::${escapeAnnotationMessage(err.message)}\n`);
    return { exitCode: 2, outputs, summaryMarkdown: '' };
  }

  const categoryCounts = {};
  for (const cat of ALL_CATEGORIES) {
    categoryCounts[cat] = 0;
  }

  const fileResults = [];
  const errors = [];
  let secretsFound = 0;
  let uniqueSecrets = 0;

  for (const filePath of files) {
    const relativePath = toPosixRelative(filePath, cwd);
    let rawText;
    try {
      rawText = await fs.readFile(filePath, 'utf8');
    } catch (err) {
      errors.push({ file: relativePath, message: `Unable to read file: ${err.message}` });
      continue;
    }

    try {
      const report = auditCapture(rawText, {
        fileName: relativePath,
        serverIps: redactIps,
      });
      fileResults.push({ filePath, relativePath, report });
      secretsFound += report.stats.totalFindings;
      uniqueSecrets += report.stats.uniqueSecrets;
      for (const cat of ALL_CATEGORIES) {
        categoryCounts[cat] += report.categoryCounts[cat] || 0;
      }
    } catch (err) {
      const kind = err instanceof HarValidationError ? 'HAR validation error' : 'Audit error';
      errors.push({ file: relativePath, message: `${kind}: ${err.message}` });
    }
  }

  const filesScanned = fileResults.length;
  const hasErrors = errors.length > 0;
  const hasSecrets = secretsFound > 0;
  const status = !hasErrors && !hasSecrets ? 'pass' : 'fail';
  const outputs = { secretsFound, filesScanned, status };

  const summaryMarkdown = buildStepSummaryMarkdown({
    status,
    targetPath: targetPathRaw,
    filesScanned,
    secretsFound,
    uniqueSecrets,
    failOnSecrets,
    redactIps,
    fileResults,
    categoryCounts,
    errors,
  });

  if (env.GITHUB_OUTPUT) {
    await fs.appendFile(env.GITHUB_OUTPUT, formatGithubOutput(outputs), 'utf8');
  }

  if (writeSummary && env.GITHUB_STEP_SUMMARY) {
    await fs.appendFile(env.GITHUB_STEP_SUMMARY, `${summaryMarkdown}\n`, 'utf8');
  }

  stdout.write(
    `HAR Secret Audit: status=${status} | files-scanned=${filesScanned} | secrets-found=${secretsFound} (${uniqueSecrets} unique)\n`,
  );

  for (const item of fileResults) {
    if (item.report.clean) {
      stdout.write(`  PASS  ${item.relativePath} (${item.report.format.toUpperCase()}, 0 secrets)\n`);
    } else {
      const catSummary = Object.entries(item.report.categoryCounts)
        .filter(([, count]) => count > 0)
        .map(([cat, count]) => `${cat}=${count}`)
        .join(', ');
      const level = failOnSecrets ? 'error' : 'warning';
      stdout.write(
        `  FAIL  ${item.relativePath} (${item.report.format.toUpperCase()}, ${item.report.stats.totalFindings} secret(s), ${item.report.stats.uniqueSecrets} unique: ${catSummary})\n`,
      );
      stdout.write(
        `::${level} file=${escapeAnnotationProperty(item.relativePath)}::${escapeAnnotationMessage(
          `Detected ${item.report.stats.totalFindings} secret(s) (${item.report.stats.uniqueSecrets} unique; ${catSummary}). Raw values are masked — run har-secret-audit --sanitize locally before committing.`,
        )}\n`,
      );
    }
  }

  for (const err of errors) {
    stderr.write(
      `::error file=${escapeAnnotationProperty(err.file)}::${escapeAnnotationMessage(err.message)}\n`,
    );
  }

  let exitCode = 0;
  if (hasErrors) {
    exitCode = 2;
  } else if (hasSecrets && failOnSecrets) {
    exitCode = 1;
  }

  return { exitCode, outputs, summaryMarkdown };
}

function isDirectInvocation() {
  if (!process.argv[1]) {
    return false;
  }
  try {
    return fsSync.realpathSync(process.argv[1]) === fsSync.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
  }
}

if (isDirectInvocation()) {
  runAction()
    .then(({ exitCode }) => {
      process.exit(exitCode);
    })
    .catch((err) => {
      process.stderr.write(`::error::Fatal HAR Secret Audit error: ${escapeAnnotationMessage(err.message)}\n`);
      process.exit(2);
    });
}
