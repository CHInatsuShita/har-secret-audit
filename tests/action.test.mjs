import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { sanitizeCapture } from '../src/auditor.mjs';
import { getDemoLeakyEnvLog, getDemoLeakyHar } from '../src/demo.mjs';
import {
  discoverTargetFiles,
  escapeMarkdownCell,
  isAutoDiscoveredTargetFile,
  parseBooleanInput,
} from '../scripts/run-action.mjs';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const ACTION_YML_PATH = path.join(REPO_ROOT, 'action.yml');
const RUN_ACTION_PATH = path.join(REPO_ROOT, 'scripts/run-action.mjs');

function parseKeyValueOutputs(content) {
  const result = {};
  for (const line of content.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf('=');
    if (eq > 0) {
      result[trimmed.slice(0, eq)] = trimmed.slice(eq + 1);
    }
  }
  return result;
}

async function execActionScript({ cwd, env = {} }) {
  const tmpMetaDir = await fs.mkdtemp(path.join(os.tmpdir(), 'har-action-meta-'));
  const outputPath = path.join(tmpMetaDir, 'github_output.txt');
  const summaryPath = path.join(tmpMetaDir, 'github_step_summary.md');
  await fs.writeFile(outputPath, '', 'utf8');
  await fs.writeFile(summaryPath, '', 'utf8');

  try {
    let code = 0;
    let stdout = '';
    let stderr = '';

    try {
      const res = await execFileAsync(process.execPath, [RUN_ACTION_PATH], {
        cwd,
        env: {
          ...process.env,
          GITHUB_OUTPUT: outputPath,
          GITHUB_STEP_SUMMARY: summaryPath,
          ...env,
        },
      });
      stdout = res.stdout;
      stderr = res.stderr;
    } catch (err) {
      code = typeof err.code === 'number' ? err.code : 2;
      stdout = err.stdout || '';
      stderr = err.stderr || '';
    }

    const rawOutputs = await fs.readFile(outputPath, 'utf8');
    const summary = await fs.readFile(summaryPath, 'utf8');
    return {
      code,
      stdout,
      stderr,
      rawOutputs,
      outputs: parseKeyValueOutputs(rawOutputs),
      summary,
    };
  } finally {
    await fs.rm(tmpMetaDir, { recursive: true, force: true });
  }
}

describe('action.yml Marketplace metadata and executable runner contract', () => {
  it('defines valid composite GitHub Action metadata, branding, inputs, and outputs', async () => {
    const yml = await fs.readFile(ACTION_YML_PATH, 'utf8');

    assert.match(yml, /^name:\s*'HAR Secret Audit'$/m);
    assert.match(yml, /^author:\s*'CHInatsuShita'$/m);

    const descMatch = yml.match(/^description:\s*'([^']+)'$/m);
    assert.ok(descMatch, 'Expected single-quoted description in action.yml');
    assert.ok(
      descMatch[1].length > 10 && descMatch[1].length <= 125,
      `Expected description length <= 125 chars, got ${descMatch[1].length}`,
    );

    assert.match(yml, /branding:\s*\n\s+icon:\s*'lock'\s*\n\s+color:\s*'blue'/);
    assert.match(yml, /using:\s*'composite'/);

    for (const inputName of ['path', 'fail-on-secrets', 'redact-ips', 'write-summary']) {
      assert.match(yml, new RegExp(`^  ${inputName}:`, 'm'), `Missing input "${inputName}"`);
    }
    for (const outputName of ['secrets-found', 'files-scanned', 'status']) {
      assert.match(yml, new RegExp(`^  ${outputName}:`, 'm'), `Missing output "${outputName}"`);
      assert.match(
        yml,
        new RegExp(`value:\\s*\\$\\{\\{\\s*steps\\.audit\\.outputs\\.${outputName}\\s*\\}\\}`),
        `Missing output wiring for "${outputName}"`,
      );
    }

    // Security invariant: never interpolate ${{ inputs.* }} directly in shell run commands
    const runLines = yml.split(/\r?\n/).filter((line) => /^\s+run:/.test(line));
    assert.ok(runLines.length > 0);
    for (const line of runLines) {
      assert.equal(line.includes('${{ inputs.'), false, `Unsafe direct input interpolation in: ${line}`);
    }

    const stat = await fs.stat(RUN_ACTION_PATH);
    assert.notEqual(stat.mode & 0o111, 0, 'scripts/run-action.mjs must be executable (100755)');
    const scriptHead = (await fs.readFile(RUN_ACTION_PATH, 'utf8')).split('\n')[0];
    assert.equal(scriptHead, '#!/usr/bin/env node');
  });
});

describe('scripts/run-action.mjs helper utilities', () => {
  it('parses boolean inputs strictly and rejects invalid values', () => {
    assert.equal(parseBooleanInput(undefined, 'test', true), true);
    assert.equal(parseBooleanInput('', 'test', false), false);
    assert.equal(parseBooleanInput('true', 'test', false), true);
    assert.equal(parseBooleanInput('TRUE', 'test', false), true);
    assert.equal(parseBooleanInput('false', 'test', true), false);
    assert.equal(parseBooleanInput('0', 'test', true), false);
    assert.throws(() => parseBooleanInput('maybe', 'fail-on-secrets', true), /Invalid boolean value/);
  });

  it('auto-discovers .har and .env files while skipping templates and ignored directories', async () => {
    assert.equal(isAutoDiscoveredTargetFile('incident.har'), true);
    assert.equal(isAutoDiscoveredTargetFile('CAPTURE.HAR'), true);
    assert.equal(isAutoDiscoveredTargetFile('.env'), true);
    assert.equal(isAutoDiscoveredTargetFile('.env.production'), true);
    assert.equal(isAutoDiscoveredTargetFile('staging.env'), true);
    assert.equal(isAutoDiscoveredTargetFile('.env.example'), false);
    assert.equal(isAutoDiscoveredTargetFile('.env.sample'), false);
    assert.equal(isAutoDiscoveredTargetFile('.env.template'), false);
    assert.equal(isAutoDiscoveredTargetFile('app.mjs'), false);
    assert.equal(isAutoDiscoveredTargetFile('README.md'), false);

    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'har-action-walk-'));
    try {
      await fs.mkdir(path.join(tmpDir, 'nested'), { recursive: true });
      await fs.mkdir(path.join(tmpDir, 'node_modules/pkg'), { recursive: true });
      await fs.mkdir(path.join(tmpDir, '.git'), { recursive: true });

      await fs.writeFile(path.join(tmpDir, 'nested/trace.har'), '{}', 'utf8');
      await fs.writeFile(path.join(tmpDir, '.env.local'), 'API_KEY=demo', 'utf8');
      await fs.writeFile(path.join(tmpDir, '.env.example'), 'API_KEY=replace_me', 'utf8');
      await fs.writeFile(path.join(tmpDir, 'notes.log'), 'hello', 'utf8');
      await fs.writeFile(path.join(tmpDir, 'node_modules/pkg/ignored.har'), '{}', 'utf8');
      await fs.writeFile(path.join(tmpDir, '.git/.env'), 'SECRET=ignored', 'utf8');

      const discovered = await discoverTargetFiles('.', tmpDir);
      const rels = discovered.map((p) => path.relative(tmpDir, p).split(path.sep).join('/'));
      assert.deepEqual(rels, ['.env.local', 'nested/trace.har']);

      // Explicit target file paths work for any extension (e.g., .log or .env.example)
      const explicitLog = await discoverTargetFiles('notes.log', tmpDir);
      assert.equal(explicitLog.length, 1);
      assert.equal(path.basename(explicitLog[0]), 'notes.log');
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('escapes Markdown table cells safely', () => {
    assert.equal(escapeMarkdownCell('a|b`c\n<script>'), "a\\|b'c &lt;script&gt;");
  });
});

describe('scripts/run-action.mjs end-to-end GitHub Actions execution', () => {
  it('passes cleanly on sanitized HAR fixtures and writes PASS summary + outputs', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'har-action-clean-'));
    try {
      const demo = getDemoLeakyHar();
      const { sanitizedText } = sanitizeCapture(demo.rawText, { fileName: demo.fileName });
      await fs.writeFile(path.join(tmpDir, 'clean.har'), sanitizedText, 'utf8');

      const res = await execActionScript({
        cwd: tmpDir,
        env: {
          INPUT_PATH: 'clean.har',
          INPUT_FAIL_ON_SECRETS: 'true',
          INPUT_REDACT_IPS: 'false',
          INPUT_WRITE_SUMMARY: 'true',
        },
      });

      assert.equal(res.code, 0);
      assert.deepEqual(res.outputs, {
        'secrets-found': '0',
        'files-scanned': '1',
        status: 'pass',
      });
      assert.match(res.summary, /HAR Secret Audit — PASS/);
      assert.match(res.summary, /`clean\.har`/);
      assert.match(res.summary, /https:\/\/harscrub\.pages\.dev/);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('fails with exit 1 on leaky HAR, writes masked summary, and NEVER leaks raw secrets', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'har-action-leaky-'));
    try {
      const demo = getDemoLeakyHar();
      await fs.writeFile(path.join(tmpDir, 'leaky.har'), demo.rawText, 'utf8');

      const res = await execActionScript({
        cwd: tmpDir,
        env: {
          INPUT_PATH: '.',
          INPUT_FAIL_ON_SECRETS: 'true',
          INPUT_REDACT_IPS: 'false',
          INPUT_WRITE_SUMMARY: 'true',
        },
      });

      assert.equal(res.code, 1);
      assert.deepEqual(res.outputs, {
        'secrets-found': '58',
        'files-scanned': '1',
        status: 'fail',
      });
      assert.match(res.stdout, /::error file=leaky\.har::/);
      assert.match(res.summary, /HAR Secret Audit — FAIL/);
      assert.match(res.summary, /Masked Findings Preview \(Raw Secrets Never Printed\)/);
      assert.match(res.summary, /\[REDACTED_JWT_01\]/);

      // Hard security invariant: ZERO raw demo secrets appear anywhere in output or summary
      const combined = `${res.stdout}\n${res.stderr}\n${res.rawOutputs}\n${res.summary}`;
      for (const [key, secretVal] of Object.entries(demo.secrets)) {
        assert.equal(
          combined.includes(secretVal),
          false,
          `Raw secret "${key}" leaked into GitHub Action output or summary!`,
        );
      }
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('supports fail-on-secrets=false, redact-ips=true, and write-summary=false accurately', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'har-action-opts-'));
    try {
      const demo = getDemoLeakyHar();
      await fs.writeFile(path.join(tmpDir, 'leaky.har'), demo.rawText, 'utf8');

      const softRes = await execActionScript({
        cwd: tmpDir,
        env: {
          INPUT_PATH: 'leaky.har',
          INPUT_FAIL_ON_SECRETS: 'false',
          INPUT_REDACT_IPS: 'true',
          INPUT_WRITE_SUMMARY: 'false',
        },
      });

      assert.equal(softRes.code, 0);
      assert.equal(softRes.outputs.status, 'fail');
      assert.equal(softRes.outputs['files-scanned'], '1');
      assert.equal(softRes.outputs['secrets-found'], '78');
      assert.match(softRes.stdout, /::warning file=leaky\.har::/);
      assert.equal(softRes.summary, '');
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('audits mixed directory (.har + .env) cleanly and skips .env.example templates', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'har-action-mixed-'));
    try {
      const demoHar = getDemoLeakyHar();
      const { sanitizedText } = sanitizeCapture(demoHar.rawText, { fileName: demoHar.fileName });
      const demoEnv = getDemoLeakyEnvLog();

      await fs.writeFile(path.join(tmpDir, 'clean.har'), sanitizedText, 'utf8');
      await fs.writeFile(path.join(tmpDir, '.env.production'), demoEnv.rawText, 'utf8');
      await fs.writeFile(path.join(tmpDir, '.env.example'), 'STRIPE_SECRET_KEY=replace_me\n', 'utf8');

      const res = await execActionScript({
        cwd: tmpDir,
        env: {
          INPUT_PATH: '.',
          INPUT_FAIL_ON_SECRETS: 'false',
          INPUT_WRITE_SUMMARY: 'true',
        },
      });

      assert.equal(res.code, 0);
      assert.equal(res.outputs['files-scanned'], '2');
      assert.equal(res.outputs.status, 'fail');
      assert.ok(Number(res.outputs['secrets-found']) >= 14);
      assert.match(res.summary, /`clean\.har`/);
      assert.match(res.summary, /`\.env\.production`/);
      assert.equal(res.summary.includes('.env.example'), false);

      const combined = `${res.stdout}\n${res.stderr}\n${res.summary}`;
      for (const [key, secretVal] of Object.entries(demoEnv.secrets)) {
        assert.equal(
          combined.includes(secretVal),
          false,
          `Raw .env secret "${key}" leaked into Action output or summary!`,
        );
      }
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('handles empty directories cleanly (pass) and errors (exit 2) on missing path or malformed HAR', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'har-action-edge-'));
    try {
      const emptyRes = await execActionScript({
        cwd: tmpDir,
        env: { INPUT_PATH: '.' },
      });
      assert.equal(emptyRes.code, 0);
      assert.deepEqual(emptyRes.outputs, {
        'secrets-found': '0',
        'files-scanned': '0',
        status: 'pass',
      });

      const missingRes = await execActionScript({
        cwd: tmpDir,
        env: { INPUT_PATH: 'does-not-exist.har' },
      });
      assert.equal(missingRes.code, 2);
      assert.equal(missingRes.outputs.status, 'fail');

      await fs.writeFile(path.join(tmpDir, 'broken.har'), '{ invalid json', 'utf8');
      const brokenRes = await execActionScript({
        cwd: tmpDir,
        env: { INPUT_PATH: 'broken.har' },
      });
      assert.equal(brokenRes.code, 2);
      assert.equal(brokenRes.outputs.status, 'fail');
      assert.match(brokenRes.summary, /Validation \/ Read Errors/);

      const badBoolRes = await execActionScript({
        cwd: tmpDir,
        env: { INPUT_PATH: '.', INPUT_FAIL_ON_SECRETS: 'invalid-bool' },
      });
      assert.equal(badBoolRes.code, 2);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});
