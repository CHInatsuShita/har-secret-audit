import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import {
  HarValidationError,
  auditCapture,
  maskSecret,
  runSecondPassAudit,
  sanitizeCapture,
  validateHarDocument,
} from '../src/auditor.mjs';
import { getDemoLeakyEnvLog, getDemoLeakyHar } from '../src/demo.mjs';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '../bin/har-secret-audit.mjs');

async function runCli(args) {
  try {
    const res = await execFileAsync(process.execPath, [CLI_PATH, ...args], {
      env: { ...process.env, NO_COLOR: '1' },
    });
    return { code: 0, stdout: res.stdout, stderr: res.stderr };
  } catch (err) {
    return {
      code: typeof err.code === 'number' ? err.code : 2,
      stdout: err.stdout || '',
      stderr: err.stderr || '',
    };
  }
}

describe('har-secret-audit W3C HAR 1.2 validation & masking', () => {
  it('validates W3C HAR 1.2 integrity and rejects malformed structures with HarValidationError', () => {
    assert.throws(() => validateHarDocument(null), HarValidationError);
    assert.throws(() => validateHarDocument([]), HarValidationError);
    assert.throws(() => validateHarDocument({}), HarValidationError);
    assert.throws(() => validateHarDocument({ log: { entries: [] } }), HarValidationError);
    assert.throws(() => validateHarDocument({ log: { version: '1.2' } }), HarValidationError);
    assert.throws(
      () => validateHarDocument({ log: { version: '1.2', entries: [{ request: { headers: 'bad' } }] } }),
      HarValidationError,
    );

    const warnCheck = validateHarDocument({ log: { version: '1.1', entries: [] } });
    assert.equal(warnCheck.valid, true);
    assert.equal(warnCheck.warnings.length, 1);

    assert.throws(
      () => auditCapture('{ not valid json', { fileName: 'broken.har' }),
      HarValidationError,
    );
  });

  it('masks raw secrets safely without leaking short or long credentials', () => {
    assert.equal(maskSecret('842'), '***');
    assert.equal(maskSecret('849201'), '***');
    assert.equal(maskSecret('12345678'), '***');
    assert.equal(maskSecret('666-42-8193'), '66***93');
    assert.equal(maskSecret('sid_9f82a7c4e1b0d3928f4a6c7e2b1d809a'), 'sid_…9a');

    const fakePem = ['-----BEGIN ', 'PRIVATE KEY-----\nMIIE_DEMO_KEY_DATA\n-----END ', 'PRIVATE KEY-----'].join('');
    assert.match(maskSecret(fakePem), /^\[PEM PRIVATE KEY \(\d+ chars\)\]$/);
  });
});

describe('har-secret-audit HAR 1.2 deep audit, deterministic sanitization & 2nd-pass self-audit', () => {
  it('audits all HAR surfaces and correlates repeated JWTs & cookies with deterministic placeholders', () => {
    const demo = getDemoLeakyHar();
    const { report, sanitizedText, secondPassAudit } = sanitizeCapture(demo.rawText, {
      fileName: demo.fileName,
    });

    assert.equal(report.format, 'har');
    assert.equal(report.clean, false);
    assert.equal(report.harInfo.version, '1.2');
    assert.equal(report.harInfo.entryCount, 10);
    assert.equal(secondPassAudit.passed, true);
    assert.equal(secondPassAudit.validStructure, true);
    assert.equal(secondPassAudit.survivingLeaks.length, 0);
    assert.notEqual(secondPassAudit.beforeSha256, secondPassAudit.afterSha256);

    const sanitizedHar = JSON.parse(sanitizedText);

    // Deterministic correlation: same session cookie -> [REDACTED_COOKIE_01], rotated -> [REDACTED_COOKIE_02]
    const entry1SetCookie = sanitizedHar.log.entries[0].response.headers.find(
      (h) => h.name === 'Set-Cookie',
    ).value;
    assert.equal(
      entry1SetCookie,
      '__Host-sid=[REDACTED_COOKIE_01]; Path=/; HttpOnly; Secure; SameSite=Lax',
    );
    assert.equal(sanitizedHar.log.entries[0].response.cookies[0].value, '[REDACTED_COOKIE_01]');
    assert.equal(
      sanitizedHar.log.entries[1].request.headers.find((h) => h.name === 'Cookie').value,
      '__Host-sid=[REDACTED_COOKIE_01]',
    );
    assert.equal(
      sanitizedHar.log.entries[4].request.headers.find((h) => h.name === 'Cookie').value,
      '__Host-sid=[REDACTED_COOKIE_01]',
    );
    assert.equal(sanitizedHar.log.entries[8].response.cookies[0].value, '[REDACTED_COOKIE_02]');

    // Deterministic correlation: same JWT -> [REDACTED_JWT_01], refreshed -> [REDACTED_JWT_02]
    const loginRes = JSON.parse(sanitizedHar.log.entries[0].response.content.text);
    assert.equal(loginRes.access_token, '[REDACTED_JWT_01]');
    assert.equal(
      sanitizedHar.log.entries[3].request.headers.find((h) => h.name === 'Authorization').value,
      'Bearer [REDACTED_JWT_01]',
    );
    assert.equal(
      sanitizedHar.log.entries[4].request.headers.find((h) => h.name === 'Authorization').value,
      'Bearer [REDACTED_JWT_01]',
    );
    const refreshRes = JSON.parse(sanitizedHar.log.entries[8].response.content.text);
    assert.equal(refreshRes.access_token, '[REDACTED_JWT_02]');

    // Base64 JSON response body was decoded & scrubbed
    assert.equal(sanitizedHar.log.entries[3].response.content.encoding, undefined);
    const profileRes = JSON.parse(sanitizedHar.log.entries[3].response.content.text);
    assert.equal(profileRes.id, 'usr_94182');
    assert.match(profileRes.email, /^\[REDACTED_EMAIL_\d+\]$/);
    assert.match(profileRes.ssn, /^\[REDACTED_SSN_\d+\]$/);
    assert.match(profileRes.webhook_secret, /^\[REDACTED_STRIPE_KEY_\d+\]$/);

    // HTTP/2 :path pseudo-header, _initiator URL, and pages[].title scrubbed
    assert.equal(
      sanitizedHar.log.entries[1].request.headers.find((h) => h.name === ':path').value,
      '/oauth/callback?code=[REDACTED_QUERY_TOKEN_02]&state=[REDACTED_QUERY_TOKEN_03]',
    );
    assert.match(sanitizedHar.log.entries[7]._initiator.url, /\?token=\[REDACTED_QUERY_TOKEN_\d+\]$/);
    assert.match(sanitizedHar.log.pages[0].title, /\?token=\[REDACTED_QUERY_TOKEN_\d+\]$/);

    // Non-secret diagnostic metadata preserved for support tickets
    assert.equal(sanitizedHar.log.entries[4].response.status, 402);
    const checkoutErr = JSON.parse(sanitizedHar.log.entries[4].response.content.text);
    assert.equal(checkoutErr.error, 'card_declined_velocity_limit');
    assert.equal(checkoutErr.retryAfterSec, 15);

    // Zero raw demo secrets survive anywhere in sanitized output
    for (const [key, rawValue] of Object.entries(demo.secrets)) {
      assert.equal(
        sanitizedText.includes(rawValue),
        false,
        `Raw secret "${key}" leaked into sanitized HAR`,
      );
    }

    // Idempotency: auditing the sanitized HAR yields 0 findings
    const reAudit = auditCapture(sanitizedText, { fileName: 'sanitized.har' });
    assert.equal(reAudit.clean, true);
    assert.equal(reAudit.stats.totalFindings, 0);
  });

  it('handles URL fragments, nested redirect_uri tokens, PEM keys, custom domains/patterns, and binary base64 assets', () => {
    const fakePem = [
      '-----BEGIN RSA ',
      'PRIVATE KEY-----\nMIIEpAIBAAKCAQEADemoKeyBody1234567890\n-----END RSA ',
      'PRIVATE KEY-----',
    ].join('');
    const tinyPngBase64 = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=';

    const customHar = {
      log: {
        version: '1.2',
        creator: { name: 'Test', version: '1.0' },
        entries: [
          {
            startedDateTime: '2026-12-25T12:00:00.000Z',
            time: 20,
            request: {
              method: 'GET',
              url: 'https://internal.corp.example/cb?redirect_uri=https%3A%2F%2Finternal.corp.example%2Fdone%3Ftoken%3Dnested_tok_9911#access_token=frag_tok_8822',
              httpVersion: 'HTTP/2.0',
              headers: [{ name: 'X-Custom-Note', value: 'Tenant ACME-99421' }],
              cookies: [],
              queryString: [],
              postData: {
                mimeType: 'text/plain',
                text: fakePem,
              },
            },
            response: {
              status: 200,
              statusText: 'OK',
              httpVersion: 'HTTP/2.0',
              headers: [],
              cookies: [],
              redirectURL: '',
              content: {
                size: tinyPngBase64.length,
                mimeType: 'image/png',
                encoding: 'base64',
                text: tinyPngBase64,
              },
            },
            serverIPAddress: '192.168.10.42',
          },
        ],
      },
    };

    const { sanitizedText, secondPassAudit } = sanitizeCapture(JSON.stringify(customHar), {
      fileName: 'custom.har',
      serverIps: true,
      customDomains: ['internal.corp.example'],
      customPatterns: ['/ACME-\\d{5}/'],
    });

    assert.equal(secondPassAudit.passed, true);
    assert.equal(sanitizedText.includes('nested_tok_9911'), false);
    assert.equal(sanitizedText.includes('frag_tok_8822'), false);
    assert.equal(sanitizedText.includes('MIIEpAIBAAKCAQEADemo'), false);
    assert.equal(sanitizedText.includes('internal.corp.example'), false);
    assert.equal(sanitizedText.includes('ACME-99421'), false);
    assert.equal(sanitizedText.includes('192.168.10.42'), false);

    const parsed = JSON.parse(sanitizedText);
    assert.equal(parsed.log.entries[0].serverIPAddress, '[REDACTED_IP_01]');
    assert.equal(parsed.log.entries[0].response.content.encoding, 'base64');
    assert.equal(parsed.log.entries[0].response.content.text, tinyPngBase64);
  });

  it('proves independent 2nd-pass auditor catches verbatim, URL-encoded, base64, and unredacted header leaks', () => {
    const leakySecret = 'super_secret_token_998877';
    const fakeHar = JSON.stringify({
      log: {
        version: '1.2',
        entries: [
          {
            request: {
              headers: [{ name: 'Authorization', value: `Bearer ${leakySecret}` }],
              cookies: [{ name: 'sid', value: 'raw_cookie_value_1234' }],
              queryString: [{ name: 'token', value: 'raw_query_tok_5555' }],
            },
            response: { headers: [], cookies: [] },
          },
        ],
      },
    });

    const pass2 = runSecondPassAudit({
      originalText: fakeHar,
      sanitizedText: fakeHar,
      format: 'har',
      expectedEntryCount: 1,
      rawSecrets: new Set([leakySecret]),
      rules: {
        authHeaders: true,
        cookies: true,
        tokensAndKeys: true,
        queryParams: true,
        passwordsAndSecrets: true,
      },
    });

    assert.equal(pass2.passed, false);
    assert.ok(pass2.survivingLeaks.some((l) => l.kind === 'unredacted-header'));
    assert.ok(pass2.survivingLeaks.some((l) => l.kind === 'unredacted-cookie'));
    assert.ok(pass2.survivingLeaks.some((l) => l.kind === 'unredacted-query-param'));
    assert.ok(pass2.survivingLeaks.some((l) => l.kind === 'literal-secret'));
    // Ensure even leak failure samples are masked and never print raw secrets
    for (const leak of pass2.survivingLeaks) {
      assert.equal(leak.sample.includes(leakySecret), false);
    }
  });

  it('audits and sanitizes .env and crash logs cleanly with full idempotency', () => {
    const demoEnv = getDemoLeakyEnvLog();
    const { report, sanitizedText, secondPassAudit } = sanitizeCapture(demoEnv.rawText, {
      fileName: demoEnv.fileName,
    });

    assert.equal(report.format, 'env');
    assert.equal(report.clean, false);
    assert.ok(report.stats.totalFindings >= 14);
    assert.equal(secondPassAudit.passed, true);
    assert.equal(secondPassAudit.survivingLeaks.length, 0);

    for (const key of [
      'dbPassword',
      'stripeSecret',
      'awsAccessKey',
      'awsSecretKey',
      'githubToken',
      'jwtAccess',
      'sessionCookie',
      'csrfToken',
      'customerEmail',
      'customerSsn',
    ]) {
      assert.equal(
        sanitizedText.includes(demoEnv.secrets[key]),
        false,
        `Raw .env secret "${key}" leaked into sanitized output`,
      );
    }

    const reAudit = auditCapture(sanitizedText, { fileName: demoEnv.fileName });
    assert.equal(reAudit.clean, true);
    assert.equal(reAudit.stats.totalFindings, 0);
  });
});

describe('har-secret-audit CLI exit codes, zero-secret stdout & --sanitize --out flow', () => {
  it('exits 1 on --demo and NEVER prints any raw secret values to stdout (human or --json)', async () => {
    const demo = getDemoLeakyHar();

    const human = await runCli(['--demo']);
    assert.equal(human.code, 1);
    assert.match(human.stdout, /SECRET\(S\) DETECTED/);

    const jsonRes = await runCli(['--demo', '--json']);
    assert.equal(jsonRes.code, 1);
    const parsed = JSON.parse(jsonRes.stdout);
    assert.equal(parsed.clean, false);
    assert.equal(parsed.verdict, 'SECRETS_DETECTED');
    assert.equal(parsed.harInfo.version, '1.2');

    // Hard security invariant: ZERO raw secret values appear anywhere in human or JSON stdout
    for (const [name, secretVal] of Object.entries(demo.secrets)) {
      assert.equal(
        human.stdout.includes(secretVal),
        false,
        `Raw secret "${name}" appeared in human CLI stdout!`,
      );
      assert.equal(
        jsonRes.stdout.includes(secretVal),
        false,
        `Raw secret "${name}" appeared in --json CLI stdout!`,
      );
    }
  });

  it('supports --no-pii and --redact-ips CLI flags accurately', async () => {
    const noPii = await runCli(['--demo', '--no-pii', '--json']);
    assert.equal(noPii.code, 1);
    const noPiiParsed = JSON.parse(noPii.stdout);
    assert.equal(noPiiParsed.categoryCounts.pii, 0);
    assert.ok(noPiiParsed.categoryCounts.jwt > 0);
    assert.ok(noPiiParsed.categoryCounts.cookie > 0);

    const withIps = await runCli(['--demo', '--redact-ips', '--json']);
    assert.equal(withIps.code, 1);
    const withIpsParsed = JSON.parse(withIps.stdout);
    assert.ok(withIpsParsed.categoryCounts['server-ip'] > 0);
  });

  it('writes verified sanitized HAR via --sanitize --out and exits 0 on subsequent re-audit', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'har-secret-audit-'));
    const outPath = path.join(tmpDir, 'clean.har');

    try {
      const sanitizeRes = await runCli(['--demo', '--sanitize', '--out', outPath, '--json']);
      assert.equal(sanitizeRes.code, 0);
      const sanitizeReport = JSON.parse(sanitizeRes.stdout);
      assert.equal(sanitizeReport.secondPassAudit.passed, true);
      assert.equal(sanitizeReport.secondPassAudit.survivingLeaks.length, 0);
      assert.equal(sanitizeReport.outputFile, outPath);

      const reAuditRes = await runCli([outPath, '--json']);
      assert.equal(reAuditRes.code, 0);
      const reAuditReport = JSON.parse(reAuditRes.stdout);
      assert.equal(reAuditReport.clean, true);
      assert.equal(reAuditReport.stats.totalFindings, 0);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('returns exit code 2 for parse errors, invalid HAR 1.2 structure, bad flags, and identical --out path', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'har-secret-audit-err-'));
    const brokenHar = path.join(tmpDir, 'broken.har');
    const missingEntriesHar = path.join(tmpDir, 'missing-entries.har');
    const validHar = path.join(tmpDir, 'valid.har');

    try {
      await fs.writeFile(brokenHar, '{ invalid json', 'utf8');
      await fs.writeFile(missingEntriesHar, JSON.stringify({ log: { version: '1.2' } }), 'utf8');
      await fs.writeFile(validHar, JSON.stringify({ log: { version: '1.2', entries: [] } }), 'utf8');

      assert.equal((await runCli([brokenHar])).code, 2);
      assert.equal((await runCli([missingEntriesHar])).code, 2);
      assert.equal((await runCli(['--unknown-flag'])).code, 2);
      assert.equal((await runCli([path.join(tmpDir, 'does-not-exist.har')])).code, 2);
      assert.equal((await runCli([validHar, '--sanitize', '--out', validHar])).code, 2);
      assert.equal((await runCli([validHar, '--pattern', '/[unclosed/'])).code, 2);
      assert.equal((await runCli([validHar, '--pattern', '/.*/'])).code, 2);

      // Valid empty HAR is clean -> exit 0
      assert.equal((await runCli([validHar])).code, 0);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});
