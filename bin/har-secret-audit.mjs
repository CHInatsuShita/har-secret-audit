#!/usr/bin/env node
import fs from 'node:fs/promises';
import path from 'node:path';
import {
  HarValidationError,
  auditCapture,
  sanitizeCapture,
} from '../src/auditor.mjs';
import { getDemoLeakyEnvLog, getDemoLeakyHar } from '../src/demo.mjs';

const USE_COLOR = Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;
const C = USE_COLOR
  ? {
      reset: '\x1b[0m',
      bold: '\x1b[1m',
      dim: '\x1b[2m',
      red: '\x1b[31m',
      green: '\x1b[32m',
      yellow: '\x1b[33m',
      cyan: '\x1b[36m',
    }
  : {
      reset: '',
      bold: '',
      dim: '',
      red: '',
      green: '',
      yellow: '',
      cyan: '',
    };

function printHelp() {
  console.log(`
har-secret-audit v1.0.0 — Zero-dependency W3C HAR 1.2, .env & log secret auditor/sanitizer

Usage:
  har-secret-audit <file> [options]
  har-secret-audit --demo [options]
  har-secret-audit --demo-env [options]

Options:
  --sanitize              Redact detected secrets with deterministic placeholders
                          ([REDACTED_JWT_01], [REDACTED_COOKIE_01], ...) and run
                          an automatic 2nd-pass zero-leak self-audit
  --out <file>            Write verified sanitized output to <file> (implies --sanitize)
  --format <type>         Input format: auto (default), har, env, log, or json
  --no-pii                Skip PII detection (emails, SSNs, payment cards, phones)
  --redact-ips            Also redact IPv4 addresses and HAR serverIPAddress fields
  --mask-domain <host>    Anonymize a custom domain/hostname (repeatable)
  --pattern <expr>        Custom keyword or /regex/flags redaction rule (repeatable)
  --json                  Emit machine-readable JSON report (never prints raw secrets)
  --demo                  Run built-in 10-entry W3C HAR 1.2 SaaS incident demo
  --demo-env              Run built-in leaky .env + production crash log demo
  --expect-fail           Invert exit code 0/1 for CI demo verification
  -h, --help              Show this help text
  -v, --version           Show version

Exit Codes:
  0  CLEAN (audit mode) or SANITIZED + 2ND-PASS ZERO-LEAK VERIFIED (--sanitize mode)
  1  SECRETS DETECTED (audit mode) or 2nd-pass leak verification failed (--sanitize mode)
  2  ERROR — Invalid flags, malformed W3C HAR 1.2 JSON, invalid regex, or unreadable file

Prefer a visual before/after diff inspector & SHA-256 audit certificate in your browser?
  https://harscrub.pages.dev (part of ZeroUpload Studio: https://zeroupload-hub.pages.dev)
`);
}

function parseArgs(argv) {
  const opts = {
    file: null,
    sanitize: false,
    out: null,
    format: 'auto',
    pii: true,
    redactIps: false,
    customDomains: [],
    customPatterns: [],
    json: false,
    demo: false,
    demoEnv: false,
    expectFail: false,
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') opts.help = true;
    else if (arg === '-v' || arg === '--version') opts.version = true;
    else if (arg === '--sanitize') opts.sanitize = true;
    else if (arg === '--no-pii') opts.pii = false;
    else if (arg === '--redact-ips') opts.redactIps = true;
    else if (arg === '--json') opts.json = true;
    else if (arg === '--demo') opts.demo = true;
    else if (arg === '--demo-env') opts.demoEnv = true;
    else if (arg === '--expect-fail') opts.expectFail = true;
    else if (arg === '--out') {
      const v = argv[++i];
      if (!v || v.startsWith('-')) {
        throw new Error('--out requires a destination file path');
      }
      opts.out = v;
      opts.sanitize = true;
    } else if (arg === '--format') {
      const v = argv[++i];
      if (!v || !['auto', 'har', 'env', 'log', 'json'].includes(v.toLowerCase())) {
        throw new Error('--format must be one of: auto, har, env, log, json');
      }
      opts.format = v.toLowerCase();
    } else if (arg === '--mask-domain') {
      const v = argv[++i];
      if (!v || v.startsWith('-')) {
        throw new Error('--mask-domain requires a hostname');
      }
      opts.customDomains.push(v);
    } else if (arg === '--pattern') {
      const v = argv[++i];
      if (!v) {
        throw new Error('--pattern requires a keyword or /regex/flags expression');
      }
      opts.customPatterns.push(v);
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else if (!opts.file) {
      opts.file = arg;
    } else {
      throw new Error(`Unexpected argument: ${arg}`);
    }
  }

  if (opts.demo && opts.demoEnv) {
    throw new Error('Cannot combine --demo and --demo-env');
  }

  return opts;
}

function formatLocationPrefix(finding) {
  if (finding.entryIndex !== null && finding.entryIndex !== undefined) {
    return `Entry #${finding.entryIndex + 1}`;
  }
  if (finding.lineNumber !== null && finding.lineNumber !== undefined) {
    return `Line ${finding.lineNumber}`;
  }
  return 'Root';
}

function printHumanReport(report, opts, writtenOutPath) {
  const isSanitize = opts.sanitize;
  const secondPass = report.secondPassAudit;

  let verdictLine;
  if (isSanitize) {
    verdictLine = secondPass?.passed
      ? `${C.green}${C.bold}PASS — SANITIZED & 2ND-PASS ZERO-LEAK VERIFIED (${report.stats.totalFindings} redacted, 0 surviving leaks)${C.reset}`
      : `${C.red}${C.bold}FAIL — 2ND-PASS ZERO-LEAK SELF-AUDIT DETECTED SURVIVING LEAKS${C.reset}`;
  } else {
    verdictLine = report.clean
      ? `${C.green}${C.bold}PASS — CLEAN (0 SECRETS DETECTED)${C.reset}`
      : `${C.red}${C.bold}FAIL — ${report.stats.totalFindings} SECRET(S) DETECTED (${report.stats.uniqueSecrets} UNIQUE) — DO NOT SHARE RAW${C.reset}`;
  }

  const demoTag = opts.demo
    ? ' (built-in W3C HAR 1.2 incident demo)'
    : opts.demoEnv
      ? ' (built-in .env + crash log demo)'
      : '';

  console.log('');
  console.log(`${C.bold}har-secret-audit${C.reset}${demoTag}`);
  const structureDetail = report.harInfo
    ? `HAR ${report.harInfo.version} | Entries: ${report.harInfo.entryCount} | Headers: ${report.stats.headersAudited} | Cookies: ${report.stats.cookiesAudited} | Query Params: ${report.stats.queryParamsAudited}`
    : `Format: ${report.format.toUpperCase()} | Lines: ${report.stats.totalItems}`;
  console.log(`${C.dim}File: ${report.fileName} | ${structureDetail}${C.reset}`);
  if (secondPass) {
    console.log(`${C.dim}Before SHA-256: ${report.sha256}${C.reset}`);
    console.log(`${C.dim}After  SHA-256: ${secondPass.afterSha256}${C.reset}`);
  } else {
    console.log(`${C.dim}SHA-256: ${report.sha256}${C.reset}`);
  }
  console.log(`Verdict: ${verdictLine}`);
  console.log('');

  if (report.harInfo?.warnings?.length > 0) {
    for (const warning of report.harInfo.warnings) {
      console.log(`${C.yellow}Warning:${C.reset} ${warning}`);
    }
    console.log('');
  }

  const activeCategories = Object.entries(report.categoryCounts).filter(([, count]) => count > 0);
  if (activeCategories.length > 0) {
    console.log(`${C.bold}Findings by Category:${C.reset}`);
    for (const [cat, count] of activeCategories) {
      console.log(`  - ${cat.padEnd(14)} ${count}`);
    }
    console.log('');
  }

  if (report.placeholders.length > 0) {
    console.log(
      `${C.bold}Deterministic Placeholders (${report.placeholders.length} unique):${C.reset}`,
    );
    const maxPlaceholders = 15;
    for (const item of report.placeholders.slice(0, maxPlaceholders)) {
      const times = item.occurrences === 1 ? '1 occurrence' : `${item.occurrences} occurrences`;
      console.log(`  ${C.cyan}${item.placeholder}${C.reset}  [${item.category}]  (${times})`);
    }
    if (report.placeholders.length > maxPlaceholders) {
      console.log(
        `  ${C.dim}... and ${report.placeholders.length - maxPlaceholders} more unique placeholders${C.reset}`,
      );
    }
    console.log('');
  }

  if (report.findings.length > 0) {
    console.log(
      `${C.bold}Detected Secrets (raw values masked — never printed):${C.reset}`,
    );
    const maxFindings = 20;
    for (const f of report.findings.slice(0, maxFindings)) {
      const prefix = formatLocationPrefix(f);
      const where = f.location.startsWith(`${prefix}`)
        ? f.location
        : `${prefix} | ${f.location}`;
      console.log(
        `  ${isSanitize ? C.green + '✓' : C.red + '✗'}${C.reset} ${where} | ${f.ruleName}`,
      );
      console.log(
        `    Masked: ${C.yellow}${f.maskedPreview}${C.reset} (${f.rawLength} chars) -> ${C.cyan}${f.placeholder}${C.reset}`,
      );
    }
    if (report.findings.length > maxFindings) {
      console.log(
        `  ${C.dim}... and ${report.findings.length - maxFindings} more finding(s) (run with --json for full list)${C.reset}`,
      );
    }
    console.log('');
  }

  if (secondPass) {
    console.log(`${C.bold}2nd-Pass Zero-Leak Self-Audit:${C.reset}`);
    console.log(`  Structure:        ${secondPass.validStructure ? 'PASS' : 'FAIL'} (${secondPass.structureLabel})`);
    console.log(`  Secrets Checked:  ${secondPass.rawSecretsChecked} unique value(s) across verbatim / URL-encoded / JSON-escaped / base64`);
    if (report.format === 'har') {
      console.log(
        `  HAR Re-Audit:     ${secondPass.headersAudited} headers (incl. Cookie/Set-Cookie), ${secondPass.cookiesAudited} cookie objects, ${secondPass.queryParamsAudited} queryString params verified`,
      );
    }
    console.log(`  Surviving Leaks:  ${secondPass.survivingLeaks.length}`);
    for (const leak of secondPass.survivingLeaks) {
      console.log(`  ${C.red}✗ [${leak.kind}] ${leak.description} (${leak.sample})${C.reset}`);
    }
    if (writtenOutPath) {
      console.log(`  Sanitized Output: ${writtenOutPath}`);
    }
    console.log('');
  }

  if (!isSanitize && !report.clean) {
    console.log(
      `${C.cyan}Tip:${C.reset} Run with --sanitize --out clean.${report.format === 'har' ? 'har' : 'txt'} to scrub offline, or inspect visual diffs in HarScrub: https://harscrub.pages.dev`,
    );
    console.log('');
  }
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err.message}`);
    printHelp();
    process.exit(2);
  }

  if (opts.help) {
    printHelp();
    process.exit(0);
  }
  if (opts.version) {
    console.log('1.0.0');
    process.exit(0);
  }

  let rawText;
  let fileName;
  let resolvedInputPath = null;

  if (opts.demo) {
    const demo = getDemoLeakyHar();
    rawText = demo.rawText;
    fileName = demo.fileName;
  } else if (opts.demoEnv) {
    const demo = getDemoLeakyEnvLog();
    rawText = demo.rawText;
    fileName = demo.fileName;
  } else {
    if (!opts.file) {
      console.error('Error: Provide a .har/.env/.log file path or run with --demo');
      printHelp();
      process.exit(2);
    }
    resolvedInputPath = path.resolve(opts.file);
    try {
      rawText = await fs.readFile(resolvedInputPath, 'utf8');
    } catch (err) {
      console.error(`Error reading "${opts.file}": ${err.message}`);
      process.exit(2);
    }
    fileName = resolvedInputPath;
  }

  let resolvedOutPath = null;
  if (opts.out) {
    resolvedOutPath = path.resolve(opts.out);
    if (resolvedInputPath && resolvedOutPath === resolvedInputPath) {
      console.error('Error: --out path must differ from the input file path to avoid destructive in-place overwrite');
      process.exit(2);
    }
  }

  const pipelineOptions = {
    fileName,
    format: opts.format,
    pii: opts.pii,
    serverIps: opts.redactIps,
    customDomains: opts.customDomains,
    customPatterns: opts.customPatterns,
  };

  let report;
  let sanitizedText = null;
  let passed = false;

  try {
    if (opts.sanitize) {
      const result = sanitizeCapture(rawText, pipelineOptions);
      report = result.report;
      sanitizedText = result.sanitizedText;
      passed = result.secondPassAudit.passed;
    } else {
      report = auditCapture(rawText, pipelineOptions);
      passed = report.clean;
    }
  } catch (err) {
    if (err instanceof HarValidationError) {
      console.error(`Validation error: ${err.message}`);
      process.exit(2);
    }
    console.error(`Audit error: ${err.message}`);
    process.exit(2);
  }

  let writtenOutPath = null;
  if (opts.sanitize && resolvedOutPath) {
    if (!passed) {
      console.error(
        'Refusing to write --out file because the 2nd-pass zero-leak self-audit detected surviving leaks.',
      );
    } else {
      try {
        await fs.mkdir(path.dirname(resolvedOutPath), { recursive: true });
        await fs.writeFile(resolvedOutPath, sanitizedText, 'utf8');
        writtenOutPath = resolvedOutPath;
        report.outputFile = writtenOutPath;
      } catch (err) {
        console.error(`Error writing "${opts.out}": ${err.message}`);
        process.exit(2);
      }
    }
  }

  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    printHumanReport(report, opts, writtenOutPath);
  }

  if (opts.expectFail) {
    process.exit(passed ? 1 : 0);
  }
  process.exit(passed ? 0 : 1);
}

main().catch((err) => {
  console.error(`Fatal error: ${err.message}`);
  process.exit(2);
});
