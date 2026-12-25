import { createHash } from 'node:crypto';
import path from 'node:path';

export const DEFAULT_RULES = Object.freeze({
  authHeaders: true,
  cookies: true,
  tokensAndKeys: true,
  queryParams: true,
  passwordsAndSecrets: true,
  pii: true,
  serverIps: false,
  customDomains: [],
  customPatterns: [],
});

export const ALL_CATEGORIES = Object.freeze([
  'auth-header',
  'cookie',
  'jwt',
  'cloud-key',
  'query-param',
  'password',
  'pii',
  'server-ip',
  'domain',
  'custom',
]);

export class HarValidationError extends Error {
  constructor(message) {
    super(message);
    this.name = 'HarValidationError';
  }
}

const PLACEHOLDER_RE = /^\[REDACTED_[A-Z0-9_]+\]$/;
const ANY_PLACEHOLDER_GLOBAL_RE = /\[REDACTED_[A-Z0-9_]+\]/g;

const SENSITIVE_HEADERS = new Set([
  'authorization',
  'proxy-authorization',
  'x-forwarded-authorization',
  'x-api-key',
  'api-key',
  'apikey',
  'x-apikey',
  'x-auth-token',
  'auth-token',
  'x-access-token',
  'x-refresh-token',
  'x-csrf-token',
  'x-xsrf-token',
  'csrf-token',
  'xsrf-token',
  'x-session-id',
  'x-session-token',
  'session-id',
  'x-user-token',
  'x-amz-security-token',
  'x-amz-credential',
  'x-amz-signature',
  'x-stripe-client-secret',
  'stripe-signature',
  'x-hub-signature',
  'x-hub-signature-256',
  'x-webhook-signature',
  'x-signature',
  'x-secret-key',
  'x-client-secret',
  'x-private-token',
  'private-token',
  'www-authenticate',
  'proxy-authenticate',
]);

const URL_HEADERS = new Set(['referer', 'referrer', 'location', 'origin', ':path']);

const COOKIE_ATTRIBUTES = new Set([
  'path',
  'domain',
  'expires',
  'max-age',
  'secure',
  'httponly',
  'samesite',
  'priority',
  'partitioned',
  'version',
  'comment',
]);

const SENSITIVE_QUERY_PARAM_EXACT = new Set([
  'token',
  'access_token',
  'refresh_token',
  'id_token',
  'session_token',
  'dl_token',
  'api_key',
  'apikey',
  'key',
  'code',
  'auth',
  'auth_token',
  'sig',
  'signature',
  'x-amz-signature',
  'x-amz-security-token',
  'x-amz-credential',
  'password',
  'passwd',
  'pwd',
  'secret',
  'client_secret',
  'session',
  'session_id',
  'sid',
  'jwt',
  'bearer',
  'csrf',
  'csrf_token',
  'xsrf',
  'private_key',
  'oauth_token',
  'oauth_verifier',
  'state',
]);

const SENSITIVE_QUERY_SUBSTRINGS = [
  'token',
  'secret',
  'password',
  'passwd',
  'apikey',
  'api_key',
  'signature',
  'credential',
  'private_key',
  'session',
];

const PASSWORD_KEY_NAMES = new Set([
  'password',
  'passwd',
  'pwd',
  'new_password',
  'current_password',
  'confirm_password',
  'old_password',
  'secret',
  'client_secret',
  'webhook_secret',
  'signing_secret',
  'jwt_secret',
  'jwt_signing_secret',
  'api_secret',
  'private_key',
  'aws_secret_access_key',
  'smtp_password',
  'db_password',
  'db_pass',
  'passphrase',
  'mfa_code',
  'otp',
  'totp',
  'pin',
  'secret_key',
]);

const TOKEN_KEY_NAMES = new Set([
  'access_token',
  'refresh_token',
  'id_token',
  'session_token',
  'auth_token',
  'csrf_token',
  'xsrf_token',
  'api_key',
  'apikey',
  'stripe_key',
  'stripe_secret_key',
  'stripe_restricted_key',
  'github_token',
  'bearer_token',
  'oauth_token',
  'aws_access_key_id',
  'token',
  'authorization',
  'session_id',
  'webhook_token',
]);

const EMAIL_KEY_NAMES = new Set([
  'email',
  'email_address',
  'user_email',
  'customer_email',
  'billing_email',
  'contact_email',
]);

const SSN_KEY_NAMES = new Set([
  'ssn',
  'social_security',
  'social_security_number',
  'tax_id',
  'tin',
]);

const CARD_KEY_NAMES = new Set([
  'credit_card',
  'card_number',
  'pan',
  'cvv',
  'cvc',
  'security_code',
]);

const PHONE_KEY_NAMES = new Set([
  'phone',
  'phone_number',
  'mobile',
  'mobile_phone',
  'telephone',
]);

const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const STRIPE_KEY_RE =
  /\b(?:(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9_]{16,})\b/g;
const GITHUB_TOKEN_RE =
  /\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g;
const AWS_KEY_RE = /\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b/g;
const OTHER_CLOUD_KEY_RE =
  /\b(?:xox[baprs]-[A-Za-z0-9-]{12,}|AIza[0-9A-Za-z_-]{30,}|sk-(?:proj-|ant-)[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{30,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,})\b/g;
const PEM_KEY_RE =
  /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/g;
const DB_URL_CRED_RE =
  /((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|https?):\/\/[^:\s/"'@]+:)([^\s/"']{3,})(@(?=[A-Za-z0-9._\-[\]]+(?::\d+)?(?:\/|\?|$|[\s"'`,;)}\]])))/gi;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const SSN_RE = /\b\d{3}-\d{2}-\d{4}\b/g;
const CARD_RE =
  /\b(?:(?:4\d{3}|5[1-5]\d{2}|6011)[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}|3[47]\d{2}[- ]?(?:\d{6}[- ]?\d{5}|\d{4}[- ]?\d{4}[- ]?\d{3}))\b/g;
const PHONE_RE = /(?:\+1[-.\s]?)?\(?\b[2-9]\d{2}\)?[-.\s]\d{3}[-.\s]\d{4}\b/g;
const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;

export function sha256Hex(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

/**
 * Safely masks any secret value so raw credentials are NEVER printed to stdout
 * or serialized into JSON audit reports.
 */
export function maskSecret(raw) {
  const clean = String(raw ?? '').replace(/[\r\n]+/g, ' ').trim();
  if (!clean) return '***';
  if (clean.includes('-----BEGIN') && clean.includes('PRIVATE KEY')) {
    return `[PEM PRIVATE KEY (${clean.length} chars)]`;
  }
  if (clean.length <= 8) {
    return '***';
  }
  if (clean.length <= 15) {
    return `${clean.slice(0, 2)}***${clean.slice(-2)}`;
  }
  return `${clean.slice(0, 4)}…${clean.slice(-2)}`;
}

function isLuhnValid(candidate) {
  const digits = candidate.replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let digit = Number(digits[i]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function normalizeKeyName(key) {
  return String(key ?? '')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[-\s]+/g, '_')
    .toLowerCase()
    .trim();
}

function safeDecodeURIComponent(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function isSensitiveQueryParam(name) {
  const lower = String(name ?? '').trim().toLowerCase();
  if (!lower) return false;
  if (SENSITIVE_QUERY_PARAM_EXACT.has(lower)) return true;
  return SENSITIVE_QUERY_SUBSTRINGS.some((sub) => lower.includes(sub));
}

function detectTokenTag(value, fallbackTag) {
  if (/^eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$/.test(value)) {
    return { tag: 'JWT', category: 'jwt' };
  }
  if (/^(?:(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9_]{16,})$/.test(value)) {
    return { tag: 'STRIPE_KEY', category: 'cloud-key' };
  }
  if (/^(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})$/.test(value)) {
    return { tag: 'GITHUB_TOKEN', category: 'cloud-key' };
  }
  if (/^(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}$/.test(value)) {
    return { tag: 'AWS_KEY', category: 'cloud-key' };
  }
  if (
    /^(?:xox[baprs]-[A-Za-z0-9-]{12,}|AIza[0-9A-Za-z_-]{30,}|sk-(?:proj-|ant-)[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{30,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,})$/.test(
      value,
    )
  ) {
    return { tag: 'CLOUD_KEY', category: 'cloud-key' };
  }
  return { tag: fallbackTag, category: fallbackTag === 'COOKIE' ? 'cookie' : 'auth-header' };
}

function compileCustomPatterns(patterns = []) {
  const compiled = [];
  for (const raw of patterns) {
    const trimmed = String(raw ?? '').trim();
    if (!trimmed) continue;

    if (trimmed.startsWith('/') && trimmed.lastIndexOf('/') > 0) {
      const lastSlash = trimmed.lastIndexOf('/');
      const body = trimmed.slice(1, lastSlash);
      const rawFlags = trimmed.slice(lastSlash + 1);
      const cleanFlags = Array.from(new Set((rawFlags.replace(/[^gimsu]/g, '') + 'g').split(''))).join(
        '',
      );
      let re;
      try {
        re = new RegExp(body, cleanFlags);
      } catch (err) {
        throw new HarValidationError(`Invalid custom regex pattern "${trimmed}": ${err.message}`);
      }
      if (re.test('')) {
        throw new HarValidationError(
          `Invalid custom regex pattern "${trimmed}": pattern must not match an empty string`,
        );
      }
      re.lastIndex = 0;
      compiled.push({ label: `Custom Regex ${trimmed}`, regex: re });
    } else {
      const re = new RegExp(escapeRegExp(trimmed), 'gi');
      compiled.push({ label: `Custom Keyword "${trimmed}"`, regex: re });
    }
  }
  return compiled;
}

/**
 * Validates W3C HAR 1.2 JSON structural integrity.
 * Throws HarValidationError if required HAR fields are missing or malformed.
 */
export function validateHarDocument(parsed) {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new HarValidationError('Invalid W3C HAR 1.2 document: root value must be a JSON object');
  }
  if (!parsed.log || typeof parsed.log !== 'object' || Array.isArray(parsed.log)) {
    throw new HarValidationError('Invalid W3C HAR 1.2 document: missing required "log" object');
  }
  if (typeof parsed.log.version !== 'string' || !parsed.log.version.trim()) {
    throw new HarValidationError(
      'Invalid W3C HAR 1.2 document: missing required string "log.version"',
    );
  }
  if (!Array.isArray(parsed.log.entries)) {
    throw new HarValidationError(
      'Invalid W3C HAR 1.2 document: missing required array "log.entries"',
    );
  }

  const warnings = [];
  const version = parsed.log.version.trim();
  if (version !== '1.2') {
    warnings.push(`Expected HAR version "1.2", found "${version}"`);
  }

  for (let i = 0; i < parsed.log.entries.length; i += 1) {
    const entry = parsed.log.entries[i];
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new HarValidationError(
        `Invalid W3C HAR 1.2 document: log.entries[${i}] must be an object`,
      );
    }
    if (entry.request !== undefined && (typeof entry.request !== 'object' || entry.request === null)) {
      throw new HarValidationError(
        `Invalid W3C HAR 1.2 document: log.entries[${i}].request must be an object`,
      );
    }
    if (entry.response !== undefined && (typeof entry.response !== 'object' || entry.response === null)) {
      throw new HarValidationError(
        `Invalid W3C HAR 1.2 document: log.entries[${i}].response must be an object`,
      );
    }
    if (entry.request?.headers !== undefined && !Array.isArray(entry.request.headers)) {
      throw new HarValidationError(
        `Invalid W3C HAR 1.2 document: log.entries[${i}].request.headers must be an array`,
      );
    }
    if (entry.response?.headers !== undefined && !Array.isArray(entry.response.headers)) {
      throw new HarValidationError(
        `Invalid W3C HAR 1.2 document: log.entries[${i}].response.headers must be an array`,
      );
    }
    if (entry.request?.cookies !== undefined && !Array.isArray(entry.request.cookies)) {
      throw new HarValidationError(
        `Invalid W3C HAR 1.2 document: log.entries[${i}].request.cookies must be an array`,
      );
    }
    if (entry.response?.cookies !== undefined && !Array.isArray(entry.response.cookies)) {
      throw new HarValidationError(
        `Invalid W3C HAR 1.2 document: log.entries[${i}].response.cookies must be an array`,
      );
    }
    if (entry.request?.queryString !== undefined && !Array.isArray(entry.request.queryString)) {
      throw new HarValidationError(
        `Invalid W3C HAR 1.2 document: log.entries[${i}].request.queryString must be an array`,
      );
    }
  }

  return {
    valid: true,
    version,
    creator: parsed.log.creator?.name
      ? `${parsed.log.creator.name}${parsed.log.creator.version ? ` ${parsed.log.creator.version}` : ''}`
      : 'unknown',
    browser: parsed.log.browser?.name
      ? `${parsed.log.browser.name}${parsed.log.browser.version ? ` ${parsed.log.browser.version}` : ''}`
      : null,
    entryCount: parsed.log.entries.length,
    pageCount: Array.isArray(parsed.log.pages) ? parsed.log.pages.length : 0,
    warnings,
  };
}

export function detectInputFormat(fileName = '', rawText = '', forcedFormat = 'auto') {
  const normalizedForced = String(forcedFormat || 'auto').toLowerCase();
  if (normalizedForced !== 'auto') {
    if (!['har', 'env', 'log', 'json'].includes(normalizedForced)) {
      throw new HarValidationError(
        `Unsupported format "${forcedFormat}". Expected one of: auto, har, env, log, json`,
      );
    }
    return normalizedForced;
  }

  const baseName = path.basename(String(fileName || '')).toLowerCase();
  const trimmed = String(rawText || '').trim();

  if (baseName.endsWith('.har')) {
    return 'har';
  }

  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed) && parsed.log !== undefined) {
        return 'har';
      }
      return 'json';
    } catch {
      if (baseName.endsWith('.json')) {
        throw new HarValidationError('Malformed JSON input: unable to parse .json file');
      }
    }
  }

  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    try {
      JSON.parse(trimmed);
      return 'json';
    } catch {
      if (baseName.endsWith('.json')) {
        throw new HarValidationError('Malformed JSON input: unable to parse .json file');
      }
    }
  }

  if (baseName.endsWith('.json')) {
    return 'json';
  }

  if (baseName === '.env' || baseName.endsWith('.env') || baseName.startsWith('.env.') || baseName.includes('.env.')) {
    return 'env';
  }

  const nonEmptyLines = trimmed
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'));

  if (nonEmptyLines.length > 0) {
    const envLikeCount = nonEmptyLines.filter((l) =>
      /^(?:export\s+)?[A-Z][A-Z0-9_]{2,}\s*=/.test(l),
    ).length;
    if (envLikeCount / nonEmptyLines.length >= 0.5) {
      return 'env';
    }
  }

  return 'log';
}

function createScrubContext(rules, compiledCustomRules) {
  const compiledDomainRules = (rules.customDomains || [])
    .map((d) => String(d).trim().toLowerCase())
    .filter((d) => d.length >= 3)
    .filter((d, idx, arr) => arr.indexOf(d) === idx)
    .map((domain, idx) => ({
      domain,
      regex: new RegExp(escapeRegExp(domain), 'gi'),
      replacement: `redacted-host-${String(idx + 1).padStart(2, '0')}.invalid`,
    }));

  return {
    rules,
    compiledCustomRules,
    compiledDomainRules,
    vault: new Map(),
    tagCounters: new Map(),
    placeholderOccurrences: new Map(),
    rawSecrets: new Set(),
    findings: [],
    findingCounter: 0,
    currentEntryIndex: null,
    currentLineNumber: null,
    headersAudited: 0,
    cookiesAudited: 0,
    queryParamsAudited: 0,
  };
}

function trackRawSecret(ctx, secret) {
  const cleaned = String(secret ?? '').trim();
  if (!cleaned || PLACEHOLDER_RE.test(cleaned)) return;
  if (cleaned.length < 4) return;
  // Avoid global literal false positives on 4-5 digit numeric strings like years or ports
  if (/^\d{4,5}$/.test(cleaned)) return;
  ctx.rawSecrets.add(cleaned);
  const decoded = safeDecodeURIComponent(cleaned);
  if (decoded !== cleaned && decoded.length >= 4 && !/^\d{4,5}$/.test(decoded)) {
    ctx.rawSecrets.add(decoded);
  }
}

function issuePlaceholder(ctx, rawSecret, tag, category, ruleName, location) {
  const cleaned = String(rawSecret ?? '').trim();
  if (!cleaned || PLACEHOLDER_RE.test(cleaned)) {
    return rawSecret;
  }

  let entry = ctx.vault.get(cleaned);
  if (!entry) {
    const nextNum = (ctx.tagCounters.get(tag) ?? 0) + 1;
    ctx.tagCounters.set(tag, nextNum);
    const placeholder = `[REDACTED_${tag}_${String(nextNum).padStart(2, '0')}]`;
    entry = { placeholder, category };
    ctx.vault.set(cleaned, entry);
  }

  trackRawSecret(ctx, cleaned);

  const stats = ctx.placeholderOccurrences.get(entry.placeholder);
  if (stats) {
    stats.occurrences += 1;
  } else {
    ctx.placeholderOccurrences.set(entry.placeholder, {
      category: entry.category,
      occurrences: 1,
    });
  }

  ctx.findingCounter += 1;
  ctx.findings.push({
    id: `f-${ctx.findingCounter}`,
    entryIndex: ctx.currentEntryIndex,
    lineNumber: ctx.currentLineNumber,
    category: entry.category,
    ruleName,
    location,
    placeholder: entry.placeholder,
    maskedPreview: maskSecret(cleaned),
    rawLength: cleaned.length,
  });

  return entry.placeholder;
}

function sanitizeTextPatterns(text, ctx, location) {
  if (!text) return text;
  let out = text;

  // 1. PEM Private Keys
  if (ctx.rules.tokensAndKeys) {
    out = out.replace(PEM_KEY_RE, (match) =>
      issuePlaceholder(ctx, match, 'PRIVATE_KEY', 'cloud-key', 'PEM Private Key', location),
    );
  }

  // 2. Embedded URL / database credentials (postgres://user:PASS@host)
  if (ctx.rules.passwordsAndSecrets) {
    out = out.replace(DB_URL_CRED_RE, (full, prefix, pass, at) => {
      if (PLACEHOLDER_RE.test(pass)) return full;
      const replacement = issuePlaceholder(
        ctx,
        pass,
        'PASSWORD',
        'password',
        'Embedded URL Password',
        location,
      );
      return `${prefix}${replacement}${at}`;
    });
  }

  // 3. High-entropy tokens & cloud keys
  if (ctx.rules.tokensAndKeys) {
    out = out.replace(JWT_RE, (match) =>
      issuePlaceholder(ctx, match, 'JWT', 'jwt', 'JSON Web Token (JWT)', location),
    );
    out = out.replace(STRIPE_KEY_RE, (match) =>
      issuePlaceholder(ctx, match, 'STRIPE_KEY', 'cloud-key', 'Stripe API/Webhook Key', location),
    );
    out = out.replace(GITHUB_TOKEN_RE, (match) =>
      issuePlaceholder(ctx, match, 'GITHUB_TOKEN', 'cloud-key', 'GitHub Access Token', location),
    );
    out = out.replace(AWS_KEY_RE, (match) =>
      issuePlaceholder(ctx, match, 'AWS_KEY', 'cloud-key', 'AWS Access Key ID', location),
    );
    out = out.replace(OTHER_CLOUD_KEY_RE, (match) =>
      issuePlaceholder(ctx, match, 'CLOUD_KEY', 'cloud-key', 'Cloud Provider Key', location),
    );
  }

  // 4. PII (Email, SSN, Luhn-validated payment cards, Phone)
  if (ctx.rules.pii) {
    out = out.replace(EMAIL_RE, (match) => {
      if (match.endsWith('.invalid')) return match;
      return issuePlaceholder(ctx, match, 'EMAIL', 'pii', 'Email Address', location);
    });
    out = out.replace(SSN_RE, (match) =>
      issuePlaceholder(ctx, match, 'SSN', 'pii', 'Social Security Number', location),
    );
    out = out.replace(CARD_RE, (match) => {
      if (!isLuhnValid(match)) return match;
      return issuePlaceholder(ctx, match, 'CARD', 'pii', 'Payment Card Number', location);
    });
    out = out.replace(PHONE_RE, (match) =>
      issuePlaceholder(ctx, match, 'PHONE', 'pii', 'Phone Number', location),
    );
  }

  // 5. Optional IPv4 masking
  if (ctx.rules.serverIps) {
    out = out.replace(IPV4_RE, (match) =>
      issuePlaceholder(ctx, match, 'IP', 'server-ip', 'IPv4 Address', location),
    );
  }

  // 6. Custom domain masking (preserves valid RFC 2606 .invalid hostname syntax)
  for (const domRule of ctx.compiledDomainRules) {
    domRule.regex.lastIndex = 0;
    out = out.replace(domRule.regex, (match) => {
      trackRawSecret(ctx, match);
      const stats = ctx.placeholderOccurrences.get(domRule.replacement);
      if (stats) {
        stats.occurrences += 1;
      } else {
        ctx.placeholderOccurrences.set(domRule.replacement, {
          category: 'domain',
          occurrences: 1,
        });
      }
      ctx.findingCounter += 1;
      ctx.findings.push({
        id: `f-${ctx.findingCounter}`,
        entryIndex: ctx.currentEntryIndex,
        lineNumber: ctx.currentLineNumber,
        category: 'domain',
        ruleName: `Custom Host Mask (${domRule.domain})`,
        location,
        placeholder: domRule.replacement,
        maskedPreview: maskSecret(match),
        rawLength: match.length,
      });
      return domRule.replacement;
    });
  }

  // 7. Custom keyword / regex patterns
  for (const customRule of ctx.compiledCustomRules) {
    customRule.regex.lastIndex = 0;
    out = out.replace(customRule.regex, (match) => {
      if (!match || PLACEHOLDER_RE.test(match)) return match;
      return issuePlaceholder(ctx, match, 'CUSTOM', 'custom', customRule.label, location);
    });
  }

  return out;
}

function sanitizeQueryStringPart(rawQuery, ctx, locationPrefix) {
  if (!rawQuery) return rawQuery;
  return rawQuery
    .split('&')
    .map((segment) => {
      const eqIdx = segment.indexOf('=');
      if (eqIdx === -1) {
        return sanitizeTextPatterns(segment, ctx, `${locationPrefix} ?query`);
      }
      const rawKey = segment.slice(0, eqIdx);
      const rawVal = segment.slice(eqIdx + 1);
      const decodedKey = safeDecodeURIComponent(rawKey);
      const loc = `${locationPrefix} ?${decodedKey}`;
      ctx.queryParamsAudited += 1;

      if (!rawVal || PLACEHOLDER_RE.test(rawVal) || PLACEHOLDER_RE.test(safeDecodeURIComponent(rawVal))) {
        return segment;
      }

      const decodedVal = safeDecodeURIComponent(rawVal);

      if (ctx.rules.queryParams && isSensitiveQueryParam(decodedKey)) {
        const detected = detectTokenTag(decodedVal, 'QUERY_TOKEN');
        const category =
          detected.category === 'jwt' || detected.category === 'cloud-key'
            ? detected.category
            : 'query-param';
        const tag = category === 'query-param' ? 'QUERY_TOKEN' : detected.tag;
        trackRawSecret(ctx, rawVal);
        const placeholder = issuePlaceholder(
          ctx,
          decodedVal,
          tag,
          category,
          `URL Query · ${decodedKey}`,
          loc,
        );
        return `${rawKey}=${placeholder}`;
      }

      // Nested URL inside non-sensitive param (e.g. redirect_uri=https://.../cb?token=...)
      if (/^https?:\/\//i.test(decodedVal)) {
        const scrubbedNested = sanitizeUrl(decodedVal, ctx, loc);
        if (scrubbedNested !== decodedVal) {
          trackRawSecret(ctx, rawVal);
          return `${rawKey}=${scrubbedNested}`;
        }
        return segment;
      }

      const scrubbedDecoded = sanitizeTextPatterns(decodedVal, ctx, loc);
      if (scrubbedDecoded !== decodedVal) {
        if (rawVal !== decodedVal) {
          const scrubbedRaw = sanitizeTextPatterns(rawVal, ctx, loc);
          return `${rawKey}=${scrubbedRaw !== rawVal ? scrubbedRaw : scrubbedDecoded}`;
        }
        return `${rawKey}=${scrubbedDecoded}`;
      }

      return segment;
    })
    .join('&');
}

function sanitizeUrl(rawUrl, ctx, location) {
  if (!rawUrl) return rawUrl;
  let hashPart = '';
  let beforeHash = rawUrl;
  const hashIdx = rawUrl.indexOf('#');
  if (hashIdx !== -1) {
    beforeHash = rawUrl.slice(0, hashIdx);
    hashPart = rawUrl.slice(hashIdx + 1);
  }

  let queryPart = '';
  let basePart = beforeHash;
  const qIdx = beforeHash.indexOf('?');
  if (qIdx !== -1) {
    basePart = beforeHash.slice(0, qIdx);
    queryPart = beforeHash.slice(qIdx + 1);
  }

  const scrubbedBase = sanitizeTextPatterns(basePart, ctx, location);
  const scrubbedQuery = queryPart ? sanitizeQueryStringPart(queryPart, ctx, location) : '';
  const scrubbedHash = hashPart
    ? hashPart.includes('=')
      ? sanitizeQueryStringPart(hashPart, ctx, `${location} #hash`)
      : sanitizeTextPatterns(hashPart, ctx, `${location} #hash`)
    : '';

  let rebuilt = scrubbedBase;
  if (qIdx !== -1) rebuilt += `?${scrubbedQuery}`;
  if (hashIdx !== -1) rebuilt += `#${scrubbedHash}`;
  return rebuilt;
}

function sanitizeCookieHeaderValue(headerName, rawValue, ctx, location) {
  if (!rawValue || !ctx.rules.cookies) {
    return sanitizeTextPatterns(rawValue, ctx, location);
  }
  const isSetCookie = headerName.toLowerCase() === 'set-cookie';
  const parts = rawValue.split(';');

  const scrubbedParts = parts.map((part, idx) => {
    const trimmed = part.trim();
    if (!trimmed) return part;
    const eqIdx = trimmed.indexOf('=');
    const leadingWs = part.slice(0, part.indexOf(trimmed));

    if (eqIdx === -1) {
      return part;
    }

    const attrName = trimmed.slice(0, eqIdx).trim();
    const attrVal = trimmed.slice(eqIdx + 1).trim();

    if (isSetCookie && idx > 0 && COOKIE_ATTRIBUTES.has(attrName.toLowerCase())) {
      if (attrName.toLowerCase() === 'domain') {
        return `${leadingWs}${attrName}=${sanitizeTextPatterns(attrVal, ctx, `${location} (${attrName})`)}`;
      }
      return part;
    }

    ctx.cookiesAudited += 1;
    if (!attrVal || PLACEHOLDER_RE.test(attrVal)) {
      return part;
    }

    const detected = detectTokenTag(attrVal, 'COOKIE');
    const tag = detected.category === 'jwt' ? 'JWT' : 'COOKIE';
    const category = detected.category === 'jwt' ? 'jwt' : 'cookie';
    const placeholder = issuePlaceholder(
      ctx,
      attrVal,
      tag,
      category,
      `${isSetCookie ? 'Set-Cookie' : 'Cookie'} · ${attrName}`,
      `${location}[${attrName}]`,
    );
    return `${leadingWs}${attrName}=${placeholder}`;
  });

  return scrubbedParts.join(';');
}

function sanitizeHeaderValue(headerName, rawValue, ctx, location) {
  ctx.headersAudited += 1;
  if (!rawValue) return rawValue;
  const lower = String(headerName ?? '').trim().toLowerCase();

  if (lower === 'cookie' || lower === 'set-cookie') {
    return sanitizeCookieHeaderValue(headerName, rawValue, ctx, location);
  }

  if (URL_HEADERS.has(lower)) {
    return sanitizeUrl(rawValue, ctx, location);
  }

  if (ctx.rules.authHeaders && SENSITIVE_HEADERS.has(lower)) {
    if (
      lower === 'authorization' ||
      lower === 'proxy-authorization' ||
      lower === 'x-forwarded-authorization'
    ) {
      const schemeMatch = rawValue.match(/^([A-Za-z0-9_-]+)\s+(.+)$/);
      if (schemeMatch) {
        const scheme = schemeMatch[1];
        const token = schemeMatch[2].trim();
        const schemeLower = scheme.toLowerCase();
        if (PLACEHOLDER_RE.test(token)) {
          return rawValue;
        }
        if (schemeLower === 'basic') {
          const placeholder = issuePlaceholder(
            ctx,
            token,
            'BASIC',
            'auth-header',
            `${headerName} Basic Credentials`,
            location,
          );
          return `${scheme} ${placeholder}`;
        }
        if (schemeLower === 'bearer') {
          const detected = detectTokenTag(token, 'BEARER');
          const placeholder = issuePlaceholder(
            ctx,
            token,
            detected.tag,
            detected.category,
            detected.category === 'jwt'
              ? `${headerName} Bearer JWT`
              : `${headerName} Bearer Token`,
            location,
          );
          return `${scheme} ${placeholder}`;
        }
        const detected = detectTokenTag(token, 'AUTH');
        const placeholder = issuePlaceholder(
          ctx,
          token,
          detected.tag,
          detected.category,
          `${headerName} (${scheme})`,
          location,
        );
        return `${scheme} ${placeholder}`;
      }
      if (PLACEHOLDER_RE.test(rawValue.trim())) {
        return rawValue;
      }
      return issuePlaceholder(
        ctx,
        rawValue,
        'AUTH',
        'auth-header',
        `${headerName} Header`,
        location,
      );
    }

    if (PLACEHOLDER_RE.test(rawValue.trim())) {
      return rawValue;
    }

    let tag = 'AUTH_HEADER';
    if (lower.includes('csrf') || lower.includes('xsrf')) tag = 'CSRF';
    else if (lower.includes('api-key') || lower.includes('apikey')) tag = 'API_KEY';
    else if (lower.includes('session')) tag = 'SESSION';
    else if (lower.includes('signature')) tag = 'SIGNATURE';
    else if (lower.includes('amz')) tag = 'AWS_TOKEN';

    const detected = detectTokenTag(rawValue.trim(), tag);
    const category =
      detected.category === 'jwt' || detected.category === 'cloud-key'
        ? detected.category
        : 'auth-header';
    return issuePlaceholder(
      ctx,
      rawValue.trim(),
      detected.tag,
      category,
      `Sensitive Header · ${headerName}`,
      location,
    );
  }

  return sanitizeTextPatterns(rawValue, ctx, location);
}

function classifySensitiveKey(rawKey, rules) {
  const norm = normalizeKeyName(rawKey);
  if (!norm) return null;

  if (rules.passwordsAndSecrets) {
    if (
      PASSWORD_KEY_NAMES.has(norm) ||
      norm.endsWith('_password') ||
      norm.endsWith('_passwd') ||
      norm.endsWith('_secret') ||
      norm.endsWith('_private_key')
    ) {
      return { tag: 'PASSWORD', category: 'password', label: `Secret Field · ${rawKey}` };
    }
  }

  if (rules.tokensAndKeys || rules.passwordsAndSecrets) {
    if (
      TOKEN_KEY_NAMES.has(norm) ||
      norm.endsWith('_token') ||
      norm.endsWith('_api_key') ||
      norm.endsWith('_apikey')
    ) {
      return { tag: 'TOKEN', category: 'password', label: `Token Field · ${rawKey}` };
    }
  }

  if (rules.pii) {
    if (EMAIL_KEY_NAMES.has(norm) || norm.endsWith('_email')) {
      return { tag: 'EMAIL', category: 'pii', label: `PII Field · ${rawKey}` };
    }
    if (SSN_KEY_NAMES.has(norm)) {
      return { tag: 'SSN', category: 'pii', label: `PII Field · ${rawKey}` };
    }
    if (CARD_KEY_NAMES.has(norm)) {
      return { tag: 'CARD', category: 'pii', label: `Payment Field · ${rawKey}` };
    }
    if (PHONE_KEY_NAMES.has(norm) || norm.endsWith('_phone')) {
      return { tag: 'PHONE', category: 'pii', label: `PII Field · ${rawKey}` };
    }
  }

  return null;
}

function sanitizeJsonValue(value, ctx, jsonPath) {
  if (typeof value === 'string') {
    return sanitizeTextPatterns(value, ctx, jsonPath);
  }
  if (Array.isArray(value)) {
    return value.map((item, idx) => sanitizeJsonValue(item, ctx, `${jsonPath}[${idx}]`));
  }
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      const childPath = jsonPath ? `${jsonPath}.${k}` : k;
      const sensitive = classifySensitiveKey(k, ctx.rules);

      if (sensitive && (typeof v === 'string' || typeof v === 'number')) {
        const strVal = String(v).trim();
        if (!strVal || PLACEHOLDER_RE.test(strVal)) {
          out[k] = v;
        } else {
          const detected = detectTokenTag(strVal, sensitive.tag);
          const tag =
            detected.category === 'jwt' || detected.category === 'cloud-key'
              ? detected.tag
              : sensitive.tag;
          const category =
            detected.category === 'jwt' || detected.category === 'cloud-key'
              ? detected.category
              : sensitive.category;
          out[k] = issuePlaceholder(ctx, strVal, tag, category, sensitive.label, childPath);
        }
      } else {
        out[k] = sanitizeJsonValue(v, ctx, childPath);
      }
    }
    return out;
  }
  return value;
}

function sanitizePayloadText(rawText, mimeType, ctx, location) {
  if (!rawText) return rawText;
  const trimmed = rawText.trim();
  const mimeLower = String(mimeType || '').toLowerCase();

  if (
    (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
    (trimmed.startsWith('[') && trimmed.endsWith(']')) ||
    mimeLower.includes('json')
  ) {
    try {
      const parsed = JSON.parse(rawText);
      const sanitizedObj = sanitizeJsonValue(parsed, ctx, location);
      const isPretty = rawText.includes('\n');
      return JSON.stringify(sanitizedObj, null, isPretty ? 2 : 0);
    } catch {
      // fall through to form/text scanning
    }
  }

  if (mimeLower.includes('x-www-form-urlencoded')) {
    return sanitizeQueryStringPart(rawText, ctx, location);
  }

  return sanitizeTextPatterns(rawText, ctx, location);
}

function sanitizeUnknownField(value, ctx, location) {
  if (typeof value === 'string') {
    if (/^https?:\/\//i.test(value)) {
      return sanitizeUrl(value, ctx, location);
    }
    return sanitizeTextPatterns(value, ctx, location);
  }
  if (Array.isArray(value)) {
    return value.map((item, idx) => sanitizeUnknownField(item, ctx, `${location}[${idx}]`));
  }
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = sanitizeUnknownField(v, ctx, `${location}.${k}`);
    }
    return out;
  }
  return value;
}

function sanitizeHarEntry(entry, ctx) {
  const clone = structuredClone(entry);

  // 1. Request URL
  if (clone.request?.url) {
    clone.request.url = sanitizeUrl(clone.request.url, ctx, 'request.url');
  }

  // 2. Request Headers
  if (Array.isArray(clone.request?.headers)) {
    clone.request.headers = clone.request.headers.map((h) => ({
      ...h,
      value: sanitizeHeaderValue(h.name, h.value, ctx, `request.headers[${h.name}]`),
    }));
  }

  // 3. Request Cookies
  if (Array.isArray(clone.request?.cookies)) {
    clone.request.cookies = clone.request.cookies.map((c) => {
      ctx.cookiesAudited += 1;
      if (!ctx.rules.cookies || !c.value || PLACEHOLDER_RE.test(String(c.value).trim())) {
        return c;
      }
      const detected = detectTokenTag(c.value, 'COOKIE');
      const tag = detected.category === 'jwt' ? 'JWT' : 'COOKIE';
      const category = detected.category === 'jwt' ? 'jwt' : 'cookie';
      return {
        ...c,
        value: issuePlaceholder(
          ctx,
          c.value,
          tag,
          category,
          `Request Cookie · ${c.name}`,
          `request.cookies[${c.name}]`,
        ),
        ...(c.domain
          ? { domain: sanitizeTextPatterns(c.domain, ctx, `request.cookies[${c.name}].domain`) }
          : {}),
      };
    });
  }

  // 4. Request QueryString array
  if (Array.isArray(clone.request?.queryString)) {
    clone.request.queryString = clone.request.queryString.map((q) => {
      ctx.queryParamsAudited += 1;
      if (!q.value || PLACEHOLDER_RE.test(String(q.value).trim())) return q;
      const loc = `request.queryString[${q.name}]`;
      const decodedVal = safeDecodeURIComponent(q.value);
      if (PLACEHOLDER_RE.test(decodedVal.trim())) return q;

      if (ctx.rules.queryParams && isSensitiveQueryParam(q.name)) {
        const detected = detectTokenTag(decodedVal, 'QUERY_TOKEN');
        const category =
          detected.category === 'jwt' || detected.category === 'cloud-key'
            ? detected.category
            : 'query-param';
        const tag = category === 'query-param' ? 'QUERY_TOKEN' : detected.tag;
        trackRawSecret(ctx, q.value);
        return {
          ...q,
          value: issuePlaceholder(ctx, decodedVal, tag, category, `Query Param · ${q.name}`, loc),
        };
      }
      if (/^https?:\/\//i.test(decodedVal)) {
        return {
          ...q,
          value: sanitizeUrl(decodedVal, ctx, loc),
        };
      }
      return {
        ...q,
        value: sanitizeTextPatterns(q.value, ctx, loc),
      };
    });
  }

  // 5. Request POST Data (params + text)
  if (clone.request?.postData) {
    const postMime = clone.request.postData.mimeType || '';
    if (Array.isArray(clone.request.postData.params)) {
      clone.request.postData.params = clone.request.postData.params.map((p) => {
        if (!p.value || PLACEHOLDER_RE.test(String(p.value).trim())) return p;
        const loc = `request.postData.params[${p.name}]`;
        const sensitive = classifySensitiveKey(p.name, ctx.rules);
        if (sensitive || (ctx.rules.queryParams && isSensitiveQueryParam(p.name))) {
          const detected = detectTokenTag(p.value, sensitive?.tag ?? 'SECRET');
          const tag =
            detected.category === 'jwt' || detected.category === 'cloud-key'
              ? detected.tag
              : sensitive?.tag ?? 'SECRET';
          const category =
            detected.category === 'jwt' || detected.category === 'cloud-key'
              ? detected.category
              : sensitive?.category ?? 'password';
          return {
            ...p,
            value: issuePlaceholder(
              ctx,
              p.value,
              tag,
              category,
              sensitive?.label ?? `POST Param · ${p.name}`,
              loc,
            ),
          };
        }
        return {
          ...p,
          value: sanitizeTextPatterns(p.value, ctx, loc),
        };
      });
    }
    if (typeof clone.request.postData.text === 'string') {
      clone.request.postData.text = sanitizePayloadText(
        clone.request.postData.text,
        postMime,
        ctx,
        'request.postData.text',
      );
    }
  }

  // 6. Response Headers
  if (Array.isArray(clone.response?.headers)) {
    clone.response.headers = clone.response.headers.map((h) => ({
      ...h,
      value: sanitizeHeaderValue(h.name, h.value, ctx, `response.headers[${h.name}]`),
    }));
  }

  // 7. Response Cookies
  if (Array.isArray(clone.response?.cookies)) {
    clone.response.cookies = clone.response.cookies.map((c) => {
      ctx.cookiesAudited += 1;
      if (!ctx.rules.cookies || !c.value || PLACEHOLDER_RE.test(String(c.value).trim())) {
        return c;
      }
      const detected = detectTokenTag(c.value, 'COOKIE');
      const tag = detected.category === 'jwt' ? 'JWT' : 'COOKIE';
      const category = detected.category === 'jwt' ? 'jwt' : 'cookie';
      return {
        ...c,
        value: issuePlaceholder(
          ctx,
          c.value,
          tag,
          category,
          `Response Cookie · ${c.name}`,
          `response.cookies[${c.name}]`,
        ),
        ...(c.domain
          ? { domain: sanitizeTextPatterns(c.domain, ctx, `response.cookies[${c.name}].domain`) }
          : {}),
      };
    });
  }

  // 8. Response Redirect URL
  if (clone.response?.redirectURL) {
    clone.response.redirectURL = sanitizeUrl(
      clone.response.redirectURL,
      ctx,
      'response.redirectURL',
    );
  }

  // 9. Response Content Text (including base64 text/json payloads)
  if (clone.response?.content && typeof clone.response.content.text === 'string') {
    const contentMime = clone.response.content.mimeType || '';
    if (clone.response.content.encoding === 'base64') {
      const isTextMime =
        /(?:json|text|xml|javascript|html|x-www-form-urlencoded|graphql)/i.test(contentMime);
      const decoded = Buffer.from(clone.response.content.text, 'base64').toString('utf8');
      const looksLikeJson =
        !contentMime &&
        ((decoded.trim().startsWith('{') && decoded.trim().endsWith('}')) ||
          (decoded.trim().startsWith('[') && decoded.trim().endsWith(']')));

      if (isTextMime || looksLikeJson) {
        const sanitized = sanitizePayloadText(
          decoded,
          contentMime || 'application/json',
          ctx,
          'response.content.text',
        );
        clone.response.content.text = sanitized;
        clone.response.content.size = Buffer.byteLength(sanitized, 'utf8');
        delete clone.response.content.encoding;
      }
    } else {
      const originalBody = clone.response.content.text;
      const sanitized = sanitizePayloadText(
        originalBody,
        contentMime,
        ctx,
        'response.content.text',
      );
      if (sanitized !== originalBody) {
        clone.response.content.text = sanitized;
        clone.response.content.size = Buffer.byteLength(sanitized, 'utf8');
      }
    }
  }

  // 10. Optional Server IP
  if (clone.serverIPAddress && ctx.rules.serverIps && !PLACEHOLDER_RE.test(clone.serverIPAddress)) {
    clone.serverIPAddress = issuePlaceholder(
      ctx,
      clone.serverIPAddress,
      'IP',
      'server-ip',
      'Server IP Address',
      'entry.serverIPAddress',
    );
  }

  // 11. DevTools _initiator & comment metadata
  if (clone._initiator) {
    clone._initiator = sanitizeUnknownField(clone._initiator, ctx, 'entry._initiator');
  }
  if (typeof clone.comment === 'string' && clone.comment) {
    clone.comment = sanitizeTextPatterns(clone.comment, ctx, 'entry.comment');
  }

  return clone;
}

function sanitizeRawLine(line, lineNumber, ctx) {
  ctx.currentLineNumber = lineNumber;
  if (!line.trim()) return line;
  let out = line;

  // Inline HTTP Authorization headers in server logs
  if (ctx.rules.authHeaders) {
    out = out.replace(
      /\b((?:Authorization|Proxy-Authorization)\s*:\s*)(Bearer|Basic|Token)\s+(\[REDACTED_[A-Z0-9_]+\]|[^\s"',;}\]]+)/gi,
      (full, prefix, scheme, token) => {
        ctx.headersAudited += 1;
        if (PLACEHOLDER_RE.test(token)) return full;
        const loc = `Line ${lineNumber} · ${prefix.trim()}`;
        if (scheme.toLowerCase() === 'basic') {
          return `${prefix}${scheme} ${issuePlaceholder(ctx, token, 'BASIC', 'auth-header', 'Basic Auth Header', loc)}`;
        }
        const detected = detectTokenTag(token, 'BEARER');
        return `${prefix}${scheme} ${issuePlaceholder(ctx, token, detected.tag, detected.category, 'Bearer Auth Header', loc)}`;
      },
    );

    out = out.replace(
      /\b((?:X-API-Key|X-Auth-Token|X-CSRF-Token|X-XSRF-Token|X-Session-Id|X-Amz-Security-Token|X-Hub-Signature-256)\s*:\s*)(\[REDACTED_[A-Z0-9_]+\]|[^\s"',;}\]]+)/gi,
      (full, prefix, val) => {
        ctx.headersAudited += 1;
        if (PLACEHOLDER_RE.test(val)) return full;
        const headerName = prefix.split(':')[0].trim();
        const lower = headerName.toLowerCase();
        let fallbackTag = 'API_KEY';
        if (lower.includes('csrf') || lower.includes('xsrf')) fallbackTag = 'CSRF';
        else if (lower.includes('session')) fallbackTag = 'SESSION';
        else if (lower.includes('signature')) fallbackTag = 'SIGNATURE';
        else if (lower.includes('amz')) fallbackTag = 'AWS_TOKEN';
        const detected = detectTokenTag(val, fallbackTag);
        return `${prefix}${issuePlaceholder(ctx, val, detected.tag, detected.category, `Header · ${headerName}`, `Line ${lineNumber} · ${headerName}`)}`;
      },
    );
  }

  // Inline Cookie / Set-Cookie headers in logs
  if (ctx.rules.cookies) {
    out = out.replace(/\b((?:Set-Cookie|Cookie)\s*:\s*)([^\r\n]+)/gi, (_full, prefix, val) => {
      ctx.headersAudited += 1;
      const headerName = prefix.split(':')[0].trim();
      const scrubbed = sanitizeCookieHeaderValue(
        headerName,
        val,
        ctx,
        `Line ${lineNumber} · ${headerName}`,
      );
      return `${prefix}${scrubbed}`;
    });
  }

  // .env KEY=VALUE assignments
  const envMatch = out.match(/^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*)(.+)$/);
  if (envMatch) {
    const [, exportPrefix, keyName, eqPart, rawValueWithComment] = envMatch;
    const normKey = normalizeKeyName(keyName);
    const trimmedVal = rawValueWithComment.trim();
    const isQuoted =
      (trimmedVal.startsWith('"') && trimmedVal.endsWith('"') && trimmedVal.length >= 2) ||
      (trimmedVal.startsWith("'") && trimmedVal.endsWith("'") && trimmedVal.length >= 2);
    const quoteChar = isQuoted ? trimmedVal[0] : '';
    const innerVal = isQuoted ? trimmedVal.slice(1, -1) : trimmedVal;

    DB_URL_CRED_RE.lastIndex = 0;
    if (DB_URL_CRED_RE.test(innerVal)) {
      DB_URL_CRED_RE.lastIndex = 0;
      const scrubbedUrl = sanitizeTextPatterns(innerVal, ctx, `Line ${lineNumber} · ${keyName}`);
      return `${exportPrefix}${keyName}${eqPart}${quoteChar}${scrubbedUrl}${quoteChar}`;
    }

    const sensitiveEnv =
      classifySensitiveKey(keyName, ctx.rules) ||
      (ctx.rules.passwordsAndSecrets &&
      /(?:secret|password|passwd|pwd|token|key|auth|credential|cookie|session|private|signing)/i.test(
        normKey,
      )
        ? { tag: 'ENV_SECRET', category: 'password', label: `.ENV Secret · ${keyName}` }
        : null);

    if (sensitiveEnv && innerVal && !PLACEHOLDER_RE.test(innerVal)) {
      const detected = detectTokenTag(innerVal, sensitiveEnv.tag);
      const tag =
        detected.category === 'jwt' || detected.category === 'cloud-key'
          ? detected.tag
          : sensitiveEnv.tag;
      const category =
        detected.category === 'jwt' || detected.category === 'cloud-key'
          ? detected.category
          : sensitiveEnv.category;
      const placeholder = issuePlaceholder(
        ctx,
        innerVal,
        tag,
        category,
        sensitiveEnv.label,
        `Line ${lineNumber} · ${keyName}`,
      );
      return `${exportPrefix}${keyName}${eqPart}${quoteChar}${placeholder}${quoteChar}`;
    }
  }

  // Inline URLs inside logs (preserve [REDACTED_...] placeholders intact)
  out = out.replace(/https?:\/\/(?:\[REDACTED_[A-Z0-9_]+\]|[^\s"'<>)}\]])+/gi, (urlMatch) =>
    sanitizeUrl(urlMatch, ctx, `Line ${lineNumber} · URL`),
  );

  return sanitizeTextPatterns(out, ctx, `Line ${lineNumber}`);
}

function isRedactedHeaderClean(headerName, headerValue, rules) {
  const lower = String(headerName ?? '').trim().toLowerCase();
  const trimmed = String(headerValue ?? '').trim();
  if (!trimmed) return true;

  if ((lower === 'cookie' || lower === 'set-cookie') && rules.cookies) {
    const isSetCookie = lower === 'set-cookie';
    const parts = trimmed.split(';');
    for (let i = 0; i < parts.length; i += 1) {
      const segment = parts[i].trim();
      if (!segment) continue;
      const eqIdx = segment.indexOf('=');
      if (eqIdx === -1) continue;
      const attrName = segment.slice(0, eqIdx).trim().toLowerCase();
      const attrVal = segment.slice(eqIdx + 1).trim();
      if (isSetCookie && i > 0 && COOKIE_ATTRIBUTES.has(attrName)) continue;
      if (attrVal && !PLACEHOLDER_RE.test(attrVal)) {
        return false;
      }
    }
    return true;
  }

  if (SENSITIVE_HEADERS.has(lower) && rules.authHeaders) {
    const stripped = trimmed
      .replace(/^(?:Bearer|Basic|Token|Digest|AWS4-HMAC-SHA256)\s+/i, '')
      .replace(ANY_PLACEHOLDER_GLOBAL_RE, '')
      .trim();
    return stripped.length === 0;
  }

  return true;
}

/**
 * Independent 2nd-Pass Zero-Leak Self-Auditor.
 * Re-parses the exact serialized sanitized output, checks W3C HAR 1.2 integrity,
 * verifies every header, cookie, and sensitive query param is redacted, scans
 * byte-for-byte for surviving raw secrets (verbatim, URL-encoded, JSON-escaped,
 * and base64-encoded), re-scans for high-entropy credential patterns, and
 * records cryptographic Before/After SHA-256 digests.
 */
export function runSecondPassAudit({
  originalText,
  sanitizedText,
  format,
  expectedEntryCount,
  rawSecrets,
  rules,
}) {
  const survivingLeaks = [];
  let validStructure = true;
  let structureLabel = 'Valid Sanitized Text';
  let headersAudited = 0;
  let cookiesAudited = 0;
  let queryParamsAudited = 0;

  // 1. Structural integrity + independent HAR header/cookie/query audit
  if (format === 'har') {
    try {
      const parsed = JSON.parse(sanitizedText);
      const validation = validateHarDocument(parsed);
      validStructure = validation.entryCount === expectedEntryCount;
      structureLabel = `Valid W3C HAR ${validation.version} JSON (${validation.entryCount} ${
        validation.entryCount === 1 ? 'entry' : 'entries'
      })`;

      for (let i = 0; i < parsed.log.entries.length; i += 1) {
        const entry = parsed.log.entries[i];
        const allHeaders = [
          ...(entry.request?.headers ?? []),
          ...(entry.response?.headers ?? []),
        ];
        for (const h of allHeaders) {
          headersAudited += 1;
          if (!isRedactedHeaderClean(h.name, h.value, rules)) {
            survivingLeaks.push({
              kind: 'unredacted-header',
              description: `Entry #${i + 1} header "${h.name}" still contains unredacted content`,
              sample: `${h.name}: ${maskSecret(h.value)}`,
            });
          }
        }

        const allCookies = [
          ...(entry.request?.cookies ?? []),
          ...(entry.response?.cookies ?? []),
        ];
        for (const c of allCookies) {
          cookiesAudited += 1;
          if (rules.cookies && c.value && !PLACEHOLDER_RE.test(String(c.value).trim())) {
            survivingLeaks.push({
              kind: 'unredacted-cookie',
              description: `Entry #${i + 1} cookie "${c.name}" still contains an unredacted value`,
              sample: `${c.name}=${maskSecret(c.value)}`,
            });
          }
        }

        const allParams = entry.request?.queryString ?? [];
        for (const q of allParams) {
          queryParamsAudited += 1;
          if (
            rules.queryParams &&
            isSensitiveQueryParam(q.name) &&
            q.value &&
            !PLACEHOLDER_RE.test(String(q.value).trim())
          ) {
            survivingLeaks.push({
              kind: 'unredacted-query-param',
              description: `Entry #${i + 1} query param "${q.name}" still contains an unredacted value`,
              sample: `${q.name}=${maskSecret(q.value)}`,
            });
          }
        }
      }
    } catch (err) {
      validStructure = false;
      structureLabel = `Malformed HAR Output (${err.message})`;
    }
  } else if (format === 'json') {
    try {
      JSON.parse(sanitizedText);
      validStructure = true;
      structureLabel = 'Valid Sanitized JSON';
    } catch {
      validStructure = false;
      structureLabel = 'Malformed JSON Output';
    }
  } else {
    structureLabel = format === 'env' ? 'Valid Sanitized .ENV File' : 'Valid Sanitized Log Text';
  }

  // 2. Byte-for-byte literal surviving secret scan (verbatim, URL-encoded, JSON-escaped, base64)
  for (const secret of rawSecrets) {
    if (secret.length < 4) continue;
    const encoded = encodeURIComponent(secret);
    const jsonEscaped = JSON.stringify(secret).slice(1, -1);
    const b64 = secret.length >= 9 ? Buffer.from(secret, 'utf8').toString('base64') : null;

    const foundVerbatim = sanitizedText.includes(secret);
    const foundEncoded = secret.length >= 6 && encoded !== secret && sanitizedText.includes(encoded);
    const foundJsonEscaped = jsonEscaped !== secret && sanitizedText.includes(jsonEscaped);
    const foundBase64 = Boolean(b64 && sanitizedText.includes(b64));

    if (foundVerbatim || foundEncoded || foundJsonEscaped || foundBase64) {
      const variants = [];
      if (foundVerbatim) variants.push('verbatim');
      if (foundEncoded) variants.push('url-encoded');
      if (foundJsonEscaped) variants.push('json-escaped');
      if (foundBase64) variants.push('base64');
      survivingLeaks.push({
        kind: 'literal-secret',
        description: `Original secret value survived in serialized output (${variants.join(', ')})`,
        sample: `${maskSecret(secret)} (${secret.length} chars)`,
      });
    }
  }

  // 3. Independent high-entropy pattern re-scan across the serialized output
  if (rules.tokensAndKeys) {
    const patternChecks = [
      { label: 'Unredacted JWT', regex: new RegExp(JWT_RE.source, 'g') },
      { label: 'Unredacted Stripe Key', regex: new RegExp(STRIPE_KEY_RE.source, 'g') },
      { label: 'Unredacted GitHub Token', regex: new RegExp(GITHUB_TOKEN_RE.source, 'g') },
      { label: 'Unredacted AWS Access Key', regex: new RegExp(AWS_KEY_RE.source, 'g') },
      { label: 'Unredacted Cloud Key', regex: new RegExp(OTHER_CLOUD_KEY_RE.source, 'g') },
      { label: 'Unredacted PEM Private Key', regex: new RegExp(PEM_KEY_RE.source, 'g') },
    ];

    for (const check of patternChecks) {
      const match = check.regex.exec(sanitizedText);
      if (match) {
        survivingLeaks.push({
          kind: 'pattern-match',
          description: `${check.label} detected during 2nd-pass scan`,
          sample: maskSecret(match[0]),
        });
      }
    }
  }

  if (rules.passwordsAndSecrets) {
    const dbRe = new RegExp(DB_URL_CRED_RE.source, 'gi');
    let match;
    while ((match = dbRe.exec(sanitizedText)) !== null) {
      const pass = match[2];
      if (!PLACEHOLDER_RE.test(pass)) {
        survivingLeaks.push({
          kind: 'pattern-match',
          description: 'Unredacted embedded URL password detected during 2nd-pass scan',
          sample: maskSecret(pass),
        });
        break;
      }
    }
  }

  return {
    passed: validStructure && survivingLeaks.length === 0,
    validStructure,
    structureLabel,
    survivingLeaks,
    rawSecretsChecked: rawSecrets.size,
    headersAudited,
    cookiesAudited,
    queryParamsAudited,
    beforeSha256: sha256Hex(originalText),
    afterSha256: sha256Hex(sanitizedText),
    verifiedAtIso: new Date().toISOString(),
  };
}

function buildEmptyCategoryCounts() {
  const counts = {};
  for (const cat of ALL_CATEGORIES) {
    counts[cat] = 0;
  }
  return counts;
}

function resolveRules(options = {}) {
  return {
    authHeaders: options.authHeaders ?? DEFAULT_RULES.authHeaders,
    cookies: options.cookies ?? DEFAULT_RULES.cookies,
    tokensAndKeys: options.tokensAndKeys ?? DEFAULT_RULES.tokensAndKeys,
    queryParams: options.queryParams ?? DEFAULT_RULES.queryParams,
    passwordsAndSecrets: options.passwordsAndSecrets ?? DEFAULT_RULES.passwordsAndSecrets,
    pii: options.pii ?? DEFAULT_RULES.pii,
    serverIps: options.serverIps ?? DEFAULT_RULES.serverIps,
    customDomains: Array.isArray(options.customDomains) ? options.customDomains : [],
    customPatterns: Array.isArray(options.customPatterns) ? options.customPatterns : [],
  };
}

function executePipeline(rawText, options = {}) {
  if (typeof rawText !== 'string') {
    throw new HarValidationError('Input content must be a UTF-8 string');
  }
  const fileName = options.fileName || 'input';
  const rules = resolveRules(options.rules ?? options);
  const compiledCustomRules = compileCustomPatterns(rules.customPatterns);
  const format = detectInputFormat(fileName, rawText, options.format || 'auto');

  const ctx = createScrubContext(rules, compiledCustomRules);
  let sanitizedText = '';
  let harInfo = null;
  let totalItems = 0;

  if (format === 'har') {
    let parsed;
    try {
      parsed = JSON.parse(rawText);
    } catch (err) {
      throw new HarValidationError(`Malformed HAR JSON: ${err.message}`);
    }
    harInfo = validateHarDocument(parsed);
    totalItems = harInfo.entryCount;

    const sanitizedHar = {
      log: {
        ...parsed.log,
        ...(Array.isArray(parsed.log.pages)
          ? {
              pages: parsed.log.pages.map((p, idx) => ({
                ...p,
                ...(typeof p.title === 'string' && p.title
                  ? {
                      title: /^https?:\/\//i.test(p.title)
                        ? sanitizeUrl(p.title, ctx, `log.pages[${idx}].title`)
                        : sanitizeTextPatterns(p.title, ctx, `log.pages[${idx}].title`),
                    }
                  : {}),
                ...(typeof p.comment === 'string' && p.comment
                  ? { comment: sanitizeTextPatterns(p.comment, ctx, `log.pages[${idx}].comment`) }
                  : {}),
              })),
            }
          : {}),
        ...(typeof parsed.log.comment === 'string' && parsed.log.comment
          ? { comment: sanitizeTextPatterns(parsed.log.comment, ctx, 'log.comment') }
          : {}),
        entries: [],
      },
    };

    for (let i = 0; i < parsed.log.entries.length; i += 1) {
      ctx.currentEntryIndex = i;
      ctx.currentLineNumber = null;
      sanitizedHar.log.entries.push(sanitizeHarEntry(parsed.log.entries[i], ctx));
    }

    sanitizedText = JSON.stringify(sanitizedHar, null, 2);
  } else if (format === 'json') {
    let parsed;
    try {
      parsed = JSON.parse(rawText);
    } catch (err) {
      throw new HarValidationError(`Malformed JSON: ${err.message}`);
    }
    ctx.currentEntryIndex = null;
    ctx.currentLineNumber = null;
    const sanitizedObj = sanitizeJsonValue(parsed, ctx, 'root');
    sanitizedText = JSON.stringify(sanitizedObj, null, 2);
    totalItems = sanitizedText.split('\n').length;
  } else {
    const rawLines = rawText.split(/\r?\n/);
    totalItems = rawLines.length;
    const outLines = [];
    for (let i = 0; i < rawLines.length; i += 1) {
      outLines.push(sanitizeRawLine(rawLines[i], i + 1, ctx));
    }
    sanitizedText = outLines.join('\n');
  }

  const categoryCounts = buildEmptyCategoryCounts();
  for (const f of ctx.findings) {
    categoryCounts[f.category] += 1;
  }

  const placeholders = Array.from(ctx.placeholderOccurrences.entries())
    .map(([placeholder, meta]) => ({
      placeholder,
      category: meta.category,
      occurrences: meta.occurrences,
    }))
    .sort((a, b) => b.occurrences - a.occurrences || a.placeholder.localeCompare(b.placeholder));

  const clean = ctx.findings.length === 0;
  const report = {
    fileName,
    format,
    clean,
    verdict: clean ? 'CLEAN' : 'SECRETS_DETECTED',
    sha256: sha256Hex(rawText),
    originalByteLength: Buffer.byteLength(rawText, 'utf8'),
    harInfo,
    stats: {
      totalItems,
      totalFindings: ctx.findings.length,
      uniqueSecrets: placeholders.length,
      headersAudited: ctx.headersAudited,
      cookiesAudited: ctx.cookiesAudited,
      queryParamsAudited: ctx.queryParamsAudited,
    },
    categoryCounts,
    placeholders,
    findings: ctx.findings,
  };

  return {
    report,
    sanitizedText,
    rawSecrets: ctx.rawSecrets,
    rules,
  };
}

/**
 * Audits a W3C HAR 1.2 capture, .env file, server .log, or .json document offline.
 * Returns a safe report whose findings NEVER contain raw secret values.
 */
export function auditCapture(rawText, options = {}) {
  const { report } = executePipeline(rawText, options);
  return report;
}

/**
 * Audits and sanitizes a capture using deterministic placeholders ([REDACTED_JWT_01],
 * [REDACTED_COOKIE_01], ...) and immediately runs the independent 2nd-pass zero-leak
 * self-audit over the exact serialized output string.
 */
export function sanitizeCapture(rawText, options = {}) {
  const { report, sanitizedText, rawSecrets, rules } = executePipeline(rawText, options);
  const secondPassAudit = runSecondPassAudit({
    originalText: rawText,
    sanitizedText,
    format: report.format,
    expectedEntryCount: report.harInfo ? report.harInfo.entryCount : report.stats.totalItems,
    rawSecrets,
    rules,
  });

  return {
    report: {
      ...report,
      sanitizedByteLength: Buffer.byteLength(sanitizedText, 'utf8'),
      secondPassAudit,
    },
    sanitizedText,
    secondPassAudit,
  };
}
