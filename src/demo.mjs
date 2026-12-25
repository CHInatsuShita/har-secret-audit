/**
 * Synthetic W3C HAR 1.2 & .env/log demo generators for offline testing and CI demos.
 * All domains use RFC 2606 .example names and all credentials are synthetic runtime fixtures.
 */

export function buildDemoSecrets() {
  return {
    jwtAccess: [
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
      'eyJzdWIiOiJ1c3JfOTQxODIiLCJyb2xlIjoiYWRtaW4iLCJpYXQiOjE3NjY2ODU2MDB9',
      'K7mPxQ9vR2nL8wT4yB1zC6dF3gH5jN0sA2eU9iO4qW8',
    ].join('.'),
    jwtRefreshed: [
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
      'eyJzdWIiOiJ1c3JfOTQxODIiLCJzY29wZSI6ImJpbGxpbmc6YWRtaW4ifQ',
      'M3nBvC7xZ1aS4dF8gH2jK6lP0qW5eR9tY3uI7oP1aS4',
    ].join('.'),
    sessionCookie: 'sid_9f82a7c4e1b0d3928f4a6c7e2b1d809a',
    sessionCookieRotated: 'sid_44d1b8f09c2e7a651b3d9f0e8a4c2176',
    csrfToken: 'csrf_live_7b39d10e4c8a2f6b91e04d7a',
    loginPassword: ['Tr0ub4dor', 'Prod2026!'].join('#'),
    customerEmail: 'maya.chen@acme-payments.example',
    customerSsn: '666-42-8193',
    customerPhone: '+1-415-555-0194',
    stripeSecret: ['sk', 'live', '51NxDemo94K2mPqR8vT3wXyZ7aBcDeFgHiJk'].join('_'),
    awsAccessKey: 'AKIA' + 'IOSFODNN7EXAMPLE',
    awsSecretKey: ['wJalrXUtnFEMI', 'K7MDENG', 'bPxRfiCYEXAMPLEKEY'].join('/'),
    awsPresignedSig: '9f8e7d6c5b4a3210fedcba9876543210abcdef0123456789',
    githubToken: ['ghp', '9xK2mN4pQ7rS1tU5vW8yZ0aB3cD6eF9gH2iJ'].join('_'),
    oauthCode: 'oa_auth_91c4e82f7b3a10d6',
    oauthClientSecret: 'cs_prod_8e41c92a7f0b6d3e5a12',
    apiKey: 'acme_live_key_92f81b3c7d4e6a01',
    basicAuth: Buffer.from('maya.chen:Tr0ub4dor#Prod2026!', 'utf8').toString('base64'),
    dbPassword: ['Sup3rS3cretDB', '99'].join('!'),
    webhookSecret: ['whsec', 'demo', '49a8b2c6d0e4f1238a9b7c6d'].join('_'),
  };
}

function makeEntry(partial) {
  const startedDateTime = new Date(
    Date.UTC(2026, 11, 25, 16, 40, 0, partial.offsetMs),
  ).toISOString();
  const resText = partial.resText ?? '';
  const bodySize = partial.postData?.text ? Buffer.byteLength(partial.postData.text, 'utf8') : 0;

  return {
    pageref: 'page_billing_incident',
    startedDateTime,
    time: partial.time,
    request: {
      method: partial.method,
      url: partial.url,
      httpVersion: 'HTTP/2.0',
      cookies: partial.reqCookies ?? [],
      headers: [
        { name: 'Host', value: 'app.acme-payments.example' },
        { name: 'User-Agent', value: 'Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36' },
        ...(partial.reqHeaders ?? []),
      ],
      queryString: partial.queryString ?? [],
      ...(partial.postData ? { postData: partial.postData } : {}),
      headersSize: 380,
      bodySize,
    },
    response: {
      status: partial.status,
      statusText: partial.statusText,
      httpVersion: 'HTTP/2.0',
      cookies: partial.resCookies ?? [],
      headers: [
        { name: 'Content-Type', value: partial.resMime ?? 'application/json; charset=utf-8' },
        { name: 'X-Request-Id', value: `req_inc_${String(partial.offsetMs).padStart(5, '0')}` },
        ...(partial.resHeaders ?? []),
      ],
      content: {
        size: Buffer.byteLength(resText, 'utf8'),
        mimeType: partial.resMime ?? 'application/json',
        text: resText,
        ...(partial.resEncoding ? { encoding: partial.resEncoding } : {}),
      },
      redirectURL: partial.redirectURL ?? '',
      headersSize: 290,
      bodySize: Buffer.byteLength(resText, 'utf8'),
    },
    cache: {},
    timings: {
      blocked: 2,
      dns: 0,
      connect: 0,
      send: 1,
      wait: Math.max(10, partial.time - 6),
      receive: 3,
    },
    serverIPAddress: partial.serverIPAddress ?? '104.18.42.19',
    ...(partial._initiator ? { _initiator: partial._initiator } : {}),
  };
}

/**
 * Generates a realistic 10-entry W3C HAR 1.2 capture simulating a SaaS billing incident
 * with repeated JWTs & cookies (testing deterministic placeholder correlation), OAuth codes,
 * AWS S3 presigned URLs, Stripe & GitHub keys, form-urlencoded secrets, base64 JSON response,
 * HTTP/2 :path pseudo-header, and embedded Postgres credentials.
 */
export function getDemoLeakyHar() {
  const s = buildDemoSecrets();
  const base64Profile = Buffer.from(
    JSON.stringify({
      id: 'usr_94182',
      email: s.customerEmail,
      phone: s.customerPhone,
      ssn: s.customerSsn,
      webhook_secret: s.webhookSecret,
    }),
    'utf8',
  ).toString('base64');

  const entries = [
    // 1. Password login POST -> Set-Cookie + X-CSRF-Token + JWT access_token
    makeEntry({
      offsetMs: 420,
      time: 214,
      method: 'POST',
      url: 'https://app.acme-payments.example/api/v2/auth/login',
      status: 200,
      statusText: 'OK',
      reqHeaders: [{ name: 'Content-Type', value: 'application/json' }],
      postData: {
        mimeType: 'application/json',
        text: JSON.stringify(
          {
            email: s.customerEmail,
            password: s.loginPassword,
            mfa_code: '849201',
          },
          null,
          2,
        ),
      },
      resHeaders: [
        {
          name: 'Set-Cookie',
          value: `__Host-sid=${s.sessionCookie}; Path=/; HttpOnly; Secure; SameSite=Lax`,
        },
        { name: 'X-CSRF-Token', value: s.csrfToken },
      ],
      resCookies: [{ name: '__Host-sid', value: s.sessionCookie, httpOnly: true, secure: true }],
      resText: JSON.stringify(
        {
          ok: true,
          userId: 'usr_94182',
          access_token: s.jwtAccess,
          refresh_token: 'rt_prod_84b2c7d9e1f0a3456c8e9012',
          expiresIn: 3600,
        },
        null,
        2,
      ),
    }),

    // 2. OAuth callback with code in URL + HTTP/2 :path + Location redirect token
    makeEntry({
      offsetMs: 910,
      time: 96,
      method: 'GET',
      url: `https://app.acme-payments.example/oauth/callback?code=${s.oauthCode}&state=st_7741a9c2e8b0`,
      status: 302,
      statusText: 'Found',
      reqHeaders: [
        { name: ':path', value: `/oauth/callback?code=${s.oauthCode}&state=st_7741a9c2e8b0` },
        { name: 'Cookie', value: `__Host-sid=${s.sessionCookie}` },
      ],
      reqCookies: [{ name: '__Host-sid', value: s.sessionCookie }],
      queryString: [
        { name: 'code', value: s.oauthCode },
        { name: 'state', value: 'st_7741a9c2e8b0' },
      ],
      resHeaders: [
        {
          name: 'Location',
          value: 'https://app.acme-payments.example/billing?session_token=stkn_44c91f8e20ab73d5',
        },
      ],
      redirectURL: 'https://app.acme-payments.example/billing?session_token=stkn_44c91f8e20ab73d5',
    }),

    // 3. OAuth token exchange (application/x-www-form-urlencoded with client_secret)
    makeEntry({
      offsetMs: 1380,
      time: 184,
      method: 'POST',
      url: 'https://app.acme-payments.example/api/v2/oauth/token',
      status: 200,
      statusText: 'OK',
      reqHeaders: [{ name: 'Content-Type', value: 'application/x-www-form-urlencoded' }],
      postData: {
        mimeType: 'application/x-www-form-urlencoded',
        text: `grant_type=authorization_code&client_id=acme_web_prod&client_secret=${s.oauthClientSecret}&code=${s.oauthCode}`,
        params: [
          { name: 'grant_type', value: 'authorization_code' },
          { name: 'client_id', value: 'acme_web_prod' },
          { name: 'client_secret', value: s.oauthClientSecret },
          { name: 'code', value: s.oauthCode },
        ],
      },
      resText: JSON.stringify({
        token_type: 'Bearer',
        access_token: s.jwtAccess,
        scope: 'billing:write',
      }),
    }),

    // 4. Account profile (Bearer JWT + Cookie + X-API-Key -> base64-encoded JSON with PII)
    makeEntry({
      offsetMs: 1820,
      time: 64,
      method: 'GET',
      url: 'https://app.acme-payments.example/api/v2/account/profile',
      status: 200,
      statusText: 'OK',
      reqHeaders: [
        { name: 'Authorization', value: `Bearer ${s.jwtAccess}` },
        { name: 'Cookie', value: `__Host-sid=${s.sessionCookie}; csrf_token=${s.csrfToken}` },
        { name: 'X-API-Key', value: s.apiKey },
      ],
      reqCookies: [
        { name: '__Host-sid', value: s.sessionCookie },
        { name: 'csrf_token', value: s.csrfToken },
      ],
      resMime: 'application/json',
      resEncoding: 'base64',
      resText: base64Profile,
    }),

    // 5. Failing Stripe checkout (402 Payment Required — the bug under investigation)
    makeEntry({
      offsetMs: 2480,
      time: 518,
      method: 'POST',
      url: 'https://app.acme-payments.example/api/v2/billing/checkout',
      status: 402,
      statusText: 'Payment Required',
      reqHeaders: [
        { name: 'Authorization', value: `Bearer ${s.jwtAccess}` },
        { name: 'X-CSRF-Token', value: s.csrfToken },
        { name: 'Cookie', value: `__Host-sid=${s.sessionCookie}` },
        { name: 'Content-Type', value: 'application/json' },
      ],
      reqCookies: [{ name: '__Host-sid', value: s.sessionCookie }],
      postData: {
        mimeType: 'application/json',
        text: JSON.stringify(
          {
            invoiceId: 'inv_2026_12_8821',
            amountCents: 184000,
            stripe_key: s.stripeSecret,
            card_number: '4242-4242-4242-4242',
            cvv: '842',
          },
          null,
          2,
        ),
      },
      resText: JSON.stringify({
        error: 'card_declined_velocity_limit',
        code: 'BILLING_402_RETRYABLE',
        retryAfterSec: 15,
      }),
    }),

    // 6. AWS S3 presigned invoice URL (X-Amz-Credential, X-Amz-Signature, X-Amz-Security-Token)
    makeEntry({
      offsetMs: 3100,
      time: 189,
      method: 'GET',
      url: `https://exports.acme-payments.example/invoices/inv-2026-12.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=${s.awsAccessKey}%2F20261225%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=${s.awsPresignedSig}&token=dl_tok_88a1c3f59b2e`,
      status: 200,
      statusText: 'OK',
      queryString: [
        { name: 'X-Amz-Algorithm', value: 'AWS4-HMAC-SHA256' },
        { name: 'X-Amz-Credential', value: `${s.awsAccessKey}/20261225/us-east-1/s3/aws4_request` },
        { name: 'X-Amz-Signature', value: s.awsPresignedSig },
        { name: 'token', value: 'dl_tok_88a1c3f59b2e' },
      ],
      reqHeaders: [
        { name: 'X-Amz-Security-Token', value: 'IQoJb3JpZ2luX2VjEC8aCXVzLWVhc3QtMSJHMEUCIQDemoToken9981' },
      ],
      resMime: 'application/pdf',
      resText: '%PDF-1.7 invoice stream omitted',
    }),

    // 7. GitHub webhook dispatch (401 Unauthorized with GitHub token + HMAC signature)
    makeEntry({
      offsetMs: 3520,
      time: 127,
      method: 'POST',
      url: 'https://app.acme-payments.example/api/v2/webhooks/github',
      status: 401,
      statusText: 'Unauthorized',
      reqHeaders: [
        { name: 'Authorization', value: `Bearer ${s.githubToken}` },
        { name: 'X-Hub-Signature-256', value: 'sha256=4b825dc642cb6eb9a060e54bf8d69288fbee4904' },
      ],
      postData: {
        mimeType: 'application/json',
        text: JSON.stringify({ event: 'invoice.payment_failed', deliveryId: 'del_49102' }),
      },
      resText: JSON.stringify({ error: 'webhook_signature_mismatch' }),
    }),

    // 8. Support diagnostics with HTTP Basic Auth + _initiator leaking query token
    makeEntry({
      offsetMs: 4210,
      time: 109,
      method: 'POST',
      url: 'https://app.acme-payments.example/api/v2/support/diagnostics',
      status: 200,
      statusText: 'OK',
      reqHeaders: [
        { name: 'Authorization', value: `Basic ${s.basicAuth}` },
        { name: 'X-Session-Id', value: 'sess_diag_91c2a7e4f0b8' },
      ],
      postData: {
        mimeType: 'application/json',
        text: JSON.stringify({
          release: 'web-2026.12.25',
          stack: `Error: ECONNREFUSED postgres://billing_svc:${s.dbPassword}@db-prod.acme-payments.example:5432/billing`,
        }),
      },
      resText: JSON.stringify({ accepted: true, diagnosticId: 'diag_7721' }),
      _initiator: {
        type: 'script',
        url: 'https://app.acme-payments.example/assets/app.js?token=init_tok_44e8b2c1a9f0',
      },
    }),

    // 9. Token refresh rotation (new JWT_02 & rotated COOKIE_02)
    makeEntry({
      offsetMs: 5340,
      time: 155,
      method: 'POST',
      url: 'https://app.acme-payments.example/api/v2/auth/refresh',
      status: 200,
      statusText: 'OK',
      postData: {
        mimeType: 'application/json',
        text: JSON.stringify({ refresh_token: 'rt_prod_84b2c7d9e1f0a3456c8e9012' }),
      },
      resHeaders: [
        {
          name: 'Set-Cookie',
          value: `__Host-sid=${s.sessionCookieRotated}; Path=/; HttpOnly; Secure; SameSite=Lax`,
        },
      ],
      resCookies: [
        { name: '__Host-sid', value: s.sessionCookieRotated, httpOnly: true, secure: true },
      ],
      resText: JSON.stringify({ access_token: s.jwtRefreshed, expiresIn: 3600 }),
    }),

    // 10. Clean health check (shows non-secret structure stays intact)
    makeEntry({
      offsetMs: 6120,
      time: 18,
      method: 'GET',
      url: 'https://app.acme-payments.example/api/v2/health',
      status: 200,
      statusText: 'OK',
      resText: JSON.stringify({ ok: true, region: 'us-east-1', uptimeSec: 842911 }),
    }),
  ];

  const harDoc = {
    log: {
      version: '1.2',
      creator: { name: 'WebInspector', version: '537.36' },
      browser: { name: 'Chrome', version: '131.0.6778.204' },
      pages: [
        {
          startedDateTime: '2026-12-25T16:40:00.000Z',
          id: 'page_billing_incident',
          title: 'https://app.acme-payments.example/billing?token=page_boot_tok_71a9c3e5',
          pageTimings: { onContentLoad: 412, onLoad: 890 },
        },
      ],
      entries,
    },
  };

  return {
    fileName: 'demo-saas-billing-incident.har',
    rawText: JSON.stringify(harDoc, null, 2),
    secrets: s,
  };
}

/**
 * Generates a synthetic leaky .env + production Node.js stack trace demo.
 */
export function getDemoLeakyEnvLog() {
  const s = buildDemoSecrets();
  const rawText = [
    '# Production Checkout Worker Config + Crash Dump (DO NOT SHARE RAW)',
    'NODE_ENV=production',
    'PORT=8080',
    `DATABASE_URL=postgres://checkout_admin:${s.dbPassword}@10.42.8.19:5432/payments`,
    `STRIPE_SECRET_KEY=${s.stripeSecret}`,
    `AWS_ACCESS_KEY_ID=${s.awsAccessKey}`,
    `AWS_SECRET_ACCESS_KEY=${s.awsSecretKey}`,
    `GITHUB_TOKEN=${s.githubToken}`,
    'JWT_SIGNING_SECRET=jwt_sec_94c1f8a2e6b0d3719f4a8c2e',
    'SMTP_PASSWORD=MailRelay#9921Secret',
    '',
    '2026-12-25T16:44:12.408Z ERROR [checkout-worker] Payment intent failed (HTTP 502)',
    '  Request: POST https://api.northstar-retail.example/v2/charge?api_key=ak_live_env_51c9b2e4',
    `  Authorization: Bearer ${s.jwtAccess}`,
    `  Cookie: __Host-sid=${s.sessionCookie}; csrf_token=${s.csrfToken}`,
    `  Customer: ${s.customerEmail} | SSN: ${s.customerSsn} | Phone: ${s.customerPhone}`,
    '  at StripeClient.createCharge (/srv/app/dist/billing/stripe.js:184:19)',
  ].join('\n');

  return {
    fileName: 'demo-prod-checkout-crash.env.log',
    rawText,
    secrets: s,
  };
}
