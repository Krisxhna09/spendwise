'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { DatabaseSync } = require('node:sqlite');
const bcrypt = require('bcryptjs');
const { createApp, parseRupeesToPaise, paiseToDecimalString, sanitizeStoredText, parseSenderAddress } = require('../server');

class TestClient {
  constructor(baseUrl, mailLog = null) {
    this.baseUrl = baseUrl;
    this.cookie = '';
    this.csrf = '';
    this.mailLog = mailLog;
  }

  async req(method, urlPath, body) {
    const headers = { 'Content-Type': 'application/json' };
    if (this.cookie) headers['Cookie'] = this.cookie;
    if (this.csrf && method !== 'GET' && method !== 'HEAD') {
      headers['X-CSRF-Token'] = this.csrf;
    }
    const res = await fetch(this.baseUrl + urlPath, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const setCookie = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
    for (const c of setCookie) {
      const m = /^([^=]+=[^;]+)/.exec(c);
      if (m) this.cookie = m[1];
    }
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch {}
    if (json && json.csrfToken) this.csrf = json.csrfToken;
    return { status: res.status, headers: res.headers, body: json, raw: text, setCookie };
  }

  latestOtp(email, mailLog = this.mailLog) {
    const list = (mailLog || sentEmails).filter(m => m.to.toLowerCase() === String(email).toLowerCase());
    assert.ok(list.length > 0, `Expected OTP email sent to ${email}`);
    return list[list.length - 1].code;
  }

  async registerWithOtp(userId, email, password, mailLog = this.mailLog) {
    const step1 = await this.req('POST', '/api/auth/register', { userId, email, password });
    assert.equal(step1.status, 202);
    assert.equal(step1.body.otpRequired, true);
    const code = this.latestOtp(email, mailLog);
    const step2 = await this.req('POST', '/api/auth/otp/verify', { challengeId: step1.body.challengeId, code });
    return { step1, step2 };
  }

  async loginWithOtp(userId, password, emailForOtp, mailLog = this.mailLog) {
    const step1 = await this.req('POST', '/api/auth/login', { userId, password });
    assert.equal(step1.status, 200);
    if (!step1.body.otpRequired) return step1;
    const code = this.latestOtp(emailForOtp, mailLog);
    return this.req('POST', '/api/auth/otp/verify', { challengeId: step1.body.challengeId, code });
  }
}

let tmpDir, server, baseUrl, db;
const capturedLogs = [];
const sentEmails = [];

test.before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'spendwise-inr-test-'));
  const created = createApp({
    dataDir: tmpDir,
    dbPath: path.join(tmpDir, 'test.db'),
    sessionSecret: 'test-secret-key-at-least-32-chars-long',
    authRateLimit: { windowMs: 60_000, max: 100 },
    apiRateLimit: { windowMs: 60_000, max: 300 },
    logger: (entry) => capturedLogs.push(entry),
    sendMail: async (msg) => sentEmails.push(msg),
  });
  db = created.db;
  server = http.createServer(created.app);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

test.after(async () => {
  await new Promise(resolve => server.close(resolve));
  db.close();
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('paise helper avoids floating-point drift and enforces 2 decimal places', () => {
  assert.equal(parseRupeesToPaise('0.10') + parseRupeesToPaise('0.20'), 30);
  assert.equal(parseRupeesToPaise('19.99'), 1999);
  assert.equal(parseRupeesToPaise('1,25,000.50'), 12500050);
  assert.equal(parseRupeesToPaise('₹500.05'), 50005);
  assert.equal(parseRupeesToPaise('-250.75', { allowNegative: true }), -25075);
  assert.equal(parseRupeesToPaise('12.345'), null); // >2 decimals rejected
  assert.equal(parseRupeesToPaise('0', { allowZero: false }), null);
  assert.equal(paiseToDecimalString(12500050), '125000.50');
  assert.equal(paiseToDecimalString(30), '0.30');
});

test('sanitizeStoredText strips scripts, closed/unclosed HTML tags, angle brackets, and control chars', () => {
  assert.equal(sanitizeStoredText('<script>alert(1)</script>Groceries\x00', 100), 'Groceries');
  assert.equal(sanitizeStoredText('<script>alert(1)', 100), '');
  assert.equal(sanitizeStoredText('<img src=x onerror=alert(1) x=', 100), '');
  assert.equal(sanitizeStoredText('Chai <img src=x onerror=alert(1) x=', 100), 'Chai');
  assert.equal(sanitizeStoredText('<b>Food</b> & Dining', 100), 'Food & Dining');
  assert.equal(sanitizeStoredText('Rent < 500 > 100', 100), 'Rent 500 100');
  assert.equal(sanitizeStoredText('Tea\n\tChai', 100), 'Tea Chai');
});

test('security headers, strict script CSP, external JS, and zero inline handlers/scripts', async () => {
  const res = await fetch(baseUrl + '/api/auth/me');
  assert.equal(res.headers.get('x-powered-by'), null);
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(res.headers.get('x-frame-options'), 'SAMEORIGIN');
  assert.ok(res.headers.get('permissions-policy'));

  const csp = res.headers.get('content-security-policy') || '';
  const directives = Object.fromEntries(
    csp.split(';').map(d => d.trim()).filter(Boolean).map(d => {
      const [name, ...vals] = d.split(/\s+/);
      return [name, vals.join(' ')];
    })
  );
  assert.ok(directives['script-src']);
  assert.equal(directives['script-src'].includes("'self'"), true);
  assert.equal(directives['script-src'].includes('unsafe-inline'), false);

  const htmlRes = await fetch(baseUrl + '/');
  assert.equal(htmlRes.status, 200);
  const html = await htmlRes.text();
  assert.equal(html.includes('<script src="/app.js" defer></script>'), true);

  // Every <script> tag must reference an external src (zero inline <script> blocks)
  const scriptTags = html.match(/<script\b[^>]*>/gi) || [];
  assert.equal(scriptTags.length, 1);
  assert.ok(/\bsrc=["']\/app\.js["']/i.test(scriptTags[0]));

  // Zero inline on* event handler attributes in HTML markup
  assert.equal(/\son[a-z]+\s*=/i.test(html), false);

  const jsRes = await fetch(baseUrl + '/app.js');
  assert.equal(jsRes.status, 200);
  const jsBody = await jsRes.text();
  assert.equal(/innerHTML|outerHTML|insertAdjacentHTML|document\.write/i.test(jsBody), false);

  // Public static directory must never contain SQLite database or WAL/SHM files
  const publicFiles = fs.readdirSync(path.join(__dirname, '..', 'public'));
  assert.equal(publicFiles.some(f => /\.db(?:-wal|-shm)?$/i.test(f)), false);
});

test('exportCSV csvCell neutralizes spreadsheet formula injection triggers while preserving normal values', async () => {
  const vm = require('node:vm');
  const appSrc = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
  const match = /function csvCell\([\s\S]*?\n\}/.exec(appSrc);
  assert.ok(match, 'csvCell helper must exist in public/app.js');
  const csvCell = vm.runInNewContext(`(${match[0]})`, Object.create(null));

  assert.equal(csvCell('=1+1'), `"'=1+1"`);
  assert.equal(csvCell('+CMD|"/C calc"!A0'), `"'+CMD|""/C calc""!A0"`);
  assert.equal(csvCell('-2+3'), `"'-2+3"`);
  assert.equal(csvCell('@SUM(1,1)'), `"'@SUM(1,1)"`);
  assert.equal(csvCell('\t=1+1'), `"'\t=1+1"`);
  assert.equal(csvCell('\r=1+1'), `"'\r=1+1"`);
  assert.equal(csvCell('  =1+1'), `"'  =1+1"`);
  assert.equal(csvCell('250.50'), `"250.50"`);
  assert.equal(csvCell('Lunch "special"'), `"Lunch ""special"""`);
});

test('user ID, email, and password rules reject invalid IDs, invalid emails, spaces, special chars, and short passwords', async () => {
  const c = new TestClient(baseUrl);
  const badUserIds = ['ab', 'bad user', 'bad-name', 'user@1', 'alice\x00', 'a'.repeat(31), ''];
  for (const uid of badUserIds) {
    const r = await c.req('POST', '/api/auth/register', { userId: uid, email: 'valid@example.com', password: 'ValidPass123' });
    assert.equal(r.status, 400);
  }
  const badEmails = ['', 'plainstring', 'user@domain', 'a@b.c', 'bad <x>@example.com', 'has space@example.com'];
  for (const email of badEmails) {
    const r = await c.req('POST', '/api/auth/register', { userId: 'ruleuser', email, password: 'ValidPass123' });
    assert.equal(r.status, 400);
  }
  const badPasswords = ['short1A', 'Pass word1', 'Pass@1234', 'Pass_1234', 'Pass-1234', 'Pass!1234', 'Пароль1234', 'a'.repeat(73), ''];
  for (const pw of badPasswords) {
    const r = await c.req('POST', '/api/auth/register', { userId: 'ruleuser', email: 'valid@example.com', password: pw });
    assert.equal(r.status, 400);
  }
});

test('registration, email OTP verification, unique user ID/email, bcrypt hashing, and INR-only enforcement', async () => {
  const c = new TestClient(baseUrl);
  const { step1, step2: r1 } = await c.registerWithOtp('Aarav01', 'Aarav@Example.com', 'Alpha99Password');
  assert.equal(step1.body.maskedEmail, 'aa***@example.com');
  assert.equal(r1.status, 201);
  assert.ok(r1.body.csrfToken);
  assert.equal(r1.body.email, 'aarav@example.com');
  assert.equal(r1.body.emailVerified, true);

  const storedUser = db.prepare('SELECT email, email_verified, password_hash FROM users WHERE user_id = ?').get('Aarav01');
  assert.ok(storedUser);
  assert.equal(storedUser.email, 'aarav@example.com');
  assert.equal(storedUser.email_verified, 1);
  assert.match(storedUser.password_hash, /^\$2[aby]\$12\$/);
  assert.equal(bcrypt.compareSync('Alpha99Password', storedUser.password_hash), true);

  const s = await c.req('GET', '/api/settings');
  assert.equal(s.status, 200);
  assert.equal(s.body.currency, 'INR');
  assert.equal(s.body.limitPaise, 1000000);
  assert.equal(s.body.balancePaise, 0);

  // Attempting to set non-INR currency is rejected
  const badCurSet = await c.req('PUT', '/api/settings', { currency: 'USD', limitPaise: 500000 });
  assert.equal(badCurSet.status, 400);

  const badCurTx = await c.req('POST', '/api/transactions', {
    type: 'expense', amountPaise: 5000, currency: 'EUR', category: 'Food & Dining', date: '2026-11-20',
  });
  assert.equal(badCurTx.status, 400);

  // >2 decimal places rejected
  const badDecTx = await c.req('POST', '/api/transactions', {
    type: 'expense', amount: '10.125', category: 'Food & Dining', date: '2026-11-20',
  });
  assert.equal(badDecTx.status, 400);

  // Duplicate user ID and duplicate email rejected
  const c2 = new TestClient(baseUrl);
  const rDup = await c2.req('POST', '/api/auth/register', { userId: 'aarav01', email: 'other@example.com', password: 'Beta88Password' });
  assert.equal(rDup.status, 409);
  const rDupEmail = await c2.req('POST', '/api/auth/register', { userId: 'aarav02', email: 'aarav@example.com', password: 'Beta88Password' });
  assert.equal(rDupEmail.status, 409);

  // Security logs must never contain plaintext passwords or OTP codes
  const serializedLogs = JSON.stringify(capturedLogs);
  assert.equal(serializedLogs.includes('Alpha99Password'), false);
  assert.equal(serializedLogs.includes('Beta88Password'), false);
  for (const m of sentEmails) {
    assert.equal(serializedLogs.includes(m.code), false);
  }
});

test('INR CRUD in exact paise, stored text sanitization, search/filters/sorting, and cross-device sync', async () => {
  const dev1 = new TestClient(baseUrl);
  const log1 = await dev1.loginWithOtp('Aarav01', 'Alpha99Password', 'aarav@example.com');
  assert.equal(log1.status, 200);

  await dev1.req('PUT', '/api/settings', {
    setupDone: true,
    period: 'monthly',
    limitPaise: 12500050,   // ₹1,25,000.50
    balancePaise: 5000000,  // ₹50,000.00
    alertThreshold: 80,
    catBudgetsPaise: { Groceries: 1500075 },
  });

  const tx1 = await dev1.req('POST', '/api/transactions', {
    type: 'expense', amount: '12500.50', category: 'Groceries',
    date: '2026-11-20', note: '<script>evil()</script>Monthly ration', clientRequestId: 'inr-req-1',
  });
  assert.equal(tx1.status, 201);
  assert.equal(tx1.body.transaction.amountPaise, 1250050);
  assert.equal(tx1.body.transaction.currency, 'INR');
  assert.equal(tx1.body.transaction.note, 'Monthly ration');

  const tx1Dup = await dev1.req('POST', '/api/transactions', {
    type: 'expense', amount: '12500.50', category: 'Groceries',
    date: '2026-11-20', note: '<script>evil()</script>Monthly ration', clientRequestId: 'inr-req-1',
  });
  assert.equal(tx1Dup.status, 200);
  assert.equal(tx1Dup.body.deduplicated, true);

  const tx2 = await dev1.req('POST', '/api/transactions', {
    type: 'income', amountPaise: 7500025, category: 'Other',
    date: '2026-11-25', note: 'Salary credit',
  });
  assert.equal(tx2.status, 201);

  // Unclosed tag stored XSS payloads are stripped and malformed alertFired values rejected
  const unclosedXss = await dev1.req('POST', '/api/transactions', {
    type: 'expense', amountPaise: 5000, category: 'Tea <img src=x onerror=alert(1) x=',
    date: '2026-11-26', note: 'Morning <img src=x onerror=alert(1) x=',
  });
  assert.equal(unclosedXss.status, 201);
  assert.equal(unclosedXss.body.transaction.category, 'Tea');
  assert.equal(unclosedXss.body.transaction.note, 'Morning');

  const badAlertVal = await dev1.req('PUT', '/api/settings', {
    alertFired: { 'monthly:2026-11-01:over': '<img src=x onerror=alert(1)>' },
  });
  assert.equal(badAlertVal.status, 400);

  const badAlertKey = await dev1.req('PUT', '/api/settings', {
    alertFired: { '<img src=x onerror=alert(1) x=': true },
  });
  assert.equal(badAlertKey.status, 400);

  // Device 2 fresh login syncs exact paise
  const dev2 = new TestClient(baseUrl);
  await dev2.loginWithOtp('Aarav01', 'Alpha99Password', 'aarav@example.com');
  const s2 = await dev2.req('GET', '/api/settings');
  assert.equal(s2.body.limitPaise, 12500050);
  assert.equal(s2.body.balancePaise, 5000000);
  assert.equal(s2.body.catBudgetsPaise.Groceries, 1500075);

  const searchAmt = await dev2.req('GET', '/api/transactions?q=' + encodeURIComponent('12500.50'));
  assert.equal(searchAmt.status, 200);
  assert.equal(searchAmt.body.length, 1);
  assert.equal(searchAmt.body[0].id, tx1.body.id);

  // Own-user transaction update (PUT) and delete (DELETE)
  const tempTx = await dev2.req('POST', '/api/transactions', {
    type: 'expense', amount: '100.25', category: 'Transport', date: '2026-11-24', note: 'Auto rickshaw',
  });
  assert.equal(tempTx.status, 201);

  const updTx = await dev2.req('PUT', `/api/transactions/${tempTx.body.id}`, {
    amount: '150.75', category: 'Transport', note: '<b>Metro</b> pass', date: '2026-11-24',
  });
  assert.equal(updTx.status, 200);
  assert.equal(updTx.body.transaction.amountPaise, 15075);
  assert.equal(updTx.body.transaction.note, 'Metro pass');

  const delTx = await dev2.req('DELETE', `/api/transactions/${tempTx.body.id}`);
  assert.equal(delTx.status, 200);
  const delAgain = await dev2.req('DELETE', `/api/transactions/${tempTx.body.id}`);
  assert.equal(delAgain.status, 404);
});

test('malformed JSON, non-object bodies, and oversized payloads return JSON errors', async () => {
  const c = new TestClient(baseUrl);
  await c.loginWithOtp('Aarav01', 'Alpha99Password', 'aarav@example.com');

  const badJsonRes = await fetch(baseUrl + '/api/transactions', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: c.cookie, 'X-CSRF-Token': c.csrf },
    body: '{"broken": ',
  });
  assert.equal(badJsonRes.status, 400);
  const badJsonBody = await badJsonRes.json();
  assert.equal(badJsonBody.error, 'Malformed JSON payload.');

  const arrBody = await c.req('POST', '/api/transactions', ['not-an-object']);
  assert.equal(arrBody.status, 400);

  // Exceed 512kb payload limit
  const hugeRes = await fetch(baseUrl + '/api/import', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: c.cookie, 'X-CSRF-Token': c.csrf },
    body: JSON.stringify({ transactions: [], categories: ['x'.repeat(600 * 1024)] }),
  });
  assert.equal(hugeRes.status, 413);
});

test('cross-user isolation, SQL injection resilience, and CSRF', async () => {
  const aarav = new TestClient(baseUrl);
  await aarav.loginWithOtp('Aarav01', 'Alpha99Password', 'aarav@example.com');
  const aaravTx = (await aarav.req('GET', '/api/transactions')).body[0];

  const priya = new TestClient(baseUrl);
  await priya.registerWithOtp('Priya02', 'priya@example.com', 'PriyaPass99');

  assert.equal((await priya.req('GET', '/api/transactions')).body.length, 0);
  assert.equal((await priya.req('PUT', `/api/transactions/${aaravTx.id}`, { amountPaise: 100 })).status, 404);
  assert.equal((await priya.req('DELETE', `/api/transactions/${aaravTx.id}`)).status, 404);

  const sqli = await priya.req('GET', "/api/transactions?q=' OR '1'='1&sortBy=amount;DROP TABLE users;--");
  assert.equal(sqli.status, 200);
  assert.equal(sqli.body.length, 0);

  // CSRF protection: missing or mismatched X-CSRF-Token must be rejected with 403
  const missingCsrf = await fetch(baseUrl + '/api/transactions', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: priya.cookie },
    body: JSON.stringify({ type: 'expense', amount: '50.00', category: 'Other', date: '2026-11-26' }),
  });
  assert.equal(missingCsrf.status, 403);

  const badCsrf = await fetch(baseUrl + '/api/settings', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json', Cookie: priya.cookie, 'X-CSRF-Token': '0'.repeat(64) },
    body: JSON.stringify({ period: 'weekly' }),
  });
  assert.equal(badCsrf.status, 403);

  const badCatCsrf = await fetch(baseUrl + '/api/categories', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: priya.cookie, 'X-CSRF-Token': 'invalid-token' },
    body: JSON.stringify({ name: 'Books' }),
  });
  assert.equal(badCatCsrf.status, 403);
});

test('local import flags non-INR data for review instead of silently relabeling', async () => {
  const priya = new TestClient(baseUrl);
  await priya.loginWithOtp('Priya02', 'PriyaPass99', 'priya@example.com');

  const imp = await priya.req('POST', '/api/import', {
    transactions: [
      { id: 'old-usd-1', type: 'expense', amount: 45.25, currency: 'USD', category: 'Shopping', date: '2026-11-12', note: 'Jacket' },
      { id: 'old-inr-1', type: 'expense', amount: 350.5, currency: 'INR', category: 'Food & Dining', date: '2026-11-13', note: 'Dosa' },
    ],
    categories: ['Coffee', "Tea');alert(1);//<img src=x"],
    settings: { currency: 'USD', period: 'monthly', limit: 1500, balance: 200, alertThreshold: 90 },
    importSettings: true,
  });
  assert.equal(imp.status, 200);
  assert.equal(imp.body.imported, 2);
  assert.equal(imp.body.flaggedForReview, 1);

  const cats = (await priya.req('GET', '/api/categories')).body;
  assert.ok(cats.some(c => c.name === "Tea');alert(1);//"));

  const s = await priya.req('GET', '/api/settings');
  assert.equal(s.body.needsCurrencyReview, true);
  assert.equal(s.body.legacyCurrency, 'USD');

  const txs = (await priya.req('GET', '/api/transactions')).body;
  const usdTx = txs.find(t => t.note === 'Jacket');
  const inrTx = txs.find(t => t.note === 'Dosa');
  assert.equal(usdTx.needsCurrencyReview, true);
  assert.equal(usdTx.originalCurrency, 'USD');
  assert.equal(usdTx.originalAmount, '45.25');
  assert.equal(inrTx.needsCurrencyReview, false);
  assert.equal(inrTx.amountPaise, 35050);

  // Deliberate review confirms USD item as INR
  const rev = await priya.req('POST', `/api/transactions/${usdTx.id}/review-inr`, { amount: '3800.75' });
  assert.equal(rev.status, 200);
  assert.equal(rev.body.transaction.needsCurrencyReview, false);
  assert.equal(rev.body.transaction.amountPaise, 380075);

  const revSet = await priya.req('PUT', '/api/settings', { limit: '25000.00', balance: '5000.00', confirmCurrencyReview: true });
  assert.equal(revSet.status, 200);
  assert.equal((await priya.req('GET', '/api/settings')).body.needsCurrencyReview, false);
});

test('rate limiting ignores forged X-Forwarded-For by default and production HTTPS rejects plain HTTP without forwarded headers', async () => {
  // 1. Default trustProxy=false: spoofed X-Forwarded-For & X-Forwarded-Proto cannot bypass rate limit or HTTPS check
  const directDir = fs.mkdtempSync(path.join(os.tmpdir(), 'spendwise-direct-'));
  const prevNodeEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = 'production';
  let directCreated, directServer;
  try {
    directCreated = createApp({
      dataDir: directDir,
      dbPath: path.join(directDir, 'direct.db'),
      sessionSecret: 'direct-secret-key-at-least-32-characters',
      authRateLimit: { windowMs: 60_000, max: 2 },
      apiRateLimit: { windowMs: 60_000, max: 20 },
      quiet: true,
    });
    directServer = http.createServer(directCreated.app);
    await new Promise(resolve => directServer.listen(0, '127.0.0.1', resolve));
    const directUrl = `http://127.0.0.1:${directServer.address().port}`;

    // Production enforces HTTPS even with NO x-forwarded-proto header
    const noHdrRes = await fetch(directUrl + '/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: 'nobody', password: 'WrongPassword1' }),
    });
    assert.equal(noHdrRes.status, 403);
    assert.ok(noHdrRes.headers.get('strict-transport-security'));

    // Spoofed x-forwarded-proto: https must NOT bypass enforceHttps when trustProxy=false
    const spoofHttpsRes = await fetch(directUrl + '/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-forwarded-proto': 'https' },
      body: JSON.stringify({ userId: 'nobody', password: 'WrongPassword1' }),
    });
    assert.equal(spoofHttpsRes.status, 403);
  } finally {
    if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prevNodeEnv;
    if (directServer) await new Promise(resolve => directServer.close(resolve));
    if (directCreated) directCreated.db.close();
    fs.rmSync(directDir, { recursive: true, force: true });
  }

  // 2. Direct plain-HTTP server with enforceHttps=false: rotating X-Forwarded-For cannot evade rate limit
  const xffDir = fs.mkdtempSync(path.join(os.tmpdir(), 'spendwise-xff-'));
  const xffCreated = createApp({
    dataDir: xffDir,
    dbPath: path.join(xffDir, 'xff.db'),
    sessionSecret: 'xff-secret-key-at-least-32-characters-long',
    authRateLimit: { windowMs: 60_000, max: 2 },
    apiRateLimit: { windowMs: 60_000, max: 20 },
    quiet: true,
  });
  const xffServer = http.createServer(xffCreated.app);
  await new Promise(resolve => xffServer.listen(0, '127.0.0.1', resolve));
  const xffUrl = `http://127.0.0.1:${xffServer.address().port}`;
  try {
    for (let i = 0; i < 2; i++) {
      const r = await fetch(xffUrl + '/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-forwarded-for': `203.0.113.${i + 1}` },
        body: JSON.stringify({ userId: 'nobody', password: 'WrongPassword1' }),
      });
      assert.equal(r.status, 401);
    }
    const evadedAttempt = await fetch(xffUrl + '/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-forwarded-for': '203.0.113.99' },
      body: JSON.stringify({ userId: 'nobody', password: 'WrongPassword1' }),
    });
    assert.equal(evadedAttempt.status, 429);
  } finally {
    await new Promise(resolve => xffServer.close(resolve));
    xffCreated.db.close();
    fs.rmSync(xffDir, { recursive: true, force: true });
  }

  // 3. Explicit trustProxy='loopback' behind TLS proxy enforces HTTPS, sets Secure cookie, and rate-limits
  const rlDir = fs.mkdtempSync(path.join(os.tmpdir(), 'spendwise-rl-'));
  const rlLogs = [];
  const rlMails = [];
  const rlCreated = createApp({
    dataDir: rlDir,
    dbPath: path.join(rlDir, 'rl.db'),
    sessionSecret: 'rl-secret-key-at-least-32-characters-long',
    authRateLimit: { windowMs: 60_000, max: 5 },
    apiRateLimit: { windowMs: 60_000, max: 20 },
    enforceHttps: true,
    trustProxy: 'loopback',
    logger: (entry) => rlLogs.push(entry),
    sendMail: async (msg) => rlMails.push(msg),
  });
  const rlServer = http.createServer(rlCreated.app);
  await new Promise(resolve => rlServer.listen(0, '127.0.0.1', resolve));
  const rlUrl = `http://127.0.0.1:${rlServer.address().port}`;

  try {
    const plainHttpRes = await fetch(rlUrl + '/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: 'nobody', password: 'WrongPassword1' }),
    });
    assert.equal(plainHttpRes.status, 403);

    // Registration over proxied HTTPS sets Secure attribute on sw.sid cookie
    const regStep1 = await fetch(rlUrl + '/api/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-forwarded-proto': 'https', 'x-forwarded-for': '198.51.100.10' },
      body: JSON.stringify({ userId: 'proxyuser', email: 'proxy@example.com', password: 'ProxyPass99' }),
    });
    assert.equal(regStep1.status, 202);
    const regStep1Cookies = regStep1.headers.getSetCookie ? regStep1.headers.getSetCookie() : [];
    assert.ok(regStep1Cookies.some(c => c.startsWith('sw.sid=') && /;\s*Secure\b/i.test(c)));
    const regCookie = regStep1Cookies.find(c => c.startsWith('sw.sid=')).split(';')[0];
    const regBody1 = await regStep1.json();

    const regVerify = await fetch(rlUrl + '/api/auth/otp/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: regCookie, 'x-forwarded-proto': 'https', 'x-forwarded-for': '198.51.100.10' },
      body: JSON.stringify({ challengeId: regBody1.challengeId, code: rlMails[0].code }),
    });
    assert.equal(regVerify.status, 201);

    for (let i = 0; i < 3; i++) {
      const r = await fetch(rlUrl + '/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-forwarded-proto': 'https', 'x-forwarded-for': '198.51.100.10' },
        body: JSON.stringify({ userId: 'nobody', password: 'WrongPassword1' }),
      });
      assert.equal(r.status, 401);
      assert.ok(r.headers.get('strict-transport-security'));
    }

    const blocked = await fetch(rlUrl + '/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-forwarded-proto': 'https', 'x-forwarded-for': '198.51.100.10' },
      body: JSON.stringify({ userId: 'nobody', password: 'WrongPassword1' }),
    });
    assert.equal(blocked.status, 429);
    assert.ok(blocked.headers.get('retry-after'));
    assert.ok(rlLogs.some(l => l.event === 'security.rate_limit_exceeded'));
    assert.ok(rlLogs.some(l => l.event === 'security.https_rejected'));
  } finally {
    await new Promise(resolve => rlServer.close(resolve));
    rlCreated.db.close();
    fs.rmSync(rlDir, { recursive: true, force: true });
  }
});

test('legacy pre-INR SQLite schema migrates safely and flags non-INR rows', async () => {
  const migDir = fs.mkdtempSync(path.join(os.tmpdir(), 'spendwise-mig-'));
  const migDbPath = path.join(migDir, 'legacy.db');
  try {
    const rawDb = new DatabaseSync(migDbPath);
    rawDb.exec(`
      CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id TEXT NOT NULL UNIQUE COLLATE NOCASE,
        password_hash TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        updated_at TEXT NOT NULL DEFAULT (datetime('now'))
      );
      CREATE TABLE settings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_pk INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
        setup_done INTEGER NOT NULL DEFAULT 1,
        currency TEXT NOT NULL DEFAULT 'USD',
        period TEXT NOT NULL DEFAULT 'monthly',
        limit_amount REAL NOT NULL DEFAULT 2000,
        balance REAL NOT NULL DEFAULT 500,
        alert_threshold INTEGER NOT NULL DEFAULT 80,
        notif_in_app INTEGER NOT NULL DEFAULT 1,
        notif_browser INTEGER NOT NULL DEFAULT 0,
        alert_fired TEXT NOT NULL DEFAULT '{}',
        cat_budgets TEXT NOT NULL DEFAULT '{}',
        updated_at TEXT NOT NULL DEFAULT (datetime('now'))
      );
      CREATE TABLE categories (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_pk INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        sort_order INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        UNIQUE(user_pk, name)
      );
      CREATE TABLE transactions (
        id TEXT NOT NULL,
        user_pk INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        type TEXT NOT NULL,
        amount REAL NOT NULL,
        currency TEXT NOT NULL DEFAULT 'USD',
        category TEXT NOT NULL DEFAULT 'Other',
        date TEXT NOT NULL,
        note TEXT NOT NULL DEFAULT '',
        source_id TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        updated_at TEXT NOT NULL DEFAULT (datetime('now')),
        PRIMARY KEY (user_pk, id)
      );
    `);
    const hash = bcrypt.hashSync('LegacyPass99', 8);
    rawDb.prepare('INSERT INTO users (user_id, password_hash) VALUES (?, ?)').run('LegacyUser', hash);
    rawDb.prepare("INSERT INTO settings (user_pk, setup_done, currency, limit_amount, balance, cat_budgets) VALUES (1, 1, 'EUR', 1500.5, 250.25, '{\"Food\": 300.5}')").run();
    rawDb.prepare("INSERT INTO transactions (id, user_pk, type, amount, currency, category, date, note) VALUES ('t-eur', 1, 'expense', 99.95, 'EUR', 'Food', '2026-11-10', 'Cafe')").run();
    rawDb.prepare("INSERT INTO transactions (id, user_pk, type, amount, currency, category, date, note) VALUES ('t-inr', 1, 'expense', 420.5, 'INR', 'Food', '2026-11-11', 'Thali')").run();
    rawDb.close();

    const migMails = [];
    const migrated = createApp({
      dataDir: migDir,
      dbPath: migDbPath,
      sessionSecret: 'mig-secret-key-at-least-32-characters-long',
      quiet: true,
      sendMail: async (msg) => migMails.push(msg),
    });
    const migServer = http.createServer(migrated.app);
    await new Promise(resolve => migServer.listen(0, '127.0.0.1', resolve));
    const migUrl = `http://127.0.0.1:${migServer.address().port}`;

    try {
      const client = new TestClient(migUrl, migMails);
      // Legacy user without email signs in once with password and is flagged needsEmailSetup=true
      const login = await client.req('POST', '/api/auth/login', { userId: 'LegacyUser', password: 'LegacyPass99' });
      assert.equal(login.status, 200);
      assert.equal(login.body.otpRequired, false);
      assert.equal(login.body.needsEmailSetup, true);

      // Legacy user binds & verifies their email ID, after which sign-in requires Email OTP
      const reqBind = await client.req('POST', '/api/auth/email/request-otp', { email: 'legacy@example.com' });
      assert.equal(reqBind.status, 200);
      const verBind = await client.req('POST', '/api/auth/email/verify-otp', {
        challengeId: reqBind.body.challengeId,
        code: migMails[migMails.length - 1].code,
      });
      assert.equal(verBind.status, 200);
      assert.equal(verBind.body.emailVerified, true);

      const client2 = new TestClient(migUrl, migMails);
      const nextLogin1 = await client2.req('POST', '/api/auth/login', { userId: 'LegacyUser', password: 'LegacyPass99' });
      assert.equal(nextLogin1.status, 200);
      assert.equal(nextLogin1.body.otpRequired, true);
      const nextLogin2 = await client2.req('POST', '/api/auth/otp/verify', {
        challengeId: nextLogin1.body.challengeId,
        code: migMails[migMails.length - 1].code,
      });
      assert.equal(nextLogin2.status, 200);

      const s = (await client.req('GET', '/api/settings')).body;
      assert.equal(s.currency, 'INR');
      assert.equal(s.limitPaise, 150050);
      assert.equal(s.balancePaise, 25025);
      assert.equal(s.catBudgetsPaise.Food, 30050);
      assert.equal(s.needsCurrencyReview, true);
      assert.equal(s.legacyCurrency, 'EUR');

      const txs = (await client.req('GET', '/api/transactions')).body;
      const eurTx = txs.find(t => t.id === 't-eur');
      const inrTx = txs.find(t => t.id === 't-inr');
      assert.equal(eurTx.needsCurrencyReview, true);
      assert.equal(eurTx.originalCurrency, 'EUR');
      assert.equal(eurTx.originalAmount, '99.95');
      assert.equal(inrTx.needsCurrencyReview, false);
      assert.equal(inrTx.amountPaise, 42050);
    } finally {
      await new Promise(resolve => migServer.close(resolve));
      migrated.db.close();
    }
  } finally {
    fs.rmSync(migDir, { recursive: true, force: true });
  }
});

test('categories CRUD, transaction filters/sorting, and LIKE wildcard escaping', async () => {
  const kabir = new TestClient(baseUrl);
  const { step2: reg } = await kabir.registerWithOtp('Kabir03', 'kabir@example.com', 'KabirPass99');
  assert.equal(reg.status, 201);

  assert.equal((await kabir.req('POST', '/api/categories', { name: '<script>x</script>' })).status, 400);
  const cat = await kabir.req('POST', '/api/categories', { name: 'Chai & Snacks' });
  assert.equal(cat.status, 201);
  assert.equal(cat.body.name, 'Chai & Snacks');

  const dupCat = await kabir.req('POST', '/api/categories', { name: 'chai & snacks' });
  assert.equal(dupCat.status, 409);

  assert.equal((await kabir.req('DELETE', '/api/categories/notanumber')).status, 400);

  // Cross-user category deletion must fail with 404
  const priya = new TestClient(baseUrl);
  await priya.loginWithOtp('Priya02', 'PriyaPass99', 'priya@example.com');
  assert.equal((await priya.req('DELETE', `/api/categories/${cat.body.id}`)).status, 404);

  assert.equal((await kabir.req('DELETE', `/api/categories/${cat.body.id}`)).status, 200);
  assert.equal((await kabir.req('DELETE', `/api/categories/${cat.body.id}`)).status, 404);

  await kabir.req('POST', '/api/transactions', {
    type: 'expense', amount: '500.00', category: 'Groceries', date: '2026-11-10', note: '50% discount',
  });
  await kabir.req('POST', '/api/transactions', {
    type: 'expense', amount: '200.00', category: 'Transport', date: '2026-11-15', note: 'Cab_ride',
  });
  await kabir.req('POST', '/api/transactions', {
    type: 'income', amount: '1000.00', category: 'Other', date: '2026-11-20', note: 'Freelance bonus',
  });

  assert.equal((await kabir.req('GET', '/api/transactions?type=bogus')).status, 400);
  assert.equal((await kabir.req('GET', '/api/transactions?from=bad-date')).status, 400);
  assert.equal((await kabir.req('GET', '/api/transactions?type=expense')).body.length, 2);
  assert.equal((await kabir.req('GET', '/api/transactions?category=Groceries')).body.length, 1);

  const dateWin = await kabir.req('GET', '/api/transactions?from=2026-11-12&to=2026-11-18');
  assert.equal(dateWin.status, 200);
  assert.equal(dateWin.body.length, 1);
  assert.equal(dateWin.body[0].note, 'Cab_ride');

  const asc = await kabir.req('GET', '/api/transactions?sortBy=amount&sortDir=asc');
  assert.deepEqual(asc.body.map(t => t.amountPaise), [20000, 50000, 100000]);

  const desc = await kabir.req('GET', '/api/transactions?sortBy=amount&sortDir=desc');
  assert.deepEqual(desc.body.map(t => t.amountPaise), [100000, 50000, 20000]);

  // % and _ in search query must be matched literally, not as SQL LIKE wildcards
  const pctMatch = await kabir.req('GET', '/api/transactions?q=' + encodeURIComponent('50%'));
  assert.equal(pctMatch.body.length, 1);
  assert.equal(pctMatch.body[0].note, '50% discount');

  const underscoreMatch = await kabir.req('GET', '/api/transactions?q=' + encodeURIComponent('Cab_ride'));
  assert.equal(underscoreMatch.body.length, 1);
  const underscoreNoWildcard = await kabir.req('GET', '/api/transactions?q=' + encodeURIComponent('CabXride'));
  assert.equal(underscoreNoWildcard.body.length, 0);
});

test('logout and account deletion enforce CSRF, password check, and cascade cleanup', async () => {
  const meera = new TestClient(baseUrl);
  const { step2: reg } = await meera.registerWithOtp('Meera03', 'meera@example.com', 'MeeraPass99');
  assert.equal(reg.status, 201);

  const tx = await meera.req('POST', '/api/transactions', {
    type: 'expense', amount: '120.00', category: 'Food & Dining', date: '2026-11-26', note: 'Lunch',
  });
  assert.equal(tx.status, 201);

  const logoutNoCsrf = await fetch(baseUrl + '/api/auth/logout', {
    method: 'POST',
    headers: { Cookie: meera.cookie },
  });
  assert.equal(logoutNoCsrf.status, 403);

  const logoutBadCsrf = await fetch(baseUrl + '/api/auth/logout', {
    method: 'POST',
    headers: { Cookie: meera.cookie, 'X-CSRF-Token': 'bad-csrf-token' },
  });
  assert.equal(logoutBadCsrf.status, 403);

  const logoutOk = await meera.req('POST', '/api/auth/logout');
  assert.equal(logoutOk.status, 200);
  assert.equal((await meera.req('GET', '/api/auth/me')).body.authenticated, false);

  const relogin = await meera.loginWithOtp('Meera03', 'MeeraPass99', 'meera@example.com');
  assert.equal(relogin.status, 200);

  const wrongPwDel = await meera.req('DELETE', '/api/auth/account', { password: 'WrongPassword1' });
  assert.equal(wrongPwDel.status, 403);

  const delOk = await meera.req('DELETE', '/api/auth/account', { password: 'MeeraPass99' });
  assert.equal(delOk.status, 200);
  assert.equal((await meera.req('GET', '/api/auth/me')).body.authenticated, false);
  assert.equal((await meera.req('POST', '/api/auth/login', { userId: 'Meera03', password: 'MeeraPass99' })).status, 401);
  assert.equal(db.prepare('SELECT id FROM users WHERE user_id = ?').get('Meera03'), undefined);
});

test('email OTP verification enforces pending isolation, 5-attempt lockout, resend cooldown, password check on email change, and production email config guard', async () => {
  // 1. Unverified signup does not create user row or grant API access before OTP verification
  const c1 = new TestClient(baseUrl);
  const regStep1 = await c1.req('POST', '/api/auth/register', {
    userId: 'OtpUser01',
    email: 'otpuser@example.com',
    password: 'OtpUserPass99',
  });
  assert.equal(regStep1.status, 202);
  assert.equal(regStep1.body.otpRequired, true);
  assert.equal(db.prepare('SELECT id FROM users WHERE user_id = ?').get('OtpUser01'), undefined);
  assert.equal((await c1.req('GET', '/api/settings')).status, 401);

  // Separate browser without pending cookie cannot verify someone else's challengeId
  const attacker = new TestClient(baseUrl);
  const realCode = c1.latestOtp('otpuser@example.com');
  const hijackAttempt = await attacker.req('POST', '/api/auth/otp/verify', {
    challengeId: regStep1.body.challengeId,
    code: realCode,
  });
  assert.equal(hijackAttempt.status, 401);

  // Immediate resend hits 30s cooldown
  const earlyResend = await c1.req('POST', '/api/auth/otp/resend', { challengeId: regStep1.body.challengeId });
  assert.equal(earlyResend.status, 429);

  // 5 wrong attempts invalidates the challenge
  for (let i = 0; i < 4; i++) {
    const bad = await c1.req('POST', '/api/auth/otp/verify', { challengeId: regStep1.body.challengeId, code: '000000' });
    assert.equal(bad.status, 401);
  }
  const fifthBad = await c1.req('POST', '/api/auth/otp/verify', { challengeId: regStep1.body.challengeId, code: '000000' });
  assert.equal(fifthBad.status, 429);

  // Even real code cannot be used after lockout invalidated challenge
  const postLockout = await c1.req('POST', '/api/auth/otp/verify', { challengeId: regStep1.body.challengeId, code: realCode });
  assert.equal(postLockout.status, 401);

  // Fresh registration + valid OTP creates user
  const { step2: regOk } = await c1.registerWithOtp('OtpUser01', 'otpuser@example.com', 'OtpUserPass99');
  assert.equal(regOk.status, 201);

  // Changing verified email requires current password
  const badChange = await c1.req('POST', '/api/auth/email/request-otp', {
    email: 'otpnew@example.com',
    currentPassword: 'WrongPassword99',
  });
  assert.equal(badChange.status, 403);

  const okChangeReq = await c1.req('POST', '/api/auth/email/request-otp', {
    email: 'otpnew@example.com',
    currentPassword: 'OtpUserPass99',
  });
  assert.equal(okChangeReq.status, 200);
  const newCode = c1.latestOtp('otpnew@example.com');
  const okChangeVerify = await c1.req('POST', '/api/auth/email/verify-otp', {
    challengeId: okChangeReq.body.challengeId,
    code: newCode,
  });
  assert.equal(okChangeVerify.status, 200);
  assert.equal(okChangeVerify.body.email, 'otpnew@example.com');

  // Production without RESEND_API_KEY or SMTP_* refuses to silently skip email delivery (503)
  const prodDir = fs.mkdtempSync(path.join(os.tmpdir(), 'spendwise-prodmail-'));
  const prevNodeEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = 'production';
  let prodApp, prodSrv;
  try {
    prodApp = createApp({
      dataDir: prodDir,
      dbPath: path.join(prodDir, 'prod.db'),
      sessionSecret: 'prod-mail-secret-key-at-least-32-chars',
      trustProxy: 'loopback',
      quiet: true,
    });
    prodSrv = http.createServer(prodApp.app);
    await new Promise(r => prodSrv.listen(0, '127.0.0.1', r));
    const prodUrl = `http://127.0.0.1:${prodSrv.address().port}`;
    const res503 = await fetch(prodUrl + '/api/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-forwarded-proto': 'https', 'x-forwarded-for': '198.51.100.20' },
      body: JSON.stringify({ userId: 'ProdMail1', email: 'prod@example.com', password: 'ProdPassword9' }),
    });
    assert.equal(res503.status, 503);
  } finally {
    if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prevNodeEnv;
    if (prodSrv) await new Promise(r => prodSrv.close(r));
    if (prodApp) prodApp.db.close();
    fs.rmSync(prodDir, { recursive: true, force: true });
  }
});

test('health endpoint allows internal HTTP probes in production and respects DATA_DIR/RAILWAY_VOLUME_MOUNT_PATH/DB_PATH', async () => {
  const volRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'spendwise-vol-'));
  const railDir = path.join(volRoot, 'rail-data');
  const customDb = path.join(volRoot, 'custom', 'nested', 'app.db');
  const prevEnv = {
    NODE_ENV: process.env.NODE_ENV,
    DATA_DIR: process.env.DATA_DIR,
    DB_PATH: process.env.DB_PATH,
    RAILWAY_VOLUME_MOUNT_PATH: process.env.RAILWAY_VOLUME_MOUNT_PATH,
  };

  try {
    process.env.NODE_ENV = 'production';
    delete process.env.DATA_DIR;
    delete process.env.DB_PATH;
    process.env.RAILWAY_VOLUME_MOUNT_PATH = railDir;

    const railCreated = createApp({ quiet: true, sessionSecret: 'rail-secret-key-at-least-32-characters-long' });
    const railServer = http.createServer(railCreated.app);
    await new Promise(resolve => railServer.listen(0, '127.0.0.1', resolve));
    const railUrl = `http://127.0.0.1:${railServer.address().port}`;
    try {
      const healthGet = await fetch(railUrl + '/health');
      assert.equal(healthGet.status, 200);
      assert.deepEqual(await healthGet.json(), { ok: true });
      assert.equal(healthGet.headers.get('cache-control'), 'no-store');

      const healthPost = await fetch(railUrl + '/health', { method: 'POST' });
      assert.equal(healthPost.status, 403);

      const rootHttp = await fetch(railUrl + '/', { redirect: 'manual' });
      assert.equal(rootHttp.status, 301);

      assert.equal(fs.existsSync(path.join(railDir, 'spendwise.db')), true);
    } finally {
      await new Promise(resolve => railServer.close(resolve));
      railCreated.db.close();
    }

    // DB_PATH takes precedence over DATA_DIR and creates nested parent dirs
    process.env.DATA_DIR = path.join(volRoot, 'data-dir');
    process.env.DB_PATH = customDb;
    const dbCreated = createApp({ quiet: true, sessionSecret: 'db-secret-key-at-least-32-characters-long-1' });
    dbCreated.db.close();
    assert.equal(fs.existsSync(customDb), true);
  } finally {
    for (const [k, v] of Object.entries(prevEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    fs.rmSync(volRoot, { recursive: true, force: true });
  }
});

test('parseSenderAddress and Brevo HTTPS API dispatch format OTP payloads cleanly', async () => {
  assert.deepEqual(parseSenderAddress('SpendWise <Sender@Gmail.com>'), { name: 'SpendWise', email: 'sender@gmail.com' });
  assert.deepEqual(parseSenderAddress('onlyemail@example.com'), { name: 'SpendWise', email: 'onlyemail@example.com' });
  assert.equal(parseSenderAddress('invalid-sender'), null);

  const brevoDir = fs.mkdtempSync(path.join(os.tmpdir(), 'spendwise-brevo-'));
  const origFetch = globalThis.fetch;
  const capturedReq = [];
  const brevoApp = createApp({
    dataDir: brevoDir,
    dbPath: path.join(brevoDir, 'brevo.db'),
    sessionSecret: 'brevo-secret-key-at-least-32-chars-long',
    brevoApiKey: 'xkeysib-test-key',
    emailFrom: 'SpendWise <manendrapandit81@gmail.com>',
    quiet: true,
  });
  const brevoSrv = http.createServer(brevoApp.app);
  await new Promise(r => brevoSrv.listen(0, '127.0.0.1', r));
  const brevoUrl = `http://127.0.0.1:${brevoSrv.address().port}`;

  globalThis.fetch = async (url, opts) => {
    if (String(url) === 'https://api.brevo.com/v3/smtp/email') {
      capturedReq.push({ url, headers: opts.headers, body: JSON.parse(opts.body) });
      return new Response(JSON.stringify({ messageId: '<msg-1@brevo>' }), {
        status: 201,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return origFetch(url, opts);
  };

  try {
    const res = await origFetch(brevoUrl + '/api/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId: 'BrevoUser1', email: 'dest@example.com', password: 'BrevoPass99' }),
    });
    assert.equal(res.status, 202);
    assert.equal(capturedReq.length, 1);
    assert.equal(capturedReq[0].headers['api-key'], 'xkeysib-test-key');
    assert.deepEqual(capturedReq[0].body.sender, { name: 'SpendWise', email: 'manendrapandit81@gmail.com' });
    assert.deepEqual(capturedReq[0].body.to, [{ email: 'dest@example.com' }]);
    assert.match(capturedReq[0].body.textContent, /\b\d{6}\b/);
  } finally {
    globalThis.fetch = origFetch;
    await new Promise(r => brevoSrv.close(r));
    brevoApp.db.close();
    fs.rmSync(brevoDir, { recursive: true, force: true });
  }
});

// ── Forgot user ID: captcha → emailed code → reveal ────────────────────────────
function sessionData(client) {
  const raw = decodeURIComponent(client.cookie.split('=')[1] || '');
  const sid = raw.replace(/^s:/, '').split('.')[0];
  const row = db.prepare('SELECT sess FROM sessions WHERE sid = ?').get(sid);
  return row ? JSON.parse(row.sess) : {};
}

async function solveCaptcha(client) {
  const img = await client.req('GET', '/api/auth/captcha');
  assert.equal(img.status, 200);
  assert.match(img.headers.get('content-type'), /image\/svg\+xml/);
  assert.equal(img.headers.get('cache-control'), 'no-store');
  const answer = sessionData(client).forgotCaptcha.text;
  assert.match(answer, /^[A-Z2-9]{5}$/);
  assert.equal(img.raw.includes(answer), false, 'captcha answer must not appear in the SVG source');
  assert.equal(/<text\b/i.test(img.raw), false, 'captcha must not use SVG text elements');
  return { img, answer };
}

test('forgot user ID requires a single-use captcha, emails a code, and reveals the user ID only after verification', async () => {
  const owner = new TestClient(baseUrl, sentEmails);
  const reg = await owner.registerWithOtp('recover_me', 'recover.me@example.test', 'Recover2026pass');
  assert.equal(reg.step2.status, 201);

  const c = new TestClient(baseUrl, sentEmails);

  // No captcha issued yet
  let r = await c.req('POST', '/api/auth/forgot-username/request', { email: 'recover.me@example.test', captcha: 'ABCDE' });
  assert.equal(r.status, 400);
  assert.equal(r.body.captchaFailed, true);

  // Wrong captcha is rejected and burns the captcha
  let { answer } = await solveCaptcha(c);
  const wrong = answer[0] === 'A' ? 'B' + answer.slice(1) : 'A' + answer.slice(1);
  r = await c.req('POST', '/api/auth/forgot-username/request', { email: 'recover.me@example.test', captcha: wrong });
  assert.equal(r.status, 400);
  assert.equal(r.body.captchaFailed, true);
  r = await c.req('POST', '/api/auth/forgot-username/request', { email: 'recover.me@example.test', captcha: answer });
  assert.equal(r.status, 400, 'a captcha cannot be reused after a failed attempt');

  // Correct captcha (case-insensitive) sends a code to the account email
  ({ answer } = await solveCaptcha(c));
  const before = sentEmails.length;
  r = await c.req('POST', '/api/auth/forgot-username/request', { email: 'RECOVER.ME@example.test', captcha: answer.toLowerCase() });
  assert.equal(r.status, 202);
  assert.equal(r.body.ok, true);
  assert.equal(r.body.userId, undefined, 'user ID must not be revealed before verification');
  assert.equal(sentEmails.length, before + 1);
  const mail = sentEmails[sentEmails.length - 1];
  assert.equal(mail.to, 'recover.me@example.test');
  assert.equal(mail.purpose, 'recover_username');
  assert.match(mail.subject, /Recover your user ID/);
  assert.equal(mail.text.includes('recover_me'), false, 'the email itself does not include the user ID');

  // Wrong code, then right code reveals the user ID once
  r = await c.req('POST', '/api/auth/forgot-username/verify', { code: mail.code === '000000' ? '111111' : '000000' });
  assert.equal(r.status, 401);
  r = await c.req('POST', '/api/auth/forgot-username/verify', { code: mail.code });
  assert.equal(r.status, 200);
  assert.equal(r.body.userId, 'recover_me');
  r = await c.req('POST', '/api/auth/forgot-username/verify', { code: mail.code });
  assert.equal(r.status, 401, 'a recovery code cannot be reused');

  // Recovery never signs the visitor in
  r = await c.req('GET', '/api/auth/me');
  assert.equal(r.body.authenticated, false);
});

test('forgot user ID does not reveal whether an email has an account and locks out after 5 wrong codes', async () => {
  const c = new TestClient(baseUrl, sentEmails);
  let { answer } = await solveCaptcha(c);
  const before = sentEmails.length;
  let r = await c.req('POST', '/api/auth/forgot-username/request', { email: 'nobody@example.test', captcha: answer });
  assert.equal(r.status, 202, 'unknown emails get the same response as known ones');
  assert.deepEqual(Object.keys(r.body).sort(), ['expiresInSec', 'maskedEmail', 'ok']);
  assert.equal(sentEmails.length, before, 'no email is sent for an unknown address');

  for (let i = 0; i < 4; i++) {
    r = await c.req('POST', '/api/auth/forgot-username/verify', { code: String(100000 + i) });
    assert.equal(r.status, 401);
  }
  r = await c.req('POST', '/api/auth/forgot-username/verify', { code: '999999' });
  assert.equal(r.status, 429);
  r = await c.req('POST', '/api/auth/forgot-username/verify', { code: '999999' });
  assert.equal(r.status, 401);

  // Invalid email after a correct captcha
  ({ answer } = await solveCaptcha(c));
  r = await c.req('POST', '/api/auth/forgot-username/request', { email: 'not-an-email', captcha: answer });
  assert.equal(r.status, 400);
  assert.notEqual(r.body.captchaFailed, true);
});
