#!/usr/bin/env node
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const crypto = require('node:crypto');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'sunlight-brand-email-'));
const JWT_SECRET = 'brand-email-test-secret';
process.env.DRIVE_DATA_DIR = TMP;
process.env.SITE_PASSWORD = 'brand-email-test-password';
process.env.ADMIN_USERNAME = 'sunlight';
process.env.TOTP_DISABLED = '1';
process.env.EXTERNAL_AUTH_ENABLED = '1';
process.env.EXTERNAL_JWT_SECRET = JWT_SECRET;

const b64 = o => Buffer.from(JSON.stringify(o)).toString('base64url');
function sign(sub, email) {
  const h = b64({ alg: 'HS256', typ: 'JWT' });
  const p = b64({ sub, email, did: 'brand-web', scope: 'full', iss: 'walksunlight-id', exp: Math.floor(Date.now() / 1000) + 3600 });
  const sig = crypto.createHmac('sha256', JWT_SECRET).update(`${h}.${p}`).digest('base64url');
  return `${h}.${p}.${sig}`;
}

const app = require('../server.js');
const { CFG } = require('../lib/config');
let failures = 0;
function ck(label, got, want) {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) failures++;
  console.log(`${ok ? '  ok  ' : ' FAIL '} ${label}: ${JSON.stringify(got)}`);
}

(async () => {
  const id = http.createServer((req, res) => {
    let body = '';
    req.on('data', c => { body += c; });
    req.on('end', () => {
      const input = body ? JSON.parse(body) : {};
      res.setHeader('content-type', 'application/json');
      if (req.url === '/auth/introspect') {
        res.end(JSON.stringify({ active: true }));
        return;
      }
      if (req.url === '/auth/email/start') {
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      if (req.url === '/auth/email/confirm' || req.url === '/auth/totp/login') {
        if (input.code !== '12345678' && req.url !== '/auth/totp/login') {
          res.writeHead(401);
          res.end(JSON.stringify({ error: 'invalid_code' }));
          return;
        }
        const token = sign('brand-web-user', input.email);
        res.end(JSON.stringify({ access_token: token, refresh_token: 'refresh', user: { id: 'brand-web-user', email: input.email }, device_id: 'web', scope: 'full', is_new_user: true }));
        return;
      }
      res.writeHead(404);
      res.end(JSON.stringify({ error: 'not_found' }));
    });
  });
  await new Promise(resolve => id.listen(0, resolve));
  CFG.externalIdUrl = `http://127.0.0.1:${id.address().port}`;
  await require('../server.js').bootstrap();
  const server = app.listen(0);
  const port = server.address().port;
  const post = async (url, body, token) => {
    const response = await fetch(`http://127.0.0.1:${port}${url}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
      body: JSON.stringify(body)
    });
    return { status: response.status, json: await response.json() };
  };
  const start = await post('/api/brand/email/start', { email: 'new@example.com' });
  ck('网页邮箱验证码发送', start.status, 200);
  const login = await post('/api/brand/email/confirm', { email: 'new@example.com', code: '12345678' });
  ck('网页邮箱注册登录', login.status, 200);
  ck('返回品牌令牌', !!login.json.access_token, true);
  const tree = await fetch(`http://127.0.0.1:${port}/api/tree`, { headers: { authorization: `Bearer ${login.json.access_token}` } });
  ck('品牌令牌直通云盘', tree.status, 200);
  const totp = await post('/api/brand/totp/login', { email: 'new@example.com', code: '123456' });
  ck('验证器动态码登录转发', totp.status, 200);
  server.close();
  id.close();
  fs.rmSync(TMP, { recursive: true, force: true });
  if (failures) process.exit(1);
  console.log('PASS 网页邮箱验证码登录注册与动态码转发');
})().catch(e => { console.error(e); process.exit(1); });
