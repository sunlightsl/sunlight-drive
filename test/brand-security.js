#!/usr/bin/env node
/**
 * 品牌账号敏感操作验证（TDD 回归）
 * 云盘不再因为 bearer 是品牌 JWT 就跳过“我的存储”/修改密码的身份验证。
 * 验证请求必须携带与当前设备匹配、5 分钟内有效的 stepup token；
 * 中台请求统一经云盘服务端转发，浏览器不直接跨域访问 walksunlight-id。
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const crypto = require('node:crypto');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'sunlight-brand-security-'));
const JWT_SECRET = 'brand-security-test-secret';
process.env.DRIVE_DATA_DIR = TMP;
process.env.SITE_PASSWORD = 'brand-security-owner-pass';
process.env.ADMIN_USERNAME = 'sunlight';
process.env.TOTP_DISABLED = '1';
process.env.EXTERNAL_AUTH_ENABLED = '1';
process.env.EXTERNAL_JWT_SECRET = JWT_SECRET;
process.env.EXTERNAL_INTROSPECT_TTL_MS = '10';

const app = require('../server.js');
const { CFG } = require('../lib/config');

let pass = 0;
let fail = 0;
const ck = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  ok ? pass++ : fail++;
  console.log(`${ok ? '  ok  ' : ' FAIL '} ${label}${ok ? '' : `  got=${JSON.stringify(got)} want=${JSON.stringify(want)}`}`);
};

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
function sign(claims) {
  const h = b64({ alg: 'HS256', typ: 'JWT' });
  const p = b64(claims);
  const sig = crypto.createHmac('sha256', JWT_SECRET).update(`${h}.${p}`).digest('base64url');
  return `${h}.${p}.${sig}`;
}
const now = () => Math.floor(Date.now() / 1000);
function access(sub = 'brand-user-1', did = 'brand-device-1') {
  return sign({ sub, email: 'user@example.com', did, scope: 'full', iss: 'walksunlight-id', exp: now() + 3600 });
}
function stepup(sub = 'brand-user-1', did = 'brand-device-1') {
  return sign({ sub, did, typ: 'stepup', iss: 'walksunlight-id', exp: now() + 300 });
}

(async () => {
  await require('../server.js').bootstrap();
  const calls = [];
  let introspectActive = true;
  const idp = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const input = body ? JSON.parse(body) : {};
      calls.push({
        method: req.method, url: req.url, auth: req.headers.authorization || '', input,
        clientIp: req.headers['x-sunlight-client-ip'] || '',
        clientIpSig: req.headers['x-sunlight-client-ip-sig'] || ''
      });
      res.setHeader('content-type', 'application/json');
      if (req.url === '/auth/introspect') {
        res.end(JSON.stringify({ active: introspectActive }));
        return;
      }
      if (req.url === '/account/security') {
        res.end(JSON.stringify({ has_password: true, totp_enabled: false }));
        return;
      }
      if (req.url === '/auth/password/login' || req.url === '/auth/password/register') {
        res.end(JSON.stringify({
          access_token: access(), refresh_token: 'rt', user: { id: 'brand-user-1', email: input.email },
          device_id: 'brand-device-1', scope: 'full', is_new_user: req.url.endsWith('register')
        }));
        return;
      }
      if (req.url === '/auth/stepup/start' || req.url === '/auth/stepup/password') {
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      if (req.url === '/auth/stepup/confirm') {
        res.end(JSON.stringify({ stepup_token: stepup(), expires_in: 300 }));
        return;
      }
      if (req.url === '/account/password') {
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      if (req.url === '/account/email/start') {
        if (input.email === 'taken@example.com') {
          res.writeHead(409).end(JSON.stringify({ error: 'account_exists' }));
          return;
        }
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      if (req.url === '/account/email/confirm') {
        if (input.email === 'rejected@example.com') {
          res.writeHead(409).end(JSON.stringify({ error: 'email_already_bound' }));
          return;
        }
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      res.writeHead(404).end(JSON.stringify({ error: 'not_found' }));
    });
  });
  await new Promise((resolve) => idp.listen(0, resolve));
  CFG.externalIdUrl = `http://127.0.0.1:${idp.address().port}`;

  const server = app.listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;

  const request = async (url, { method = 'GET', token, stepupToken, body } = {}) => {
    const response = await fetch(base + url, {
      method,
      headers: {
        ...(body ? { 'content-type': 'application/json' } : {}),
        ...(token ? { authorization: `Bearer ${token}` } : {}),
        ...(stepupToken ? { 'x-sunlight-stepup': stepupToken } : {})
      },
      body: body ? JSON.stringify(body) : undefined
    });
    return { status: response.status, json: await response.json().catch(() => ({})) };
  };

  const bearer = access();
  console.log('\n== 品牌账号密码登录/注册转发 ==');
  const login = await request('/api/brand/password/login', {
    method: 'POST', body: { email: 'user@example.com', password: 'correct-horse' }
  });
  ck('密码登录转发 200', login.status, 200);
  ck('返回品牌 access token', !!login.json.access_token, true);
  ck('转发保留邮箱与密码', calls.at(-1).input, { email: 'user@example.com', password: 'correct-horse' });
  ck('转发真实客户端 IP', calls.at(-1).clientIp, '::ffff:127.0.0.1');
  ck('客户端 IP 带 HMAC 签名', calls.at(-1).clientIpSig.length, 64);
  const registered = await request('/api/brand/password/register', {
    method: 'POST', body: { email: 'new@example.com', password: 'correct-horse' }
  });
  ck('密码注册转发 200', registered.status, 200);
  ck('返回 is_new_user', registered.json.is_new_user, true);

  const usernameToken = sign({
    sub: 'brand-username-1', username: 'solo-user', did: 'brand-device-2',
    scope: 'full', iss: 'walksunlight-id', exp: now() + 3600
  });
  const usernameTree = await request('/api/tree', { token: usernameToken });
  ck('无邮箱的品牌账号可进入云盘', usernameTree.status, 200);

  console.log('\n== 敏感操作默认不再信任裸 bearer ==');
  const deniedStorage = await request('/api/account/storage', {
    method: 'PUT', token: bearer, body: {}
  });
  ck('无 stepup 的存储写 403', deniedStorage.status, 403);
  ck('明确要求二次验证', deniedStorage.json.needStepup, true);

  const otherDevice = await request('/api/account/storage', {
    method: 'PUT', token: bearer, stepupToken: stepup('brand-user-1', 'other-device'), body: {}
  });
  ck('其它设备签发的 stepup 403', otherDevice.status, 403);

  const otherUser = await request('/api/account/storage', {
    method: 'PUT', token: bearer, stepupToken: stepup('brand-user-2', 'brand-device-1'), body: {}
  });
  ck('其它用户签发的 stepup 403', otherUser.status, 403);

  const accessAsProof = await request('/api/account/storage', {
    method: 'PUT', token: bearer, stepupToken: bearer, body: {}
  });
  ck('access token 不能冒充 stepup 403', accessAsProof.status, 403);

  const stepupAsAccess = await request('/api/tree', { token: stepup() });
  ck('stepup token 不能冒充 access 401', stepupAsAccess.status, 401);

  const validStorage = await request('/api/account/storage', {
    method: 'PUT', token: bearer, stepupToken: stepup(), body: {}
  });
  ck('同用户同设备的 stepup 通过鉴权并进入配置校验', validStorage.status, 400);

  console.log('\n== 邮箱优先的 stepup 转发 ==');
  const security = await request('/api/brand/security', { token: bearer });
  ck('安全状态转发 200', security.status, 200);
  ck('返回 has_password', security.json.has_password, true);
  ck('转发携带品牌 bearer', calls.at(-1).auth, `Bearer ${bearer}`);

  const started = await request('/api/brand/stepup/start', { method: 'POST', token: bearer, body: {} });
  ck('邮箱验证码 stepup 发起 200', started.status, 200);
  const confirmed = await request('/api/brand/stepup/confirm', {
    method: 'POST', token: bearer, body: { code: '12345678' }
  });
  ck('邮箱验证码 stepup 确认 200', confirmed.status, 200);
  ck('返回 stepup token', !!confirmed.json.stepup_token, true);

  console.log('\n== 修改/设置密码代理 ==');
  const noProof = await request('/api/account/password', {
    method: 'POST', token: bearer, body: { next: 'new-password-123' }
  });
  ck('改密无 stepup 403', noProof.status, 403);
  const changed = await request('/api/account/password', {
    method: 'POST', token: bearer, stepupToken: stepup(), body: { next: 'new-password-123' }
  });
  ck('改密带 stepup 200', changed.status, 200);
  ck('中台收到新密码', calls.at(-1).input.next, 'new-password-123');

  console.log('\n== 绑定邮箱代理 ==');
  const bound = await request('/api/brand/account/email/start', {
    method: 'POST', token: bearer, body: { email: 'bind@example.com' }
  });
  ck('绑定邮箱发起 200', bound.status, 200);
  ck('转发到中台绑定接口', calls.at(-1).url, '/account/email/start');
  ck('绑定请求携带品牌 bearer', calls.at(-1).auth, `Bearer ${bearer}`);
  ck('绑定请求带签署的真实 IP', calls.at(-1).clientIpSig.length, 64);

  const takenEmail = await request('/api/brand/account/email/start', {
    method: 'POST', token: bearer, body: { email: 'taken@example.com' }
  });
  ck('邮箱已被占用时透传 409', takenEmail.status, 409);
  ck('透传中台错误码', takenEmail.json.error, 'account_exists');

  const boundConfirm = await request('/api/brand/account/email/confirm', {
    method: 'POST', token: bearer, body: { email: 'bind@example.com', code: '12345678' }
  });
  ck('绑定邮箱确认 200', boundConfirm.status, 200);
  ck('确认请求发往中台', calls.at(-1).url, '/account/email/confirm');

  const anonymousBind = await request('/api/brand/account/email/start', {
    method: 'POST', body: { email: 'anonymous@example.com' }
  });
  ck('未登录不能发起绑定', anonymousBind.status, 401);

  console.log('\n== 绑定邮箱写回账号状态 ==');
  /* 不带 email 声明的品牌 JWT：模拟"账号名注册、还没绑邮箱" */
  const freshToken = sign({
    sub: 'brand-user-2', username: 'fresh-bind', did: 'brand-device-2', scope: 'full',
    iss: 'walksunlight-id', exp: now() + 3600
  });
  const freshAccount = await request('/api/account', { token: freshToken });
  ck('未绑定账号 email 为空', freshAccount.json.account.email, '');
  ck('品牌账号通过 external 识别', freshAccount.json.account.via, 'external');

  const rejectedBind = await request('/api/brand/account/email/confirm', {
    method: 'POST', token: freshToken, body: { email: 'rejected@example.com', code: '12345678' }
  });
  ck('中台拒绝时透传 409', rejectedBind.status, 409);
  ck('拒绝后仍为未绑定', (await request('/api/account', { token: freshToken })).json.account.email, '');

  const bindOk = await request('/api/brand/account/email/confirm', {
    method: 'POST', token: freshToken, body: { email: 'Fresh@Example.com', code: '12345678' }
  });
  ck('绑定成功 200', bindOk.status, 200);
  ck('绑定结果写回账号（小写规范化）',
    (await request('/api/account', { token: freshToken })).json.account.email, 'fresh@example.com');

  introspectActive = false;
  await new Promise((resolve) => setTimeout(resolve, 30));
  ck('中台撤销会话后旧 access token 失效', (await request('/api/tree', { token: bearer })).status, 401);

  server.close();
  idp.close();
  fs.rmSync(TMP, { recursive: true, force: true });
  console.log(`\n${pass} 通过, ${fail} 失败`);
  process.exit(fail ? 1 : 0);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
