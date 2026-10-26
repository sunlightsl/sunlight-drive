#!/usr/bin/env node
/**
 * 存量账号绑定品牌身份测试（零依赖，直接 node test/bind-external.js）
 * ------------------------------------------------------------------
 * 场景：老用户在云盘独立注册期有账号（用户名+密码）和文件；桌面端用
 * walksunlight-id JWT 进来是影子账号。POST /api/account/bind-external
 * 用老账号凭据证明归属后，把品牌身份挂到老账号上：
 *   · 绑定后同一 JWT 落到老账号，文件原样保留；
 *   · 空影子被回收，有数据的影子挡住（409）；
 *   · 幂等；一个云盘账号只绑一个品牌身份；本地会话不能绑；
 *   · 密码错误 401 且限流。
 *
 * 数据写在临时目录里，绝不碰 data/drive.json。
 */

const path = require('path');
const os = require('os');
const fs = require('fs');
const http = require('http');
const crypto = require('node:crypto');

/* ---------- 环境：必须在 require server.js 之前设好 ---------- */
const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'sunlight-bind-'));
process.env.DRIVE_DATA_DIR = TMP_DIR;
process.env.SITE_PASSWORD = 'pwd-for-bind-' + Date.now();
process.env.ADMIN_USERNAME = 'sunlight';
process.env.TOTP_SECRET = '';
process.env.TOTP_DISABLED = '0';
process.env.MAX_ATTEMPTS = '30';       // 别让测试自己被限流锁住
process.env.MAX_UPLOAD_MB = '1';
process.env.EXTERNAL_AUTH_ENABLED = '1';
const JWT_SECRET = 'bind-secret-for-test-' + Date.now();
process.env.EXTERNAL_JWT_SECRET = JWT_SECRET;

const app = require('../server.js');
const { CFG } = require('../lib/config');
const store = require('../lib/store');
const users = require('../lib/users');

let pass = 0, fail = 0;
const failures = [];

function ck(label, got, want) {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  ok ? pass++ : (fail++, failures.push(label));
  console.log(`${ok ? '  ok  ' : ' FAIL '} ${label}${ok ? '' : `\n         got  = ${JSON.stringify(got)}\n         want = ${JSON.stringify(want)}`}`);
}
function ckTrue(label, cond, extra) {
  ck(label, !!cond, true);
  if (!cond && extra !== undefined) console.log('         ' + JSON.stringify(extra));
}
function section(t) { console.log(`\n\x1b[1m== ${t} ==\x1b[0m`); }

/* ---------- JWT 小工具 ---------- */
const b64json = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');

function signJwt(secret, claims) {
  const header = b64json({ alg: 'HS256', typ: 'JWT' });
  const payload = b64json(claims);
  const sig = crypto.createHmac('sha256', secret).update(header + '.' + payload).digest('base64url');
  return `${header}.${payload}.${sig}`;
}

const claimsFor = (sub, email, exp) => ({
  sub, email,
  did: 'dev-test',
  scope: 'drive',
  iss: 'walksunlight-id',
  exp: exp !== undefined ? exp : Math.floor(Date.now() / 1000) + 7200
});

/* ---------- HTTP 小工具 ---------- */
let PORT = 0;

function req(method, url, { token, json, headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    const h = Object.assign({}, headers);
    if (token) h['Authorization'] = 'Bearer ' + token;
    let payload;
    if (json !== undefined) {
      payload = Buffer.from(JSON.stringify(json));
      h['Content-Type'] = 'application/json';
      h['Content-Length'] = payload.length;
    }
    const r = http.request({ port: PORT, method, path: url, headers: h, agent: false }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let j = null;
        try { j = JSON.parse(text); } catch (_) {}
        resolve({ status: res.statusCode, text, json: j });
      });
    });
    r.on('error', reject);
    r.end(payload);
  });
}
const GET = (u, o) => req('GET', u, o);
const POST = (u, o) => req('POST', u, o);

/* 直接读临时库的 drive.json —— 用户落没落盘，以文件为准 */
function readUsers() {
  return Object.values(JSON.parse(fs.readFileSync(store.FILE, 'utf8')).users || {});
}
function readNodes() {
  return Object.values(JSON.parse(fs.readFileSync(store.FILE, 'utf8')).nodes || {});
}

/* ================================================================ */
(async function main() {
  await require('../server.js').bootstrap();

  const server = await new Promise(resolve => {
    const s = app.listen(0, () => resolve(s));
  });
  PORT = server.address().port;
  console.log(`临时数据目录 ${TMP_DIR}`);
  console.log(`测试实例端口 ${PORT}`);

  /* 老用户：独立注册期的存量账号，名下有一个文件夹 */
  const LEGACY = { username: 'dafeiyu', password: 'legacy-pass-123456' };
  await store.mutate(s => users.create(s, { username: LEGACY.username, password: LEGACY.password, nickname: '大飞' }));
  const legacyJwt = signJwt(JWT_SECRET, claimsFor('idp_legacy_0001', 'dafeiyu@example.com'));

  /* 老用户先用本地密码登录拿一张站内票（也用于"本地会话不能绑"用例） */
  const login = await POST('/api/auth', { json: { username: LEGACY.username, password: LEGACY.password } });
  ck('老用户本地登录 200', login.status, 200);
  const legacySession = login.json.token;

  const mkFolder = await POST('/api/folder', { token: legacySession, json: { name: '老账号的文件夹', parent: null } });
  ck('老账号建文件夹 200', mkFolder.status, 200);
  const legacyFolderId = mkFolder.json.node && mkFolder.json.node.id;
  ckTrue('拿到文件夹 id', legacyFolderId);

  /* ================================================================
     1. 品牌身份进来：自动开影子账号（空壳）
     ================================================================ */
  section('品牌 JWT 开影子账号');
  {
    const r = await GET('/api/tree', { token: legacyJwt });
    ck('影子访问 200', r.status, 200);
    ck('影子里是空盘', r.json.children.length, 0);
    const shadow = readUsers().find(u => u.externalId === 'idp_legacy_0001');
    ckTrue('影子账号已开户', shadow);
    ck('影子标记 shadow=true', shadow && shadow.idp, 'walksunlight');
    ck('影子无本地密码', shadow && shadow.pwHash, '');
  }

  /* ================================================================
     2. 绑定：凭据正确 → 身份挂到老账号，空影子回收
     ================================================================ */
  section('绑定存量账号');
  {
    const r = await POST('/api/account/bind-external', {
      token: legacyJwt,
      json: { username: LEGACY.username, password: LEGACY.password }
    });
    ck('绑定 200', r.status, 200);
    ck('返回的是老账号用户名', r.json.user && r.json.user.username, LEGACY.username);
    ck('老账号带上 externalId', r.json.user && r.json.user.externalId, 'idp_legacy_0001');
    ck('老账号不再是影子（shadow=false）', r.json.user && r.json.user.shadow, false);

    const hits = readUsers().filter(u => u.externalId === 'idp_legacy_0001');
    ck('externalId 只剩一条记录', hits.length, 1);
    ck('落盘的是老账号', hits[0] && hits[0].username, LEGACY.username);

    /* 同一 JWT 现在落在老账号上：文件原样在 */
    const tree = await GET('/api/tree', { token: legacyJwt });
    ck('绑定后同一 JWT 看到老文件', tree.json.children.length, 1);
    ck('文件夹 id 不变', tree.json.children[0] && tree.json.children[0].id, legacyFolderId);

    const me = await GET('/api/account', { token: legacyJwt });
    ck('via=external', me.json.account.via, 'external');
    ck('账号视图是老账号', me.json.account.username, LEGACY.username);
  }

  /* ================================================================
     3. 幂等 + 冲突拒绝
     ================================================================ */
  section('幂等与冲突');
  {
    /* 重复绑定同一个：幂等成功 */
    const again = await POST('/api/account/bind-external', {
      token: legacyJwt,
      json: { username: LEGACY.username, password: LEGACY.password }
    });
    ck('重复绑定幂等 200', again.status, 200);
    ck('还是只有一个绑定', readUsers().filter(u => u.externalId === 'idp_legacy_0001').length, 1);

    /* 同一 JWT 换绑另一个存量账号：409 */
    await store.mutate(s => users.create(s, { username: 'secondacc', password: 'second-pass-12345' }));
    const conflict = await POST('/api/account/bind-external', {
      token: legacyJwt,
      json: { username: 'secondacc', password: 'second-pass-12345' }
    });
    ck('已绑定身份换绑他人 409', conflict.status, 409);

    /* 另一个品牌身份来抢这个已绑定账号：409 */
    const malloryJwt = signJwt(JWT_SECRET, claimsFor('idp_mallory_01', 'mallory@example.com'));
    await GET('/api/tree', { token: malloryJwt });
    const steal = await POST('/api/account/bind-external', {
      token: malloryJwt,
      json: { username: LEGACY.username, password: LEGACY.password }
    });
    ck('抢绑他人账号 409', steal.status, 409);
    ck('老账号仍绑原身份', readUsers().find(u => u.username === LEGACY.username).externalId, 'idp_legacy_0001');

    /* 已绑定但没有文件的老账号也不能被换绑；只有空壳影子可回收 */
    await store.mutate(s => users.create(s, { username: 'emptyold', password: 'empty-pass-12345' }));
    const emptyBind = await POST('/api/account/bind-external', {
      token: malloryJwt,
      json: { username: 'emptyold', password: 'empty-pass-12345' }
    });
    ck('空老账号可完成首次绑定', emptyBind.status, 200);
    await store.mutate(s => users.create(s, { username: 'newtarget', password: 'new-pass-12345' }));
    const replace = await POST('/api/account/bind-external', {
      token: malloryJwt,
      json: { username: 'newtarget', password: 'new-pass-12345' }
    });
    ck('空老账号已绑定后拒绝换绑 409', replace.status, 409);
    const emptyAfter = readUsers().find(u => u.username === 'emptyold');
    ck('空老账号及原绑定仍保留', emptyAfter && emptyAfter.externalId, 'idp_mallory_01');
  }

  /* ================================================================
     4. 影子名下有数据：挡住不回收
     ================================================================ */
  section('有数据的影子不可回收');
  {
    const bobJwt = signJwt(JWT_SECRET, claimsFor('idp_bob_0001', 'bob@example.com'));
    await GET('/api/tree', { token: bobJwt });
    const mk = await POST('/api/folder', { token: bobJwt, json: { name: 'bob 的文件', parent: null } });
    ck('bob 的影子账号建了文件', mk.status, 200);

    await store.mutate(s => users.create(s, { username: 'thirdacc', password: 'third-pass-123456' }));
    const r = await POST('/api/account/bind-external', {
      token: bobJwt,
      json: { username: 'thirdacc', password: 'third-pass-123456' }
    });
    ck('有数据的影子绑定 409', r.status, 409);
    const shadow = readUsers().find(u => u.externalId === 'idp_bob_0001');
    ckTrue('影子账号还在（数据没被扔）', shadow);
    ck('影子的文件还在', readNodes().some(n => n.owner === shadow.id && n.name === 'bob 的文件'), true);
    ck('thirdacc 没被绑上', readUsers().find(u => u.username === 'thirdacc').externalId, null);
  }

  /* ================================================================
     5. 会话来源与凭据校验
     ================================================================ */
  section('守卫：本地会话 / 错误凭据');
  {
    /* 本地会话不能绑（没有"绑定"可言） */
    const localTry = await POST('/api/account/bind-external', {
      token: legacySession,
      json: { username: 'secondacc', password: 'second-pass-12345' }
    });
    ck('本地会话绑定 400', localTry.status, 400);

    /* 密码错误：401，且不泄露账号是否存在 */
    const wrong1 = await POST('/api/account/bind-external', {
      token: legacyJwt,
      json: { username: LEGACY.username, password: 'wrong-password-000' }
    });
    const wrong2 = await POST('/api/account/bind-external', {
      token: legacyJwt,
      json: { username: 'no_such_user_xxx', password: 'wrong-password-000' }
    });
    ck('密码错 401', wrong1.status, 401);
    ck('用户不存在也 401（同文案）', wrong2.status, 401);
    ck('两种失败文案一致（不泄露存在性）',
      wrong1.json.error === wrong2.json.error, true);

    /* 绑定状态未被失败尝试改动 */
    ck('失败后绑定关系不变', readUsers().find(u => u.username === LEGACY.username).externalId, 'idp_legacy_0001');
  }

  /* ---------------------------------------------------------------- */
  server.close();
  console.log('\n' + '='.repeat(52));
  try { fs.rmSync(TMP_DIR, { recursive: true, force: true }); } catch (_) {}

  if (fail) {
    console.log(`\x1b[31m失败 ${fail} 项\x1b[0m，通过 ${pass} 项`);
    console.log('失败清单：');
    failures.forEach(f => console.log('  - ' + f));
    process.exit(1);
  } else {
    console.log(`\x1b[32m全部通过\x1b[0m（${pass} 项）`);
    process.exit(0);
  }
})().catch(e => {
  console.error('\n测试本身崩了：', e && e.stack || e);
  try { fs.rmSync(TMP_DIR, { recursive: true, force: true }); } catch (_) {}
  process.exit(1);
});
