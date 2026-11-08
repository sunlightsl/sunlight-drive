#!/usr/bin/env node
/**
 * 外部品牌账号桥接测试（零依赖，直接 node test/external-auth.js）
 * ------------------------------------------------------------------
 * 桌面端带 walksunlight-id 签发的 JWT 直访文件 API：
 * 首次自动开影子账号，之后复用；错 secret / 过期 / 开关关闭一律 401。
 *
 * JWT 用 node:crypto 现场签（与被测代码同一套原语），已知 secret，
 * 断言"同样的算法能过、换 secret 过不去"。
 *
 * 数据写在临时目录里，绝不碰 data/drive.json（见 test/e2e.js 开头那段）。
 */

const path = require('path');
const os = require('os');
const fs = require('fs');
const http = require('http');
const crypto = require('node:crypto');

/* ---------- 环境：必须在 require server.js 之前设好 ---------- */
const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'sunlight-ext-'));
process.env.DRIVE_DATA_DIR = TMP_DIR;
process.env.SITE_PASSWORD = 'pwd-for-ext-' + Date.now();
process.env.ADMIN_USERNAME = 'sunlight';
process.env.TOTP_SECRET = '';
process.env.TOTP_DISABLED = '0';
process.env.MAX_ATTEMPTS = '30';       // 别让测试自己被限流锁住
process.env.MAX_UPLOAD_MB = '1';
process.env.EXTERNAL_AUTH_ENABLED = '1';
const JWT_SECRET = 'ext-secret-for-test-' + Date.now();
process.env.EXTERNAL_JWT_SECRET = JWT_SECRET;
/* iss 用默认值 walksunlight-id —— 就是要测默认配置路径 */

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

/* ---------- JWT 小工具：现场签一个 token ---------- */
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

const stepupFor = (sub, did = 'dev-test') => signJwt(JWT_SECRET, {
  sub, did, typ: 'stepup', iss: 'walksunlight-id',
  exp: Math.floor(Date.now() / 1000) + 300
});

/* ---------- HTTP 小工具（对齐 test/e2e.js） ---------- */
let PORT = 0;

function req(method, url, { token, headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    const h = Object.assign({}, headers);
    if (token) h['Authorization'] = 'Bearer ' + token;
    const r = http.request({ port: PORT, method, path: url, headers: h, agent: false }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch (_) {}
        resolve({ status: res.statusCode, text, json });
      });
    });
    r.on('error', reject);
    r.end();
  });
}
const GET = (u, o) => req('GET', u, o);

/* 直接读临时库的 drive.json —— 影子用户落没落盘，以文件为准 */
function readUsers() {
  return Object.values(JSON.parse(fs.readFileSync(store.FILE, 'utf8')).users || {});
}

/* ================================================================ */
(async function main() {
  await require('../server.js').bootstrap();   // 建出站长（库里已有用户，影子账号不可能是 owner）

  const server = await new Promise(resolve => {
    const s = app.listen(0, () => resolve(s));
  });
  PORT = server.address().port;
  console.log(`临时数据目录 ${TMP_DIR}`);
  console.log(`测试实例端口 ${PORT}`);

  const BRAND_AVATAR = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==';
  const brandCalls = [];
  const brand = http.createServer((req, res) => {
    if (req.method === 'POST' && req.url === '/auth/introspect') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"active":true}');
      return;
    }
    if (req.method === 'GET' && req.url === '/avatars/idp_alice_0001') {
      res.writeHead(200, { 'content-type': 'image/png' });
      res.end(Buffer.from(BRAND_AVATAR.split(',')[1], 'base64'));
      return;
    }
    if (req.method === 'POST' && req.url === '/account/avatar') {
      let body = '';
      req.on('data', c => { body += c; });
      req.on('end', () => {
        brandCalls.push({ method: req.method, body });
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{"ok":true}');
      });
      return;
    }
    if (req.method === 'POST' && req.url === '/account/avatar/delete') {
      brandCalls.push({ method: req.method, body: '' });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"ok":true}');
      return;
    }
    res.writeHead(404).end();
  });
  await new Promise(resolve => brand.listen(0, resolve));
  CFG.externalIdUrl = `http://127.0.0.1:${brand.address().port}`;

  const ALICE = { sub: 'idp_alice_0001', email: 'alice@example.com' };
  const aliceJwt = signJwt(JWT_SECRET, claimsFor(ALICE.sub, ALICE.email));

  /* ================================================================
     1. 合法 JWT 首次访问：自动开影子账号
     ================================================================ */
  section('合法 JWT：直通 + 自动开影子账号');
  {
    const r = await GET('/api/tree', { token: aliceJwt });
    ck('带合法 JWT GET /api/tree 200', r.status, 200);

    const shadow = readUsers().find(u => u.externalId === ALICE.sub);
    ckTrue('drive.json 里出现了影子用户', shadow, readUsers().map(u => u.username));
    ck('影子用户 idp', shadow && shadow.idp, 'walksunlight');
    ck('username 取邮箱前缀', shadow && shadow.username, 'alice');
    ck('nickname 默认等于 username', shadow && shadow.nickname, 'alice');
    ck('角色是普通成员（不当站长）', shadow && shadow.role, 'member');
    ck('套餐是 free', shadow && shadow.plan, 'free');
    ck('没有本地密码哈希', shadow && shadow.pwHash, '');

    const me = await GET('/api/account', { token: aliceJwt });
    ck('影子用户能查自己账号 200', me.status, 200);
    ck('账号对外带 externalId（绑定状态可展示）', me.json.account.externalId, ALICE.sub);
    ck('品牌头像同步到云盘账号', me.json.account.avatar, BRAND_AVATAR);

    const storageBody = JSON.stringify({ region: 'oss-cn-hangzhou', bucket: 'fake-bucket', keyId: 'fakekeyid', keySecret: 'fakesecret1234567890', prefix: 'drive' });
    const blocked = await fetch(`http://127.0.0.1:${PORT}/api/account/storage`, {
      method: 'PUT',
      headers: { authorization: `Bearer ${aliceJwt}`, 'content-type': 'application/json' },
      body: storageBody
    });
    ck('品牌 JWT 裸 token 不再放行敏感存储', blocked.status, 403);
    ck('响应要求二次验证', (await blocked.json()).needStepup, true);

    const storage = await fetch(`http://127.0.0.1:${PORT}/api/account/storage`, {
      method: 'PUT',
      headers: {
        authorization: `Bearer ${aliceJwt}`,
        'content-type': 'application/json',
        'x-sunlight-stepup': stepupFor(ALICE.sub)
      },
      body: storageBody
    });
    const storageJson = await storage.json();
    ck('同用户同设备的 stepup 可进入存储校验', storage.status, 400);
    ck('存储校验走到 OSS 连接测试', (storageJson.error || '').includes('连接测试失败'), true);
  }

  /* ================================================================
     2. 同一 JWT 再来：复用同一个影子用户，不开第二个
     ================================================================ */
  section('同一 JWT 复用同一用户');
  {
    await GET('/api/tree', { token: aliceJwt });
    await GET('/api/account', { token: aliceJwt });
    const hits = readUsers().filter(u => u.externalId === ALICE.sub);
    ck('externalId 命中的用户只有一个', hits.length, 1);
  }

  section('品牌头像上传与清除同步');
  {
    const uploaded = await fetch(`http://127.0.0.1:${PORT}/api/account/avatar`, {
      method: 'POST',
      headers: { authorization: `Bearer ${aliceJwt}`, 'content-type': 'application/json' },
      body: JSON.stringify({ avatar: BRAND_AVATAR })
    });
    ck('网页更新头像成功', uploaded.status, 200);
    ck('更新同步调用中台', brandCalls.filter(c => c.method === 'POST').length, 1);

    const cleared = await fetch(`http://127.0.0.1:${PORT}/api/account/avatar/clear`, {
      method: 'POST', headers: { authorization: `Bearer ${aliceJwt}` }
    });
    ck('网页清除头像成功', cleared.status, 200);
    ck('清除同步调用中台', brandCalls.filter(c => c.method === 'POST').length, 2);
  }

  section('云盘本地关闭注册不影响品牌账号开户');
  {
    CFG.registrationOpen = false;
    const closedJwt = signJwt(JWT_SECRET, claimsFor('idp_closed_new', 'closed@example.com'));
    const r = await GET('/api/tree', { token: closedJwt });
    ck('品牌中台已接受的身份可首访云盘', r.status, 200);
    ck('创建对应影子账号', readUsers().some(u => u.externalId === 'idp_closed_new'), true);
    ck('已有品牌账号仍可登录', (await GET('/api/tree', { token: aliceJwt })).status, 200);
    const localSignup = await fetch(`http://127.0.0.1:${PORT}/api/signup`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'local-closed-user', password: 'closed-pass-123' })
    });
    ck('云盘本地注册仍关闭', localSignup.status, 403);
    CFG.registrationOpen = true;
  }

  /* ================================================================
     3. 各种"不该过"的 token：一律 401，且响应形状不变
     ================================================================ */
  section('拒绝路径');
  {
    /* 响应形状：{ ok:false, error } —— 与本地会话失效那条 401 一致 */
    const wrongSecret = signJwt('another-secret-' + Date.now(), claimsFor(ALICE.sub, ALICE.email));
    const r1 = await GET('/api/tree', { token: wrongSecret });
    ck('错 secret 签的 JWT 401', r1.status, 401);
    ck('401 带 error 文案', typeof r1.json.error, 'string');
    ck('影子用户没有因此多出来', readUsers().filter(u => u.externalId === ALICE.sub).length, 1);

    const expired = signJwt(JWT_SECRET, claimsFor('idp_ghost', 'ghost@example.com', Math.floor(Date.now() / 1000) - 60));
    ck('过期 token 401', (await GET('/api/tree', { token: expired })).status, 401);

    /* 只剩 2 秒寿命 —— 落在 5 秒容差里，同样要拒，防时钟偏移被钻 */
    const almost = signJwt(JWT_SECRET, claimsFor('idp_ghost', 'ghost@example.com', Math.floor(Date.now() / 1000) + 2));
    ck('临期（容差内）token 401', (await GET('/api/tree', { token: almost })).status, 401);

    const wrongIss = signJwt(JWT_SECRET, Object.assign(claimsFor('idp_ghost', 'ghost@example.com'), { iss: 'someone-else' }));
    ck('iss 不对 401', (await GET('/api/tree', { token: wrongIss })).status, 401);

    ck('过期/错 iss 都没开出幽灵用户',
      readUsers().some(u => (u.externalId || '').startsWith('idp_ghost')), false);

    ck('畸形 token（三段不全）401', (await GET('/api/tree', { token: 'not-a-jwt' })).status, 401);

    /* 开关关掉：同一进程里临时把 CFG 拧过去（env 在 require 时已定型，
       这里测的是运行时开关语义），测完恢复 */
    CFG.externalAuthEnabled = false;
    ck('EXTERNAL_AUTH_ENABLED=0 时合法 JWT 也 401', (await GET('/api/tree', { token: aliceJwt })).status, 401);
    CFG.externalAuthEnabled = true;
    ck('开关恢复后重新放行', (await GET('/api/tree', { token: aliceJwt })).status, 200);
  }

  /* ================================================================
     4. 邮箱前缀撞本地已有用户名：自动追加序号
     ================================================================ */
  section('用户名冲突自动加序号');
  {
    /* 先造一个本地用户占住 'moon'（走 mutate 串行队列，与影子开户同一条道） */
    await store.mutate(s => users.create(s, { username: 'moon', password: 'moon-password-123' }));
    ck('本地用户 moon 已存在', !!users.byUsername(store.get(), 'moon'), true);

    const jwt = signJwt(JWT_SECRET, claimsFor('idp_moon_0001', 'moon@example.com'));
    const r = await GET('/api/tree', { token: jwt });
    ck('冲突也不挡登录 200', r.status, 200);

    const shadow = readUsers().find(u => u.externalId === 'idp_moon_0001');
    ck('影子用户名自动追加序号', shadow && shadow.username, 'moon-2');
    ck('本地用户的 username 没被改动', users.byUsername(store.get(), 'moon') !== null, true);

    /* 再撞一次：moon-2 也被占了，就该是 moon-3 */
    const jwt2 = signJwt(JWT_SECRET, claimsFor('idp_moon_0002', 'moon@example.com'));
    await GET('/api/tree', { token: jwt2 });
    const shadow2 = readUsers().find(u => u.externalId === 'idp_moon_0002');
    ck('连续冲突继续加号', shadow2 && shadow2.username, 'moon-3');
  }

  /* ================================================================
     5. 影子用户的隔离性：只看得到自己的文件
     ================================================================ */
  section('影子用户之间互不可见');
  {
    const mk = await new Promise((resolve, reject) => {
      const payload = Buffer.from(JSON.stringify({ name: 'alice 私有', parent: null }));
      const r = http.request({
        port: PORT, method: 'POST', path: '/api/folder', agent: false,
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': payload.length,
          'Authorization': 'Bearer ' + aliceJwt
        }
      }, res => {
        const chunks = [];
        res.on('data', c => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode, json: JSON.parse(Buffer.concat(chunks).toString('utf8')) }));
      });
      r.on('error', reject);
      r.end(payload);
    });
    ck('影子用户能建文件夹 200', mk.status, 200);

    const bobJwt = signJwt(JWT_SECRET, claimsFor('idp_bob_0001', 'bob@example.com'));
    const bobTree = await GET('/api/tree', { token: bobJwt });
    ck('另一个影子用户进来是空盘', bobTree.json.children.length, 0);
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
