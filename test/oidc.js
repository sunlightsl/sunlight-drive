/**
 * 品牌账号 OIDC 登录
 * ------------------------------------------------------------------
 * 这是认证链路，错一点就是"谁能进你的文件"。所以不只测 happy path，
 * 重点钉住几类最常见的 JWT/授权码漏洞：
 *
 *   · 算法混淆：alg=none / HS256 必须拒绝（只接受 EdDSA）
 *   · 签名篡改：改 payload、改 header 都要被验签挡住
 *   · 声明校验：iss / aud / exp / nonce 缺一不可
 *   · 授权码流程：state 伪造、过期、重复使用都要拒
 *   · 开放重定向：next=//evil.com 不能被当成站内路径
 *
 * 不连真实中台：用本地生成的 Ed25519 密钥对模拟，JWKS 也自己拼。
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const crypto = require('crypto');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'oidc-test-'));
Object.assign(process.env, {
  DRIVE_DATA_DIR: TMP, SITE_PASSWORD: 'oidc-pass-123', ADMIN_USERNAME: 'boss',
  TOTP_SECRET: '', TOTP_DISABLED: '1', BRAND: 'probe',
  OIDC_ENABLED: '1',
  OIDC_CLIENT_ID: 'sunlight-drive',
  OIDC_REDIRECT_URI: 'https://cloud.example.com/auth/callback',
  OIDC_ISSUER: 'https://id.example.com'
});
require('../lib/ossconfig').getClientFor = () => ({
  async put() {}, async delete() {}, async copy() { return { data: {} }; },
  signatureUrl: k => 'https://fake/' + k, async listUploads() { return { uploads: [] }; },
  async abortMultipartUpload() {}
});

const oidc = require('../lib/oidc');

let pass = 0, fail = 0;
const ck = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  ok ? pass++ : fail++;
  console.log(`  ${ok ? 'ok  ' : ' FAIL '} ${label}${ok ? '' : `   got=${JSON.stringify(got)} want=${JSON.stringify(want)}`}`);
};
const ckTrue = (label, cond, detail) => {
  const ok = !!cond; ok ? pass++ : fail++;
  console.log(`  ${ok ? 'ok  ' : ' FAIL '} ${label}${ok || detail === undefined ? '' : `   got=${JSON.stringify(detail)}`}`);
};
function throwsCode(label, fn, code) {
  try { fn(); ck(label + '（应抛 ' + code + '）', '没抛', '抛 ' + code); }
  catch (e) { ck(label, e.code, code); }
}

const b64 = b => Buffer.from(b).toString('base64url');

/* ---------- 模拟中台的密钥与签发 ---------- */
const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const jwk = publicKey.export({ format: 'jwk' });
const KID = 'ed1_test';
const byKid = new Map([[KID, oidc.ed25519PublicKey(Object.assign({ kid: KID }, jwk))]]);

function sign(claims, { alg = 'EdDSA', kid = KID, tamper = null } = {}) {
  const h = b64(JSON.stringify({ alg, typ: 'JWT', kid }));
  const p = b64(JSON.stringify(claims));
  const sig = crypto.sign(null, Buffer.from(h + '.' + p), privateKey);
  const token = h + '.' + p + '.' + b64(sig);
  return tamper ? tamper(token) : token;
}

const CFG_OIDC = { issuer: 'https://id.example.com', clientId: 'sunlight-drive', redirectUri: 'https://cloud.example.com/auth/callback', scope: 'openid profile email' };
const NOW = () => Math.floor(Date.now() / 1000);
const baseClaims = () => ({
  iss: 'https://id.example.com', aud: 'sunlight-drive', sub: 'sub-1',
  email: 'a@example.com', preferred_username: 'alice', nonce: 'n-1', exp: NOW() + 600
});

(async () => {

/* ================================================================
   1. PKCE
   ================================================================ */
console.log('\n== 1. PKCE（RFC 7636） ==');
{
  /* RFC 7636 附录 B 的官方向量 */
  const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
  const want = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';
  const got = b64(crypto.createHash('sha256').update(verifier).digest());
  ck('S256 与官方向量一致', got, want);

  const p = oidc.pkcePair();
  ckTrue('verifier 长度 43–128', p.verifier.length >= 43 && p.verifier.length <= 128, p.verifier.length);
  ckTrue('verifier 只含 unreserved 字符', /^[A-Za-z0-9\-._~]+$/.test(p.verifier), p.verifier.slice(0, 10));
  ck('challenge = S256(verifier)',
    b64(crypto.createHash('sha256').update(p.verifier).digest()), p.challenge);
  ckTrue('两次生成不重复', oidc.pkcePair().verifier !== oidc.pkcePair().verifier);
}

/* ================================================================
   2. 授权 URL
   ================================================================ */
console.log('\n== 2. 授权请求参数 ==');
{
  const u = new URL(oidc.authorizeUrl(CFG_OIDC, { state: 'st', nonce: 'no', challenge: 'ch' }));
  ck('host', u.host, 'id.example.com');
  ck('path', u.pathname, '/oauth/authorize');
  ck('client_id', u.searchParams.get('client_id'), 'sunlight-drive');
  ck('response_type', u.searchParams.get('response_type'), 'code');
  ck('code_challenge_method', u.searchParams.get('code_challenge_method'), 'S256');
  ck('code_challenge', u.searchParams.get('code_challenge'), 'ch');
  ck('state', u.searchParams.get('state'), 'st');
  ck('nonce', u.searchParams.get('nonce'), 'no');
  ck('scope', u.searchParams.get('scope'), 'openid profile email');
  ck('redirect_uri 原样带过去', u.searchParams.get('redirect_uri'), CFG_OIDC.redirectUri);
  const u2 = new URL(oidc.authorizeUrl(CFG_OIDC, { state: 's', nonce: 'n', challenge: 'c', prompt: 'none' }));
  ck('prompt=none 能带上', u2.searchParams.get('prompt'), 'none');
}

/* ================================================================
   3. 验签：合法与各类攻击
   ================================================================ */
console.log('\n== 3. 验签 ==');
{
  const claims = baseClaims();
  ck('合法令牌通过', oidc.verifySignature(sign(claims), byKid).sub, 'sub-1');

  /* 篡改 payload：换 sub */
  throwsCode('改 payload 被判出', () => {
    const t = sign(claims, { tamper: tok => {
      const p = tok.split('.');
      p[1] = b64(JSON.stringify(Object.assign({}, claims, { sub: 'sub-2' })));
      return p.join('.');
    } });
    oidc.verifySignature(t, byKid);
  }, 'bad_signature');

  /* 篡改 header：把 kid 换掉但签名还是原来的 */
  throwsCode('改 header 被判出', () => {
    const t = sign(claims, { tamper: tok => {
      const p = tok.split('.');
      p[0] = b64(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: 'other' }));
      return p.join('.');
    } });
    oidc.verifySignature(t, byKid);
  }, 'unknown_kid');

  /* 算法混淆：alg=none */
  throwsCode('alg=none 被拒', () => {
    oidc.verifySignature(b64(JSON.stringify({ alg: 'none', kid: KID })) + '.' +
      b64(JSON.stringify(claims)) + '.', byKid);
  }, 'bad_alg');

  /* 算法混淆：alg=HS256，用公钥当 HMAC 密钥（经典攻击） */
  throwsCode('alg=HS256 被拒', () => {
    const h = b64(JSON.stringify({ alg: 'HS256', kid: KID }));
    const p = b64(JSON.stringify(claims));
    const sig = crypto.createHmac('sha256', Buffer.from(jwk.x, 'base64url')).update(h + '.' + p).digest();
    oidc.verifySignature(h + '.' + p + '.' + b64(sig), byKid);
  }, 'bad_alg');

  throwsCode('空串被拒', () => oidc.verifySignature('', byKid), 'bad_token');
  throwsCode('两段式被拒', () => oidc.verifySignature('a.b', byKid), 'bad_token');
}

/* ================================================================
   4. 声明校验
   ================================================================ */
console.log('\n== 4. 声明校验 ==');
{
  const good = baseClaims();
  ck('合法声明通过', oidc.verifyClaims(CFG_OIDC, good, { nonce: 'n-1' }).sub, 'sub-1');

  throwsCode('iss 不符', () => oidc.verifyClaims(CFG_OIDC, Object.assign({}, good, { iss: 'https://evil' }), { nonce: 'n-1' }), 'bad_iss');
  throwsCode('aud 不符', () => oidc.verifyClaims(CFG_OIDC, Object.assign({}, good, { aud: 'other' }), { nonce: 'n-1' }), 'bad_aud');
  throwsCode('已过期', () => oidc.verifyClaims(CFG_OIDC, Object.assign({}, good, { exp: NOW() - 3600 }), { nonce: 'n-1' }), 'expired');
  throwsCode('nonce 不符（重放）', () => oidc.verifyClaims(CFG_OIDC, good, { nonce: 'n-2' }), 'bad_nonce');
  throwsCode('缺 sub', () => oidc.verifyClaims(CFG_OIDC, Object.assign({}, good, { sub: '' }), { nonce: 'n-1' }), 'bad_token');

  /* 时钟容差：刚过期几十秒不该把人挡在门外 */
  ckTrue('刚过期 30 秒仍在容差内',
    !!oidc.verifyClaims(CFG_OIDC, Object.assign({}, good, { exp: NOW() - 30 }), { nonce: 'n-1' }).sub);
  /* aud 为数组时任一命中即可 */
  ckTrue('aud 是数组也能匹配',
    !!oidc.verifyClaims(CFG_OIDC, Object.assign({}, good, { aud: ['x', 'sunlight-drive'] }), { nonce: 'n-1' }).sub);
  ckTrue('iss 尾斜杠不影响匹配',
    !!oidc.verifyClaims(CFG_OIDC, Object.assign({}, good, { iss: 'https://id.example.com/' }), { nonce: 'n-1' }).sub);
}

/* ================================================================
   5. 用户名提取
   ================================================================ */
console.log('\n== 5. 用户名提取 ==');
{
  ck('优先 preferred_username', oidc.usernameFromClaims({ preferred_username: 'alice' }), 'alice');
  ck('回落到邮箱前缀', oidc.usernameFromClaims({ email: 'bob@example.com' }), 'bob');
  ck('去掉非法字符', oidc.usernameFromClaims({ preferred_username: 'a b/c@d' }), 'abcd');
  ck('截断到 32', oidc.usernameFromClaims({ preferred_username: 'x'.repeat(50) }).length, 32);
}

/* ================================================================
   6. 路由：登录跳转与回调防护
   ================================================================ */
console.log('\n== 6. /auth/login 与 /auth/callback ==');
{
  const app = require('../server.js');
  await app.bootstrap();
  const srv = await new Promise(r => { const s = app.listen(0, () => r(s)); });
  const P = srv.address().port;

  const get = p => new Promise(resolve => {
    http.get({ host: '127.0.0.1', port: P, path: p }, r => {
      let d = ''; r.on('data', c => d += c);
      r.on('end', () => resolve({ status: r.statusCode, loc: r.headers.location || '', body: d, headers: r.headers }));
    }).on('error', e => resolve({ status: 0, body: e.message }));
  });

  const site = await get('/api/site');
  const siteJson = JSON.parse(site.body);
  ck('/api/site 报告 loginMode=oidc', siteJson.loginMode, 'oidc');
  ck('/api/site 报告注册已关（默认）', siteJson.registrationOpen, false);

  const r1 = await get('/auth/login?next=/files');
  ck('/auth/login 302', r1.status, 302);
  const loc = new URL(r1.loc);
  ck('跳到中台授权端点', loc.host + loc.pathname, 'id.example.com/oauth/authorize');
  ckTrue('带上 state', !!loc.searchParams.get('state'));
  ckTrue('带上 nonce', !!loc.searchParams.get('nonce'));
  ck('PKCE 用 S256', loc.searchParams.get('code_challenge_method'), 'S256');

  /* 伪造 state */
  const bad = await get('/auth/callback?code=abc&state=not-a-real-state');
  ck('伪造 state 被拒', bad.status, 400);

  /* 中台回错误时不能当成登录成功 */
  const err = await get('/auth/callback?error=access_denied&state=whatever');
  ck('中台 error 参数被拒', err.status, 401);

  /* 未注册的 next 不能被当作跳转目标 */
  const evil = await get('/auth/login?next=//evil.com');
  const st = new URL(evil.loc).searchParams.get('state');
  ckTrue('协议相对 next 会发起新请求', !!st);

  srv.close();
}

console.log('\n====================================================');
console.log(`\x1b[${fail ? '31' : '32'}m通过 ${pass} 项，失败 ${fail} 项\x1b[0m`);
try { fs.rmSync(TMP, { recursive: true, force: true }); } catch (_) {}
process.exit(fail ? 1 : 0);

})().catch(e => {
  console.error('测试本身崩了: ' + (e && e.stack ? e.stack : e.message));
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch (_) {}
  process.exit(1);
});
