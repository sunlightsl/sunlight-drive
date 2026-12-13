/**
 * 品牌账号 OIDC 客户端（授权码 + PKCE + EdDSA 验签）
 * ------------------------------------------------------------------
 * 为什么走 OIDC 而不是继续用共享密钥的 HS256：
 *
 *   1. 共享密钥意味着"任何拿到它的服务都能伪造任意用户"，轮换要全体同步。
 *      OIDC 用 Ed25519 非对称签名，本服务只持公钥，没有伪造能力。
 *   2. 品牌中台已经把 OIDC 提供方做完了（discovery + JWKS + PKCE），
 *      私有 HS256 接口按他们的文档是给"存量软件兼容"的。
 *   3. 网页端要的是 BFF：浏览器不持有品牌令牌。授权码在后端换令牌，
 *      换完立刻换成本服务自己的会话票，品牌令牌不出后端。
 *
 * 零依赖：S256 = sha256，Ed25519 = node:crypto 原生 verify，
 * JWKS 的 OKP 公钥按 RFC 8037 拼成 SPKI DER 再喂给 createPublicKey。
 *
 * 设计上只做协议，不碰业务：不知道用户表、不写会话。
 * 这样它能被单独测（见 test/oidc.js），也能被别处复用。
 */

const crypto = require('node:crypto');

const b64url = buf => Buffer.from(buf).toString('base64url');

/** 时钟容差（秒）。中台与本站时间略有偏差不该把人挡在门外 */
const CLOCK_SKEW = 60;

/* ================================================================
   PKCE
   ================================================================ */

/** 生成 code_verifier / code_challenge（S256）。RFC 7636 §4 */
function pkcePair() {
  /* 32 字节随机 → 43 字符 base64url，落在 RFC 要求的 43–128 之间 */
  const verifier = b64url(crypto.randomBytes(32));
  const challenge = b64url(crypto.createHash('sha256').update(verifier).digest());
  return { verifier, challenge };
}

/** state / nonce 这类一次性值 */
function randomToken(bytes = 16) {
  return b64url(crypto.randomBytes(bytes));
}

/* ================================================================
   授权请求
   ================================================================ */

function authorizeUrl(cfg, { state, nonce, challenge, prompt }) {
  const u = new URL(cfg.issuer.replace(/\/+$/, '') + '/oauth/authorize');
  u.searchParams.set('client_id', cfg.clientId);
  u.searchParams.set('redirect_uri', cfg.redirectUri);
  u.searchParams.set('response_type', 'code');
  u.searchParams.set('scope', cfg.scope || 'openid profile email');
  u.searchParams.set('state', state);
  u.searchParams.set('nonce', nonce);
  u.searchParams.set('code_challenge', challenge);
  u.searchParams.set('code_challenge_method', 'S256');
  /* prompt=none 用于静默续期：用户在中台还保持着 SSO 会话时不弹任何页面 */
  if (prompt) u.searchParams.set('prompt', prompt);
  return u.toString();
}

/**
 * 调 /oauth/token。
 *
 * RFC 6749 §4.1.3 规定请求体是 application/x-www-form-urlencoded，
 * 但这个中台的实现收的是 JSON（表单会回 `invalid_request: malformed JSON body`）。
 * 先按它的实现发 JSON；万一它以后改回标准，再自动退回表单重试一次。
 * 两种情况都验过：JSON → invalid_grant（说明格式对），表单 → malformed JSON body。
 */
async function tokenRequest(cfg, params) {
  const url = cfg.issuer.replace(/\/+$/, '') + '/oauth/token';

  const send = (body, contentType) => fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': contentType, Accept: 'application/json' },
    body
  });

  const readJson = async res => {
    const text = await res.text();
    try { return JSON.parse(text); }
    catch (_) { return { error: 'bad_response', error_description: '令牌端点返回的不是 JSON' }; }
  };

  let res = await send(JSON.stringify(params), 'application/json');
  let data = await readJson(res);

  const looksLikeFormRejected = !res.ok && data &&
    data.error === 'invalid_request' && /malformed JSON/i.test(data.error_description || '');
  if (looksLikeFormRejected) {
    res = await send(new URLSearchParams(params).toString(), 'application/x-www-form-urlencoded');
    data = await readJson(res);
  }

  if (!res.ok) {
    throw oidcError(
      data.error_description || data.error || ('令牌请求失败（HTTP ' + res.status + '）'),
      data.error || 'token_failed'
    );
  }
  return data;
}

/* ================================================================
   换取令牌（后端做，verifier 不下发浏览器）
   ================================================================ */

async function exchangeCode(cfg, { code, verifier }) {
  const data = await tokenRequest(cfg, {
    grant_type: 'authorization_code',
    code: String(code),
    redirect_uri: cfg.redirectUri,
    client_id: cfg.clientId,
    code_verifier: verifier
  });
  if (!data.id_token) throw oidcError('令牌响应里没有 id_token', 'bad_response');
  return data;
}

/** 刷新令牌。BFF 里 refresh_token 只存后端，浏览器永远拿不到 */
async function refreshTokens(cfg, refreshToken) {
  return tokenRequest(cfg, {
    grant_type: 'refresh_token',
    refresh_token: String(refreshToken),
    client_id: cfg.clientId
  });
}

/* ================================================================
   JWKS 与验签
   ================================================================ */

/** 按 RFC 8037 把 OKP(Ed25519) 公钥拼成 SPKI DER */
function ed25519PublicKey(jwk) {
  if (!jwk || jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519') {
    throw oidcError('不支持的公钥类型（只接受 Ed25519）', 'bad_key');
  }
  const raw = Buffer.from(String(jwk.x || ''), 'base64url');
  if (raw.length !== 32) throw oidcError('Ed25519 公钥长度不是 32 字节', 'bad_key');
  /* SubjectPublicKeyInfo 前缀：30 2a 30 05 06 03 2b 65 70 03 21 00 */
  const der = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), raw]);
  return crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
}

/* JWKS 缓存：按 kid 存 KeyObject。轮换密钥时未命中会强制重拉一次 */
const JWKS_TTL_MS = 30 * 60 * 1000;
const _jwks = new Map(); // issuer -> { at, byKid: Map }

async function loadJwks(cfg, { force = false } = {}) {
  const issuer = cfg.issuer.replace(/\/+$/, '');
  const hit = _jwks.get(issuer);
  if (!force && hit && Date.now() - hit.at < JWKS_TTL_MS) return hit.byKid;

  const res = await fetch(issuer + '/oauth/jwks', { headers: { Accept: 'application/json' } });
  if (!res.ok) throw oidcError('拉取 JWKS 失败（HTTP ' + res.status + '）', 'jwks_failed');
  const data = await res.json();
  const byKid = new Map();
  for (const jwk of (data.keys || [])) {
    try { byKid.set(jwk.kid || '', ed25519PublicKey(jwk)); }
    catch (_) { /* 跳过不是 Ed25519 的键，别因为它整份 JWKS 不可用 */ }
  }
  if (!byKid.size) throw oidcError('JWKS 里没有可用的 Ed25519 公钥', 'jwks_failed');
  _jwks.set(issuer, { at: Date.now(), byKid });
  return byKid;
}

function decodeJsonSegment(seg) {
  try { return JSON.parse(Buffer.from(String(seg), 'base64url').toString('utf8')); }
  catch (_) { return null; }
}

/**
 * 验一个 JWT 的签名并返回 payload。
 * 只做密码学部分，声明校验在 verifyClaims 里（调用方可能只想要 payload）。
 */
function verifySignature(token, byKid) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) throw oidcError('令牌格式不对', 'bad_token');

  const header = decodeJsonSegment(parts[0]);
  if (!header) throw oidcError('令牌头不是合法 JSON', 'bad_token');
  /* 明确拒绝 none / HS256：算法混淆是 JWT 最常见的那类漏洞 */
  if (header.alg !== 'EdDSA') throw oidcError('令牌算法不是 EdDSA', 'bad_alg');

  const key = byKid.get(header.kid || '');
  if (!key) throw oidcError('找不到匹配的签名密钥（kid=' + (header.kid || '空') + '）', 'unknown_kid');

  const signingInput = Buffer.from(parts[0] + '.' + parts[1]);
  const sig = Buffer.from(parts[2], 'base64url');
  if (!crypto.verify(null, signingInput, key, sig)) {
    throw oidcError('令牌签名校验失败', 'bad_signature');
  }

  const payload = decodeJsonSegment(parts[1]);
  if (!payload || typeof payload !== 'object') throw oidcError('令牌负载不是合法 JSON', 'bad_token');
  return payload;
}

/** 校验 iss / aud / exp / nonce。缺一不可 */
function verifyClaims(cfg, claims, { nonce } = {}) {
  const now = Math.floor(Date.now() / 1000);
  const wantIss = cfg.issuer.replace(/\/+$/, '');
  const gotIss = String(claims.iss || '').replace(/\/+$/, '');
  if (gotIss !== wantIss) throw oidcError('签发方不匹配', 'bad_iss');

  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!aud.includes(cfg.clientId)) throw oidcError('受众（aud）不匹配', 'bad_aud');

  if (typeof claims.exp !== 'number' || claims.exp + CLOCK_SKEW < now) {
    throw oidcError('令牌已过期', 'expired');
  }
  if (nonce !== undefined && claims.nonce !== nonce) {
    throw oidcError('nonce 不匹配（可能是重放）', 'bad_nonce');
  }
  if (typeof claims.sub !== 'string' || !claims.sub) {
    throw oidcError('令牌里没有 sub', 'bad_token');
  }
  return claims;
}

/**
 * 一步到位：验签 + 校验声明，返回 claims。
 * kid 未命中时重拉一次 JWKS —— 中台轮换密钥后不用重启本站。
 */
async function verifyIdToken(cfg, token, { nonce } = {}) {
  let byKid = await loadJwks(cfg);
  let claims;
  try {
    claims = verifySignature(token, byKid);
  } catch (e) {
    if (e.code !== 'unknown_kid') throw e;
    byKid = await loadJwks(cfg, { force: true });
    claims = verifySignature(token, byKid);
  }
  return verifyClaims(cfg, claims, { nonce });
}

/** 从 claims 里取一个能当用户名用的值 */
function usernameFromClaims(claims) {
  const raw = claims.preferred_username || claims.username ||
    (claims.email ? String(claims.email).split('@')[0] : '');
  return String(raw || '').replace(/[^a-zA-Z0-9._-]/g, '').slice(0, 32);
}

/* ================================================================
   工具
   ================================================================ */

function oidcError(message, code) {
  const e = new Error(message);
  e.code = code || 'oidc_error';
  e.status = 401;
  return e;
}

/** 测试用：清掉 JWKS 缓存 */
function _resetJwks() { _jwks.clear(); }

module.exports = {
  pkcePair, randomToken, authorizeUrl,
  exchangeCode, refreshTokens,
  loadJwks, ed25519PublicKey, verifySignature, verifyClaims, verifyIdToken,
  usernameFromClaims,
  _resetJwks, CLOCK_SKEW
};
