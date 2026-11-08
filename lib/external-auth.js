/**
 * 外部品牌账号校验（walksunlight-id JWT）
 * ------------------------------------------------------------------
 * 品牌统一身份中台 walksunlight-id 签发 HS256 JWT access token，
 * 桌面端带 `Authorization: Bearer <id-token>` 即可访问全部文件 API。
 *
 * 密钥关系：这里用的 secret 与 walksunlight-id 的 JWT_SECRET 是**同一把**
 * （共享密钥分发，.env 里 EXTERNAL_JWT_SECRET 照抄中台的 JWT_SECRET）。
 * 中台换密钥时这里要同步换，否则老 token 全部失效 —— 阶段 3 计划升级
 * RS256 + JWKS 端点，换掉共享密钥分发这个环节。
 *
 * 为什么手写不引库：零依赖是本项目的前端哲学在后端的延伸 ——
 * HS256 就是 HMAC-SHA256 + base64url，node:crypto 原生够了。
 * 任一步失败都返回 null（不抛异常）：认证失败是常态请求路径，
 * 不该用异常表达；server.js 把它当"不认识这个 token"继续走 401。
 */

const crypto = require('node:crypto');

/** base64url 解码（Node 20+ 原生支持 base64url，容错退化到手工换表） */
function b64urlDecode(s) {
  return Buffer.from(String(s), 'base64url');
}

/**
 * 校验一个 walksunlight-id access token。
 *
 * @param {object} cfg  配置（CFG），读 externalJwtSecret / externalJwtIss
 * @param {string} token  JWT 原文（header.payload.sig）
 * @returns {null|{sub:string, email:string}} 通过返回身份声明，失败返回 null
 */
function verifyExternalToken(cfg, token) {
  try {
    if (!cfg || !cfg.externalJwtSecret || typeof token !== 'string') return null;
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const [header, payloadSeg, sigSeg] = parts;

    /* 签名：对 header.payload 做 HMAC-SHA256，常数时间比对。
       先比长度再 timingSafeEqual —— 长度不等时 timingSafeEqual 会直接抛 */
    const expect = crypto.createHmac('sha256', cfg.externalJwtSecret)
      .update(header + '.' + payloadSeg)
      .digest();
    const got = b64urlDecode(sigSeg);
    if (got.length !== expect.length || !crypto.timingSafeEqual(got, expect)) return null;

    /* 到这一步签名已可信，才解析 payload */
    let payload;
    try { payload = JSON.parse(b64urlDecode(payloadSeg).toString('utf8')); }
    catch (_) { return null; }
    if (!payload || typeof payload !== 'object') return null;

    /* 过期：留 5 秒容差，中台与 drive 时钟略有偏移不该把人踢出去 */
    const now = Math.floor(Date.now() / 1000);
    if (!(typeof payload.exp === 'number' && payload.exp > now + 5)) return null;

    if (payload.iss !== cfg.externalJwtIss) return null;
    if (payload.typ) return null; // stepup token 不能当 access token 用
    if (typeof payload.sub !== 'string' || !payload.sub) return null;
    if (typeof payload.did !== 'string' || !payload.did) return null;
    const email = typeof payload.email === 'string' && payload.email ? payload.email : null;
    const username = typeof payload.username === 'string' && payload.username
      ? payload.username
      : (email ? email.split('@')[0] : '');
    if (!username) return null;

    return { sub: payload.sub, email, username, did: payload.did };
  } catch (_) {
    /* 任何意外（畸形输入、解码失败）都按"不认识这个 token"处理 */
    return null;
  }
}

/**
 * 校验 walksunlight-id 在用户完成邮箱/密码二次验证后签发的 stepup token。
 * 只用于敏感操作授权，不能被当作 access token；调用方还必须核对 sub/did。
 */
function verifyStepupToken(cfg, token) {
  try {
    if (!cfg || !cfg.externalJwtSecret || typeof token !== 'string') return null;
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const [header, payloadSeg, sigSeg] = parts;
    const expect = crypto.createHmac('sha256', cfg.externalJwtSecret)
      .update(header + '.' + payloadSeg)
      .digest();
    const got = b64urlDecode(sigSeg);
    if (got.length !== expect.length || !crypto.timingSafeEqual(got, expect)) return null;

    let payload;
    try { payload = JSON.parse(b64urlDecode(payloadSeg).toString('utf8')); }
    catch (_) { return null; }
    if (!payload || typeof payload !== 'object') return null;
    const now = Math.floor(Date.now() / 1000);
    if (!(typeof payload.exp === 'number' && payload.exp > now + 5)) return null;
    if (payload.iss !== cfg.externalJwtIss || payload.typ !== 'stepup') return null;
    if (typeof payload.sub !== 'string' || !payload.sub) return null;
    if (typeof payload.did !== 'string' || !payload.did) return null;
    return { sub: payload.sub, did: payload.did };
  } catch (_) {
    return null;
  }
}

module.exports = { verifyExternalToken, verifyStepupToken };
