#!/usr/bin/env node
/**
 * 上线前自检：读 .env.production，把「配错了要花半小时才能查出来」的项逐条报出来。
 *
 * 用法（在 asset-downloader 根目录）：
 *   node deploy/preflight.js
 *   node deploy/preflight.js /opt/asset-downloader/.env.production \
 *                            /opt/walksunlight-id/.env.production
 *   ID_ENV=/opt/walksunlight-id/.env.production node deploy/preflight.js
 *
 * 第二个参数（id 的 env 文件）给了就做**密钥一致性**检查：
 * drive 的 EXTERNAL_JWT_SECRET 必须与 id 的 JWT_SECRET 逐字节相同。
 * 这是今晚最容易出错、且报错最不直观的一项 —— 不一致时 drive 只会回 401，
 * 而 401 在客户端看起来和「token 过期」一模一样。
 *
 * 只读，不改任何文件。退出码 0 = 可以启动；1 = 有必须修的问题。
 */
'use strict';

const fs = require('fs');
const path = require('path');

const args = process.argv.slice(2);
const driveEnvPath = args[0] || path.join(__dirname, '..', '.env.production');
const idEnvPath = args[1] || process.env.ID_ENV || '';

const errors = [];
const warnings = [];
const oks = [];

const fail = (m) => errors.push(m);
const warn = (m) => warnings.push(m);
const ok = (m) => oks.push(m);

/** .env 解析：与 lib/config.js 的 loadDotEnv 保持同一套规则（去引号、忽略注释） */
function parseEnv(text) {
  const out = {};
  for (const raw of text.split(/\r?\n/)) {
    const s = raw.trim();
    if (!s || s.startsWith('#')) continue;
    const i = s.indexOf('=');
    if (i < 1) continue;
    const k = s.slice(0, i).trim();
    let v = s.slice(i + 1).trim();
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
      v = v.slice(1, -1);
    }
    out[k] = v;
  }
  return out;
}

function readEnvFile(p, label) {
  if (!fs.existsSync(p)) {
    fail(`${label} 不存在：${p}`);
    return null;
  }
  const text = fs.readFileSync(p, 'utf8');
  const env = parseEnv(text);
  // 权限：.env 里有共享密钥，同机其他账号不该读得到。
  // Windows 上 POSIX 位没有意义（NTFS 的 chmod 只映射只读位），直接跳过。
  if (process.platform === 'win32') {
    ok(`${label} 权限检查跳过（Windows 无 POSIX 位；上传到服务器后 chmod 600）`);
  } else {
    try {
      const mode = fs.statSync(p).mode & 0o777;
      if (mode & 0o077) {
        warn(`${label} 权限是 ${mode.toString(8)}，应为 600（chmod 600 ${p}）`);
      } else {
        ok(`${label} 权限 ${mode.toString(8)}`);
      }
    } catch (_) { /* stat 失败不影响结论 */ }
  }
  if (text.includes('\uFFFD')) warn(`${label} 含非法 UTF-8 字节，解析结果可能不对`);
  return env;
}

const E = readEnvFile(driveEnvPath, 'drive .env.production');
if (!E) report();

/* ---------- 必填 ---------- */
const required = ['PORT', 'EXTERNAL_AUTH_ENABLED', 'EXTERNAL_JWT_SECRET', 'SHARE_BASE_URL', 'TRUST_PROXY'];
for (const k of required) {
  if (!E[k]) fail(`缺少 ${k}`);
}

/* ---------- 端口 ---------- */
if (E.PORT) {
  const port = Number(E.PORT);
  if (!Number.isInteger(port) || port < 1 || port > 65535) fail(`PORT 非法：${E.PORT}`);
  else if (port === 3000) warn('PORT=3000 是代码默认值；现网反代指向 3100，端口不一致会导致 502');
  else ok(`PORT=${port}（反代要指向 127.0.0.1:${port}）`);
}

/* ---------- 共享密钥 ---------- */
const secret = E.EXTERNAL_JWT_SECRET || '';
const WEAK = ['dev-secret-change-me', 'secret', 'changeme', 'change-me', 'password', 'test'];
if (!secret) {
  fail('EXTERNAL_JWT_SECRET 为空 → 外部登录一律 401（即使 EXTERNAL_AUTH_ENABLED=1）');
} else if (WEAK.includes(secret.toLowerCase())) {
  fail(`EXTERNAL_JWT_SECRET 是已知弱值「${secret}」`);
} else if (secret.length < 32) {
  fail(`EXTERNAL_JWT_SECRET 只有 ${secret.length} 字符，至少 32（HS256 的密钥强度就是熵本身）`);
} else if (!/^[A-Za-z0-9+/=_-]+$/.test(secret)) {
  warn('EXTERNAL_JWT_SECRET 含非常规字符：确认 EnvironmentFile 没有把它截断或转义');
} else {
  ok(`EXTERNAL_JWT_SECRET 长度 ${secret.length}`);
}

if (E.EXTERNAL_AUTH_ENABLED !== '1') {
  fail(`EXTERNAL_AUTH_ENABLED=${E.EXTERNAL_AUTH_ENABLED || '(空)'}，应为 1，否则中台 token 进不来`);
} else {
  ok('EXTERNAL_AUTH_ENABLED=1');
}
if ((E.EXTERNAL_JWT_ISS || 'walksunlight-id') !== 'walksunlight-id') {
  fail(`EXTERNAL_JWT_ISS=${E.EXTERNAL_JWT_ISS}，必须与中台签发的 iss 一致（walksunlight-id）`);
}

/* ---------- 与中台的密钥一致性 ---------- */
if (idEnvPath) {
  const I = readEnvFile(idEnvPath, 'id .env.production');
  if (I) {
    const idSecret = I.JWT_SECRET || '';
    if (!idSecret) {
      fail('id 的 JWT_SECRET 为空 —— 中台会用开发默认值 dev-secret-change-me 签发');
    } else if (idSecret !== secret) {
      // 长度相同但内容不同，通常是复制时被截断/多了一行；长度不同则是拿错了文件
      const hint = idSecret.length === secret.length
        ? '长度相同但内容不同 —— 大概率是两份来自不同的生成批次（或有一边被手工改过）'
        : '长度也不同 —— 有一边根本不是这次生成的';
      fail([
        'JWT_SECRET 两边不一致：',
        `  id    : ${idSecret.length} 字符，开头 ${idSecret.slice(0, 6)}…`,
        `  drive : ${secret.length} 字符，开头 ${secret.slice(0, 6)}…`,
        `  ${hint}`,
        '  症状：中台登录成功，云盘所有请求 401。',
        '  修复：用 walksunlight-id/scripts/gen-secrets.sh --force 重新生成，两份一起覆盖，两个服务同时重启。',
      ].join('\n'));
    } else {
      ok('JWT_SECRET 与 drive 的 EXTERNAL_JWT_SECRET 完全一致');
    }
    if (I.MAIL_MODE && I.MAIL_MODE !== 'dev') {
      warn(`id 的 MAIL_MODE=${I.MAIL_MODE}，但 src/mailer.rs 只实现了 dev；启动会 warn 并回退 dev`);
    }
    if (I.PUBLIC_BASE_URL && !I.PUBLIC_BASE_URL.startsWith('https://')) {
      warn(`id 的 PUBLIC_BASE_URL=${I.PUBLIC_BASE_URL} —— 登录邮件里的链接会指向这里`);
    }
  }
} else {
  warn('未提供 id 的 env 路径，跳过密钥一致性检查（建议传第二个参数）');
}

/* ---------- 主密钥的坑 ---------- */
if (Object.prototype.hasOwnProperty.call(E, 'MASTER_KEY') && E.MASTER_KEY) {
  fail([
    'MASTER_KEY 被设置了。它是「口令」语义（内容会被 SHA-256 哈希），',
    '而 data/.master.key 存的是原始 32 字节 —— 把文件内容填进来永远解不开已有的 secrets.json。',
    '正确做法：删掉这一行，让程序读 data/.master.key。',
  ].join('\n'));
} else {
  ok('MASTER_KEY 未设置（正确：读 data/.master.key）');
}

/* ---------- 数据目录 ---------- */
const dataDir = E.DRIVE_DATA_DIR || path.join(__dirname, '..', 'data');
const driveJson = path.join(dataDir, 'drive.json');
const masterKey = path.join(dataDir, '.master.key');
const secretsJson = path.join(dataDir, 'secrets.json');

if (!fs.existsSync(dataDir)) {
  warn(`数据目录不存在：${dataDir}（服务会以空库启动 → 第一个注册的人成为站长）`);
} else {
  ok(`数据目录存在：${dataDir}`);
  if (!fs.existsSync(driveJson)) {
    warn(`${driveJson} 不存在：新库。若这不是一台新机器，说明数据没拷全`);
  } else {
    try {
      const tree = JSON.parse(fs.readFileSync(driveJson, 'utf8'));
      const users = Array.isArray(tree.users) ? tree.users.length : Object.keys(tree.users || {}).length;
      ok(`drive.json 可解析，账号 ${users} 个`);
      if (users === 0 && E.REGISTRATION === 'closed' && !E.SITE_PASSWORD) {
        fail('空库 + REGISTRATION=closed + 无 SITE_PASSWORD → 没人能登录（自锁）');
      }
    } catch (e) {
      fail(`${driveJson} 不是合法 JSON：${e.message}`);
    }
  }
  if (fs.existsSync(secretsJson) && !fs.existsSync(masterKey)) {
    fail(`存在 secrets.json 但缺 .master.key —— OSS 凭证解不开（这两个文件是一套的）`);
  } else if (fs.existsSync(masterKey)) {
    ok('.master.key 存在');
  }
}

/* ---------- OSS：要么全填，要么全空 ---------- */
const ossKeys = ['OSS_KEY_ID', 'OSS_KEY_SECRET', 'OSS_BUCKET'];
const ossFilled = ossKeys.filter((k) => E[k]);
if (ossFilled.length > 0 && ossFilled.length < 3) {
  fail(`OSS 配置只填了一部分：${ossFilled.join(', ')} —— 要么三项都填，要么全留空（用 data/secrets.json）`);
} else if (ossFilled.length === 3) {
  ok(`OSS 由环境变量提供：${E.OSS_BUCKET} @ ${E.OSS_REGION || 'oss-cn-hangzhou'}`);
} else {
  ok('OSS 环境变量留空（凭证应来自 data/secrets.json）');
}

/* ---------- 反代与分享 ---------- */
if (E.TRUST_PROXY !== '1') {
  warn('TRUST_PROXY 不是 1：在 nginx 后面时限流会把所有人当成同一个 IP');
}
if (E.SHARE_BASE_URL && !E.SHARE_BASE_URL.startsWith('https://')) {
  warn(`SHARE_BASE_URL=${E.SHARE_BASE_URL}：分享链接会指向这个地址`);
}

report();

function report() {
  console.log('\n=== preflight: asset-downloader ===\n');
  for (const m of oks) console.log(`  [ok]   ${m}`);
  for (const m of warnings) console.log(`  [warn] ${m}`);
  for (const m of errors) console.log(`  [FAIL] ${m}`);
  console.log('');
  if (errors.length) {
    console.log(`结果：${errors.length} 个必须修的问题，${warnings.length} 个警告。\n`);
    process.exit(1);
  }
  console.log(`结果：通过（${warnings.length} 个警告）。\n`);
  process.exit(0);
}
