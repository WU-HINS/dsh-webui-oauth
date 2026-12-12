/**
 * dsh-webui-auth — persistent WebUI authentication plugin for DeepSeek
 * Harness (security-hardened fork).
 *
 * Enforces authentication at the HTTP/transport layer so unauthenticated
 * browsers (or plain HTTP clients) cannot load WebUI resources, call the
 * /api RPC surface, or open the WebSocket downlinks.
 *
 * Hardening changes over upstream 0.2.3 (by xiaoying-agent):
 *
 *   H1. First-run setup requires a per-boot random setup token that is only
 *       printed to the host log (where the operator reads it). A remote
 *       attacker who reaches the server before the operator can no longer
 *       claim the administrator account.
 *   H2. /api and WebSocket gating is done by RUNTIME ROUTE WRAPPING instead
 *       of patching dsh core package sources on disk. No core files are
 *       modified; nothing silently breaks on a dsh upgrade. If the expected
 *       routes are missing (dsh internals changed), the plugin logs an error
 *       AND reports it on the settings page — and the login/configure
 *       endpoints refuse to enable the gate until the shape check passes
 *       (fail-closed against "enabled but /api unprotected").
 *   H3. Sessions persist to disk (JSONL append + startup replay), so a dsh
 *       restart no longer logs everyone out.
 *   H4. Login rate limiting is per-IP (socket remote address; honors
 *       CF-Connecting-IP / X-Forwarded-For leftmost-untrusted strip when the
 *       socket is a loopback reverse proxy) instead of one global bucket,
 *       so an attacker cannot lock the operator out.
 *   H5. The audit log stores HMAC-keyed, truncated client IPs instead of
 *       raw addresses (the HMAC key is generated once and stored next to
 *       the credentials with 0600 permissions).
 *
 * 0.4.0 — optional OIDC single sign-on (SSO):
 *
 *   O1. Standards-based OIDC authorization-code flow with PKCE (S256) plus a
 *       confidential client (client_secret required; public-client PKCE-only
 *       mode is deliberately unsupported). The IdP is discovered through
 *       {issuer}/.well-known/openid-configuration; only HTTPS endpoints are
 *       accepted.
 *   O2. The login page grows an "SSO" button next to the password form; both
 *       methods coexist. After the IdP round-trip the plugin mints the SAME
 *       local session as a password login (server-side session, persisted
 *       sessions.jsonl, identical TTL), keyed by the IdP `sub`. The final
 *       redirect reuses postLoginRedirect() so the core's launch-token
 *       exchange still runs.
 *   O3. redirect_uri base resolution (this is the part that decides where the
 *       IdP sends the browser back):
 *         - `oidc.redirectBase` configured  → use it;
 *         - otherwise `trustBrowserOrigin` (default true) trusts the
 *           front-end `location.origin` reported by the login page — under a
 *           reverse proxy that rewrites Host the browser's own address is the
 *           correct one;
 *         - `trustBrowserOrigin: false` → only `redirectBase` is used, and if
 *           it is absent the request fails closed with a clear error instead
 *           of guessing.
 *       The redirect_uri is always `<base> + /dsh-webui-oauth/oidc/callback`
 *       (fixed path), and isValidOrigin() only accepts a bare http(s) origin
 *       with no path/query/hash/userinfo and no control characters — which
 *       also kills CRLF-injection attempts before URL parsing can silently
 *       strip them.
 *   O4. id_token validation: JWKS lookup by kid (falling back to the alg
 *       family), signature verification for RS256/384/512, ES256/384/512 and
 *       EdDSA, then iss / aud / exp / iat / nbf / nonce checks. ECDSA
 *       signatures are JOSE raw R||S (ieee-p1363), not DER.
 *   O5. state (CSRF), nonce (replay) and the PKCE verifier are single-use,
 *       kept in memory with a 10-minute TTL and consumed on callback. The state
 *       is ALSO bound to the browser through a short-lived HttpOnly cookie and
 *       both must match on callback — checking only "state exists server-side"
 *       would still allow an attacker to take a state and have the victim
 *       complete the callback (session fixation / login CSRF). Only the
 *       sanitizeSub()-filtered `sub` reaches the audit log, so a hostile IdP
 *       cannot inject into log lines. Logout is the simple variant: the local
 *       session is cleared; the IdP session is left alone.
 *       The session identity uses the RAW sub, not the sanitized one:
 *       sanitization is lossy ('a/b' and 'a_b' collapse to the same string),
 *       so using it as identity would conflate two distinct IdP subjects.
 *   O6. Config lives in the plugin's own credential file (v4 adds an `oidc`
 *       object next to username/hash/ttl), so the secret sits in the same
 *       0600 data directory as the password hash. Zero new dependencies:
 *       Node 22's built-in fetch/crypto do discovery, token exchange and JWT
 *       verification.
 *   O7. Hardening found during self-review (each had a regression test added):
 *       - Discovery/JWKS fetches use redirect:'error' and the jwks_uri must be
 *         same-origin with the issuer; otherwise one discovery response could
 *         point the trust anchor at an arbitrary host.
 *       - findJwk validates that the token's alg matches the JWK's key type
 *         (algMatchesKty) before use, and rejects alg=none/HS* outright —
 *         without this the token's own header would choose the verify
 *         algorithm (classic algorithm-confusion).
 *       - Multi-valued `aud` additionally requires azp === clientId per OIDC.
 *       - makeDiscoveryCache returns the SAME shape on a cache hit as on a
 *         miss. It used to return its internal record ({ts,meta,jwks}) while
 *         callers read {ok,metadata}, so every login after the first one
 *         within the 1h window was misreported as "discovery failed".
 *       - sendJson accepts optional extra response headers; without it the
 *         state-cookie-clearing Set-Cookie was silently dropped.
 *
 * 0.3.3 — post-login redirect scheme (fixes #6 / #7):
 *
 *   C4. postLoginRedirect() no longer hardcodes "http://". The scheme is now
 *       resolved per request: explicit remote-web-ui.publicBaseUrl (trusted
 *       only when its authority matches the incoming Host) → X-Forwarded-Proto
 *       / RFC 7239 Forwarded → socket.encrypted → http. The authority already
 *       came from the request Host (#6); this closes the remaining HTTPS
 *       reverse-proxy case (#7) where the backend kept handing out http://
 *       redirects and the browser died against the TLS port. The login page
 *       carries a one-way client-side fallback (https page + same-origin
 *       http:// target → upgrade to https).
 *
 * 0.3.2 — v0.1.2-alpha.2 core compatibility (by dsh adaption):
 *
 *   C1. Event-stream WebSocket moved from /api/events.mux+/api/events.host
 *       to /api/remote.mux (owned by dsh-api-gateway). The gate now wraps
 *       whichever of those upgrade routes exist, so it can never again report
 *       a permanent "upgrade route not registered" failure on alpha.2+.
 *   C2. alpha.2 core ships its own Connection browser auth (launch-token
 *       exchange → origin-bound signed cookie) protecting / and /api. The
 *       old loopback deputy (Host rewrite + Origin/Fetch-Metadata strip) is
 *       therefore only applied against legacy cores that still carry the
 *       PRIVILEGED_METHODS fence — on alpha.2+ the request passes through
 *       untouched so the core's own cookie/Host fence decides.
 *   C3. After a successful plugin login/setup the browser is redirected to
 *       the core's authenticated root URL (launch-token query) so the core
 *       cookie exchange runs too; without it the core would 401 every /api
 *       call and the index page, dead-locking the session behind two gates.
 *
 * Upstream credit: authentication architecture, login page, settings UI,
 * and the scrypt credential format originate from Yuuz12/dsh-webui-auth
 * (MIT). This fork keeps the on-disk formats compatible where possible.
 *
 * Route gating (0.6.7+) — DENY BY DEFAULT, allowlist by exception:
 *   Every route registered on the webServer is wrapped at registration time:
 *     - all exact routes        -> 401 unless public / self-gated (below)
 *     - all prefix routes       -> 401 unless the root "" prefix (ours) or public
 *     - all upgrade (WebSocket) -> upgrade rejected with 401
 *     - the fallback handler    -> 401 unless authenticated
 *   Public allowlist (the minimum needed to log in):
 *     /dsh-webui-oauth/login, /setup, /oidc/login, /oidc/callback, /oauth/callback
 *   Self-gated (each handler calls checkRequest itself): the remaining
 *     /dsh-webui-oauth/* endpoints.
 *   Additional operator-declared public paths: settings remote-web-ui.publicPaths
 *     (e.g. a signature-verified webhook ingress).
 *
 *   Why this replaced the old denylist: any third-party plugin could register a
 *   more specific prefix/exact route (e.g. /dsh-any-background/font,
 *   /dsh-550c-boot/update) that won the longest-prefix match and bypassed the
 *   gate entirely — reads were anonymous while writes (over the connection RPC
 *   channel) were 401: "write-protected, read-naked". A denylist can never keep
 *   up with newly installed plugins; a default-deny allowlist cannot miss.
 *
 * Sessions: server-side, persisted across restarts (H3), carried by an
 * HttpOnly cookie `dsh_wua_session`; changing the password revokes every
 * other session.
 */

import { randomBytes, scrypt as scryptCb, timingSafeEqual, createHmac, createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";
import { request as httpRequest } from "node:http";
import { readFileSync, writeFileSync, appendFileSync, accessSync, mkdirSync, unlinkSync, constants as fsConstants } from "node:fs";
import { fileURLToPath } from "node:url";
import { resolve as resolvePath } from "node:path";
import { promisify } from "node:util";
import { AsyncLocalStorage } from "node:async_hooks";
// 宿主适配层（DSH Desktop 的 dsh-desktop-* 标记透传）。
// 整体摘除：删掉本行 + 网关里两处标着「宿主适配层」的代码块 + lib/desktop-adapter.js。
import { desktopAdapter } from './lib/desktop-adapter.js';

export const name = 'dsh-webui-oauth'

export const inject = ['webServer', 'fs']

// ---------------- 密码哈希：scrypt（与上游相同的参数与存储格式） ----------------

const SCRYPT_N = 32768
const SCRYPT_R = 8
const SCRYPT_P = 1
const SCRYPT_KEYLEN = 64
const SCRYPT_MAXMEM = 64 * 1024 * 1024
const SCRYPT_PREFIX = 'scrypt:'

const scrypt = promisify(scryptCb)

async function hashPassword(password) {
  const salt = randomBytes(16).toString('base64')
  const derived = await scrypt(password, salt, SCRYPT_KEYLEN, { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P, maxmem: SCRYPT_MAXMEM })
  return SCRYPT_PREFIX + SCRYPT_N + ':' + SCRYPT_R + ':' + SCRYPT_P + ':' + salt + ':' + derived.toString('base64')
}

async function verifyPassword(password, stored) {
  if (typeof stored !== 'string' || !stored.startsWith(SCRYPT_PREFIX)) return false
  const parts = stored.split(':')
  if (parts.length !== 6) return false
  const n = Number(parts[1])
  const r = Number(parts[2])
  const p = Number(parts[3])
  const salt = parts[4]
  let expected = null
  try { expected = Buffer.from(parts[5], 'base64') } catch (e) { return false }
  if (!Number.isInteger(n) || n < 1024 || !Number.isInteger(r) || r < 1 || !Number.isInteger(p) || p < 1 || !expected || expected.length === 0) return false
  try {
    const derived = await scrypt(password, salt, expected.length, { N: n, r, p, maxmem: SCRYPT_MAXMEM })
    return timingSafeEqual(derived, expected)
  } catch (e) {
    return false
  }
}

let dummyHashPromise = null
function dummyHash() {
  if (dummyHashPromise === null) {
    dummyHashPromise = hashPassword(randomBytes(8).toString('hex')).catch((e) => {
      dummyHashPromise = null
      throw e
    })
  }
  return dummyHashPromise
}
async function dummyVerify(password) {
  const h = await dummyHash()
  return verifyPassword(password, h)
}

// 供测试与工具脚本使用（Cordis 加载时只消费 name/inject/apply，多余导出无副作用）
export { hashPassword, verifyPassword, auditLog, readAuditEntries, resolveDataDirFrom, DATA_DIR, resolveRedirectScheme, postLoginRedirect, readOidcConfig, writeOidcConfig, configPath, oidcConfigPath, sendJson, makeOidcStateStore, makeDiscoveryCache, installRouteGate, PUBLIC_EXACT_PATHS, SELF_GATED_EXACT_PATHS }

// ---------------- 数据目录与文件 ----------------

function pluginDir() {
  try {
    let url = import.meta.url
    const q = url.indexOf('?')
    if (q !== -1) url = url.slice(0, q)
    const h = url.indexOf('#')
    if (h !== -1) url = url.slice(0, h)
    if (url.startsWith('file://')) {
      let p = url.slice('file://'.length)
      if (/^\/[A-Za-z]:\//.test(p)) p = p.slice(1)
      p = decodeURIComponent(p)
      const slash = p.lastIndexOf('/')
      if (slash > 0) return p.slice(0, slash)
    }
  } catch (e) { /* fall through to the home fallback */ }
  return null
}

function legacyHomeDir() {
  const home = process.env.DSH_HOME
    || ((process.env.USERPROFILE || process.env.HOME || '.') + '/.dsh')
  return home.replace(/\\/g, '/').replace(/\/+$/, '') + '/dsh-webui-auth'
}

function resolveDataDirFrom(dir) {
  // npm/GitHub/tarball 安装：包体位于某个 node_modules 之内，会随插件升级、重装、
  // 清理 node_modules 被整目录替换——凭据等运行数据必须放在该 node_modules 的上级
  // 目录下的 .dsh-webui-auth/ 才能存活。取【第一段】node_modules：pnpm 的真实路径形如
  // .../node_modules/.pnpm/<pkg>@<ver>/node_modules/<pkg>，只有最外层 node_modules
  // 的上级（通常是 profile 根）才是稳定位置。link/源码安装时 Node 已把 import.meta.url
  // 解析为真实路径，不含 node_modules 段，走原有逻辑（数据在源码目录，随仓库管理）。
  //
  // 注意：数据目录名沿用原版的 `.dsh-webui-auth`（**刻意不改**）。本插件是原版
  // dsh-webui-auth 的替代品，用户很可能已有账号与登录会话；换名会导致"装上就丢账号"。
  if (dir) {
    const norm = dir.replace(/\\/g, '/')
    const cut = norm.indexOf('/node_modules/')
    if (cut !== -1) {
      const root = norm.slice(0, cut) || '/'
      const dataDir = root + '/.dsh-webui-auth'
      try {
        mkdirSync(dataDir, { recursive: true })
        accessSync(dataDir, fsConstants.W_OK)
        return dataDir
      } catch (e) { /* 上级目录不可写：继续走回退链 */ }
    }
  }
  if (dir) {
    try {
      accessSync(dir, fsConstants.W_OK)
      return dir
    } catch (e) { /* store/只读目录：回退 */ }
  }
  return legacyHomeDir()
}

/**
 * 源码 / link 安装下，数据就在插件源码目录内。改包名后（dsh-webui-auth →
 * dsh-webui-oauth）目录名变了，直接取自身目录会看不到原版留下的账号。
 * 这里检查【同级】是否存在原版目录且含凭据；有则优先复用它，实现无缝接管。
 * 仅在自身目录尚无凭据时才复用，避免覆盖本插件已经产生的数据。
 */
function adoptOriginalDataDir(selfDir) {
  // 自身已有凭据：不接管，避免覆盖用户已在新插件里建立的数据。
  if (selfDir) {
    try {
      accessSync(selfDir + '/dsh-webui-auth.json', fsConstants.R_OK)
      return selfDir
    } catch (e) { /* 自身无凭据：继续向下查找 */ }
  }
  const candidates = []
  // 1) 同级目录（源码 / link 安装最常见）
  if (selfDir) {
    const norm = selfDir.replace(/\\/g, '/')
    const slash = norm.lastIndexOf('/')
    if (slash > 0) {
      const base = norm.slice(slash + 1)
      // 仅在目录名带 dsh-webui- 前缀时才认为"旁边可能躺着原版"，避免误认。
      if (base.startsWith('dsh-webui-')) {
        const sibling = norm.slice(0, slash) + '/dsh-webui-auth'
        if (sibling !== norm) candidates.push(sibling)
      }
    }
  }
  // 2) 原版兜底位置 $DSH_HOME/dsh-webui-auth/
  try {
    const legacy = legacyHomeDir()
    if (!candidates.includes(legacy)) candidates.push(legacy)
  } catch (e) { /* ignore */ }

  for (const dir of candidates) {
    try {
      accessSync(dir + '/dsh-webui-auth.json', fsConstants.R_OK)
      return dir
    } catch (e) { /* 该候选无凭据：试下一个 */ }
  }
  return selfDir
}

const MODULE_DIR = pluginDir()

/**
 * 数据目录。支持用 DSH_WEBUI_AUTH_DATA_DIR 显式覆盖——运维在容器/只读包体等
 * 特殊部署下可指定位置；测试也依赖它把数据落到临时目录，避免污染源码目录。
 */
function resolveDataDir() {
  const override = process.env.DSH_WEBUI_AUTH_DATA_DIR
  if (typeof override === 'string' && override.trim()) {
    const dir = override.trim().replace(/\\/g, '/').replace(/\/+$/, '')
    try {
      mkdirSync(dir, { recursive: true })
      accessSync(dir, fsConstants.W_OK)
      return dir
    } catch (e) { /* 不可写：忽略覆盖，走常规解析 */ }
  }
  return resolveDataDirFrom(adoptOriginalDataDir(MODULE_DIR))
}

const DATA_DIR = resolveDataDir()

/**
 * 凭据文件：**刻意沿用原版文件名** `dsh-webui-auth.json`。
 * 这里存的是原版就有的 username / hash / ttl；换了名字用户的账号就找不到了。
 */
function configPath() {
  return DATA_DIR + '/dsh-webui-auth.json'
}

/**
 * 本插件独有的配置文件：`dsh-webui-oauth.json`，目前存放 OIDC 段
 * （issuer / clientId / clientSecret / scope / redirectBase / trustBrowserOrigin）。
 *
 * 为什么要独立成文件，而不是继续塞进 dsh-webui-auth.json 的 oidc 段：
 *   1. 语义自洽——OIDC 是本插件独有的能力，原版没有这个功能，配置却存在
 *      一个叫 dsh-webui-auth.json 的文件里，运维看目录会困惑"这份 secret
 *      到底归谁"；
 *   2. 让"接管/复制原版数据"安全——原版数据只有 dsh-webui-auth.json，
 *      复制时不必担心把 clientSecret 复制成两份、两边各自修改而分叉；
 *   3. 向后兼容——旧版曾把 oidc 段写在 dsh-webui-auth.json 里，读取时
 *      仍会回落到那一段（见 readOidcConfig），首次写入新文件时完成迁移。
 */
function oidcConfigPath() {
  return DATA_DIR + '/dsh-webui-oauth.json'
}

/** H3: 会话持久化文件（JSONL，一行一个会话）。 */
function sessionsPath() {
  return DATA_DIR + '/sessions.jsonl'
}

/** 设备会话（App / CLI）持久化文件：只存 token 的 SHA-256，永不存明文。 */
function devicesPath() {
  return DATA_DIR + '/devices.jsonl'
}

/** H5: HMAC 密钥文件，用于审计 IP 的假名化。 */
function hmacKeyPath() {
  return DATA_DIR + '/audit-hmac-key'
}

function ensureDataDir() {
  try {
    mkdirSync(DATA_DIR, { recursive: true })
  } catch (e) { /* 目录存在或创建失败：后续写入会报错并被上层捕获 */ }
}

async function readCredentials(ctx) {
  let raw = null
  try {
    const target = await ctx.fs.resolve(configPath())
    raw = await ctx.fs.readText(target)
  } catch (e) {
    raw = null
  }
  let parsed = null
  if (raw) {
    try { parsed = JSON.parse(raw) } catch (e) { parsed = null }
  }
  if (parsed && typeof parsed === 'object') return parsed
  return null
}

async function writeCredentials(ctx, creds) {
  ensureDataDir()
  const target = await ctx.fs.resolve(configPath())
  await ctx.fs.writeText(target, JSON.stringify(creds), undefined, undefined, { mode: 'danger-full-access' })
}

// ---------------- OIDC 身份绑定（sub 白名单） ----------------
//
// 语义（按部署者确认的验收标准）：
//   - 绑定前：OIDC 登录【一律拒绝】。配置了 OIDC 只代表「允许发起授权」，
//     不代表谁都能登录——否则任何能通过该 IdP 的人都能进 WebUI。
//   - 绑定：本地账号登录后，在设置页点「绑定」，走一次 OIDC 授权，把回调里
//     校验通过的 sub 存进凭据文件（boundSub）。此后只有这一个 sub 能登录。
//   - 解绑：把 boundSub 清空，OIDC 登录立即恢复为「一律拒绝」。
//
// 存放位置：凭据文件 dsh-webui-auth.json 的 boundSub 字段。与 username/hash 同文件，
// 因为它们同属「谁可以进这个 WebUI」这一件事，且该目录已是 0600。
// 旧版凭据文件没有该字段 → 读出来是 undefined → 视为未绑定，行为即「拒绝 OIDC 登录」，
// 这对既有部署是安全的方向（不会因为升级而放开访问）。

/** 取已绑定的 sub；未绑定/非法时返回 null。 */
function boundSubOf(creds) {
  if (!creds || typeof creds.boundSub !== 'string') return null
  const s = creds.boundSub
  return s.length > 0 ? s : null
}

/** 当前是否已绑定 OIDC 身份。 */
function isOidcBound(creds) {
  return boundSubOf(creds) !== null
}

/**
 * 给界面展示用的 sub 掩码。
 *
 * 为什么不直接用 sanitizeSub：那是「日志注入防护」——只把不安全字符换成下划线、
 * 截断长度，内容本身照样完整可见。拿它回传前端等于把 sub 明文发给了浏览器。
 * 界面只需要让操作者辨认「绑的是哪一个」，不需要拿到可用于构造 token 的原始标识，
 * 因此这里保留首尾少量字符、中间打码。
 *
 * 极短的 sub（≤4）整串打码，避免"保留首尾"退化成几乎明文。
 */
function maskSubForDisplay(sub) {
  if (typeof sub !== 'string' || !sub) return null
  if (sub.length <= 4) return '*'.repeat(sub.length)
  return sub.slice(0, 2) + '*'.repeat(Math.max(4, sub.length - 4)) + sub.slice(-2)
}

/**
 * 读取 OIDC 配置。优先独立文件 dsh-webui-oauth.json；不存在时回落到
 * dsh-webui-auth.json 的 oidc 段（旧版布局），实现无感升级。
 * 返回 { oidc, legacy } —— legacy 为 true 表示来源是旧布局（下次写入会迁移）。
 */
async function readOidcConfig(ctx, creds) {
  let raw = null
  try {
    const target = await ctx.fs.resolve(oidcConfigPath())
    raw = await ctx.fs.readText(target)
  } catch (e) {
    raw = null
  }
  if (raw) {
    try {
      const parsed = JSON.parse(raw)
      if (parsed && typeof parsed === 'object' && parsed.oidc && typeof parsed.oidc === 'object') {
        return { oidc: parsed.oidc, legacy: false }
      }
    } catch (e) { /* 文件损坏：继续回落旧布局 */ }
  }
  // 旧布局：oidc 段曾在凭据文件里
  const legacyOidc = creds && creds.oidc && typeof creds.oidc === 'object' ? creds.oidc : null
  if (legacyOidc) return { oidc: legacyOidc, legacy: true }
  return { oidc: null, legacy: false }
}

/**
 * 读取插件配置文件的**全部**顶层字段（不止 oidc）。
 * 用于在不破坏其它配置的前提下写入 remoteTrust 等新字段。
 */
async function readPluginConfigFile(ctx) {
  try {
    const raw = await ctx.fs.readText(await ctx.fs.resolve(oidcConfigPath()))
    const parsed = raw ? JSON.parse(raw) : null
    return parsed && typeof parsed === 'object' ? parsed : {}
  } catch (e) {
    return {}
  }
}

/** 合并写入插件配置文件的顶层字段，保留未提及的键。 */
async function writePluginConfigFile(ctx, patch) {
  ensureDataDir()
  const current = await readPluginConfigFile(ctx)
  const next = { ...current, ...patch }
  const target = await ctx.fs.resolve(oidcConfigPath())
  await ctx.fs.writeText(target, JSON.stringify(next), undefined, undefined, { mode: 'danger-full-access' })
  return next
}

/** 写入 OIDC 配置（独立文件，0600 由数据目录权限兜底）。保留其它顶层字段。 */
async function writeOidcConfig(ctx, oidc) {
  await writePluginConfigFile(ctx, { v: 1, oidc })
}

/** 从凭据对象里剥离历史遗留的 oidc 段（迁移到独立文件后不再重复保存）。 */
function stripLegacyOidc(creds) {
  if (!creds || typeof creds !== 'object') return creds
  if (!Object.prototype.hasOwnProperty.call(creds, 'oidc')) return creds
  const copy = { ...creds }
  delete copy.oidc
  return copy
}

function isEnabled(creds) {
  return !!(creds && typeof creds.username === 'string' && typeof creds.hash === 'string')
}

const USERNAME_RE = /^[A-Za-z0-9_-]{3,32}$/

function usernameError(username) {
  if (typeof username !== 'string' || !USERNAME_RE.test(username)) {
    return '用户名需为 3-32 位字母、数字、下划线或连字符'
  }
  return null
}

// ---------------- 审计日志（H5：IP 假名化） ----------------

const AUDIT_FILE = 'audit.jsonl'

function auditFileForCli() {
  return DATA_DIR + '/' + AUDIT_FILE
}

async function auditFilePath(ctx) {
  try {
    const r = await ctx.fs.resolve(DATA_DIR + '/' + AUDIT_FILE)
    if (r && typeof r.displayPath === 'string') return r.displayPath
    if (r && typeof r.targetKey === 'string') return r.targetKey
  } catch (e) { /* fall through */ }
  return DATA_DIR + '/' + AUDIT_FILE
}

/**
 * H5: 审计 IP 假名化。HMAC-SHA256(key, ip) 取前 8 hex，再附 /24（IPv4）
 * 或 /64（IPv6）网络前缀明文，便于聚合分析同时不落原始地址。
 * 密钥文件首次生成，0600，与凭据同目录。
 */
let auditHmacKeyCache = null
function auditHmacKey() {
  if (auditHmacKeyCache !== null) return auditHmacKeyCache
  const kp = hmacKeyPath()
  try {
    const existing = readFileSync(kp, 'utf8').trim()
    if (existing.length >= 32) {
      auditHmacKeyCache = existing
      return existing
    }
  } catch (e) { /* not present yet */ }
  ensureDataDir()
  const key = randomBytes(32).toString('hex')
  try {
    writeFileSync(kp, key + '\n', { mode: 0o600 })
    auditHmacKeyCache = key
    return key
  } catch (e) {
    // 落盘失败：仍缓存本次生成的 key，保证同一进程内同一 IP 的假名一致（可聚合）
    auditHmacKeyCache = 'fallback-key-unavailable-' + key.slice(0, 8)
    return auditHmacKeyCache
  }
}

function anonymizeIp(ip) {
  if (!ip || typeof ip !== 'string') return null
  let pseudo = null
  try {
    pseudo = createHmac('sha256', auditHmacKey()).update(ip).digest('hex').slice(0, 8)
  } catch (e) {
    pseudo = 'err'
  }
  // 网络 /24 或 /64 前缀（聚合分析用）；IPv4-mapped IPv6（::ffff:a.b.c.d）先还原为 IPv4，
  // 否则会产出 "::ffff:1.2.3.0/24" 这类畸形前缀。
  let v = ip
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(ip)
  if (mapped) v = mapped[1]
  let net = null
  if (v.includes('.')) {
    const parts = v.split('.').slice(0, 3).join('.')
    net = parts + '.0/24'
  } else {
    const groups = v.split(':').slice(0, 4).join(':')
    net = groups + '::/64'
  }
  return `hmac:${pseudo}|${net}`
}

async function auditLog(ctx, event, fields) {
  let target = null
  try {
    target = await auditFilePath(ctx)
    if (!target) return
    ensureDataDir()
    const entry = { ts: new Date().toISOString(), event }
    for (const key of Object.keys(fields || {})) {
      let v = fields[key]
      if (v === undefined) continue
      if (key === 'ip' && typeof v === 'string') v = anonymizeIp(v)
      // null / boolean 原样保留：早先一律 String()，日志里会出现字符串 "null"、
      // "true"，读起来像出了故障（upstream 0.3.6 的同类修复）。
      entry[key] = (v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean')
        ? v
        : String(v)
    }
    appendFileSync(target, JSON.stringify(entry) + '\n', 'utf8')
  } catch (e) {
    try {
      ctx.logger.warn('[dsh-webui-oauth] audit write failed: ' + (e && e.message ? e.message : String(e)))
    } catch (err) { /* ignore */ }
  }
}

function requestMeta(req) {
  let ip = null
  try { ip = req.socket && req.socket.remoteAddress ? String(req.socket.remoteAddress) : null } catch (e) { /* ignore */ }
  // H4: 反代场景取真实客户端 IP。仅当 socket 是回环（本机 caddy/cloudflared）时信任代理头，
  // 且取 X-Forwarded-For 最左侧（最初的客户端），CF-Connecting-IP 次之。
  if (ip && (ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1')) {
    try {
      const cf = req.headers['cf-connecting-ip']
      if (typeof cf === 'string' && cf.trim()) {
        ip = cf.trim()
      } else {
        const xff = req.headers['x-forwarded-for']
        if (typeof xff === 'string' && xff.trim()) {
          ip = xff.split(',')[0].trim() || ip
        }
      }
    } catch (e) { /* keep socket address */ }
  }
  let ua = null
  try { ua = typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : null } catch (e) { /* ignore */ }
  return { ip, ua }
}

/** 从 UA 粗略解析系统 / 浏览器 / 设备形态（用于会话列表展示，不做精确指纹）。 */
function describeUserAgent(ua) {
  const s = String(ua || '')
  let os = '未知系统'
  if (/Windows NT 10\.0/.test(s)) os = 'Windows 10/11'
  else if (/Windows NT 6\.3/.test(s)) os = 'Windows 8.1'
  else if (/Windows/.test(s)) os = 'Windows'
  else if (/Android/.test(s)) {
    const m = /Android\s([\d.]+)/.exec(s)
    os = 'Android' + (m ? ' ' + m[1] : '')
  } else if (/iPhone|iPad|iPod/.test(s)) {
    const m = /OS\s([\d_]+)/.exec(s)
    os = 'iOS' + (m ? ' ' + m[1].replace(/_/g, '.') : '')
  } else if (/Mac OS X/.test(s)) {
    const m = /Mac OS X\s([\d_.]+)/.exec(s)
    os = 'macOS' + (m ? ' ' + m[1].replace(/_/g, '.') : '')
  } else if (/CrOS/.test(s)) os = 'ChromeOS'
  else if (/Linux/.test(s)) os = 'Linux'

  let browser = '未知浏览器'
  if (/Edg\/([\d.]+)/.test(s)) browser = 'Edge ' + /Edg\/([\d.]+)/.exec(s)[1].split('.')[0]
  else if (/OPR\/([\d.]+)/.test(s)) browser = 'Opera ' + /OPR\/([\d.]+)/.exec(s)[1].split('.')[0]
  else if (/Chrome\/([\d.]+)/.test(s)) browser = 'Chrome ' + /Chrome\/([\d.]+)/.exec(s)[1].split('.')[0]
  else if (/Firefox\/([\d.]+)/.test(s)) browser = 'Firefox ' + /Firefox\/([\d.]+)/.exec(s)[1].split('.')[0]
  else if (/Version\/([\d.]+).*Safari/.test(s)) browser = 'Safari ' + /Version\/([\d.]+)/.exec(s)[1].split('.')[0]
  else if (/Safari/.test(s)) browser = 'Safari'

  let device = '桌面'
  if (/iPad|Tablet/.test(s)) device = '平板'
  else if (/Mobile|iPhone|Android.*Mobile/.test(s)) device = '手机'
  return { os, browser, device }
}

/** 会话在列表里的稳定短 id（不暴露原始 token）。 */
function sessionShortId(token) {
  return createHash('sha256').update(String(token)).digest('hex').slice(0, 16)
}

/** 设备指纹：UA + IP 的短哈希（同一浏览器+出口 IP 稳定）。 */
function sessionFingerprint(sess) {
  return createHash('sha256')
    .update(String((sess && sess.ua) || '') + '|' + String((sess && sess.ip) || ''))
    .digest('hex')
    .slice(0, 12)
}

async function readAuditEntries(ctx, limit) {
  let target = null
  try {
    target = await auditFilePath(ctx)
    if (!target) return []
    const lines = readFileSync(target, 'utf8').split('\n').filter((l) => l.trim())
    const out = []
    for (let i = lines.length - 1; i >= 0 && out.length < limit; i--) {
      try { out.push(JSON.parse(lines[i])) } catch (e) { /* skip malformed line */ }
    }
    return out
  } catch (e) {
    return []
  }
}

// ---------------- 会话有效期 / 密码强度 ----------------

const TTL_OPTIONS = [0, 1, 12, 24, 72]
const TTL_DEFAULT = 12
const SESSION_BROWSER_TTL_MS = 30 * 60 * 1000

function ttlOf(creds) {
  return (creds && typeof creds.ttl === 'number' && TTL_OPTIONS.includes(creds.ttl)) ? creds.ttl : TTL_DEFAULT
}

const SPECIAL_CHARS = /[!@#$%^&*()_+\-=\[\]{}|;:,.<>?/~]/

function passwordStrength(p) {
  if (typeof p !== 'string' || p.length < 8) return { ok: false, reason: 'length' }
  if (!/[a-z]/.test(p)) return { ok: false, reason: 'lower' }
  if (!/[A-Z]/.test(p)) return { ok: false, reason: 'upper' }
  if (!/[0-9]/.test(p)) return { ok: false, reason: 'digit' }
  if (!SPECIAL_CHARS.test(p)) return { ok: false, reason: 'special' }
  return { ok: true, reason: null }
}

// ---------------- HTTP 工具 ----------------

function sendJson(res, status, body, extraHeaders) {
  const text = JSON.stringify(body)
  const headers = {
    'content-type': 'application/json; charset=utf-8',
    'x-content-type-options': 'nosniff',
    'cache-control': 'no-store',
  }
  // Set-Cookie 是唯一允许重复的响应头：一次响应可能既要下发会话 Cookie、又要清除
  // 一次性的 state Cookie。普通对象合并会互相覆盖，故这里把 Set-Cookie 收集成数组
  // （node:http 对数组值会逐条写出多个同名头）。
  const setCookies = []
  if (extraHeaders && typeof extraHeaders === 'object') {
    for (const k of Object.keys(extraHeaders)) {
      if (k.toLowerCase() === 'set-cookie') {
        const v = extraHeaders[k]
        if (Array.isArray(v)) setCookies.push(...v)
        else if (v !== undefined) setCookies.push(v)
        continue
      }
      headers[k] = extraHeaders[k]
    }
  }
  if (setCookies.length === 1) headers['Set-Cookie'] = setCookies[0]
  else if (setCookies.length > 1) headers['Set-Cookie'] = setCookies
  res.writeHead(status, headers)
  res.end(text)
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = []
    req.on('data', (c) => chunks.push(c))
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    req.on('error', reject)
  })
}

async function readJsonBody(req, res) {
  const raw = await readBody(req)
  if (!raw.trim()) return {}
  try {
    return JSON.parse(raw)
  } catch (e) {
    sendJson(res, 400, { error: '请求体不是有效 JSON' })
    return null
  }
}

function cookieOf(req, name) {
  const raw = req.headers.cookie
  if (!raw) return null
  for (const part of raw.split(';')) {
    const eq = part.indexOf('=')
    if (eq === -1) continue
    if (part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim()
  }
  return null
}

/** 从 Authorization: Bearer 取设备令牌；格式不合法时返回 null。 */
function bearerOf(req) {
  const raw = req && req.headers ? req.headers.authorization : null
  if (!raw) return null
  const m = /^Bearer\s+([A-Za-z0-9._~+\/=-]+)$/i.exec(String(raw).trim())
  return m ? m[1] : null
}

/**
 * 恒定时间令牌比较：先对两侧做 HMAC-SHA256 归一化（消除长度侧信道），
 * 再 timingSafeEqual。用于 setup token 校验（128-bit 随机值，网络时序本难利用，
 * 但恒定时间是正确的习惯）。
 */
function safeTokenEquals(supplied, expected) {
  const a = createHmac('sha256', 'dsh-webui-auth-token-cmp').update(String(supplied)).digest()
  const b = createHmac('sha256', 'dsh-webui-auth-token-cmp').update(String(expected)).digest()
  return timingSafeEqual(a, b)
}

// ---------------- 会话管理（H3：持久化到磁盘） ----------------

const COOKIE_NAME = 'dsh_wua_session'
// OIDC 登录 CSRF 绑定 Cookie：与 state 同值，回调时必须一致。
const COOKIE_OIDC_STATE = 'dsh_wua_oidc_state'

function sessionCookie(token, maxAgeSeconds) {
  let c = COOKIE_NAME + '=' + token + '; HttpOnly; SameSite=Lax; Path=/'
  if (maxAgeSeconds !== undefined) c += '; Max-Age=' + maxAgeSeconds
  return c
}

function clearSessionCookie() {
  return COOKIE_NAME + '=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0'
}

// 「这个浏览器用过本插件登录」的持久标记：与凭据无关，只用于核心 401 页的分流。
// 登出/吊销后仍然保留，这样再次遇到 401 会直接回插件登录页，而不是核心登录页。
const USED_COOKIE = 'dsh_wua_used=1; Path=/; Max-Age=31536000; SameSite=Lax; HttpOnly'

/** 请求是否带「用过插件登录」标记。 */
function usedPlugin(req) {
  return cookieOf(req, 'dsh_wua_used') === '1'
}

/**
 * H3: 持久化会话存储。
 * - 内存 Map 为热路径；每次创建/删除都追加 JSONL 事件（add/remove），启动时重放恢复。
 * - 重放规则：按行序应用 add/remove；过期的会话在重放时丢弃。
 * - 文件损坏（个别行解析失败）跳过该行，不影响其余会话。
 */
class PersistentSessions {
  constructor() {
    this.live = new Map()
    this.ok = true // 持久化通道健康标志（写失败置 false，不影响认证本身）
  }

  load() {
    let lines = []
    try {
      lines = readFileSync(sessionsPath(), 'utf8').split('\n').filter((l) => l.trim())
    } catch (e) { return /* 无文件 = 全新状态 */ }
    for (const line of lines) {
      let ev = null
      try { ev = JSON.parse(line) } catch (e) { continue }
      if (!ev || typeof ev.op !== 'string' || typeof ev.token !== 'string') continue
      if (ev.op === 'add' && ev.sess && typeof ev.sess === 'object') {
        const s = {
          username: String(ev.sess.username || ''),
          expiresAt: Number(ev.sess.expiresAt) || 0,
          browser: !!ev.sess.browser,
          createdAt: Number(ev.sess.createdAt) || 0,
          lastSeenAt: Number(ev.sess.lastSeenAt) || 0,
          ip: typeof ev.sess.ip === 'string' ? ev.sess.ip : null,
          ua: typeof ev.sess.ua === 'string' ? ev.sess.ua : null,
          os: typeof ev.sess.os === 'string' ? ev.sess.os : '',
          browserName: typeof ev.sess.browserName === 'string' ? ev.sess.browserName : '',
          device: typeof ev.sess.device === 'string' ? ev.sess.device : '',
        }
        if (s.expiresAt > Date.now()) this.live.set(ev.token, s)
      } else if (ev.op === 'remove') {
        this.live.delete(ev.token)
      } else if (ev.op === 'remove-many' && Array.isArray(ev.tokens)) {
        for (const t of ev.tokens) this.live.delete(t)
      } else if (ev.op === 'clear') {
        this.live.clear()
      }
    }
  }

  append(ev) {
    try {
      ensureDataDir()
      // 会话 token 是裸的 bearer 凭据：文件权限收紧到 0600（与 setup-token / audit-hmac-key 一致）
      appendFileSync(sessionsPath(), JSON.stringify(ev) + '\n', { encoding: 'utf8', mode: 0o600 })
      this.ok = true
    } catch (e) {
      this.ok = false // 磁盘写失败：认证继续，仅丢失重启恢复能力
    }
  }

  // 压缩：live 状态整体重写（启动时调用一次，防止文件无限增长）
  compact() {
    try {
      ensureDataDir()
      const out = []
      const now = Date.now()
      for (const [token, s] of this.live) {
        if (s.expiresAt > now) {
          const { persistedAt, ...sess } = s
          out.push({ op: 'add', token, sess })
        }
      }
      writeFileSync(sessionsPath(), out.map((e) => JSON.stringify(e)).join('\n') + (out.length ? '\n' : ''), { encoding: 'utf8', mode: 0o600 })
    } catch (e) { /* 压缩失败不影响运行 */ }
  }

  get(token) { return this.live.get(token) }
  has(token) { return this.live.has(token) }
  delete(token) {
    this.live.delete(token)
    this.append({ op: 'remove', token })
  }
  set(token, sess) {
    this.live.set(token, sess)
    this.append({ op: 'add', token, sess })
  }
  // 批量移除（除 keepToken 外全部）：只追加一条 remove-many 事件，避免逐个 append 的写放大
  deleteAllExcept(keepToken) {
    const removed = []
    for (const k of [...this.live.keys()]) {
      if (k !== keepToken) {
        this.live.delete(k)
        removed.push(k)
      }
    }
    if (removed.length > 0) this.append({ op: 'remove-many', tokens: removed })
  }
  clear() {
    this.live.clear()
    this.append({ op: 'clear', token: '*' })
  }
}

/**
 * 设备会话存储（App / CLI 的 Bearer 凭据）。
 *
 * 与浏览器会话**完全独立**：
 *   - 不绑 Cookie、不随浏览器退出/会话 TTL 失效；
 *   - 没有过期时间，只有显式吊销（revoke）才失效；
 *   - 只存 token 的 SHA-256，比对用 timingSafeEqual；
 *   - 单独一份 devices.jsonl，设置页单独一个列表。
 */
class PersistentDevices {
  constructor() {
    this.live = new Map()
    this.ok = true
  }

  load() {
    let lines = []
    try {
      lines = readFileSync(devicesPath(), 'utf8').split('\n').filter((l) => l.trim())
    } catch (e) { return }
    for (const line of lines) {
      let ev = null
      try { ev = JSON.parse(line) } catch (e) { continue }
      if (!ev || typeof ev.op !== 'string') continue
      if (ev.op === 'add' && ev.dev && typeof ev.dev === 'object' && typeof ev.dev.id === 'string') {
        this.live.set(ev.dev.id, {
          ...ev.dev,
          description: typeof ev.dev.description === 'string' ? ev.dev.description : '',
          lastIp: typeof ev.dev.lastIp === 'string' ? ev.dev.lastIp : null,
          lastUa: typeof ev.dev.lastUa === 'string' ? ev.dev.lastUa : null,
          os: typeof ev.dev.os === 'string' ? ev.dev.os : '',
          browser: typeof ev.dev.browser === 'string' ? ev.dev.browser : '',
          device: typeof ev.dev.device === 'string' ? ev.dev.device : '',
        })
      } else if (ev.op === 'revoke' && typeof ev.id === 'string') {
        const d = this.live.get(ev.id)
        if (d) d.revokedAt = Number(ev.at) || Date.now()
      } else if (ev.op === 'touch' && typeof ev.id === 'string') {
        const d = this.live.get(ev.id)
        if (d) d.lastUsedAt = Number(ev.at) || 0
      }
    }
  }

  append(ev) {
    try {
      ensureDataDir()
      appendFileSync(devicesPath(), JSON.stringify(ev) + '\n', { encoding: 'utf8', mode: 0o600 })
      this.ok = true
    } catch (e) {
      this.ok = false
    }
  }

  compact() {
    try {
      ensureDataDir()
      const out = []
      for (const dev of this.live.values()) {
        const { persistedAt, ...persisted } = dev
        out.push({ op: 'add', dev: persisted })
      }
      for (const dev of this.live.values()) {
        if (dev.revokedAt) out.push({ op: 'revoke', id: dev.id, at: dev.revokedAt })
      }
      writeFileSync(devicesPath(), out.map((e) => JSON.stringify(e)).join('\n') + (out.length ? '\n' : ''), { encoding: 'utf8', mode: 0o600 })
    } catch (e) { /* 压缩失败不影响运行 */ }
  }

  add({ name, description, hash, clientId, scope }) {
    const id = randomBytes(8).toString('hex')
    const now = Date.now()
    const rec = {
      id,
      name: String(name || '设备').slice(0, 60),
      description: String(description || '').slice(0, 160),
      hash,
      clientId: String(clientId || ''),
      scope: String(scope || 'dsh'),
      createdAt: now,
      lastUsedAt: 0,
      lastIp: null,
      lastUa: null,
      os: '',
      browser: '',
      device: '',
    }
    this.live.set(id, rec)
    this.append({ op: 'add', dev: rec })
    return rec
  }

  /** 恒定时间查 token：遍历所有未吊销设备，比较 SHA-256。 */
  findByToken(token) {
    if (typeof token !== 'string' || token.length === 0) return null
    const hb = Buffer.from(createHash('sha256').update(token).digest('hex'), 'hex')
    for (const dev of this.live.values()) {
      if (dev.revokedAt) continue
      let db
      try { db = Buffer.from(String(dev.hash || ''), 'hex') } catch (e) { continue }
      if (db.length === hb.length && timingSafeEqual(db, hb)) return dev
    }
    return null
  }

  touch(dev) {
    const now = Date.now()
    dev.lastUsedAt = now
    // 每次请求都写盘会放大 IO：最多每 5 分钟落一次（内存里的字段仍然实时）。
    if (now - (dev.persistedAt || 0) >= 300000) {
      dev.persistedAt = now
      this.append({ op: 'add', dev })
    }
  }

  revoke(id) {
    const dev = this.live.get(id)
    if (!dev || dev.revokedAt) return false
    dev.revokedAt = Date.now()
    this.append({ op: 'revoke', id, at: dev.revokedAt })
    return true
  }

  list() {
    const out = []
    for (const dev of this.live.values()) {
      if (dev.revokedAt) continue
      out.push({
        id: dev.id,
        name: dev.name,
        description: dev.description || '',
        clientId: dev.clientId,
        scope: dev.scope,
        createdAt: dev.createdAt,
        lastUsedAt: dev.lastUsedAt,
        lastIp: dev.lastIp || null,
        lastUa: dev.lastUa || null,
        os: dev.os || '',
        browser: dev.browser || '',
        device: dev.device || '',
        fingerprint: sessionFingerprint({ ua: dev.lastUa, ip: dev.lastIp }),
      })
    }
    out.sort((a, b) => b.createdAt - a.createdAt)
    return out
  }

  count() {
    let n = 0
    for (const dev of this.live.values()) if (!dev.revokedAt) n += 1
    return n
  }
}

/**
 * DeepSeek 登录回调中转窗口（独立子窗口，类似 SSO 验证弹窗）。
 * 用户在主窗口点 DeepSeek 登录时由插件打开；授权后把回环回调 URL 粘进来。
 */
function relayWindowPage() {
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>DeepSeek 登录 · 等待验证</title>
<style>
  :root { color-scheme: light dark; }
  body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
    background: #f6f7f9; font-family: system-ui, -apple-system, 'Segoe UI', sans-serif; color: #15171b; }
  @media (prefers-color-scheme: dark) { body { background: #141416; color: #f2f3f5; } }
  .card { width: 400px; max-width: calc(100vw - 40px); padding: 26px 24px; box-sizing: border-box;
    background: #fff; border: 1px solid rgba(0,0,0,.08); border-radius: 14px; box-shadow: 0 18px 50px rgba(0,0,0,.10); }
  @media (prefers-color-scheme: dark) { .card { background: #1e1e21; border-color: rgba(255,255,255,.10); box-shadow: 0 18px 50px rgba(0,0,0,.5); } }
  h1 { margin: 0 0 6px; font-size: 17px; }
  p.sub { margin: 0 0 14px; font-size: 13px; line-height: 1.65; opacity: .68; }
  .dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; background: #4a7cf7; margin-right: 7px;
    animation: pulse 1.2s ease-in-out infinite; }
  @keyframes pulse { 0%,100% { opacity: .35 } 50% { opacity: 1 } }
  input { box-sizing: border-box; width: 100%; height: 38px; padding: 0 11px; font-size: 12.5px; border-radius: 9px;
    border: 1px solid rgba(0,0,0,.16); background: transparent; color: inherit; outline: none; }
  input:focus { border-color: #4a7cf7; box-shadow: 0 0 0 3px rgba(74,124,247,.18); }
  button { width: 100%; height: 40px; margin-top: 12px; font-size: 13px; font-weight: 600; border-radius: 9px; cursor: pointer;
    border: 1px solid #4a7cf7; background: #4a7cf7; color: #fff; }
  button:disabled { opacity: .5; cursor: default; }
  #m { margin: 12px 0 0; font-size: 12.5px; line-height: 1.6; min-height: 18px; }
</style>
</head>
<body>
<div class="card">
  <h1><span class="dot"></span>等待验证</h1>
  <p class="sub">请在另一个窗口完成 DeepSeek 授权。授权后浏览器会跳到 <code>127.0.0.1</code> 的回调地址（远程通常打不开），把地址栏里的完整 URL 粘贴到这里。</p>
  <input id="u" placeholder="http://127.0.0.1:3080/oauth/callback?code=…&state=…" autocomplete="off" spellcheck="false">
  <button id="b">完成登录</button>
  <p id="m"></p>
</div>
<script>
(function () {
  var u = document.getElementById('u');
  var b = document.getElementById('b');
  var m = document.getElementById('m');
  b.addEventListener('click', async function () {
    var url = u.value.trim();
    if (!url) { m.textContent = '请粘贴完整回调地址'; return; }
    b.disabled = true;
    m.textContent = '正在完成登录…';
    try {
      var res = await fetch('/dsh-webui-oauth/oauth-relay', {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ url: url })
      });
      if (res.status === 401) { m.textContent = '会话已失效，请关闭本窗口并在主页面重新登录'; return; }
      var j = await res.json();
      if (j && j.ok) {
        m.textContent = '已收到回调，正在完成登录…';
        try { if (window.opener) window.opener.postMessage({ type: 'dsh-wua-relayed', ok: true }, location.origin); } catch (e) {}
        setTimeout(function () { try { window.close(); } catch (e) {} }, 700);
      } else {
        m.textContent = (j && (j.hint || j.reason || j.error)) || '中转失败';
      }
    } catch (e) {
      m.textContent = '无法连接认证服务';
    } finally {
      b.disabled = false;
    }
  });
})();
</script>
</body>
</html>`
}

/**
 * 设备授权批准页（RFC 8628 的 verification_uri）。
 * 公开 GET；真正的批准 POST 需要浏览器会话（自管端点里 checkRequest）。
 * 只回填 A-Z0-9- 的 user_code，避免把 query 原样注入 HTML。
 */
function deviceApprovalPage(userCode) {
  const code = String(userCode || '').toUpperCase().replace(/[^A-Z0-9-]/g, '').slice(0, 9)
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>设备授权 · DSH</title>
<style>
  :root { color-scheme: light dark; }
  body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
    background: #f6f7f9; font-family: system-ui, -apple-system, 'Segoe UI', sans-serif; color: #15171b; }
  @media (prefers-color-scheme: dark) { body { background: #141416; color: #f2f3f5; } }
  .card { width: 380px; max-width: calc(100vw - 40px); padding: 26px 24px; box-sizing: border-box;
    background: #fff; border: 1px solid rgba(0,0,0,.08); border-radius: 14px;
    box-shadow: 0 18px 50px rgba(0,0,0,.10); }
  @media (prefers-color-scheme: dark) { .card { background: #1e1e21; border-color: rgba(255,255,255,.10); box-shadow: 0 18px 50px rgba(0,0,0,.5); } }
  h1 { margin: 0 0 6px; font-size: 18px; }
  p.sub { margin: 0 0 18px; font-size: 13px; line-height: 1.65; opacity: .68; }
  label { display: block; font-size: 12px; opacity: .65; margin-bottom: 6px; }
  input { box-sizing: border-box; width: 100%; height: 42px; padding: 0 12px; font-size: 17px; letter-spacing: .18em;
    text-align: center; text-transform: uppercase; border-radius: 10px; border: 1px solid rgba(0,0,0,.18);
    background: transparent; color: inherit; outline: none; }
  input:focus { border-color: #4a7cf7; box-shadow: 0 0 0 3px rgba(74,124,247,.18); }
  .row { display: flex; gap: 10px; margin-top: 16px; }
  button { flex: 1; height: 40px; font-size: 13px; font-weight: 600; border-radius: 10px; cursor: pointer;
    border: 1px solid rgba(0,0,0,.15); background: transparent; color: inherit; }
  button.primary { background: #4a7cf7; border-color: #4a7cf7; color: #fff; }
  button:disabled { opacity: .5; cursor: default; }
  #m { margin: 14px 0 0; font-size: 13px; line-height: 1.6; min-height: 20px; }
  a { color: #4a7cf7; }
</style>
</head>
<body>
<div class="card">
  <h1>设备授权</h1>
  <p class="sub">输入应用显示的代码。批准后，该设备会获得一个与浏览器独立的会话，只有主动吊销才会失效。</p>
  <label for="c">设备代码</label>
  <input id="c" value="${code}" autocomplete="off" spellcheck="false" placeholder="XXXX-XXXX">
  <div class="row">
    <button id="no">拒绝</button>
    <button id="ok" class="primary">批准</button>
  </div>
  <p id="m"></p>
</div>
<script>
(function () {
  var m = document.getElementById('m');
  var ok = document.getElementById('ok');
  var no = document.getElementById('no');
  function goLogin() {
    var next = location.pathname + location.search;
    location.href = '/dsh-webui-oauth/login?next=' + encodeURIComponent(next);
  }
  // 未登录先送去登录页；登录成功（密码或 SSO）后由 next 回到本页并带上 user_code。
  fetch('/dsh-webui-oauth/status').then(function (r) {
    if (r.status === 401) goLogin();
  }).catch(function () {});
  async function act(decision) {
    ok.disabled = true; no.disabled = true;
    m.textContent = '处理中…';
    try {
      // 批准前先看应用声明：让用户知道自己在批准哪个应用。
      if (decision === 'approve') {
        try {
          var infoRes = await fetch('/dsh-webui-oauth/device/inspect', {
            method: 'POST', headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ user_code: document.getElementById('c').value })
          });
          if (infoRes.status === 401) { goLogin(); return; }
          var info = await infoRes.json();
          if (info && info.ok) {
            var label = info.app + (info.description ? '（' + info.description + '）' : '');
            if (!window.confirm('应用「' + label + '」请求访问此 DSH，是否批准？')) {
              m.textContent = '已取消';
              return;
            }
          }
        } catch (e) { /* inspect 失败不阻断批准 */ }
      }
      var res = await fetch('/dsh-webui-oauth/device/approve', {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ user_code: document.getElementById('c').value, action: decision })
      });
      if (res.status === 401) { goLogin(); return; }
      var j = await res.json();
      if (j && j.ok) m.textContent = decision === 'approve' ? '已批准，请返回应用完成登录。' : '已拒绝该设备。';
      else m.textContent = (j && (j.reason || j.error)) || '操作失败';
    } catch (e) {
      m.textContent = '无法连接认证服务';
    } finally {
      ok.disabled = false; no.disabled = false;
    }
  }
  ok.addEventListener('click', function () { act('approve'); });
  no.addEventListener('click', function () { act('deny'); });
})();
</script>
</body>
</html>`
}

// ---------------- 登录页（与上游一致，追加 setup-token 输入框） ----------------

const LOGIN_PAGE = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>DSH WebUI 认证</title>
<style>
  body {
    --dsw-alias-bg-base: rgb(255, 255, 255);
    --dsw-alias-bg-layer-1: rgb(255, 255, 255);
    --dsw-alias-bg-layer-2: rgb(255, 255, 255);
    --dsw-alias-border-l1: rgba(0, 0, 0, 0.04);
    --dsw-alias-border-l2: rgba(0, 0, 0, 0.1);
    --dsw-alias-label-primary: rgb(15, 17, 21);
    --dsw-alias-label-secondary: rgb(97, 102, 107);
    --dsw-alias-brand-primary: rgb(15, 17, 21);
    --dsw-alias-state-error-primary: rgb(236, 19, 19);
    --dsw-alias-state-success-primary: rgb(34, 197, 94);
    --dsw-alias-state-warn-primary: rgb(245, 158, 11);
  }
  body[data-ds-dark-theme] {
    --dsw-alias-bg-base: rgb(21, 21, 23);
    --dsw-alias-bg-layer-1: rgb(35, 35, 36);
    --dsw-alias-bg-layer-2: rgb(44, 44, 46);
    --dsw-alias-border-l1: rgba(255, 255, 255, 0.06);
    --dsw-alias-border-l2: rgba(255, 255, 255, 0.12);
    --dsw-alias-label-primary: rgb(249, 250, 251);
    --dsw-alias-label-secondary: rgb(207, 211, 214);
    --dsw-alias-brand-primary: rgb(249, 250, 251);
    --dsw-alias-state-error-primary: rgb(242, 90, 90);
    --dsw-alias-state-success-primary: rgb(34, 197, 94);
    --dsw-alias-state-warn-primary: rgb(245, 158, 11);
  }
  body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
    background: var(--dsw-alias-bg-base, #f7f7f8); font-family: system-ui, -apple-system, 'Segoe UI', sans-serif; }
  .card { width: 340px; max-width: calc(100vw - 48px); padding: 28px 24px; box-sizing: border-box;
    background: var(--dsw-alias-bg-layer-1, #fff); border: 1px solid var(--dsw-alias-border-l1, #ddd);
    border-radius: 8px; box-shadow: 0 12px 32px rgba(0,0,0,.08); }
  h1 { margin: 0 0 4px; font-size: 18px; color: var(--dsw-alias-label-primary, #222); }
  .sub { margin: 0 0 6px; font-size: 13px; line-height: 1.6; color: var(--dsw-alias-label-secondary, #888); }
  label { display: block; font-size: 12px; color: var(--dsw-alias-label-secondary, #888); margin: 12px 0 5px; }
  input { box-sizing: border-box; width: 100%; padding: 7px 9px; font-size: 13px; color: var(--dsw-alias-label-primary, #222);
    background: var(--dsw-alias-bg-layer-2, #fff); border: 1px solid var(--dsw-alias-border-l1, #ccc); border-radius: 4px; outline: none; }
  input:focus { border-color: var(--dsw-alias-brand-primary, #4a7cf7); }
  input:-webkit-autofill, input:-webkit-autofill:hover, input:-webkit-autofill:focus {
    -webkit-text-fill-color: var(--dsw-alias-label-primary, #222);
    -webkit-box-shadow: 0 0 0 1000px var(--dsw-alias-bg-layer-2, #fff) inset;
    box-shadow: 0 0 0 1000px var(--dsw-alias-bg-layer-2, #fff) inset;
    caret-color: var(--dsw-alias-label-primary, #222);
    transition: background-color 999999s ease-in-out 0s;
  }
  button { width: 100%; margin-top: 18px; padding: 8px 18px; font-size: 13px; cursor: pointer;
    color: var(--dsw-alias-label-primary, #222); background: var(--dsw-alias-bg-layer-1, #fff);
    border: 1px solid var(--dsw-alias-border-l2, #999); border-radius: 4px; }
  button:disabled { opacity: .55; cursor: default; }
  .sso-row { display: none; margin-top: 12px; }
  .sso-btn { margin-top: 0; }
  .sso-sep { margin: 16px 0 0; text-align: center; font-size: 12px; color: var(--dsw-alias-label-secondary, #888); }
  .sso-sep::before, .sso-sep::after { content: ''; display: inline-block; width: 36px; height: 1px;
    background: var(--dsw-alias-border-l2, #ccc); vertical-align: middle; margin: 0 10px; }
  .err { display: none; margin: 10px 0 0; font-size: 12px; color: var(--dsw-alias-state-error-primary, #d1242f); }
  .hint { margin: 14px 0 0; font-size: 12px; line-height: 1.6; color: var(--dsw-alias-label-secondary, #888);
    border-top: 1px solid var(--dsw-alias-border-l1, #e5e5e5); padding-top: 10px; }
  .token-row { display: none; }
</style>
</head>
<body>
<script>
(function () {
  var preference = "__THEME_PREFERENCE__";
  if (preference !== 'light' && preference !== 'dark') preference = 'system';
  var mq = typeof matchMedia !== 'undefined' ? matchMedia('(prefers-color-scheme: dark)') : null;
  function apply() {
    var systemDark = preference === 'system' && !!mq && mq.matches;
    var dark = preference === 'dark' || systemDark;
    document.documentElement.style.colorScheme = dark ? 'dark' : 'light';
    document.body.toggleAttribute('data-ds-dark-theme', dark);
  }
  apply();
  if (preference === 'system' && mq) {
    if (typeof mq.addEventListener === 'function') mq.addEventListener('change', apply);
    else if (typeof mq.addListener === 'function') mq.addListener(apply);
  }
})();
</script>
<div class="card">
  <h1>DSH WebUI</h1>
  <p class="sub" id="sub"></p>
  <form id="f">
    <div class="token-row" id="tokenrow">
      <label for="t">初始化令牌（见 dsh 启动日志）</label>
      <input id="t" type="password" autocomplete="off" spellcheck="false">
    </div>
    <label for="u" id="ul">用户名</label>
    <input id="u" type="text" autocomplete="username" autofocus spellcheck="false">
    <label for="p" id="pl">密码</label>
    <input id="p" type="password" autocomplete="current-password">
    <div id="pc" style="display:none">
      <label for="p2">确认密码</label>
      <input id="p2" type="password" autocomplete="new-password">
    </div>
    <button id="b" type="submit">登录</button>
    <p class="err" id="e"></p>
    <div class="sso-row" id="ssorow">
      <p class="sso-sep">或</p>
      <button class="sso-btn" id="sso" type="button">使用 SSO 单点登录</button>
    </div>
  </form>
  <p class="hint">忘记密码：删除插件数据目录的 dsh-webui-auth.json 文件即可重置。</p>
</div>
<script>
var MODE = "__MODE__";
var OIDC_ENABLED = "__OIDC_ENABLED__";
var SSO_ONLY = "__SSO_ONLY__";
var NEXT = '';
try { NEXT = new URLSearchParams(location.search).get('next') || ''; } catch (err) { NEXT = ''; }
var sub = document.getElementById('sub'), pl = document.getElementById('pl'), pc = document.getElementById('pc'), e = document.getElementById('e'),
  u = document.getElementById('u'), p = document.getElementById('p'), p2 = document.getElementById('p2'), b = document.getElementById('b'),
  ul = document.getElementById('ul'),
  f = document.getElementById('f'), t = document.getElementById('t'), tokenrow = document.getElementById('tokenrow'),
  ssorow = document.getElementById('ssorow'), sso = document.getElementById('sso');
function show(msg) { e.textContent = msg; e.style.display = 'block'; }
if (MODE === 'setup') {
  sub.textContent = '首次使用：输入初始化令牌并创建管理员账号密码，之后访问 WebUI 需要登录。';
  tokenrow.style.display = 'block';
  pl.textContent = '密码（至少 8 位，含大小写、数字、特殊符号）';
  pc.style.display = 'block';
  b.textContent = '创建账号';
} else if (SSO_ONLY === 'true') {
  sub.textContent = '此部署已启用「仅允许 SSO」，请使用 SSO 单点登录。';
} else {
  sub.textContent = '此界面已启用身份认证，请登录后继续使用。';
}
// SSO 入口：仅登录模式且 OIDC 已配置时显示。跳转交给浏览器自身决定的重定向
// （base 由 location.origin 上报；服务端 trustBrowserOrigin=true 时优先采信）。
if (OIDC_ENABLED === 'true' && MODE === 'login') {
  ssorow.style.display = 'block';
}
// 仅允许 SSO：把密码表单整体收起，只留 SSO 按钮。
// 正常情况下服务端在 GET 阶段就 302 到 SSO 了，这里是兜底（例如配置刚改、
// 页面被缓存，或用户手动回退到本页）。
if (SSO_ONLY === 'true' && MODE === 'login') {
  ul.style.display = 'none';
  u.style.display = 'none';
  pl.style.display = 'none';
  p.style.display = 'none';
  b.style.display = 'none';
  tokenrow.style.display = 'none';
  pc.style.display = 'none';
  ssorow.style.display = 'block';
}
if (sso) {
  sso.addEventListener('click', function () {
    var base = location.origin || '';
    var target = '/dsh-webui-oauth/oidc/login';
    var sep = '?';
    if (base) { target += '?base=' + encodeURIComponent(base); sep = '&'; }
    if (NEXT) target += sep + 'next=' + encodeURIComponent(NEXT);
    location.href = target;
  });
}
function validUsername(name) { return /^[A-Za-z0-9_-]{3,32}$/.test(name); }
function goTo(target) {
  var url = (typeof target === 'string' && target) ? target : '/';
  // 兜底（0.3.3）：页面跑在 https 下、后端却返回同源 http:// 地址时（旧后端 /
  // 反代未下发 X-Forwarded-Proto），浏览器会拿明文请求去撞 TLS 端口 → 握手
  // 失败、页面「点了没反应」。仅同 authority 单向升级 https，反向不动（不降级）。
  try {
    if (location.protocol === 'https:' && url.slice(0, 7) === 'http://') {
      if (new URL(url).host === location.host) { location.href = 'https://' + url.slice(7); return; }
    }
  } catch (err) { /* fall through */ }
  location.href = url;
}
f.addEventListener('submit', function (ev) {
  ev.preventDefault();
  var username = u.value.trim(), password = p.value, token = t ? t.value.trim() : '';
  if (MODE === 'setup') {
    if (!token) return show('请输入初始化令牌（dsh 启动日志中查找 [dsh-webui-oauth] setup token）');
    if (!validUsername(username)) return show('用户名需为 3-32 位字母、数字、下划线或连字符');
    if (password.length < 8) return show('密码至少需要 8 位');
    if (!/[a-z]/.test(password)) return show('密码必须包含小写字母');
    if (!/[A-Z]/.test(password)) return show('密码必须包含大写字母');
    if (!/[0-9]/.test(password)) return show('密码必须包含数字');
    if (!/[!@#$%^&*()_+\\-=\\[\\]{}|;:,.<>?/~]/.test(password)) return show('密码必须包含特殊符号');
    if (password !== p2.value) return show('两次输入的密码不一致');
  }
  b.disabled = true; b.textContent = '请稍候…';
  var body = { username: username, password: password };
  if (NEXT) body.next = NEXT;
  if (MODE === 'setup') body.token = token;
  fetch(MODE === 'setup' ? '/dsh-webui-oauth/setup' : '/dsh-webui-oauth/login', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body)
  }).then(function (r) { return r.json(); }).then(function (r) {
    if (r && r.ok) { goTo(r.redirect); return; }
    b.disabled = false; b.textContent = MODE === 'setup' ? '创建账号' : '登录';
    if (r && r.error === 'rate-limited') show('尝试次数过多，请一分钟后重试');
    else if (r && r.error === 'setup-token-required') show('初始化令牌缺失或不正确（见 dsh 启动日志）');
    else if (r && r.error === 'weak-password') show('密码强度不足：至少 8 位，需包含大小写字母、数字和特殊符号');
    else if (r && r.error === 'username-invalid') show('用户名需为 3-32 位字母、数字、下划线或连字符');
    else if (r && r.error === 'not-configured') show('凭据尚未配置，请刷新页面后重新创建');
    else if (r && r.error === 'already-configured') show('认证已启用，请使用登录模式');
    else show(MODE === 'setup' ? '创建失败，请检查输入' : '用户名或密码错误');
  }).catch(function () {
    b.disabled = false; b.textContent = MODE === 'setup' ? '创建账号' : '登录';
    show('无法连接认证服务，请刷新重试');
  });
});
</script>
</body>
</html>`

// ---------------- H2: 运行时路由包装（零核心补丁） ----------------
//
// /api 与 WebSocket 的会话闸门通过包装 webServer 服务的路由表实现：
// 1. 对已注册的 /api prefix 路由与 /api/events.* upgrade 路由做 handler 原地包装；
// 2. 同时替换 prefixes/upgrades 为带拦截的 Map，捕获后续注册（如热重载/插件管理器）；
// 3. 卸载（effect disposer）时恢复原始 handler 与原始 Map —— 完全可逆。
//
// 若找不到预期路由（dsh 内部结构变化），shapeCheck 失败并明确报错，
// 且 setup/configure 拒绝启用闸门（fail-closed：宁可不可用，不可裸奔）。

const API_PREFIX = '/api'
const PLUGINS_PREFIX = '/plugins'

// 每次 /api 请求的上下文：官方 DeepSeek 登录需要知道"浏览器用的是哪个回环 origin"，
// 以便把回调 origin 选成同一 host（cookie 才能对上）。用 AsyncLocalStorage 而不是
// 全局变量，避免并发请求互相串。
const apiRequestStore = new AsyncLocalStorage()
// alpha.2 起事件流 WebSocket 由 dsh-api-gateway 的 /api/remote.mux 承载；
// 旧的 events.mux/events.host 已删除。候选列表仅用于"核心事件流是否就位"的
// fail-closed 判断；实际包装已改为**所有** upgrade 路由（见 installRouteGate）。
const UPGRADE_CANDIDATES = ['/api/remote.mux', '/api/events.mux', '/api/events.host']

// ---------------- 路由白名单（默认拒绝） ----------------
//
// 0.6.7 起，闸门由「只包 /api 与 /plugins 的黑名单」改为「默认拒绝一切、
// 只放行白名单」的白名单模型。
//
// 为什么必须改：webServer 的匹配顺序是「exact 优先，其次最长前缀」。任何第三方
// 插件都可以注册自己的 prefix/exact 路由（实测：/dsh-any-background/font、
// /dsh-550c-boot/update），它们比本插件的 "" 前缀更具体，会抢在闸门之前命中，
// 于是完全绕过鉴权——读接口 200 裸奔、写接口因为走 connection RPC 通道反而 401，
// 形成典型的"写保护、读裸奔"。黑名单永远追不上新装的插件，白名单不会漏。
//
// 公开（允许匿名）的**精确路径**。只放行登录/OIDC 往返所必需的最小集合：
// 少一条登录就进不去，多一条就可能泄露数据。新增请写进 remote-web-ui.publicPaths，
// 不要直接改这里——部署差异不该进代码。
//
// 注意：**不包含** /oauth/callback（官方 DeepSeek 账号登录的回调）。它由账号平台
// 在登录开始时动态注册，必须持有插件会话才能访问；远程部署下浏览器根本到不了
// 这个回环地址，改由本插件的「回调中转」端点代为完成（见 oauthRelay）。
const PUBLIC_EXACT_PATHS = new Set([
  '/dsh-webui-oauth/login',        // 登录页 GET + 提交 POST
  '/dsh-webui-oauth/setup',        // 首次初始化（由 setup token 把关）
  '/dsh-webui-oauth/oidc/login',   // SSO 发起（未绑定时内部拒绝）
  '/dsh-webui-oauth/oidc/callback',// IdP 回跳（state + PKCE + 验签把关）
  '/dsh-webui-oauth/device',            // 设备授权批准页（GET；批准 POST 走自管端点）
  '/dsh-webui-oauth/relay-window',     // DeepSeek 登录回调中转子窗口
  '/dsh-webui-oauth/device/authorize',  // RFC 8628 设备授权请求
  '/dsh-webui-oauth/device/token',      // RFC 8628 轮询换 token
])

// 本插件自己注册的端点：内部**逐个**自带 checkRequest（公开的那几个按设计放行）。
// 与 PUBLIC_EXACT_PATHS 分开列，是为了让"为什么不套通用闸门"有明确理由；
// 也避免用 startsWith('/dsh-webui-oauth/') 这种宽豁免——那会让第三方注册的
// /dsh-webui-oauth/xxx 搭便车。
const SELF_GATED_EXACT_PATHS = new Set([
  '/dsh-webui-oauth/login',
  '/dsh-webui-oauth/setup',
  '/dsh-webui-oauth/logout',
  '/dsh-webui-oauth/status',
  '/dsh-webui-oauth/audit',
  '/dsh-webui-oauth/configure',
  '/dsh-webui-oauth/disable',
  '/dsh-webui-oauth/oidc/login',
  '/dsh-webui-oauth/oidc/bind',
  '/dsh-webui-oauth/oidc/unbind',
  '/dsh-webui-oauth/oidc/callback',
  '/dsh-webui-oauth/oidc/logout',
  '/dsh-webui-oauth/oidc/reauth',
  '/dsh-webui-oauth/oauth-relay',
  '/dsh-webui-oauth/remote-trust',
  '/dsh-webui-oauth/sessions/revoke',
  '/dsh-webui-oauth/sessions/revoke-one',
  '/dsh-webui-oauth/sessions',
  '/dsh-webui-oauth/device/approve',
  '/dsh-webui-oauth/device/inspect',
  '/dsh-webui-oauth/device/core-session',
  '/dsh-webui-oauth/devices',
  '/dsh-webui-oauth/devices/revoke',
])

/**
 * 读取部署方追加的公开路径（settings 的 remote-web-ui.publicPaths）。
 *
 * 形如 ['/api/webhooks/github'] 或 ['/api/webhooks/*']（结尾 /* 表示前缀）。
 * 只接受以 / 开头、无空白与控制字符的绝对路径——避免把配置写成任意匹配。
 *
 * @param ctx 插件上下文
 * @returns {string[]} 清洗后的模式列表
 */
function extraPublicPaths(ctx) {
  const out = []
  try {
    const settings = ctx && typeof ctx.get === 'function' ? ctx.get('settings') : undefined
    const section = settings && typeof settings.get === 'function'
      ? settings.get(PUBLIC_BASE_NAMESPACE)
      : undefined
    const raw = section && section.publicPaths
    if (!Array.isArray(raw)) return out
    for (const item of raw) {
      if (typeof item !== 'string') continue
      const p = item.trim()
      if (!p.startsWith('/')) continue
      if (/[\x00-\x1f\x7f\s]/.test(p)) continue
      out.push(p)
    }
  } catch (e) { /* 配置不可读时按"没有额外放行"处理（更严格） */ }
  return out
}

/**
 * 判断路径是否命中公开模式。
 * 模式以 '/*' 结尾表示前缀匹配（'/api/webhooks/*' 命中 '/api/webhooks/x' 与
 * '/api/webhooks'），否则要求精确相等。
 *
 * @param path 请求/路由路径
 * @param patterns 公开模式列表
 * @returns {boolean}
 */
export function matchesPublicPath(path, patterns) {
  const p = String(path || '')
  for (const raw of patterns || []) {
    const pat = String(raw || '')
    if (!pat) continue
    if (pat.endsWith('/*')) {
      const base = pat.slice(0, -1)      // 保留结尾的 '/'
      if (p === pat.slice(0, -2)) return true
      if (p.startsWith(base)) return true
    } else if (p === pat) {
      return true
    }
  }
  return false
}

// ---------------- 官方 DeepSeek 账号登录（远程回环回调中转） ----------------
//
// 上游 deepseek-account-platform 的 loginOrigin() **只接受**
// http://localhost|127.0.0.1|[::1]:<port>（显式非零端口），不支持反代域名。
// 远程部署下：
//   1) 把 startSignIn 的 callbackOrigin 改写成回环地址（同 host 优先，保证 cookie）；
//   2) 浏览器授权后会被重定向到 http://127.0.0.1:<port>/oauth/callback——
//      用户机器上通常没有这个服务，页面打不开但地址栏里有完整回调 URL；
//   3) 设置页的「回调中转」把该 URL 粘贴回来，插件在服务端**内部重放**给账号平台
//      注册的 /oauth/callback handler（直接调原始 handler，跳过闸门）。
//
// 因此 /oauth/callback **不需要公开**：它仍受会话闸门保护；中转端点自己也要求会话。

/** 判断一个 origin 是否是上游 loginOrigin() 接受的回环 HTTP origin。 */
export function isLoopbackLoginOrigin(value) {
  try {
    const u = new URL(String(value || ''))
    if (u.protocol !== 'http:') return false
    if (!['localhost', '127.0.0.1', '[::1]'].includes(u.hostname)) return false
    if (!u.port || Number(u.port) === 0) return false
    if (u.pathname !== '/' || u.search || u.hash || u.username || u.password) return false
    return true
  } catch (e) {
    return false
  }
}

/**
 * 校验用户粘贴回来的回调 URL，并抽出 query 串。
 * 只接受 http://{localhost|127.0.0.1|[::1]}:<本机端口>/oauth/callback 且
 * code/state 各恰好一个——既防 SSRF/开放重定向，也防误粘贴。
 *
 * @returns {{ ok: true, query: string } | { ok: false, error: string }}
 */
export function parseOAuthRelayUrl(raw, port) {
  if (typeof raw !== 'string' || !raw.trim()) return { ok: false, error: 'invalid-url' }
  let u
  try { u = new URL(raw.trim()) } catch (e) { return { ok: false, error: 'invalid-url' } }
  if (u.protocol !== 'http:') return { ok: false, error: 'invalid-url' }
  if (!['localhost', '127.0.0.1', '[::1]'].includes(u.hostname)) return { ok: false, error: 'invalid-url' }
  if (!u.port || Number(u.port) !== Number(port)) return { ok: false, error: 'invalid-url' }
  if (u.pathname !== '/oauth/callback') return { ok: false, error: 'invalid-url' }
  if (u.username || u.password || u.hash) return { ok: false, error: 'invalid-url' }
  const codes = u.searchParams.getAll('code')
  const states = u.searchParams.getAll('state')
  if (codes.length !== 1 || states.length !== 1 || !codes[0]) return { ok: false, error: 'invalid-url' }
  return { ok: true, query: u.searchParams.toString() }
}

/**
 * 把官方账号登录的 callbackOrigin 桥接到回环地址。
 * 版本兼容：deepseekAccount 服务不存在 / 方法签名变化时静默跳过，不影响其他功能。
 *
 * @returns {boolean} 是否注册了桥接
 */
export function installAccountLoginBridge(ctx) {
  try {
    if (!ctx || typeof ctx.inject !== 'function') return false
    ctx.inject(['deepseekAccount'], (scoped) => {
      try {
        const account = scoped.deepseekAccount
        if (!account || typeof account.startSignIn !== 'function') return
        if (account.startSignIn.__dshWuaBridged === true) return
        const raw = account.startSignIn
        const original = raw.bind(account)
        const bridged = function (client, callbackOrigin, loginSource) {
          let origin = callbackOrigin
          if (!isLoopbackLoginOrigin(origin)) {
            // 本地访问：请求 Host 就是回环时优先用它（cookie 同 host，回调可直接命中）。
            // 远程访问：回落到 127.0.0.1:<本机端口>，由用户把回调 URL 粘贴回来。
            const host = (apiRequestStore.getStore() || {}).host || ''
            const port = ctx.webServer && ctx.webServer.port
            origin = isLoopbackHost(host) && /:\d+$/.test(String(host))
              ? 'http://' + host
              : 'http://127.0.0.1:' + (port || 3080)
          }
          return original(client, origin, loginSource)
        }
        bridged.__dshWuaBridged = true
        account.startSignIn = bridged
        try {
          scoped.effect(() => () => {
            if (account.startSignIn === bridged) account.startSignIn = raw
          }, 'dsh-webui-oauth: account login bridge')
        } catch (e) { /* ignore */ }
        try { ctx.logger.info('[dsh-webui-oauth] deepseek account login bridge active (loopback callback)') } catch (e) { /* ignore */ }
      } catch (e) { /* 账号平台结构变化：跳过 */ }
    })
    return true
  } catch (e) {
    return false
  }
}

// ---------------- 远程访问信任（原 dsh-remote-trust 的可选内置） ----------------
//
// 背景：dsh-client-connection 用 `__DSH_TRANSPORT__.ownsHost === true` 或页面 hostname
// 是否回环来判定"可信本机"；dsh-client-ui-settings 据此决定设置镜像的持久化模式。
// 经域名反代访问（非 loopback）时页面被判为不可信，设置 → 模型会报
// "settings are unavailable in this browser"。
//
// 官方逃生通道是 index.html 里的 `__DSH_TRANSPORT__.ownsHost = true`。这里内置同样的
// 注入，默认**关闭**，由部署方显式开启：
//
//   remote-web-ui:
//     trustRemoteHost: true
//
// 安全边界：该声明会让页面被当作"可信本机"，同时放开其他以 isLoopback 为条件的
// 本机专属客户端表面。因此只应在页面已由本插件（会话 + 可选 SSO）保护时启用；
// 它不改变服务端信任护栏（/api 仍是 loopback ∪ --trusted-host）。
const REMOTE_TRUST_SCRIPT =
  '<script>globalThis.__DSH_TRANSPORT__=Object.assign({},globalThis.__DSH_TRANSPORT__,{ownsHost:true});</script>'

/**
 * index.html 变换：注入 ownsHost 声明。幂等（已有 ownsHost 则原样返回），
 * 缺 </head> 时也原样返回——绝不因为页面形状变化把 index 弄坏。
 * 与 dsh-remote-trust 同时安装时不会重复注入（同一幂等判据）。
 */
export function injectRemoteTrust(html) {
  if (typeof html !== 'string') return html
  if (html.includes('ownsHost')) return html
  return html.replace('</head>', REMOTE_TRUST_SCRIPT + '</head>')
}

/** 读取 remote-web-ui.trustRemoteHost（默认 false）。 */
export function remoteTrustEnabled(ctx) {
  try {
    const settings = ctx && typeof ctx.get === 'function' ? ctx.get('settings') : undefined
    const section = settings && typeof settings.get === 'function'
      ? settings.get(PUBLIC_BASE_NAMESPACE)
      : undefined
    return !!(section && section.trustRemoteHost === true)
  } catch (e) {
    return false
  }
}

/**
 * 按配置安装 index 变换。
 * 版本兼容：tapIndex 不存在时记一条 warn 并返回 false，绝不抛异常
 * （上游若改动该内部 API，插件其余功能必须照常工作）。
 *
 * @returns {boolean} 是否已安装
 */
export function applyRemoteTrust(ctx, enabled) {
  if (!enabled) return { ok: true, off: null }
  const ws = ctx && ctx.webServer
  if (!ws || typeof ws.tapIndex !== 'function') {
    try { ctx.logger.warn('[dsh-webui-oauth] 远程访问信任已启用，但 webServer.tapIndex 不可用；未注入 ownsHost') } catch (e) { /* ignore */ }
    return { ok: false, off: null }
  }
  const off = ws.tapIndex(injectRemoteTrust)
  try {
    if (typeof ctx.effect === 'function') ctx.effect(() => off, 'dsh-webui-oauth: remote trust index tap')
  } catch (e) { /* ignore */ }
  try { ctx.logger.info('[dsh-webui-oauth] remote trust index tap registered (__DSH_TRANSPORT__.ownsHost = true)') } catch (e) { /* ignore */ }
  return { ok: true, off }
}

/** 兼容旧调用：按 settings 配置安装一次。 */
export function installRemoteTrust(ctx) {
  if (!remoteTrustEnabled(ctx)) return false
  return applyRemoteTrust(ctx, true).ok
}

/** 该请求是否是一次浏览器导航（而不是 fetch/XHR 的接口调用）。 */
function wantsHtml(req) {
  try {
    const accept = req && req.headers && req.headers.accept
    return typeof accept === 'string' && accept.includes('text/html')
  } catch (e) {
    return false
  }
}

/**
 * 把请求交给 webServer 的 fallback。
 *
 * 0.2.2-rc.1 起 fallback 不再一定是函数：dsh-host-frontend-static 注册的是
 * `{ resource }`（Fetch 风格的 `resource(request, peer) -> Response`）。
 * 旧代码直接 `await fallback(req, res)` 会抛 TypeError（fallback is not a function），
 * 被外层 catch 兜成 `500` + 空 body——nginx 访问日志里就是 `500 0`。
 *
 * 这里统一三种形状：
 *   1. 函数（旧核心 / 第三方 handler）；
 *   2. `{ resource }` + webServer.serveResource（0.2.2-rc.1+）；
 *   3. `{ handler }`（部分中间版本）。
 *
 * @returns {Promise<boolean>} 是否已由 fallback 处理；false 表示没有 fallback，
 *   调用方应自行返回 404（不要把"没有 fallback"误报成 500）。
 */
export async function serveFallback(ctx, req, res, peer) {
  const ws = ctx && ctx.webServer
  if (!ws) return false
  const fallback = ws.fallback
  if (typeof fallback === 'function') {
    await fallback(req, res, peer)
    return true
  }
  if (fallback && typeof fallback.resource === 'function' && typeof ws.serveResource === 'function') {
    // 0.3.0 的 serveResource(req, res, target, resource, signal, peer) 比 0.2.x
    // 多了 signal 与 peer：signal 缺失会在 writeResponse 里抛错（→ 404/500），
    // peer 缺失会让静态前端无法渲染 index（拿不到当前身份）。这里补全两者。
    const controller = new AbortController()
    const onClose = () => { try { controller.abort() } catch (e) { /* ignore */ } }
    if (res && typeof res.once === 'function') res.once('close', onClose)
    try {
      await ws.serveResource(req, res, new URL(req.url || '/', 'http://x'), fallback.resource, controller.signal, peer)
    } finally {
      if (res && typeof res.off === 'function') res.off('close', onClose)
    }
    return true
  }
  if (fallback && typeof fallback.handler === 'function') {
    await fallback.handler(req, res, peer)
    return true
  }
  return false
}

/**
 * 判断核心兜底席位的形状。
 * 核心升级可能再次改变它（函数 → { resource } → ？），把形状单独抽出来，
 * 既供 status 回显，也供启动自检与一次性诊断使用。
 *
 * @returns {'absent'|'handler'|'resource'|'unknown'}
 */
export function fallbackShape(webServer) {
  if (!webServer) return 'absent'
  const fallback = webServer.fallback
  if (fallback === undefined) return 'absent'
  if (typeof fallback === 'function') return 'handler'
  if (fallback !== null && typeof fallback === 'object' &&
      'resource' in fallback && typeof webServer.serveResource === 'function') return 'resource'
  return 'unknown'
}

// 形状不兼容只报一次：每个文档请求都刷一条 error 会把日志淹掉。
let fallbackProblemReported = false

/**
 * 形态不认识时的一次性诊断：说清期望什么、实际是什么，别让 500/空 404 掩盖过去。
 * 仅写日志，不改变响应（响应由 sendFallbackUnavailable 负责）。
 */
export function reportFallbackProblem(ctx) {
  if (fallbackProblemReported) return
  fallbackProblemReported = true
  try {
    const ws = ctx && ctx.webServer
    const fallback = ws ? ws.fallback : undefined
    const actual = fallback === undefined
      ? 'undefined'
      : typeof fallback === 'function'
        ? 'function'
        : (fallback !== null && typeof fallback === 'object')
          ? 'object { ' + Object.keys(fallback).join(', ') + ' }'
          : typeof fallback
    const canServe = !!(ws && typeof ws.serveResource === 'function')
    ctx.logger.error('[dsh-webui-oauth] INCOMPATIBLE CORE: cannot hand the document back to'
      + ' webServer.fallback — expected a handler function, or { resource } together with'
      + ' webServer.serveResource(); got ' + actual
      + ' (serveResource: ' + (canServe ? 'present' : 'missing') + ').'
      + ' webServer.fallback shape may have changed again; authenticated pages answer 404 until the plugin is updated.')
  } catch (e) { /* logging must never throw */ }
}

/** 形态不认识时给操作者一句能看懂的话，而不是空白页/500。 */
export function sendFallbackUnavailable(res) {
  res.writeHead(404, {
    'content-type': 'text/plain; charset=utf-8',
    'x-content-type-options': 'nosniff',
    'cache-control': 'no-store',
  })
  res.end('dsh-webui-oauth: core webServer.fallback is unavailable or incompatible\n')
}

function rejectUpgrade401(socket) {
  try {
    socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 13\r\n\r\nunauthorized\n')
  } catch (e) { /* ignore */ }
  try { socket.destroy() } catch (e) { /* ignore */ }
}

// ---------------- 与原版 dsh-webui-auth 共存的问题 ----------------
//
// 本插件（dsh-webui-oauth）是原版 dsh-webui-auth 的增强替代，但【不能】在运行时接管它。
//
// 原版与本插件都用 ctx.webServer.register() 抢占同一批路由（前缀 ""、/api、
// /plugins，以及 /api/remote.mux 升级路由）。webServer 的路由表是【先到先得】：
// register() 对同 (kind, path) 直接抛 "duplicate ... route"，而且路由条目里
// 【不含任何属主信息】——注册进去就只有 path，追不回是谁注册的。
//
// 实测矩阵（隔离 dsh 0.1.5-rc.2 实例，双插件同时进 profile bundles）：
//   A. 运行时 dispose 原版 fiber  → 原版 apply 撞 INACTIVE_EFFECT，整个进程启动失败
//   B. 运行时 disable 原版条目    → 原版路由已注册，本插件注册时撞 duplicate route，启动失败
//   C. 配置层 disabled 原版       → 正常启动（推荐做法）
//   D. profile 里只装本插件       → 正常启动（推荐做法）
//   E. 两者都装且都不动对方       → 进程能起，但【只有原版生效】（本插件端点 404）
//
// A/B 失败与加载顺序无关（两种顺序都复现）：谁先注册谁赢，晚到者抛异常并被
// boot 的启动审计判为失败。E 更隐蔽：本插件 apply 确实执行了，但它的路由
// 注册全部落空，表现成"装上了却完全不生效"。
//
// 结论：运行时接管在架构上不可行，本插件【不再】尝试停用原版。
// 双装由【配置层】解决（见 README 的迁移说明），运行时只做一件事：
// 检测到原版也在跑时，把冲突明确报出来，避免"静默失效"这种最坏的形态。
const ORIGINAL_PLUGIN_NAME = 'dsh-webui-auth'

/**
 * 检测原版 dsh-webui-auth 是否也在运行。
 *
 * 【为什么必须显式检测】原版与本插件抢同一批路由，先注册者胜。若原版先注册，
 * 本插件的全部端点会静默落空——进程不报错、日志无异常，但登录页根本不存在。
 * 这种"看起来装好了、实际没生效"的故障最难排查，所以宁可吵一点也要报出来。
 *
 * 只断言可证的事实：原版条目是否【启用并加载】。不猜"谁占住了路由"——
 * webServer 的路由条目只存 {kind,path,handler}，没有属主字段，追不回注册者；
 * 本插件自己的注册成败则另有精确判据（见 gate.ok()），不需要靠猜。
 *
 * @returns {{ loaded: boolean }} loaded=原版条目处于启用状态且已加载。
 */
function detectOriginalPlugin(ctx) {
  const result = { loaded: false }
  try {
    const loader = ctx.get('loader')
    if (loader && typeof loader.entries === 'function') {
      for (const entry of loader.entries()) {
        const n = entry && entry.options && entry.options.name
        // disabled 的条目不会被加载，不构成冲突。
        if (n === ORIGINAL_PLUGIN_NAME && !entry.disabled) { result.loaded = true; break }
      }
    }
  } catch (e) { /* 结构变化：视为未检测到 */ }
  return result
}

/**
 * 安装运行时路由闸门。带周期重扫：apply() 可能早于 client-connection 的
 * 路由注册执行（loader 波次顺序不保证），每 2 秒重扫路由表直到全部
 * 找到（上限 60 秒）。gate 状态动态更新，供 status 端点与 fail-closed
 * 检查读取。
 * @returns {{ ok: () => boolean, problems: () => string[], undo: () => void }}
 */
function installRouteGate(ctx, checkRequest, log, options) {
  // 未登录时把浏览器送到哪里：默认密码登录页；「仅允许 SSO」时由调用方
  // 传入的 loginLocation(req) 改送 SSO 入口（并带上浏览器侧 origin）。
  const loginLocation = (req) => {
    try {
      if (options && typeof options.loginLocation === 'function') {
        const target = options.loginLocation(req)
        if (typeof target === 'string' && target) return target
      }
    } catch (e) { /* 回退到默认登录页 */ }
    return LOGIN_PATH
  }
  const ws = ctx.webServer
  const problems = new Set()
  const undos = []
  let undone = false

  // alpha.2 起核心自带 Connection 浏览器认证（BrowserAuth + trusted-host fence）：
  // /api handler 内建 requestRejection，且 browser cookie 按 Host authority 绑定 ——
  // 再改写 Host/Origin 会破坏 cookie 匹配。仅旧核心（无 connection.requestRejection）
  // 需要 loopback 伪装来通过 PRIVILEGED_METHODS fence。
  //
  // 【必须按请求判定，不能在包装时判定一次】。0.6.7 引入了"注册瞬间上闸门"
  // （接管路由表的 set），这使得 /api 可能在 client-connection 服务尚未对本站
  // 上下文可见时就被包装。若此时把 coreHasRequestGate 固化为 false，
  // useDeputy 就永久为 true：之后每个 /api 请求都被改写成回环 Host，
  // 而核心的 authority 绑定 Cookie 随之失配 —— 表现为"登录成功后 /api 恒 401"。
  // 这是 0.6.7 的回归，改为每次请求现查即可消除对服务就绪时序的依赖。
  const coreHasRequestGate = () => {
    try {
      const connection = ctx.get('connection')
      return !!(connection && typeof connection.requestRejection === 'function')
    } catch (e) {
      return false
    }
  }
  const wrapHttp = (route, opts) => {
    const original = route.handler
    const loopbackDeputy = !!(opts && opts.loopbackDeputy)
    const wrapped = async (req, res, peer) => {
      if (!checkRequest(req)) {
        // 区分「浏览器导航」与「API 调用」：
        //   - 面板/页面（GET/HEAD 且 Accept 含 text/html）→ 302 回登录页，
        //     用户看到的是登录界面，而不是一个写着 unauthorized 的空白页；
        //   - 接口（fetch/XHR、JSON）→ 仍返回 401，由前端决定怎么处理
        //     （客户端插件会拦截 401 并跳登录）。
        // 不区分会导致两种坏体验：页面变成裸文本，或 fetch 跟随 302 拿到 HTML
        // 后 JSON 解析失败。
        if ((req.method === 'GET' || req.method === 'HEAD') && wantsHtml(req)) {
          res.writeHead(302, { location: loginLocation(req), 'cache-control': 'no-store' })
          res.end()
          return
        }
        res.writeHead(401, { 'content-type': 'text/plain; charset=utf-8' })
        res.end('unauthorized')
        return
      }
      if (loopbackDeputy && !coreHasRequestGate()) {
        // Authenticated + this is the /api surface on a legacy core: present the request
        // to the core as loopback so PRIVILEGED_METHODS' strict fence (settings.*,
        // credentials.*, agentPreset.*, llm.discoverModels) admits it. Our session gate
        // already proved operator identity — strictly stronger than the Host-header
        // heuristic it replaces for these callers.
        req.headers.host = '127.0.0.1'
        // Origin/Fetch-Metadata 一并移除：以"非浏览器回环客户端"形状呈现。
        // 不能只改写 Origin 的 host——Host 带 127.0.0.1:3080 端口而改写后的
        // Origin 无端口时 host 比对仍不相等（实测 403）。删除后走 fence 的
        // 无-Origin 回环放行路径（实测 200），语义也更干净：代理后的请求
        // 本来就不是浏览器直连。
        delete req.headers.origin
        delete req.headers['sec-fetch-site']
        delete req.headers['sec-fetch-mode']
        delete req.headers['sec-fetch-dest']
      }
      // 记录本次 /api 请求的 Host：官方 DeepSeek 登录的 startSignIn 需要据此
      // 选择回环回调 origin（同一 host，cookie 才能对上）。仅 /api 需要。
      if (route.path === API_PREFIX) {
        return apiRequestStore.run({ host: (req.headers && req.headers.host) || '' }, () => original(req, res, peer))
      }
      return original(req, res, peer)
    }
    // 供「回调中转」在服务端内部重放 /oauth/callback：直接调用原始 handler，
    // 绕过闸门的会话检查（中转端点自己已经做了 checkRequest）。
    wrapped.__dshWuaOriginal = original
    route.handler = wrapped
    return () => { route.handler = original }
  }
  const wrapUpgrade = (route) => {
    const original = route.handler
    const wrapped = (req, socket, head, peer) => {
      if (checkRequest(req)) return original(req, socket, head, peer)
      rejectUpgrade401(socket)
    }
    route.handler = wrapped
    return () => { route.handler = original }
  }

  // 已包装的路由 → { kind, path, undo }。
  // 用 Map 而不是 WeakSet，是为了支持"配置热更新后把已包的路由解包"：
  // publicPaths 追加某路径后，该路径若之前已被包装，需要在下一次扫描时撤销，
  // 否则文档里说的"无需重启生效"就不成立。
  const wrappedRoutes = new Map()

  // 部署方追加的公开路径（settings.remote-web-ui.publicPaths）。
  // 每次扫描重读一次：配置热更新后无需重启即可生效。
  let publicPatterns = extraPublicPaths(ctx)

  // 当前生效的闸门策略快照，供 status 端点回显（便于运维核对"到底放行了什么"）。
  // 计数在读取时从 wrappedRoutes 现算，避免 counters 与实际状态漂移；
  // 豁免项用 Set 去重（scanOnce 每 2 秒跑一次，数组会无限增长）。
  const stats = { publicPaths: new Set(), exemptPrefixes: new Set(), exemptSelfGated: new Set() }
  let fallbackWrapped = false

  /** 是否为公开路径：内置最小集合 + 部署方追加的模式。 */
  const isPublicPath = (path) => PUBLIC_EXACT_PATHS.has(path) || matchesPublicPath(path, publicPatterns)

  /** 精确路径/前缀是否属于本插件自管或已声明公开。 */
  const isExemptHttp = (path, kind) => {
    if (isPublicPath(path)) return true
    if (kind === 'exact' && SELF_GATED_EXACT_PATHS.has(path)) return true
    // 空前缀是本插件自己的传输层闸门（未登录时 302 到登录页）。
    // 它不能套通用闸门，否则登录页永远打不开（401 死循环）。
    if (kind === 'prefix' && path === '') return true
    return false
  }

  /**
   * 包一条 HTTP 路由（若它不在白名单里）。
   * @returns {boolean} 本次是否真的包装了
   */
  const wrapRoute = (route, kind) => {
    if (!route || typeof route !== 'object' || wrappedRoutes.has(route)) return false
    if (typeof route.handler !== 'function') return false
    // 0.3.0 的核心路由自带 auth 策略：anonymous / deny / 函数都由核心 admission 决定。
    // 这里不再叠加 Cookie 闸门，否则 /pairing/client.js 这类匿名资源会被误 401。
    if (route.auth === 'anonymous' || route.auth === 'deny' || typeof route.auth === 'function') return false
    const path = typeof route.path === 'string' ? route.path : ''
    if (isExemptHttp(path, kind)) {
      if (kind === 'prefix' && path === '') stats.exemptPrefixes.add('(root)')
      else if (kind === 'exact' && !isPublicPath(path)) stats.exemptSelfGated.add(path)
      return false
    }
    const undoFn = wrapHttp(route, { loopbackDeputy: kind === 'prefix' && path === API_PREFIX })
    wrappedRoutes.set(route, { kind, path, undo: undoFn })
    undos.push(undoFn)
    log('wrapped ' + kind + ' route ' + (path === '' ? '(root)' : path))
    return true
  }

  /** 包一条 upgrade 路由（WebSocket）。默认拒绝，不做白名单。 */
  const wrapUpgradeRoute = (route) => {
    if (!route || typeof route !== 'object' || wrappedRoutes.has(route)) return false
    if (typeof route.handler !== 'function') return false
    if (route.auth === 'anonymous' || route.auth === 'deny' || typeof route.auth === 'function') return false
    const undoFn = wrapUpgrade(route)
    wrappedRoutes.set(route, { kind: 'upgrade', path: route.path || '', undo: undoFn })
    undos.push(undoFn)
    log('wrapped upgrade route ' + (route.path || '(unnamed)'))
    return true
  }

  // ---------------- fallback 也要包 ----------------
  // fallback 是"未被任何具名路由认领"的兜底处理器。它同样可能被第三方插件占据，
  // 若不管，攻击者只要找到一个不存在的路径就可能落到未鉴权的 fallback 上。
  //
  // 0.2.2-rc.1 起 fallback 还可能是 { resource }（Fetch 风格）：既不能当函数调用
  // （TypeError），也不能放任它绕过闸门。两种形状分别包装。
  const wrappedFallbacks = new WeakSet()   // 原始 handler 函数
  const wrappedResources = new WeakSet()   // 原始 resource 函数

  const gateFallback = (handler) => {
    if (typeof handler !== 'function' || wrappedFallbacks.has(handler)) return handler
    const original = handler
    const gated = async (req, res, peer) => {
      if (!checkRequest(req)) {
        res.writeHead(401, { 'content-type': 'text/plain; charset=utf-8' })
        res.end('unauthorized')
        return
      }
      return original(req, res, peer)
    }
    wrappedFallbacks.add(original)
    fallbackWrapped = true
    log('wrapped fallback handler')
    return gated
  }

  const gateResource = (resource) => {
    if (typeof resource !== 'function' || wrappedResources.has(resource)) return resource
    const original = resource
    const gated = async (request, peer) => {
      // resource 收到的是 Fetch Request；checkRequest 只依赖 cookie 头。
      const cookie = request && request.headers && typeof request.headers.get === 'function'
        ? (request.headers.get('cookie') || '')
        : ''
      const headers = { cookie }
      if (!checkRequest({ method: request && request.method, url: request && request.url, headers })) {
        return new Response('unauthorized', {
          status: 401,
          headers: { 'content-type': 'text/plain; charset=utf-8' },
        })
      }
      return original(request, peer)
    }
    wrappedResources.add(original)
    fallbackWrapped = true
    log('wrapped fallback resource')
    return gated
  }

  // 已经就位的 fallback：按形状替换（保留原值以便 undo）。
  const wrapExistingFallback = () => {
    const current = ws.fallback
    // 核心已声明 auth 策略的 fallback（0.3.0 frontend-static 的 auth 函数）由核心 admission 决定；
    // 再包一层 Cookie 闸门会把 /assets/* 这类匿名资源误 401。
    if (current && typeof current === 'object' &&
        (current.auth === 'anonymous' || current.auth === 'deny' || typeof current.auth === 'function')) return
    if (typeof current === 'function') {
      if (wrappedFallbacks.has(current)) return
      if (current.__dshWuaGated === true) return
      const gated = gateFallback(current)
      if (gated === current) return
      gated.__dshWuaGated = true
      ws.fallback = gated
      undos.push(() => { if (ws.fallback === gated) ws.fallback = current })
      return
    }
    if (current && typeof current === 'object') {
      if (typeof current.resource === 'function') {
        if (wrappedResources.has(current.resource)) { fallbackWrapped = true; return }
        if (current.resource.__dshWuaGated === true) return
        const original = current.resource
        const gated = gateResource(original)
        if (gated === original) return
        gated.__dshWuaGated = true
        current.resource = gated
        undos.push(() => { if (current.resource === gated) current.resource = original })
        return
      }
      if (typeof current.handler === 'function') {
        if (wrappedFallbacks.has(current.handler)) { fallbackWrapped = true; return }
        if (current.handler.__dshWuaGated === true) return
        const original = current.handler
        const gated = gateFallback(original)
        if (gated === original) return
        gated.__dshWuaGated = true
        current.handler = gated
        undos.push(() => { if (current.handler === gated) current.handler = original })
      }
    }
  }

  // ---------------- 注册时即拦截（消除重扫窗口） ----------------
  // 仅靠周期重扫会有最长 2s（降频后 10s）的"新路由尚未包装"窗口：插件热加载
  // 后立刻被匿名访问就能漏过去。因此直接接管 Map#set，在注册的那一刻包装。
  const interceptMapSet = (map, kind) => {
    if (!map || typeof map.set !== 'function') return
    const originalSet = map.set
    map.set = function patchedSet (key, value) {
      try { wrapRoute(value, kind) } catch (e) { /* 包装失败不阻断注册，靠重扫兜底 */ }
      return originalSet.call(this, key, value)
    }
    undos.push(() => { map.set = originalSet })
  }
  interceptMapSet(ws.exact, 'exact')
  interceptMapSet(ws.prefixes, 'prefix')

  // upgrade 表同理：新注册的 WebSocket 路由也要在注册那一刻就上闸门。
  if (ws.upgrades && typeof ws.upgrades.set === 'function') {
    const originalUpgradeSet = ws.upgrades.set
    ws.upgrades.set = function patchedUpgradeSet (key, value) {
      try { wrapUpgradeRoute(value) } catch (e) { /* 靠重扫兜底 */ }
      return originalUpgradeSet.call(this, key, value)
    }
    undos.push(() => { ws.upgrades.set = originalUpgradeSet })
  }

  // registerFallback 走的是属性赋值而非 Map，单独接管。
  if (typeof ws.registerFallback === 'function') {
    const originalRegisterFallback = ws.registerFallback
    ws.registerFallback = function patchedRegisterFallback (fallback) {
      // 核心已声明 auth 策略的 fallback 由核心 admission 决定，不再叠加 Cookie 闸门。
      if (fallback && typeof fallback === 'object' &&
          (fallback.auth === 'anonymous' || fallback.auth === 'deny' || typeof fallback.auth === 'function')) {
        return originalRegisterFallback.call(this, fallback)
      }
      // 三种形状都要上闸门：函数 / { resource } / { handler }。
      try {
        if (typeof fallback === 'function') {
          fallback = gateFallback(fallback)
        } else if (fallback && typeof fallback === 'object') {
          if (typeof fallback.resource === 'function' && !wrappedResources.has(fallback.resource)) {
            const gated = gateResource(fallback.resource)
            if (gated !== fallback.resource) {
              gated.__dshWuaGated = true
              fallback.resource = gated
            }
          } else if (typeof fallback.handler === 'function' && !wrappedFallbacks.has(fallback.handler)) {
            const gated = gateFallback(fallback.handler)
            if (gated !== fallback.handler) {
              gated.__dshWuaGated = true
              fallback.handler = gated
            }
          }
        }
      } catch (e) { /* 包装失败不阻断注册，靠重扫兜底 */ }
      return originalRegisterFallback.call(this, fallback)
    }
    undos.push(() => { ws.registerFallback = originalRegisterFallback })
  }

  const scanOnce = () => {
    if (undone) return
    publicPatterns = extraPublicPaths(ctx)
    stats.publicPaths = new Set([...PUBLIC_EXACT_PATHS, ...publicPatterns])

    // 配置热更新可能**新增**公开路径：已包装的对应路由必须解包，否则"无需重启
    // 生效"是假的。只处理 HTTP 路由（upgrade 不做白名单）。
    for (const [route, rec] of [...wrappedRoutes]) {
      if (rec.kind === 'upgrade') continue
      if (!isExemptHttp(rec.path, rec.kind)) continue
      try { rec.undo() } catch (e) { /* ignore */ }
      wrappedRoutes.delete(route)
      log('unwrapped ' + rec.kind + ' route ' + (rec.path || '(root)') + ' (now public)')
    }
    // 快照一遍再遍历：包装过程中不改 Map，但注册可能并发发生（单线程下安全，
    // 仍显式取快照以免迭代语义依赖实现细节）。
    const exactEntries = ws.exact && typeof ws.exact.forEach === 'function' ? [...ws.exact] : []
    for (const [, route] of exactEntries) wrapRoute(route, 'exact')

    const prefixEntries = ws.prefixes && typeof ws.prefixes.forEach === 'function' ? [...ws.prefixes] : []
    for (const [, route] of prefixEntries) wrapRoute(route, 'prefix')

    // 所有 WebSocket upgrade 一律包装（不再只认 /api/remote.mux）：
    // 第三方插件注册的 upgrade 同样可能暴露未鉴权的双向通道。
    const upgradeEntries = ws.upgrades && typeof ws.upgrades.forEach === 'function' ? [...ws.upgrades] : []
    for (const [, route] of upgradeEntries) wrapUpgradeRoute(route)

    wrapExistingFallback()

    // fail-closed 的判据：核心的 /api 与 /plugins 必须就位，否则说明路由形状
    // 变了，"已启用"可能意味着裸奔。这里只保留这两条（以及事件流 upgrade），
    // 不再把"只包了这两个"当成保护范围。
    for (const pfx of [API_PREFIX, PLUGINS_PREFIX]) {
      const route = ws.prefixes.get(pfx)
      if (route === undefined) problems.add(`prefix route "${pfx}" not registered yet`)
      else problems.delete(`prefix route "${pfx}" not registered yet`)
    }
    if (UPGRADE_CANDIDATES.every((path) => ws.upgrades.get(path) === undefined)) {
      problems.add('no upgrade route registered yet (looked for ' + UPGRADE_CANDIDATES.join(', ') + ')')
    } else {
      problems.delete('no upgrade route registered yet (looked for ' + UPGRADE_CANDIDATES.join(', ') + ')')
    }
  }

  scanOnce()

  // 周期重扫：捕获晚注册（loader 波次/服务重挂载）。全找到后停止（但保留
  // 低频兜底扫描，防止服务重建后路由对象被替换）。
  let elapsed = 0
  let scans = 0
  let transitioned = false
  const rescan = setInterval(() => {
    if (undone) { clearInterval(rescan); return }
    scanOnce()
    elapsed += 2
    scans += 1
    if (!transitioned && problems.size === 0 && elapsed > 60) {
      // 全部就位后降频为 10s 兜底（服务 fiber 重建时路由对象会换新）；
      // 仅迁移一次，避免每个 tick 重复创建慢速 interval 造成泄漏。
      transitioned = true
      clearInterval(rescan)
      const slow = setInterval(() => { if (!undone) scanOnce(); else clearInterval(slow) }, 10000)
      undos.push(() => clearInterval(slow))
      return
    }
    if (problems.size > 0 && scans >= 150) {
      // 5 分钟（@2s）内路由始终未注册：停止重扫，保持 fail-closed（setup/configure
      // 不会启用认证）并记录明确错误，避免无限空转。
      clearInterval(rescan)
      log('route gate: stopped rescanning after ' + scans + ' attempts — routes never registered: ' + [...problems].join('; '))
    }
  }, 2000)
  undos.push(() => clearInterval(rescan))

  const undo = () => {
    undone = true
    for (const u of undos.splice(0).reverse()) { try { u() } catch (e) { /* ignore */ } }
  }
  return {
    ok: () => problems.size === 0,
    problems: () => [...problems],
    // 供 status 端点回显：让运维能直接看到"包了几条、放行了什么"，
    // 而不是只能相信"闸门开着"这句话。
    stats: () => {
      // 现算而非累加：解包/重包后计数不会漂移。
      let exact = 0, prefix = 0, upgrade = 0
      for (const rec of wrappedRoutes.values()) {
        if (rec.kind === 'exact') exact += 1
        else if (rec.kind === 'prefix') prefix += 1
        else if (rec.kind === 'upgrade') upgrade += 1
      }
      return {
        wrappedExact: exact,
        wrappedPrefix: prefix,
        wrappedUpgrade: upgrade,
        wrappedFallback: fallbackWrapped ? 1 : 0,
        publicPaths: [...stats.publicPaths].sort(),
        exemptPrefixes: [...stats.exemptPrefixes].sort(),
        exemptSelfGated: [...stats.exemptSelfGated].sort(),
      }
    },
    // 立即重扫一次（配置变更后测试/运维可直接触发，不必等 2s 定时器）。
    refresh: () => { scanOnce(); return { ok: problems.size === 0, problems: [...problems] } },
    undo,
  }
}

// ---------------- DSH 外观偏好 ----------------

const THEME_NAMESPACE = 'ui-theme'
const THEME_PREFERENCE_DEFAULT = 'system'

function themePreference(ctx) {
  try {
    const settings = ctx.get('settings')
    if (settings === undefined) return THEME_PREFERENCE_DEFAULT
    const section = settings.get(THEME_NAMESPACE)
    if (section === undefined) return THEME_PREFERENCE_DEFAULT
    const preference = section.preference
    return (preference === 'light' || preference === 'dark') ? preference : THEME_PREFERENCE_DEFAULT
  } catch (e) {
    return THEME_PREFERENCE_DEFAULT
  }
}

// alpha.2 起核心自带 Connection 浏览器认证：/ 与 /api 需要 launch-token 换取的
// 签名 cookie。插件登录成功只是第一道门，还必须引导浏览器完成核心的
// token→cookie 交换，否则后续请求会被核心 401 拦截（死锁）。
// authenticatedUrl(baseUrl) 返回带本进程 launch token 的应用根 URL。
// baseUrl 用请求自身的 Host（保持反代/LAN 场景的 authority 一致；#6），
// scheme 由 resolveRedirectScheme 按请求实际使用的协议解析（0.3.3；#7）。
const PUBLIC_BASE_NAMESPACE = 'remote-web-ui'

// 取首个逗号分隔值并小写化（代理头可能被多级代理追加，如 "https,http"）。
function firstHop(value) {
  return typeof value === 'string' ? value.split(',')[0].trim().toLowerCase() : ''
}

// 从标准代理头解析原始请求协议：X-Forwarded-Proto 优先，其次 RFC 7239 Forwarded。
// 仅接受 http/https 白名单值——同时杜绝 CRLF 头注入与任意 scheme 注入。
function proxyProto(req) {
  try {
    const headers = req && req.headers
    if (!headers) return null
    const xfp = firstHop(headers['x-forwarded-proto'])
    if (xfp === 'http' || xfp === 'https') return xfp
    const forwarded = typeof headers.forwarded === 'string' ? headers.forwarded.split(',')[0] : ''
    const m = /(?:^|;)\s*proto\s*=\s*"?([A-Za-z]+)"?/.exec(forwarded)
    if (m) {
      const p = m[1].toLowerCase()
      if (p === 'http' || p === 'https') return p
    }
  } catch (e) { /* ignore */ }
  return null
}

/**
 * 从标准代理头解析浏览器侧看到的原始主机（authority 形式 host[:port]）。
 * X-Forwarded-Host 优先，其次 RFC 7239 Forwarded 的 host= 参数。
 *
 * 为什么需要它：反代常把 Host 改写成内网回环地址（如 127.0.0.1:3080），此时
 * req.headers.host 已不是浏览器侧地址。若反代下发了原始主机头，采信它才能
 * 在反代场景下正确决定跳转目标。
 *
 * 仅接受 host[:port] 形状（字母/数字/点/连字符/下划线，可选端口；IPv6 加方括号），
 * 且拒绝任何控制字符与路径分隔符——杜绝 CRLF 头注入与把 origin 污染成 URL。
 */
function proxyHost(req) {
  try {
    const headers = req && req.headers
    if (!headers) return null
    const candidate = firstHop(headers['x-forwarded-host'])
      || (() => {
        const forwarded = typeof headers.forwarded === 'string' ? headers.forwarded.split(',')[0] : ''
        const m = /(?:^|;)\s*host\s*=\s*"?([^";\s]+)"?/.exec(forwarded)
        return m ? m[1].trim() : ''
      })()
    const raw = String(candidate || '').trim()
    if (!raw) return null
    if (/[\x00-\x1f\x7f/\\?#@]/.test(raw)) return null
    if (!/^(\[[0-9a-f:]+\]|[a-z0-9._-]+)(:\d{1,5})?$/.test(raw.toLowerCase())) return null
    return raw
  } catch (e) { /* ignore */ }
  return null
}

// 判断 authority 是否指向回环/本机 —— 反代改写 Host 的典型特征。此时服务端
// 不可能从请求 Host 得知浏览器侧地址，配置的确定性 origin 才是正确答案。
const LOOPBACK_NAMES = [
  '127.0.0.1', '::1', '[::1]', 'localhost', '0.0.0.0',
  '::ffff:127.0.0.1', '[::ffff:127.0.0.1]',
]
function isLoopbackHost(host) {
  const raw = String(host || '').trim().toLowerCase()
  if (!raw) return false
  // 逐个候选形态皆比：原样、去尾端口、方括号内地址。
  // 裸 IPv6（"::1"、"::1:3080"）不能用 split(':')[0] 取主机名（会得空串），
  // 用 Realm URL 规范化也不可靠（"::1" 不是合法 URL），故直接做字面比对。
  const candidates = [raw]
  if (raw.startsWith('[')) {
    const end = raw.indexOf(']')
    if (end !== -1) {
      candidates.push(raw.slice(0, end + 1)) // 含方括号的地址
      candidates.push(raw.slice(1, end))    // 去方括号
    }
  } else {
    const i = raw.lastIndexOf(':')
    if (i > 0 && raw.indexOf(':') === i) {
      candidates.push(raw.slice(0, i))       // 普通 host:port → host
    } else if (i > 0 && raw.slice(0, i).includes(':')) {
      candidates.push(raw.slice(0, i))       // 裸 IPv6:port → IPv6
    }
  }
  return candidates.some((c) => LOOPBACK_NAMES.includes(c))
}

// 拆分 authority 为 hostname + 端口（未显式给端口时按 fallbackScheme 取默认值）。
function splitAuthority(authority, fallbackScheme) {
  const raw = String(authority || '').trim().toLowerCase()
  let hostname = raw
  let port = fallbackScheme === 'https' ? '443' : '80'
  if (raw.startsWith('[')) {
    const end = raw.indexOf(']')
    if (end !== -1) {
      hostname = raw.slice(0, end + 1)
      const rest = raw.slice(end + 1)
      if (rest.startsWith(':')) port = rest.slice(1)
    }
  } else {
    const i = raw.lastIndexOf(':')
    if (i !== -1 && raw.indexOf(':') === i) {
      hostname = raw.slice(0, i)
      port = raw.slice(i + 1)
    }
  }
  return { hostname, port }
}

// 操作者显式声明：dsh settings 的 remote-web-ui.publicBaseUrl（如
// "https://dsh.example.com:8443"）。**仅当其 authority 与本次请求的 Host 一致**
// 时才采信，因为：
//   - 局域网直连（http://192.168.x.x:3080）若被改写成公网地址，会跨源跳转、
//     丢掉刚下发的插件会话 Cookie（登录死循环）；
//   - 不做 Host 匹配就等于把用户可控的 Host 变成开放重定向。
function declaredScheme(ctx, host) {
  try {
    const settings = ctx.get('settings')
    if (!settings || typeof settings.get !== 'function') return null
    const section = settings.get(PUBLIC_BASE_NAMESPACE)
    const raw = section && typeof section.publicBaseUrl === 'string' ? section.publicBaseUrl.trim() : ''
    if (!raw) return null
    const url = new URL(raw)
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null
    const scheme = url.protocol.slice(0, -1)
    const declared = splitAuthority(url.host, scheme)
    const incoming = splitAuthority(host, scheme)
    if (declared.hostname !== incoming.hostname || declared.port !== incoming.port) return null
    return scheme
  } catch (e) {
    return null
  }
}

// 解析跳转应使用的 scheme。优先级：
//   1. 操作者显式声明（remote-web-ui.publicBaseUrl，且 authority 匹配）；
//   2. 标准代理头 X-Forwarded-Proto / Forwarded: proto=；
//   3. socket 自身是 TLS（插件直接终结 TLS 时 socket.encrypted 为 true）；
//   4. 兜底 http。
// 刻意**不**使用「非 IP 域名即 https」的猜测：那会把纯 http 的内网域名访问
// （http://nas.local:3080）打成 https 死链。此类部署应显式声明 publicBaseUrl，
// 或让反代下发 X-Forwarded-Proto。
// 1/2 的取值都只影响「发起本次请求的那个浏览器」自身的跳转（三个调用点都在
// 已认证响应内），不构成跨用户影响，也不构成开放重定向。
function resolveRedirectScheme(ctx, req, host) {
  const declared = declaredScheme(ctx, host)
  if (declared) return declared
  const proxied = proxyProto(req)
  if (proxied) return proxied
  try {
    if (req && req.socket && req.socket.encrypted === true) return 'https'
  } catch (e) { /* ignore */ }
  return 'http'
}

function postLoginRedirect(ctx, req) {
  try {
    const conn = ctx.get('connection')
    if (!conn || typeof conn.authenticatedUrl !== 'function') return '/'
    const headerHost = (req && req.headers && typeof req.headers.host === 'string' && req.headers.host.trim())
      ? req.headers.host.trim()
      : ''
    // 浏览器侧地址：原始主机头优先（反代常改写 Host，此时请求 Host 是内网地址），
    // 其次才用请求 Host。这与 scheme 侧的解析（proxyProto 优先于 socket）相对称。
    const proxiedHost = proxyHost(req)
    const browserHost = proxiedHost || headerHost
    const scheme = browserHost ? String(resolveRedirectScheme(ctx, req, browserHost) || '').replace(/:\/\/.*$/, '') : 'http'
    // 与 OIDC 回调共用同一个开关。判据用**浏览器侧地址**：
    //   1. 反代下发了原始主机头 → 它是权威的，据开关决定是否采信（关闭则回退配置）；
    //   2. 否则地址为回环/本机 → 反代改写 Host 的典型特征，服务端无法得知浏览器侧
    //      地址，直接用配置的确定性 origin（publicBaseUrl 来自 settings.yaml，运维可控，
    //      非攻击者可控，不构成开放重定向）；
    //   3. 其余（Host 已透传原始地址）→ 据开关决定，关闭则回退配置。
    const policy = trustedOriginPolicy(ctx, null)
    const configured = configuredOrigin(ctx)
    if (proxiedHost) {
      if (!policy.trust) {
        if (configured !== null) return conn.authenticatedUrl(configured)
      }
    } else if (headerHost && isLoopbackHost(headerHost)) {
      if (configured !== null) return conn.authenticatedUrl(configured)
    } else if (headerHost) {
      if (!policy.trust) {
        if (configured !== null) return conn.authenticatedUrl(configured)
      }
    }
    const host = browserHost || ('127.0.0.1:' + String((ctx.get('webServer') && ctx.get('webServer').port) || ''))
    return conn.authenticatedUrl(scheme + '://' + host)
  } catch (e) {
    return '/'
  }
}

// ================= OIDC SSO（可选，Logto 为安全基准） =================
//
// 认证模式：authorization_code + PKCE，机密客户端（必须 client_secret）。
// 依据部署者决策：trustBrowserOrigin 默认 true = 交给浏览器自行处理重定向；
// 关闭时仅用 redirectBase。redirectBase 是反代重写 host/origin 时的确定性答案。
//
// 安全要点：
//   - redirect_uri = base + 固定路径 '/dsh-webui-oauth/oidc/callback'，不允许改路径。
//   - state 防 CSRF、nonce 防重放、PKCE S256 防授权码拦截（配合 secret 双重防护）。
//   - id_token 验证：JWKS(RS256) 验签 + iss/aud/exp/iat/nbf/nonce。
//   - 端点仅接受 HTTPS（issuer 必须 https，回调同源由浏览器/配置决定）。
//   - 审计只记录 sanitizeSub() 过滤后的 subject，杜绝注入。

const OIDC_CALLBACK_PATH = '/dsh-webui-oauth/oidc/callback'
// 登录入口。ssoOnly 开启时改走 SSO 入口——两者都是公开白名单路径。
const LOGIN_PATH = '/dsh-webui-oauth/login'
const SSO_LOGIN_PATH = '/dsh-webui-oauth/oidc/login'

// SSO 复验弹窗的回调页：只负责通知 opener 并自我关闭，不加载整个应用。
const REAUTH_POPUP_HTML = `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>验证成功</title>
<style>
  html,body{height:100%;margin:0}
  body{display:flex;align-items:center;justify-content:center;font:14px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif;background:#0b0b0c;color:#e8e8e8}
  .box{text-align:center;opacity:.92}
</style></head>
<body><div class="box"><p>验证成功，正在返回设置页…</p><p style="font-size:12px;opacity:.6">如果窗口没有自动关闭，请手动关闭。</p></div>
<script>
try { if (window.opener) window.opener.postMessage({ type: 'dsh-wua-reauth', ok: true }, location.origin); } catch (e) {}
setTimeout(function () { try { window.close(); } catch (e) {} }, 400);
</script></body></html>`

// OIDC 绑定/换绑的弹窗回调页：通知 opener 后自我关闭。
const BIND_POPUP_HTML = `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>绑定成功</title>
<style>
  html,body{height:100%;margin:0}
  body{display:flex;align-items:center;justify-content:center;font:14px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif;background:#0b0b0c;color:#e8e8e8}
  .box{text-align:center;opacity:.92}
</style></head>
<body><div class="box"><p>绑定成功，正在返回设置页…</p><p style="font-size:12px;opacity:.6">如果窗口没有自动关闭，请手动关闭。</p></div>
<script>
try { if (window.opener) window.opener.postMessage({ type: 'dsh-wua-bound', ok: true }, location.origin); } catch (e) {}
setTimeout(function () { try { window.close(); } catch (e) {} }, 400);
</script></body></html>`
// 授权请求状态（state / nonce / PKCE verifier）的存活时间。三次握手应在分钟内
// 完成，10 分钟足够覆盖用户在 IdP 侧慢慢登录的情形，又限制了被滥用的窗口。
const OIDC_STATE_TTL_MS = 10 * 60 * 1000
// 同时在途的授权请求上限。`/oidc/login` 是公开端点，若只按 TTL 淘汰，攻击者可在
// 10 分钟窗口内灌入无上限的 state 把内存撑爆（每条约几百字节）。超过上限时按
// 【最早创建】淘汰，保证正常用户（并发量远低于此）不受影响。
const OIDC_MAX_PENDING_STATES = 1000

// 纯 origin 格式校验：http/https、无 path/query/hash、无 userinfo。
// 刻意**不做** host 匹配——trustBrowserOrigin 语义即"信前端 origin"，
// 这里只挡"明显构造的垃圾值/注入"，保底格式合法性。
/**
 * 校验登录后回跳路径：只允许同源相对路径。
 * 拒绝 "//host"、反斜杠、绝对 URL 与协议相对 URL（防开放重定向）。
 */
export function safeNextPath(raw) {
  if (typeof raw !== 'string') return null
  const value = raw.trim()
  if (!value || value.length > 2048) return null
  if (value[0] !== '/' || value[1] === '/') return null
  if (value.includes('\\')) return null
  try {
    const u = new URL(value, 'http://dsh.invalid')
    if (u.origin !== 'http://dsh.invalid') return null
    return u.pathname + u.search + u.hash
  } catch (e) {
    return null
  }
}

export function isValidOrigin(raw) {
  if (typeof raw !== 'string' || !raw.trim()) return false
  // 拒绝控制字符（\r \n \t 等）：WHATWG URL 解析器会静默剥离 CRLF 产生看似合法的畸形 URL，
  // 这里在解析前显式拦截，杜绝 CRLF/控制字符注入。
  if (/[\x00-\x1f\x7f]/.test(raw)) return false
  let url
  try {
    url = new URL(raw)
  } catch (e) {
    return false
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return false
  if (url.pathname !== '/' && url.pathname !== '') return false
  if (url.search !== '' || url.hash !== '') return false
  if (url.username !== '' || url.password !== '') return false
  return true
}

/**
 * 统一的"是否采信浏览器可影响的 origin"开关。同一个开关同时约束两处：
 *   - OIDC 回调 base（浏览器上报的前端 location.origin）；
 *   - 登录成功后交给核心的 token 跳转（authority 取自请求 Host，同样由浏览器发出）。
 *
 * 配置位置：dsh settings 的 remote-web-ui 段（部署级）：
 *   remote-web-ui:
 *     publicBaseUrl: 'https://dsh.example.com:8443'   # 关闭开关时的确定性 origin
 *     trustBrowserOrigin: false
 * 省略时默认 true（保持旧行为）；为兼容旧部署，settings 未配置时回退 OIDC 配置对象
 * 内的 trustBrowserOrigin。
 *
 * 刻意**只留开关、不做 origin 白名单**：采信判定本身已有格式校验（isValidOrigin /
 * proxyHost 的形状白名单），且 OIDC 侧还有 PKCE + client_secret + id_token 验签
 * （iss/aud/nonce/jwks）多重把关，密码侧有强度要求——再加一层 origin 白名单属于
 * 重复设防，反而让反代改写 Host 的部署难以配置。
 *
 * @returns {{ trust: boolean }}
 */
export function trustedOriginPolicy(ctx, oidc) {
  let section = null
  try {
    const settings = ctx && typeof ctx.get === 'function' ? ctx.get('settings') : undefined
    if (settings && typeof settings.get === 'function') section = settings.get(PUBLIC_BASE_NAMESPACE)
  } catch (e) { section = null }
  const trust = section && typeof section.trustBrowserOrigin === 'boolean'
    ? section.trustBrowserOrigin
    : (!oidc || oidc.trustBrowserOrigin !== false)
  return { trust }
}

// 取配置的确定性 origin（remote-web-ui.publicBaseUrl 的 scheme://host[:port]）。
// 开关关闭或浏览器侧地址不可得时用它替代。
function configuredOrigin(ctx) {
  try {
    const settings = ctx.get('settings')
    if (!settings || typeof settings.get !== 'function') return null
    const section = settings.get(PUBLIC_BASE_NAMESPACE)
    const raw = section && typeof section.publicBaseUrl === 'string' ? section.publicBaseUrl.trim() : ''
    if (!raw) return null
    const url = new URL(raw)
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null
    return url.protocol.slice(0, -1) + '://' + url.host
  } catch (e) {
    return null
  }
}

/**
 * 决定 OIDC 回调的 base origin。
 *   trust=true  → 前端 origin 优先（须过 isValidOrigin），缺失/非法则回退 redirectBase；
 *   trust=false → 仅 redirectBase；
 *   两者都不可用 → null（调用方 fail-closed 报错）。
 * policy 省略时回退到 oidc.trustBrowserOrigin（旧配置），再回退默认 true。
 */
export function resolveOidcBase(oidc, frontendOrigin, policy) {
  const trust = policy ? policy.trust : (!oidc || oidc.trustBrowserOrigin !== false)
  const configBase = oidc && typeof oidc.redirectBase === 'string' ? oidc.redirectBase : null
  if (trust) {
    if (isValidOrigin(frontendOrigin)) return frontendOrigin
    if (isValidOrigin(configBase)) return configBase
    return null
  }
  if (isValidOrigin(configBase)) return configBase
  return null
}

// OIDC subject 字符集白名单：OIDC sub 理论是任意字符串，不能直接拼进审计/日志。
// 保留字母数字与常见分隔符，其余转义。返回永不包含换行/引号注入的字符串。
export function sanitizeSub(raw) {
  if (typeof raw !== 'string') return 'unknown'
  const s = raw.replace(/[^\w.\-:/@+]/g, '_').slice(0, 128)
  return s.length ? s : 'unknown'
}

// 一次性随机值（state / nonce / PKCE verifier）。base64url，长度 >= 24 字节熵。
export function oidcRandom(byteLen = 24) {
  return Buffer.from(randomBytes(byteLen)).toString('base64url')
}

function oidcChallenge(verifier) {
  return createHash('sha256').update(verifier).digest('base64url')
}

// 安全的 base64url 解码（容忍缺 padding）。
function b64urlDecode(s) {
  let b = String(s).replace(/-/g, '+').replace(/_/g, '/')
  while (b.length % 4) b += '='
  const buf = Buffer.from(b, 'base64')
  if (buf.length === 0 && s) throw new Error('bad base64url')
  return buf
}

// 解析 JWT 三段。返回 { header, payload, sig }，均 base64url 原文。
export function parseJwt(jwt) {
  if (typeof jwt !== 'string') return null
  const parts = jwt.split('.')
  if (parts.length !== 3) return null
  let header = null
  let payload = null
  try {
    header = JSON.parse(b64urlDecode(parts[0]).toString('utf8'))
    payload = JSON.parse(b64urlDecode(parts[1]).toString('utf8'))
  } catch (e) {
    return null
  }
  if (!header || typeof header !== 'object' || !payload || typeof payload !== 'object') return null
  return { header, payload, sig: parts[2] }
}

// 用 JWK 验签：支持 RS256/384/512、ES256/384/512、EdDSA。
// jwk 来自 JWKS（kid 已由调用方挑选）。
// 注意：crypto.verify 的第一个参数是哈希算法名（'sha256'）不是 JWT alg（'RS256'），
// 且它不接收裸 JWK 对象——须用 createPublicKey({key, format:'jwk'}) 转 KeyObject；
// ECDSA JWT 签名是 JOSE 原始 R||S（ieee-p1363），非 DER，须指定 dsaEncoding。
function jwtAlgToDigest(alg) {
  const m = {
    RS256: 'sha256', RS384: 'sha384', RS512: 'sha512',
    ES256: 'sha256', ES384: 'sha384', ES512: 'sha512',
    PS256: 'sha256', PS384: 'sha384', PS512: 'sha512',
  }
  return m[alg] || null
}
export function verifyJwtSignature(jwt, jwk) {
  try {
    const parts = jwt.split('.')
    if (parts.length !== 3) return false
    const data = Buffer.from(parts[0] + '.' + parts[1], 'utf8')
    const sig = b64urlDecode(parts[2])
    const header = parseJwt(jwt) && parseJwt(jwt).header
    if (!header) return false
    // 验签算法【只能】由 token 头部决定，且 JWKS 若声明了 alg 就必须与之一致。
    //
    // 早先这里写成 (jwk && jwk.alg) || (header && header.alg)：由于几乎每个 IdP 都会在
    // JWKS 里写 alg，等价于让 jwk.alg 覆盖 header.alg，header.alg 形同虚设。后果是
    // 【声明与实际不符的 token 会被接受】：攻击者拿 P-256 密钥（kid 命中）真实签名，
    // 只需把 header 写成 ES512，就得到一个"自称 ES512、实为 P-256"的 token 并通过验证。
    // 实测：同一条 P-256/sha256 签名，header 写 ES256/ES384/ES512 三者全部接受。
    // 这架空的正是 algMatchesKty/findJwk 想建立的算法混淆防护（只是从 kty 维度漏到
    // 曲线与哈希维度），下游任何依据 header.alg 的分级/审计都会被欺骗。
    //
    // 修法：以 header.alg 为唯一真源；jwk.alg 只作【一致性约束】，冲突即拒。
    const alg = header.alg
    if (typeof alg !== 'string' || !alg) return false
    if (jwk && typeof jwk.alg === 'string' && jwk.alg && jwk.alg !== alg) return false
    let jwkKey = jwk
    if (jwk && jwk.kty === 'EC') {
      jwkKey = { kty: 'EC', crv: jwk.crv, x: jwk.x, y: jwk.y }
    } else if (jwk && jwk.kty === 'OKP') {
      jwkKey = { kty: 'OKP', crv: jwk.crv, x: jwk.x }
    } else if (jwk && jwk.kty === 'RSA') {
      jwkKey = { kty: 'RSA', n: jwk.n, e: jwk.e }
    }
    const key = createPublicKey({ key: jwkKey, format: 'jwk' })
    if (alg === 'EdDSA') {
      return cryptoVerify(null, data, key, sig)
    }
    const digest = jwtAlgToDigest(alg)
    if (!digest) return false
    // ECDSA JWT 签名采用 JOSE/ieee-p1363 原始 R||S 格式，而 crypto.verify 默认期望 DER——
    // 须显式指定 dsaEncoding，否则三条曲线都会验签失败。
    // 实测：用 DER 模式去验 raw 签名，P-256 与 P-521 各 300 次全部拒绝（0 次误中），
    // 三曲线的 raw(R||S) 长度分别为 64/96/132 字节。原始注释里"ES256 因曲线小偶尔误中"
    // 的说法不成立，已按实测更正，免得后人据此误判风险。
    if (alg.startsWith('ES')) {
      return cryptoVerify(digest, data, { key, dsaEncoding: 'ieee-p1363' }, sig)
    }
    return cryptoVerify(digest, data, key, sig)
  } catch (e) {
    return false
  }
}

// 从 JWKS 中按 kid 选 key；无 kid 时取首枚算法匹配的 key。
// 命中 kid 后仍校验 alg 与 key 类型一致：攻击者可用 RSA key 的 kid 配 ES256 头，
// 若直接采信会把"该用哪种算法验签"的决定权交给 token 本身（算法混淆的温床）。
function algMatchesKty(alg, kty) {
  // 显式白名单，而不是 startsWith 前缀匹配。
  //
  // 前缀匹配会把编造的算法名一并放行：实测 alg='ES999' / 'RS999' 都能命中对应 kty 的
  // key（'Ed999' 因只比对全等才没中）。今天 validateIdToken 的 jwtAlgToDigest 白名单会
  // 先拦掉这些名字，所以尚不可利用；但 findJwk/verifyJwtSignature 是导出 API，任何新
  // 调用方漏掉那层白名单就会直接踩中——安全性不该依赖"另一个函数恰好兜底"。
  const EXPECTED = {
    ES256: 'EC', ES384: 'EC', ES512: 'EC',
    RS256: 'RSA', RS384: 'RSA', RS512: 'RSA',
    PS256: 'RSA', PS384: 'RSA', PS512: 'RSA',
    EdDSA: 'OKP',
  }
  return EXPECTED[alg] === kty
}
export function findJwk(jwks, header) {
  if (!jwks || !Array.isArray(jwks.keys) || !header) return null
  const alg = typeof header.alg === 'string' ? header.alg : ''
  if (!alg) return null // 无 alg 一律拒绝，不做猜测
  // use/key_ops 一并校验：JWKS 混放签名与加密密钥时，加密专用 key 不该被选中验签。
  const usable = (k) => !!k && typeof k === 'object'
    && algMatchesKty(alg, k.kty)
    && (k.use === undefined || k.use === 'sig')
    && (!Array.isArray(k.key_ops) || k.key_ops.includes('verify'))
  if (header.kid) {
    const hit = jwks.keys.find((k) => usable(k) && k.kid === header.kid)
    if (hit) return hit
    return null // 指定了 kid 却无匹配（或类型不符）：不再退化为"随便挑一把"
  }
  // 三个分支体原本完全相同（等价于死代码）；alg 的合法性已由 algMatchesKty 的
  // 白名单把关，这里只需在匹配 kty 的 key 中取首枚。
  if (!algMatchesKty(alg, 'EC') && !algMatchesKty(alg, 'RSA') && !algMatchesKty(alg, 'OKP')) return null
  return jwks.keys.find((k) => usable(k)) || null
}

// 验证 id_token 的声明与签名。返回 { ok, error, payload }。
// opts: { issuer, clientId, nonce, jwks, now? }
export function validateIdToken(idToken, opts) {
  const parsed = parseJwt(idToken)
  if (!parsed) return { ok: false, error: 'malformed-jwt', payload: null }
  const { header, payload } = parsed
  const now = opts.now || Date.now()

  const iss = payload.iss
  if (typeof iss !== 'string' || iss !== opts.issuer) return { ok: false, error: 'bad-iss', payload }
  // aud 校验：只接受字符串或字符串数组（杜绝 null/数字的类型混淆），
  // 且多值 aud 时按 RFC/OIDC 必须同时校验 azp —— 否则一个针对多个 client
  // 签发的 token 可被我们误认为"发给自己"。
  const aud = payload.aud
  let audOk = false
  if (typeof aud === 'string') {
    audOk = aud === opts.clientId
  } else if (Array.isArray(aud) && aud.every((a) => typeof a === 'string')) {
    audOk = aud.includes(opts.clientId)
    if (audOk && aud.length > 1) {
      if (typeof payload.azp !== 'string' || payload.azp !== opts.clientId) {
        return { ok: false, error: 'bad-azp', payload }
      }
    }
  }
  if (!audOk) return { ok: false, error: 'bad-aud', payload }
  if (typeof payload.exp !== 'number' || payload.exp * 1000 <= now) return { ok: false, error: 'expired', payload }
  if (typeof payload.iat === 'number' && payload.iat * 1000 > now + 60_000) return { ok: false, error: 'future-iat', payload }
  if (typeof payload.nbf === 'number' && payload.nbf * 1000 > now) return { ok: false, error: 'not-yet-valid', payload }
  if (typeof opts.nonce === 'string') {
    if (payload.nonce !== opts.nonce) return { ok: false, error: 'bad-nonce', payload }
  }
  if (typeof payload.sub !== 'string' || !payload.sub) return { ok: false, error: 'missing-sub', payload }

  // alg 白名单：拒绝 none 与 HS*（对称算法会用公钥当前缀伪造，是经典混淆攻击）。
  // 必须在声明校验之前判定：签名与算法合法性不通过时不得泄露任何声明校验结果。
  const alg = header.alg
  if (typeof alg !== 'string' || alg === 'none' || alg.startsWith('HS') || !(jwtAlgToDigest(alg) || alg === 'EdDSA')) {
    return { ok: false, error: 'bad-alg', payload }
  }

  const jwk = findJwk(opts.jwks, header)
  if (!jwk) return { ok: false, error: 'no-signing-key', payload }
  if (!verifyJwtSignature(idToken, jwk)) return { ok: false, error: 'bad-signature', payload }

  return { ok: true, error: null, payload }
}

// 拉取并解析 OIDC Discovery 文档（{issuer}/.well-known/openid-configuration）。
// 仅接受 HTTPS issuer。返回 { ok, error, metadata }。
export async function fetchOidcDiscovery(issuer, opts) {
  try {
    // opts.fetchImpl 仅用于测试注入（见 makeDiscoveryCache 的说明）。
    const doFetch = opts && typeof opts.fetchImpl === 'function' ? opts.fetchImpl : (...a) => fetch(...a)
    if (typeof issuer !== 'string' || !issuer.trim()) return { ok: false, error: 'bad-issuer', metadata: null }
    const issuerUrl = new URL(issuer.trim())
    if (issuerUrl.protocol !== 'https:') return { ok: false, error: 'issuer-not-https', metadata: null }
    // RFC 8414 / OIDC Discovery：issuer 路径拼接 .well-known。
    const base = issuerUrl.href.replace(/\/$/, '')
    const url = base + '/.well-known/openid-configuration'
    const res = await doFetch(url, {
      headers: { accept: 'application/json', 'user-agent': 'dsh-webui-oauth/0.4.0' },
      // 不跟随重定向：issuer 是部署者配置的信任锚，跟随跳转就把它交给远端决定
      // （可被用来把 discovery 引到任意主机）。需要跳转的部署应直接配置最终 issuer。
      redirect: 'error',
      signal: opts && opts.signal ? opts.signal : undefined,
    })
    if (!res.ok) return { ok: false, error: 'discovery-http-' + res.status, metadata: null }
    const text = await res.text()
    let meta
    try { meta = JSON.parse(text) } catch (e) { return { ok: false, error: 'discovery-bad-json', metadata: null } }
    if (!meta || typeof meta !== 'object') return { ok: false, error: 'discovery-bad-shape', metadata: null }
    if (typeof meta.issuer !== 'string' || meta.issuer.replace(/\/$/, '') !== issuerUrl.href.replace(/\/$/, '')) {
      return { ok: false, error: 'discovery-issuer-mismatch', metadata: null }
    }
    for (const ep of ['authorization_endpoint', 'token_endpoint']) {
      if (typeof meta[ep] !== 'string' || !/^https:\/\//.test(meta[ep])) {
        return { ok: false, error: 'discovery-insecure-' + ep, metadata: null }
      }
    }
    if (meta.jwks_uri !== undefined && (typeof meta.jwks_uri !== 'string' || !/^https:\/\//.test(meta.jwks_uri))) {
      return { ok: false, error: 'discovery-insecure-jwks_uri', metadata: null }
    }
    return { ok: true, error: null, metadata: meta }
  } catch (e) {
    return { ok: false, error: 'discovery-fetch-failed', metadata: null }
  }
}

// 拉取 JWKS 并缓存（内存 1h，失败则下次重试）。
function makeDiscoveryCache(fetchImpl) {
  // fetchImpl 仅用于测试注入：默认用全局 fetch。这样缓存与刷新逻辑（含密钥轮换
  // 后的重取）可以在无网络、无 TLS 的环境里被完整测试。
  const doFetch = typeof fetchImpl === 'function' ? fetchImpl : (...args) => fetch(...args)
  const cache = new Map() // issuer -> { ts, metadata, jwks }
  async function get(issuer) {
    const now = Date.now()
    const hit = cache.get(issuer)
    // 命中缓存时必须返回与未命中【完全相同的结构】({ok,error,metadata,jwks})——
    // 曾经这里直接 return 内部记录 {ts,meta,jwks}，调用方读 disc.ok/disc.metadata
    // 得到 undefined，于是缓存生效后的每一次登录都被误判为“Discovery 失败”。
    if (hit && now - hit.ts < 3600_000 && hit.metadata) {
      return { ok: true, error: null, metadata: hit.metadata, jwks: hit.jwks }
    }
    const r = await fetchOidcDiscovery(issuer, { fetchImpl: doFetch })
    if (!r.ok) return { ...r, jwks: null }
    let jwks = null
    // jwks_uri 必须与 issuer 同源：否则一次 discovery 响应就能把密钥来源指向任意主机
    // （IdP 被攻破/配置错误时，这是把信任边界从 IdP 挪到第三方的捷径）。
    if (r.metadata.jwks_uri) {
      try {
        const jwksUrl = new URL(r.metadata.jwks_uri)
        if (jwksUrl.origin !== new URL(issuer).origin) {
          return { ok: false, error: 'jwks-cross-origin', metadata: r.metadata, jwks: null }
        }
        const jres = await doFetch(r.metadata.jwks_uri, { headers: { accept: 'application/json' }, redirect: 'error' })
        if (jres.ok) {
          const jtxt = await jres.text()
          const parsed = JSON.parse(jtxt)
          if (parsed && Array.isArray(parsed.keys)) jwks = parsed
        }
      } catch (e) { /* keep jwks null → token validation will fail cleanly */ }
    }
    // jwks 为空（取不到/非法）时不写缓存：否则一次瞬时故障会被钉住一小时。
    if (jwks === null) {
      return { ok: false, error: 'jwks-unavailable', metadata: r.metadata, jwks: null }
    }
    cache.set(issuer, { ts: now, metadata: r.metadata, jwks })
    return { ok: true, error: null, metadata: r.metadata, jwks }
  }
  /**
   * 跳过缓存强制重新拉取（`get` 的 force 参数）。
   *
   * 存在的理由：IdP 轮换签名密钥（kid 换新）后，缓存里那把旧 key 会让
   * `findJwk` 找不到匹配 → `no-signing-key` / `bad-signature`，
   * 而缓存 TTL 是 1 小时——等于密钥轮换后最长 1 小时无法登录。
   * 实测过：同一个进程里把 IdP 的签名算法/密钥换掉，登录立刻开始失败，
   * 重启进程才恢复（缓存被清空）。
   *
   * 调用方仅在【验签失败】且【本次用的是缓存】时才重试一次，避免把
   * 缓存彻底架空（正常路径仍走缓存，不受影响）。
   * @param {string} issuer
   * @returns {Promise<object>} 与 get 同结构
   */
  async function refresh(issuer) {
    cache.delete(issuer)
    return get(issuer)
  }
  return { get, refresh }
}

/**
 * OIDC 授权请求的临时状态表（state → nonce / PKCE verifier / redirectUri）。
 *
 * TTL 语义（要点：**过期判定在读取时同步完成**，不能只依赖后台轮询）：
 *   - 写入时即算出 expiresAt = now + ttlMs；
 *   - take() 读到已过期条目按"不存在"处理并顺手删除——否则后台轮询（60s 一次）
 *     之间的空档里，过期 state 仍能兑换授权码，TTL 形同虚设；
 *   - 后台轮询仅作兜底回收（长时间无请求时清残留），不承担正确性；
 *   - 超过 maxPending 时淘汰**最早创建**的条目：`/oidc/login` 是公开端点，
 *     只按 TTL 淘汰的话，攻击者能在 TTL 窗口内灌入无上限条目把内存撑爆；
 *     正常并发量远低于该上限，故不会影响真实用户。
 * nonce / verifier 与 state 同生共死：它们只在这一次授权往返中有意义。
 *
 * 抽成独立工厂便于单测（可用注入的 now/ttl 精确验证过期边界）。
 */
function makeOidcStateStore(opts) {
  const ttlMs = (opts && opts.ttlMs) || OIDC_STATE_TTL_MS
  const maxPending = (opts && opts.maxPending) || OIDC_MAX_PENDING_STATES
  const now = (opts && opts.now) || Date.now
  const map = new Map() // 保持插入序：首个即最旧

  function purge() {
    const t = now()
    for (const [k, v] of map) if (v.expiresAt <= t) map.delete(k)
  }

  function put(state, data) {
    const t = now()
    // 先回收过期项，再按容量淘汰最旧者。
    for (const [k, v] of map) if (v.expiresAt <= t) map.delete(k)
    while (map.size >= maxPending) {
      const oldest = map.keys().next()
      if (oldest.done) break
      map.delete(oldest.value)
    }
    map.set(state, { ...data, createdAt: t, expiresAt: t + ttlMs })
    return true
  }

  /** 取出并消费；不存在或已过期均返回 null（过期项顺手清理）。 */
  function take(state) {
    if (typeof state !== 'string' || !state) return null
    const entry = map.get(state)
    if (!entry) return null
    map.delete(state) // 一次性：无论是否过期都不再可用
    if (entry.expiresAt <= now()) return null
    return entry
  }

  /**
   * 仅查询存在性（不消费、不判过期）。用于把"从未见过的 state"与"见过但已过期"
   * 在审计里区分开——注意它**不能**替代 take() 的过期判定。
   */
  function has(state) {
    return typeof state === 'string' && !!state && map.has(state)
  }

  return { put, take, has, purge, size: () => map.size }
}

export async function apply(ctx) {
  // 双装检测：本插件【不】在运行时接管原版（原因见上方长注释与实测矩阵）。
  // 检测放在 apply 最前，且【直接抛错】终止加载，而不是只告警：
  //   实测已证明双装必然产生以下三种坏结果之一（"共存"看着能起，但本插件
  //   的路由注册全部落空、端点 404）。既然没有一种可用，就不该让进程带着
  //   "装好了却没生效"的半残状态继续对外服务——那正是最危险的形态：
  //   运维以为已上锁，实际只要原版那条路还在跑，闸门归属就是不确定的。
  //   fail-fast 让 dsh 启动即失败并给出明确修复指令，把问题挡在对外服务之前。
  //
  // 注意：抛错会让 Cordis 的启动审计（assertEntriesActivated）把本次启动判为
  // 失败，dsh 进程退出。这是【有意为之】——与其静默降级，不如拒绝启动。
  const original = detectOriginalPlugin(ctx)
  if (original.loaded) {
    const advice = '[dsh-webui-oauth] 检测到原版 ' + ORIGINAL_PLUGIN_NAME + ' 同时启用，拒绝启动。'
      + '两者抢占同一批路由（webServer 路由表先到先得），实测无法共存：'
      + '本插件的登录页与闸门会完全失效（端点 404），或直接导致启动失败。'
      + '修复：从 profile 的 dsh.profile.bundles 与 dependencies 中移除 ' + ORIGINAL_PLUGIN_NAME
      + '，或在其补丁层写 disabled: true，然后重启。'
    try { ctx.logger.error(advice) } catch (e) { /* ignore */ }
    // cordis 的默认 logger 只写内存缓冲区、不落到 stdout/stderr（除非宿主挂了 exporter）。
    // 这条错误是启动失败的【唯一可读线索】，必须保证 docker logs / journalctl 一定看得到。
    try { process.stderr.write(advice + '\n') } catch (e) { /* ignore */ }
    throw new Error(advice)
  }

  // H1: 每次启动生成随机 setup token，仅打印到宿主日志。
  const SETUP_TOKEN = randomBytes(16).toString('hex')

  let enabledFlag = false
  async function refreshEnabled() {
    const creds = await readCredentials(ctx)
    enabledFlag = isEnabled(creds)
  }
  await refreshEnabled()

  // H3: 持久化会话（启动重放 + 压缩）
  const sessions = new PersistentSessions()
  sessions.load()
  sessions.compact()

  // 设备会话（App / CLI）：与浏览器会话独立，只有显式吊销才失效。
  const devices = new PersistentDevices()
  devices.load()
  devices.compact()

  // RFC 8628 待批准的设备码（内存态，10 分钟过期）。
  const pendingDevices = new Map()
  const DEVICE_CLIENT_ID = 'dsh-app'
  const DEVICE_CODE_TTL_MS = 10 * 60 * 1000
  const DEVICE_INTERVAL_S = 5
  const USER_CODE_ALPHABET = 'BCDFGHJKLMNPQRSTVWXZ23456789'
  function makeUserCode() {
    const bytes = randomBytes(8)
    let out = ''
    for (let i = 0; i < 8; i += 1) out += USER_CODE_ALPHABET[bytes[i] % USER_CODE_ALPHABET.length]
    return out.slice(0, 4) + '-' + out.slice(4)
  }
  function normalizeUserCode(raw) {
    return String(raw || '').toUpperCase().replace(/[^A-Z0-9]/g, '')
  }

  // H4: 按 IP 限流 { ip -> [timestamps] }
  const failuresByIp = new Map()
  const RATE_WINDOW_MS = 60_000
  const RATE_MAX = 5

  function ipRateLimited(ip) {
    if (!ip) return false
    const now = Date.now()
    const arr = (failuresByIp.get(ip) || []).filter((t) => now - t < RATE_WINDOW_MS)
    if (arr.length >= RATE_MAX) {
      failuresByIp.set(ip, arr)
      return true
    }
    return false
  }
  function recordFailure(ip) {
    if (!ip) return
    const now = Date.now()
    const arr = (failuresByIp.get(ip) || []).filter((t) => now - t < RATE_WINDOW_MS)
    arr.push(now)
    failuresByIp.set(ip, arr)
    if (failuresByIp.size > 10000) {
      for (const [key, times] of failuresByIp) {
        const alive = times.filter((t) => now - t < RATE_WINDOW_MS)
        if (alive.length === 0) failuresByIp.delete(key)
      }
    }
  }

  function checkRequest(req) {
    if (!enabledFlag) return true
    // 设备会话（App / CLI）：Bearer token，与浏览器 Cookie 完全独立。
    // 显式携带了 Bearer 却无效时直接拒绝，不回落到 Cookie——避免"令牌坏了
    // 却因为浏览器恰好带着 Cookie 而静默放行"。
    const bearer = bearerOf(req)
    if (bearer) {
      const dev = devices.findByToken(bearer)
      if (!dev) return false
      // 设备会话同样以当前 HTTP 请求实时刷新来源信息（IP / UA / 系统 / 浏览器）。
      const meta = requestMeta(req)
      const parsed = describeUserAgent(meta.ua)
      dev.lastIp = meta.ip
      dev.lastUa = meta.ua
      dev.os = parsed.os
      dev.browser = parsed.browser
      dev.device = parsed.device
      devices.touch(dev)
      return true
    }
    const token = cookieOf(req, COOKIE_NAME)
    if (!token) return false
    const s = sessions.get(token)
    if (!s) return false
    if (s.expiresAt <= Date.now()) {
      sessions.delete(token)
      coreDropPeer('s:' + token)
      return false
    }
    // 浏览器标识以**当前 HTTP 请求**为准，实时刷新（UA / IP / 系统 / 浏览器 / 设备）。
    // 落盘做节流：UA/IP 变化立即写，否则每分钟一次，避免每个静态资源请求都写盘。
    const now = Date.now()
    const meta = requestMeta(req)
    const parsed = describeUserAgent(meta.ua)
    s.lastSeenAt = now
    s.ip = meta.ip
    s.ua = meta.ua
    s.os = parsed.os
    s.browserName = parsed.browser
    s.device = parsed.device
    // 列表读内存（实时）；磁盘只做重启恢复，5 分钟落一次足够。
    if (now - (s.persistedAt || 0) > 300000) {
      s.persistedAt = now
      sessions.append({ op: 'add', token, sess: s })
    }
    if (s.browser === true) s.expiresAt = now + SESSION_TTL_MS
    return true
  }

  // ---------------- dsh 0.3.0：把插件会话接入核心认证门 ----------------
  //
  // 0.3.0 的 webserver/authorize 会先调用 connection.authentication.authenticate()。
  // 如果没有 provider 认可 dsh_wua_session，连 /dsh-webui-oauth/login 都会 401
  // （"Connect to this Host"）。这里注册一个 provider，把浏览器会话 / 设备 Bearer
  // 映射成核心 Peer；公开端点已在注册时标了 auth:'anonymous'。
  const corePeers = new Map()
  let coreConnection = null
  let corePeerSweepAt = 0
  let coreAuthInstalled = false

  function authRequestOf(request) {
    const headers = {}
    const raw = request && request.headers
    if (raw && typeof raw.forEach === 'function') {
      raw.forEach((value, key) => { headers[String(key).toLowerCase()] = value })
    } else if (raw && typeof raw === 'object') {
      for (const key of Object.keys(raw)) headers[key.toLowerCase()] = raw[key]
    }
    return {
      headers,
      socket: request && request.socket,
      url: request && request.url ? String(request.url) : '/',
      method: request && request.method,
    }
  }

  function coreDropPeer(key) {
    const peer = corePeers.get(key)
    if (peer === undefined) return
    corePeers.delete(key)
    try {
      if (typeof peer.dispose === 'function') {
        const done = peer.dispose()
        if (done && typeof done.catch === 'function') done.catch(() => {})
      }
    } catch (e) { /* ignore */ }
  }

  function corePeerFor(key) {
    if (coreConnection === null || typeof coreConnection.createPeer !== 'function') return undefined
    const existing = corePeers.get(key)
    if (existing !== undefined) {
      if (existing.signal && existing.signal.aborted) corePeers.delete(key)
      else return existing
    }
    try {
      const peer = coreConnection.createPeer({ principal: { kind: 'owner' } })
      corePeers.set(key, peer)
      return peer
    } catch (e) {
      return undefined
    }
  }

  function coreSweepPeers() {
    const now = Date.now()
    if (now - corePeerSweepAt < 60000) return
    corePeerSweepAt = now
    for (const key of [...corePeers.keys()]) {
      if (key === 'anon') {
        if (enabledFlag) coreDropPeer(key)
        continue
      }
      if (key.startsWith('s:')) {
        if (!sessions.get(key.slice(2))) coreDropPeer(key)
      } else if (key.startsWith('d:')) {
        const dev = devices.live.get(key.slice(2))
        if (!dev || dev.revokedAt) coreDropPeer(key)
      }
    }
  }

  function installCoreAuthentication() {
    if (typeof ctx.inject !== 'function') return
    // Cordis 的 inject 守卫按服务名逐个授权：只注入 'connection' 时访问
    // connection.authentication 会抛 "cannot get property ... without inject"，
    // 必须把子服务 'connection.authentication' 一起注入。
    ctx.inject(['connection', 'connection.authentication'], (c) => {
      const conn = c && c.connection
      const auth = conn && conn.authentication
      if (!conn || !auth || typeof auth.register !== 'function') return
      if (coreAuthInstalled) return
      coreAuthInstalled = true
      coreConnection = conn
      const off = auth.register({
        authenticate(request) {
          if (!enabledFlag) return corePeerFor('anon')
          const req = authRequestOf(request)
          if (!checkRequest(req)) return undefined
          const bearer = bearerOf(req)
          if (bearer) {
            const dev = devices.findByToken(bearer)
            return dev ? corePeerFor('d:' + dev.id) : undefined
          }
          const token = cookieOf(req, COOKIE_NAME)
          return token ? corePeerFor('s:' + token) : undefined
        },
      })
      const cleanup = () => {
        try {
          const done = off()
          if (done && typeof done.catch === 'function') done.catch(() => {})
        } catch (e) { /* ignore */ }
        for (const key of [...corePeers.keys()]) coreDropPeer(key)
        coreConnection = null
        coreAuthInstalled = false
      }
      if (typeof c.effect === 'function') c.effect(() => cleanup, 'dsh-webui-oauth: core authentication provider')
    })
  }
  installCoreAuthentication()

  // 0.3.0 的 isTrustedApiRequest 对 Sec-Fetch-Site: cross-site 一律返回 403。
  // 从外部链接点进应用（顶层 GET 导航）会带这个头，用户看到 "forbidden"。
  // GET/HEAD 导航不改变状态，这里只对 "GET/HEAD + navigate" 去掉该头；
  // POST/API 的 Origin 同源校验保持不变，CSRF 防护不回退。
  if (typeof ctx.on === 'function') {
    ctx.effect(() => ctx.on('webserver/request', (req, res, next) => {
      try {
        const h = req && req.headers
        if (h && (req.method === 'GET' || req.method === 'HEAD') &&
            h['sec-fetch-site'] === 'cross-site' && h['sec-fetch-mode'] === 'navigate') {
          delete h['sec-fetch-site']
        }
      } catch (e) { /* ignore */ }
      return next()
    }), 'dsh-webui-oauth: cross-site navigation compatibility')
  }

  const SESSION_TTL_MS = SESSION_BROWSER_TTL_MS

  /** 取当前请求对应的会话记录（不做续期），无效/过期返回 null。 */
  function sessionOf(req) {
    const token = cookieOf(req, COOKIE_NAME)
    if (!token) return null
    const s = sessions.get(token)
    if (!s) return null
    if (s.expiresAt <= Date.now()) {
      sessions.delete(token)
      coreDropPeer('s:' + token)
      return null
    }
    return s
  }

  /** 该会话是否在 2 分钟内通过过 SSO 复验。 */
  function sessionReauthOk(req) {
    const s = sessionOf(req)
    return !!(s && typeof s.reauthAt === 'number' && Date.now() - s.reauthAt < REAUTH_WINDOW_MS)
  }

  /** 复验是一次性的：敏感操作成功后清掉时间戳。 */
  function clearSessionReauth(req) {
    const s = sessionOf(req)
    if (s) delete s.reauthAt
  }

  function createSession(username, ttl, req) {
    const token = randomBytes(24).toString('hex')
    const ttlMs = ttl > 0 ? ttl * 3600 * 1000 : SESSION_TTL_MS
    const meta = requestMeta(req || {})
    const parsed = describeUserAgent(meta.ua)
    const now = Date.now()
    sessions.set(token, {
      username,
      expiresAt: now + ttlMs,
      browser: ttl <= 0,
      createdAt: now,
      lastSeenAt: now,
      ip: meta.ip,
      ua: meta.ua,
      os: parsed.os,
      browserName: parsed.browser,
      device: parsed.device,
    })
    // 同一浏览器（UA+IP 相同）且已 60 秒没动静的旧会话：视为孤儿，登录时清掉。
    // 仍活跃的同指纹会话保留（可能是另一台同网段设备），列表会标注"同指纹 N 个"。
    const fp = sessionFingerprint({ ua: meta.ua, ip: meta.ip })
    const stale = []
    for (const [tok, old] of sessions.live) {
      if (tok === token) continue
      if (sessionFingerprint(old) !== fp) continue
      if (now - (old.lastSeenAt || old.createdAt || 0) > 60000) stale.push(tok)
    }
    for (const tok of stale) {
      sessions.delete(tok)
      coreDropPeer('s:' + tok)
    }
    return { token, maxAge: ttl > 0 ? ttl * 3600 : undefined }
  }

  function destroySession(req) {
    const token = cookieOf(req, COOKIE_NAME)
    if (token) {
      sessions.delete(token)
      coreDropPeer('s:' + token)
    }
  }

  function destroyAllSessionsExcept(keepToken) {
    sessions.deleteAllExcept(keepToken)
    for (const key of [...corePeers.keys()]) {
      if (key.startsWith('s:') && key.slice(2) !== keepToken) coreDropPeer(key)
    }
  }

  // ---------------- 「仅允许 SSO」 ----------------
  //
  // 生效条件（三者缺一不可）：
  //   1) oidc.ssoOnly === true（部署者显式勾选）；
  //   2) OIDC 已启用且 issuer/clientId/clientSecret 齐全；
  //   3) 已绑定某个 IdP 身份。
  //
  // 第 3 条是**防锁死**的关键：配置为 ssoOnly 但绑定被移除（例如手工改了文件、
  // 或旧版本留下的状态）时自动退回密码登录，绝不把唯一入口切成一个必然失败
  // 的 SSO 跳转。
  //
  // 运行时值缓存起来：不在每个请求里读配置文件（那是同步/异步文件 IO），
  // 由 apply、configure、unbind 以及后台定时器刷新。
  let ssoOnlyActiveFlag = false

  async function computeSsoOnly(creds) {
    try {
      const c = creds || await readCredentials(ctx)
      const o = await oidcOf(c)
      return !!(o && o.ssoOnly === true && o.enabled === true &&
        typeof o.issuer === 'string' && typeof o.clientId === 'string' &&
        typeof o.clientSecret === 'string' && isOidcBound(c))
    } catch (e) {
      return false
    }
  }
  async function refreshSsoOnly(creds) {
    ssoOnlyActiveFlag = await computeSsoOnly(creds)
    return ssoOnlyActiveFlag
  }

  /** 本次请求的浏览器侧 origin（用于 SSO 入口的 base 参数）。 */
  function requestOriginOf(req) {
    try {
      const headerHost = (req && req.headers && typeof req.headers.host === 'string' && req.headers.host.trim())
        ? req.headers.host.trim()
        : ''
      const browserHost = proxyHost(req) || headerHost
      if (!browserHost) return ''
      const scheme = resolveRedirectScheme(ctx, req, browserHost)
      return scheme + '://' + browserHost
    } catch (e) {
      return ''
    }
  }

  /**
   * 未登录时把浏览器送到哪个入口。
   * ssoOnly 生效 → SSO 入口，并带上浏览器侧 origin（否则 trustBrowserOrigin
   * 模式下服务端拿不到 base，会以 oidc-base-unresolvable 失败）。
   */
  function loginLocation(req) {
    if (!ssoOnlyActiveFlag) return LOGIN_PATH
    const origin = requestOriginOf(req)
    return SSO_LOGIN_PATH + (origin ? '?base=' + encodeURIComponent(origin) : '')
  }

  // H2: 安装运行时路由闸门
  const gate = installRouteGate(ctx, checkRequest, (m) => ctx.logger.info('[dsh-webui-oauth] ' + m), { loginLocation })
  ctx.effect(() => gate.undo, 'dsh-webui-oauth: route gate')
  // 启动时算一次（异步，不阻塞注册；默认 false 是安全的——最坏只是先显示密码页）
  refreshSsoOnly().catch(() => {})

  // 远程访问信任（可选）：反代域名下让设置页可用。默认关闭；tapIndex 缺失时安全降级。
  // 配置来源：插件配置 remoteTrust（设置页按钮写入），其次 settings 的
  // remote-web-ui.trustRemoteHost（兼容手工配置）。
  let remoteTrustOff = null
  let remoteTrustFlag = false
  const setRemoteTrustEnabled = (enabled) => {
    if (!enabled) {
      if (remoteTrustOff) { try { remoteTrustOff() } catch (e) { /* ignore */ } remoteTrustOff = null }
      remoteTrustFlag = false
      return true
    }
    if (remoteTrustOff) { remoteTrustFlag = true; return true }
    const applied = applyRemoteTrust(ctx, true)
    if (applied.ok) {
      remoteTrustOff = applied.off
      remoteTrustFlag = true
      return true
    }
    remoteTrustFlag = false
    return false
  }
  readPluginConfigFile(ctx).then((cfg) => {
    const enabled = cfg.remoteTrust === true || remoteTrustEnabled(ctx)
    setRemoteTrustEnabled(enabled)
  }).catch(() => {})

  // 官方 DeepSeek 账号登录：把 callbackOrigin 桥接到回环地址（远程部署由中继端点完成）。
  installAccountLoginBridge(ctx)
  if (!gate.ok()) {
    ctx.logger.error('[dsh-webui-oauth] ROUTE GATE INCOMPLETE — ' + gate.problems().join('; ')
      + '. /api and/or WebSocket may be unprotected; the gate will still wrap them if they register later.')
  }

  // 核心兜底席位形状自检：认得出就报一句，认不出就明确报「不兼容当前核心版本」，
  // 不要等到用户登录换 cookie 时才以 500/空页暴露。'absent' 可能只是
  // frontend-static 尚未注册，留到首个文档请求时再诊断。
  {
    const shape = fallbackShape(ctx.webServer)
    if (shape === 'handler' || shape === 'resource') {
      ctx.logger.info('[dsh-webui-oauth] core fallback seat: ' + shape)
    } else if (shape === 'unknown') {
      ctx.logger.error('[dsh-webui-oauth] INCOMPATIBLE CORE: webServer.fallback is neither a handler function nor { resource } + webServer.serveResource(); authenticated pages will answer 404')
    }
  }

  ctx.logger.info('[dsh-webui-oauth] started, credentials file: ' + configPath())
  if (!enabledFlag) {
    // H1: token 同时落盘（0600，仅本机操作者可读），setup 成功后删除。
    // 解决 ctx.logger 输出在某些部署（systemd）下不可见的问题。
    try {
      ensureDataDir()
      writeFileSync(DATA_DIR + '/setup-token', SETUP_TOKEN + '\n', { mode: 0o600 })
    } catch (e) { /* 落盘失败时仍可从日志读取 */ }
    ctx.logger.info('[dsh-webui-oauth] setup token (first-run administrator creation): ' + SETUP_TOKEN)
  }

  // ---------------- OIDC SSO（可选） ----------------

  // 授权请求状态表（TTL + 容量上限），见 makeOidcStateStore 的说明。
  // 必须在后台定时器使用 purge 之前定义。
  const oidcStateStore = makeOidcStateStore()

  // SSO 复验通过后，直接在**当前会话**上记一个时间戳（2 分钟有效），
  // 不再签发独立令牌、也不经过 URL 传递。敏感操作直接检查会话。
  const REAUTH_WINDOW_MS = 2 * 60 * 1000
  const purgeExpiredOidcStates = oidcStateStore.purge

  // 后台任务：过期会话清理 + 每小时压缩 + enabled 状态刷新
  let lastCompactAt = Date.now()
  const bgTimer = setInterval(async () => {
    const now = Date.now()
    for (const [k, s] of sessions.live) {
      if (s.expiresAt <= now || (typeof s.reauthAt === 'number' && now - s.reauthAt >= REAUTH_WINDOW_MS)) {
        if (s.expiresAt <= now) {
          sessions.delete(k)
          coreDropPeer('s:' + k)
        }
        else delete s.reauthAt
      }
    }
    // 每小时把 JSONL 重写成"当前存活状态"，防止 5 分钟一次的 add 事件无限累积。
    if (now - lastCompactAt >= 3600000) {
      lastCompactAt = now
      try { sessions.compact(); devices.compact() } catch (e) { /* 压缩失败不影响运行 */ }
    }
    purgeExpiredOidcStates()
    coreSweepPeers()
    try {
      const creds = await readCredentials(ctx)
      enabledFlag = isEnabled(creds)
      // 配置可能被手工修改（含 ssoOnly / 绑定状态），定期重算生效值。
      await refreshSsoOnly(creds)
    } catch (e) { /* keep last state */ }
  }, 60000)
  ctx.effect(() => () => clearInterval(bgTimer), 'dsh-webui-oauth: background timer')
  const oidcDiscovery = makeDiscoveryCache()
  // OIDC 配置改由独立文件承载（dsh-webui-oauth.json），读取回落旧布局，
  // 因此这里变成异步。oidcOf/oidcEnabled 统一走这条路径，避免各处各自读。
  async function oidcOf(creds) {
    const r = await readOidcConfig(ctx, creds)
    return r.oidc
  }

  /**
   * 算出「本部署的 OIDC 回调地址」，供设置页展示、供部署者填进 IdP 的允许列表。
   *
   * 原生 OIDC 要求 redirect_uri 与登记值**精确匹配**（含 scheme/host/port），
   * 少一个字符都会被 IdP 拒绝，所以必须把完整地址明确告诉部署者，不能只给路径。
   *
   * 取值优先级与实际授权流程一致（见 startOidcAuthorize）：
   *   1. oidc.redirectBase —— 部署者显式声明，反代场景下的确定性答案；
   *   2. remote-web-ui.publicBaseUrl —— 同一份配置的复用；
   *   3. 都没有 → 返回 null，前端提示"需先填 Redirect Base 或 publicBaseUrl"。
   * 这里【不做】浏览器 origin 推断：设置页是服务端渲染时算的，拿不到将来的请求 Host，
   * 猜一个反而会让人把错的地址填进 IdP。
   *
   * @returns {string|null} 形如 https://dsh.example.com/dsh-webui-oauth/oidc/callback
   */
  function resolveOidcRedirectUri(ctx2, oidcCfg) {
    try {
      let base = null
      if (oidcCfg && typeof oidcCfg.redirectBase === 'string' && oidcCfg.redirectBase.trim()) {
        base = oidcCfg.redirectBase.trim()
      } else {
        base = configuredOrigin(ctx2)
      }
      if (!base) return null
      return base.replace(/\/$/, '') + OIDC_CALLBACK_PATH
    } catch (e) {
      return null
    }
  }
  async function oidcEnabled(creds) {
    const o = await oidcOf(creds)
    return !!(o && o.enabled === true && typeof o.issuer === 'string' && typeof o.clientId === 'string' && typeof o.clientSecret === 'string')
  }

  // ---------------- 端点 ----------------

  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/login',
    auth: 'anonymous',
    handler: async (req, res) => {
      try {
        if (req.method === 'GET' || req.method === 'HEAD') {
          let next = null
          try { next = safeNextPath(new URL(req.url || '/', 'http://x').searchParams.get('next')) } catch (e) { next = null }
          const credsNow = await readCredentials(ctx)
          // 已有有效会话时，登录页不该再显示表单——直接送回首页。
          //
          // 用 postLoginRedirect() 而不是裸的 '/'：它会带上核心的 launch token，
          // 顺带完成核心的 token→cookie 交换。否则只跳到 '/' 时，若核心 Cookie
          // 已过期，会被核心再踢一次，用户看到"刚登录完好端端又回登录页"。
          //
          // 只在认证已启用时判断：首次初始化（enabledFlag=false）时 checkRequest
          // 恒为 true，不能把首次访问的人也送回首页（那会 404/白屏）。
          if (enabledFlag && checkRequest(req)) {
            let target = next
            if (!target) {
              try { target = postLoginRedirect(ctx, req) || '/' } catch (e) { target = '/' }
            }
            res.writeHead(302, { location: target, 'cache-control': 'no-store' })
            res.end()
            return
          }
          // 「仅允许 SSO」：密码表单没有意义，直接送去 SSO 入口。
          // 放在会话判断之后：已登录仍然优先回首页。
          if (enabledFlag && ssoOnlyActiveFlag) {
            let location = loginLocation(req)
            if (next) location += (location.includes('?') ? '&' : '?') + 'next=' + encodeURIComponent(next)
            res.writeHead(302, { location, 'cache-control': 'no-store' })
            res.end()
            return
          }
          const oidcOn = await oidcEnabled(credsNow)
          const page = LOGIN_PAGE
            .replace('__MODE__', enabledFlag ? 'login' : 'setup')
            .replace('__SSO_ONLY__', ssoOnlyActiveFlag ? 'true' : 'false')
            // SSO 按钮的显示条件 = 已配置 OIDC **且**已绑定身份。
            // 只判配置会让未绑定的部署显示一个点了必然被拒的按钮（oidc-not-bound），
            // 用户会以为坏了。绑定是访问前提，按钮就该跟着绑定状态走。
            .replace('__OIDC_ENABLED__', oidcOn && isOidcBound(credsNow) ? 'true' : 'false')
            .replace('__THEME_PREFERENCE__', themePreference(ctx))
          res.writeHead(200, {
            'content-type': 'text/html; charset=utf-8',
            'cache-control': 'no-store',
            'x-content-type-options': 'nosniff',
            'x-frame-options': 'DENY',
            'referrer-policy': 'no-referrer',
            'x-robots-tag': 'noindex, nofollow',
            'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
          })
          res.end(page)
          return
        }
        if (req.method === 'POST') {
          const body = await readJsonBody(req, res)
          if (body === null) return
          if (!enabledFlag) {
            sendJson(res, 200, { ok: false, error: 'not-configured' })
            return
          }
          // 「仅允许 SSO」：密码登录接口一并关闭，避免绕过策略。
          // 返回 403 + JSON（前端仍按 JSON 解析），并给出可读原因。
          if (ssoOnlyActiveFlag) {
            await auditLog(ctx, 'login_failure', {
              username: String(body.username || '').trim() || null,
              ip: requestMeta(req).ip,
              ua: requestMeta(req).ua,
              detail: '已启用「仅允许 SSO」，密码登录被拒绝',
            })
            sendJson(res, 403, {
              ok: false,
              error: 'sso-only',
              hint: '此部署已启用「仅允许 SSO」，请使用 SSO 单点登录。',
            })
            return
          }
          const username = String(body.username || '').trim()
          const password = String(body.password || '')
          const creds = await readCredentials(ctx)
          if (!isEnabled(creds)) {
            sendJson(res, 200, { ok: false, error: 'not-configured' })
            return
          }
          const meta = requestMeta(req)
          if (ipRateLimited(meta.ip)) {
            await auditLog(ctx, 'login_rate_limited', { username: username || null, ip: meta.ip, ua: meta.ua })
            sendJson(res, 200, { ok: false, error: 'rate-limited' })
            return
          }
          let valid = false
          if (username === creds.username && typeof creds.hash === 'string') {
            valid = await verifyPassword(password, creds.hash)
          } else {
            valid = await dummyVerify(password)
          }
          if (!valid) {
            recordFailure(meta.ip)
            await auditLog(ctx, 'login_failure', { username: username || null, ip: meta.ip, ua: meta.ua })
            sendJson(res, 200, { ok: false, error: 'invalid' })
            return
          }
          const s = createSession(username, ttlOf(creds), req)
          res.setHeader('Set-Cookie', [sessionCookie(s.token, s.maxAge), USED_COOKIE])
          await auditLog(ctx, 'login_success', { username, ip: meta.ip, ua: meta.ua })
          const next = safeNextPath(body.next)
          sendJson(res, 200, { ok: true, redirect: next || postLoginRedirect(ctx, req) })
          return
        }
        sendJson(res, 405, { error: '仅支持 GET/POST' })
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-oauth: login page')

  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/setup',
    auth: 'anonymous',
    handler: async (req, res) => {
      try {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: '仅支持 POST' })
          return
        }
        if (enabledFlag) {
          const meta = requestMeta(req)
          await auditLog(ctx, 'setup_failure', { username: null, ip: meta.ip, ua: meta.ua, detail: '已初始化，拒绝重复配置' })
          sendJson(res, 200, { ok: false, error: 'already-configured' })
          return
        }
        // H1: 首次配置必须携带本次启动的 setup token
        const body = await readJsonBody(req, res)
        if (body === null) return
        const suppliedToken = typeof body.token === 'string' ? body.token.trim() : ''
        const meta = requestMeta(req)
        if (!safeTokenEquals(suppliedToken, SETUP_TOKEN)) {
          await auditLog(ctx, 'setup_failure', { username: null, ip: meta.ip, ua: meta.ua, detail: 'setup token 缺失或不匹配' })
          sendJson(res, 200, { ok: false, error: 'setup-token-required' })
          return
        }
        const username = String(body.username || '').trim()
        const password = String(body.password || '')
        const nameErr = usernameError(username)
        if (nameErr) {
          await auditLog(ctx, 'setup_failure', { username: username || null, ip: meta.ip, ua: meta.ua, detail: '用户名格式不合法' })
          sendJson(res, 200, { ok: false, error: 'username-invalid' })
          return
        }
        const st = passwordStrength(password)
        if (!st.ok) {
          await auditLog(ctx, 'setup_failure', { username, ip: meta.ip, ua: meta.ua, detail: '密码强度不足' })
          sendJson(res, 200, { ok: false, error: 'weak-password', reason: st.reason })
          return
        }
        // H2 fail-closed：路由闸门不完整时拒绝启用认证（防止"开了登录却裸奔 /api"）
        if (!gate.ok()) {
          await auditLog(ctx, 'setup_failure', { username, ip: meta.ip, ua: meta.ua, detail: '路由闸门不完整，拒绝启用' })
          sendJson(res, 200, { ok: false, error: 'gate-incomplete', problem: gate.problems()[0] || '' })
          return
        }
        await writeCredentials(ctx, { v: 3, username, hash: await hashPassword(password), ttl: TTL_DEFAULT })
        try { unlinkSync(DATA_DIR + '/setup-token') } catch (e) { /* already gone */ }
        enabledFlag = true
        coreDropPeer('anon')
        const s = createSession(username, TTL_DEFAULT, req)
        res.setHeader('Set-Cookie', [sessionCookie(s.token, s.maxAge), USED_COOKIE])
        await auditLog(ctx, 'setup_success', { username, ip: meta.ip, ua: meta.ua })
        sendJson(res, 200, { ok: true, redirect: postLoginRedirect(ctx, req) })
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-oauth: setup')

  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/logout',
    handler: async (req, res) => {
      try {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: '仅支持 POST' })
          return
        }
        const token = cookieOf(req, COOKIE_NAME)
        const s = token ? sessions.get(token) : null
        destroySession(req)
        res.setHeader('Set-Cookie', clearSessionCookie())
        const meta = requestMeta(req)
        await auditLog(ctx, 'logout', { username: s ? s.username : null, ip: meta.ip, ua: meta.ua })
        sendJson(res, 200, { ok: true })
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-oauth: logout')

  // 吊销所有其他浏览器会话：POST /dsh-webui-oauth/sessions/revoke
  //
  // 与「保存配置」同一套验证（当前密码或 2 分钟内的 SSO 复验）。
  // 保留发起请求的当前会话，避免用户点一下就把自己踢回登录页；
  // 想连当前会话一起退出，用「退出登录」。
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/sessions/revoke',
    handler: async (req, res) => {
      try {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: '仅支持 POST' })
          return
        }
        if (!checkRequest(req)) {
          sendJson(res, 401, { error: 'unauthorized' })
          return
        }
        const body = await readJsonBody(req, res)
        if (body === null) return
        const creds = await readCredentials(ctx)
        const current = String(body.current || '')
        const reauthOk = sessionReauthOk(req)
        const curValid = reauthOk || (current && creds && typeof creds.hash === 'string' && await verifyPassword(current, creds.hash))
        if (!curValid) {
          const meta = requestMeta(req)
          await auditLog(ctx, 'sessions_revoke_failure', { username: creds && creds.username ? creds.username : null, ip: meta.ip, ua: meta.ua, detail: '当前密码不正确' })
          sendJson(res, 200, { ok: false, error: 'current-invalid' })
          return
        }
        let before = 0
        for (const _ of sessions.live) before += 1
        const keep = cookieOf(req, COOKIE_NAME)
        destroyAllSessionsExcept(keep)
        let after = 0
        for (const _ of sessions.live) after += 1
        const revoked = Math.max(0, before - after)
        clearSessionReauth(req)
        const meta = requestMeta(req)
        await auditLog(ctx, 'sessions_revoked', { username: creds.username, ip: meta.ip, ua: meta.ua, detail: '吊销 ' + revoked + ' 个其他会话' })
        sendJson(res, 200, { ok: true, revoked })
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-oauth: revoke sessions')

  // 浏览器会话列表：GET /dsh-webui-oauth/sessions
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/sessions',
    handler: async (req, res) => {
      try {
        if (req.method !== 'GET') {
          sendJson(res, 405, { error: '仅支持 GET' })
          return
        }
        if (enabledFlag && !sessionOf(req)) {
          sendJson(res, 401, { error: 'unauthorized' })
          return
        }
        const currentToken = cookieOf(req, COOKIE_NAME)
        const now = Date.now()
        const out = []
        for (const [token, s] of sessions.live) {
          if (s.expiresAt <= now) continue
          out.push({
            id: sessionShortId(token),
            current: token === currentToken,
            createdAt: s.createdAt || null,
            lastSeenAt: s.lastSeenAt || s.createdAt || null,
            expiresAt: s.expiresAt,
            os: s.os || '',
            browser: s.browserName || '',
            device: s.device || '',
            ip: s.ip || null,
            fingerprint: sessionFingerprint(s),
          })
        }
        // 同指纹去重：同一浏览器（UA+IP 相同）只展示一条。
        // 优先当前会话，其次最近活跃；其余作为 duplicateIds 返回，供前端一键清理。
        const groups = new Map()
        for (const s of out) {
          const key = s.fingerprint || ('id:' + s.id)
          if (!groups.has(key)) groups.set(key, [])
          groups.get(key).push(s)
        }
        const deduped = []
        for (const list of groups.values()) {
          list.sort((a, b) => (b.current ? 1 : 0) - (a.current ? 1 : 0) || (b.lastSeenAt || 0) - (a.lastSeenAt || 0))
          const keep = { ...list[0] }
          keep.duplicates = list.length - 1
          keep.duplicateIds = list.slice(1).map((x) => x.id)
          deduped.push(keep)
        }
        deduped.sort((a, b) => (b.current ? 1 : 0) - (a.current ? 1 : 0) || (b.lastSeenAt || 0) - (a.lastSeenAt || 0))
        sendJson(res, 200, { ok: true, sessions: deduped, total: out.length })
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-oauth: sessions list')

  // 吊销指定浏览器会话：POST /dsh-webui-oauth/sessions/revoke-one
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/sessions/revoke-one',
    handler: async (req, res) => {
      try {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: '仅支持 POST' })
          return
        }
        if (enabledFlag && !sessionOf(req)) {
          sendJson(res, 401, { error: 'unauthorized' })
          return
        }
        const body = await readJsonBody(req, res)
        if (body === null) return
        const id = String(body.id || '')
        const currentToken = cookieOf(req, COOKIE_NAME)
        let target = null
        for (const token of sessions.live.keys()) {
          if (sessionShortId(token) === id) { target = token; break }
        }
        if (!target) {
          sendJson(res, 200, { ok: false, error: 'not-found' })
          return
        }
        if (target === currentToken) {
          sendJson(res, 200, { ok: false, error: 'current-session', reason: '当前会话请用「退出登录」' })
          return
        }
        sessions.delete(target)
        coreDropPeer('s:' + target)
        const meta = requestMeta(req)
        await auditLog(ctx, 'session_revoked', { username: null, ip: meta.ip, ua: meta.ua, detail: id })
        sendJson(res, 200, { ok: true })
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-oauth: revoke one session')

  // DeepSeek 登录回调中转子窗口
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/relay-window',
    auth: 'anonymous',
    handler: async (req, res) => {
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        sendJson(res, 405, { error: '仅支持 GET' })
        return
      }
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-store',
        'x-content-type-options': 'nosniff',
        'x-frame-options': 'DENY',
      })
      res.end(relayWindowPage())
    },
  }), 'dsh-webui-oauth: relay window')

  // ---------------- 设备授权（RFC 8628 device_code） ----------------
  //
  // 面向 App / CLI：无回调、无浏览器 Cookie。流程：
  //   POST /device/authorize  → device_code + user_code + verification_uri
  //   用户在浏览器打开 verification_uri 并批准（需浏览器会话）
  //   POST /device/token      → 轮询换 Bearer access_token
  //
  // 换到的 token 存在 devices.jsonl（只存 SHA-256），与浏览器会话完全独立，
  // 没有过期时间，只有显式吊销（/devices/revoke）才失效。

  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/device/authorize',
    auth: 'anonymous',
    handler: async (req, res) => {
      try {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: '仅支持 POST' })
          return
        }
        const body = await readJsonBody(req, res)
        if (body === null) return
        const clientId = String(body.client_id || '')
        if (clientId !== DEVICE_CLIENT_ID) {
          sendJson(res, 400, { error: 'invalid_client' })
          return
        }
        // 防灌爆：先清过期，再限制待批准队列长度（公开端点，必须设上限）。
        const now = Date.now()
        for (const [k, p] of pendingDevices) if (p.expiresAt <= now) pendingDevices.delete(k)
        if (pendingDevices.size >= 1000) {
          sendJson(res, 429, { error: 'temporarily_unavailable' })
          return
        }
        // 设备授权必须声明"是什么应用"：名称进入待批准记录与设备列表。
        const name = String(body.client_name || body.app_name || '').trim().slice(0, 60)
        if (!name) {
          sendJson(res, 400, {
            error: 'invalid_request',
            error_description: 'client_name 必填：设备授权需要在申请时声明应用名称',
          })
          return
        }
        const description = String(body.client_description || body.app_description || '').trim().slice(0, 160)
        const deviceCode = randomBytes(32).toString('hex')
        const userCode = makeUserCode()
        const scope = String(body.scope || 'dsh').slice(0, 80)
        pendingDevices.set(deviceCode, {
          userCode,
          clientId,
          scope,
          name,
          description,
          expiresAt: now + DEVICE_CODE_TTL_MS,
          interval: DEVICE_INTERVAL_S,
          lastPollAt: 0,
          approvedBy: null,
          denied: false,
          issued: false,
        })
        const origin = requestOriginOf(req) || ('http://127.0.0.1:' + (ctx.webServer.port || 3080))
        const verify = origin + '/dsh-webui-oauth/device'
        sendJson(res, 200, {
          device_code: deviceCode,
          user_code: userCode,
          verification_uri: verify,
          verification_uri_complete: verify + '?user_code=' + encodeURIComponent(userCode),
          expires_in: Math.floor(DEVICE_CODE_TTL_MS / 1000),
          interval: DEVICE_INTERVAL_S,
        })
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-oauth: device authorize')

  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/device/token',
    auth: 'anonymous',
    handler: async (req, res) => {
      try {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: '仅支持 POST' })
          return
        }
        const body = await readJsonBody(req, res)
        if (body === null) return
        const grant = String(body.grant_type || '')
        if (grant !== 'urn:ietf:params:oauth:grant-type:device_code') {
          sendJson(res, 400, { error: 'unsupported_grant_type' })
          return
        }
        const code = String(body.device_code || '')
        const pending = pendingDevices.get(code)
        if (!pending) {
          sendJson(res, 400, { error: 'invalid_grant' })
          return
        }
        if (pending.expiresAt <= Date.now()) {
          pendingDevices.delete(code)
          sendJson(res, 400, { error: 'expired_token' })
          return
        }
        if (pending.denied) {
          pendingDevices.delete(code)
          sendJson(res, 400, { error: 'access_denied' })
          return
        }
        if (!pending.approvedBy) {
          const now = Date.now()
          if (pending.lastPollAt && now - pending.lastPollAt < pending.interval * 1000) {
            pending.lastPollAt = now
            sendJson(res, 400, { error: 'slow_down' })
            return
          }
          pending.lastPollAt = now
          sendJson(res, 400, { error: 'authorization_pending' })
          return
        }
        // 单次发放：同一个 device_code 只能换一次 token。
        const token = randomBytes(32).toString('hex')
        const hash = createHash('sha256').update(token).digest('hex')
        const rec = devices.add({
          name: pending.name,
          description: pending.description,
          hash,
          clientId: pending.clientId,
          scope: pending.scope,
        })
        pending.issued = true
        pendingDevices.delete(code)
        const meta = requestMeta(req)
        await auditLog(ctx, 'device_token_issued', { username: pending.approvedBy, ip: meta.ip, ua: meta.ua, detail: rec.name })
        sendJson(res, 200, {
          access_token: token,
          token_type: 'Bearer',
          scope: pending.scope,
          device_id: rec.id,
        })
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-oauth: device token')

  // 批准页（公开 GET；POST 批准需要浏览器会话）
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/device',
    auth: 'anonymous',
    handler: async (req, res) => {
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        sendJson(res, 405, { error: '仅支持 GET' })
        return
      }
      let code = ''
      try {
        code = new URL(req.url || '/', 'http://x').searchParams.get('user_code') || ''
      } catch (e) { code = '' }
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-store',
        'x-content-type-options': 'nosniff',
        'x-frame-options': 'DENY',
      })
      res.end(deviceApprovalPage(code))
    },
  }), 'dsh-webui-oauth: device page')

  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/device/approve',
    handler: async (req, res) => {
      try {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: '仅支持 POST' })
          return
        }
        // 只允许浏览器会话批准：设备 Bearer 不能给自己或其它设备发放新设备。
        if (enabledFlag && !sessionOf(req)) {
          sendJson(res, 401, { error: 'unauthorized' })
          return
        }
        const body = await readJsonBody(req, res)
        if (body === null) return
        const wanted = normalizeUserCode(body.user_code)
        let entry = null
        let code = null
        for (const [dc, pending] of pendingDevices) {
          if (pending.userCode.replace('-', '') === wanted) {
            entry = pending
            code = dc
            break
          }
        }
        if (!entry) {
          sendJson(res, 200, { ok: false, error: 'invalid-code', reason: '设备代码不存在或已过期' })
          return
        }
        if (entry.expiresAt <= Date.now()) {
          pendingDevices.delete(code)
          sendJson(res, 200, { ok: false, error: 'expired', reason: '设备代码已过期，请在应用中重新发起' })
          return
        }
        if (body.action === 'deny') {
          entry.denied = true
          const meta = requestMeta(req)
          await auditLog(ctx, 'device_denied', { username: null, ip: meta.ip, ua: meta.ua, detail: entry.name })
          sendJson(res, 200, { ok: true, denied: true })
          return
        }
        const sess = sessionOf(req)
        entry.approvedBy = sess && sess.username ? sess.username : 'operator'
        if (typeof body.name === 'string' && body.name.trim()) entry.name = body.name.trim().slice(0, 60)
        const meta = requestMeta(req)
        await auditLog(ctx, 'device_approved', { username: entry.approvedBy, ip: meta.ip, ua: meta.ua, detail: entry.name })
        sendJson(res, 200, { ok: true })
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-oauth: device approve')

  // 批准前查看待授权应用的声明（仅浏览器会话）
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/device/inspect',
    handler: async (req, res) => {
      try {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: '仅支持 POST' })
          return
        }
        if (enabledFlag && !sessionOf(req)) {
          sendJson(res, 401, { error: 'unauthorized' })
          return
        }
        const body = await readJsonBody(req, res)
        if (body === null) return
        const wanted = normalizeUserCode(body.user_code)
        let entry = null
        for (const pending of pendingDevices.values()) {
          if (pending.userCode.replace('-', '') === wanted) { entry = pending; break }
        }
        if (!entry) {
          sendJson(res, 200, { ok: false, error: 'invalid-code' })
          return
        }
        if (entry.expiresAt <= Date.now()) {
          sendJson(res, 200, { ok: false, error: 'expired' })
          return
        }
        sendJson(res, 200, {
          ok: true,
          app: entry.name,
          description: entry.description || '',
          client_id: entry.clientId,
          scope: entry.scope,
        })
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-oauth: device inspect')

  // 设备会话列表 / 吊销（浏览器会话）
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/devices',
    handler: async (req, res) => {
      if (req.method !== 'GET') {
        sendJson(res, 405, { error: '仅支持 GET' })
        return
      }
      // 设备管理只开放给浏览器会话：设备 Bearer 不得列出/吊销其它设备。
      if (enabledFlag && !sessionOf(req)) {
        sendJson(res, 401, { error: 'unauthorized' })
        return
      }
      sendJson(res, 200, { ok: true, devices: devices.list() })
    },
  }), 'dsh-webui-oauth: devices')

  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/devices/revoke',
    handler: async (req, res) => {
      try {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: '仅支持 POST' })
          return
        }
        if (enabledFlag && !sessionOf(req)) {
          sendJson(res, 401, { error: 'unauthorized' })
          return
        }
        const body = await readJsonBody(req, res)
        if (body === null) return
        const id = String(body.id || '')
        if (!devices.revoke(id)) {
          sendJson(res, 200, { ok: false, error: 'not-found' })
          return
        }
        coreDropPeer('d:' + id)
        const meta = requestMeta(req)
        await auditLog(ctx, 'device_revoke', { username: null, ip: meta.ip, ua: meta.ua, detail: id })
        sendJson(res, 200, { ok: true })
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-oauth: device revoke')

  // 给 App 换核心 launch Cookie：设备 Bearer 专用，不把 launch token 交给客户端。
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/device/core-session',
    handler: async (req, res) => {
      try {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: '仅支持 POST' })
          return
        }
        const bearer = bearerOf(req)
        if (!bearer || !devices.findByToken(bearer)) {
          sendJson(res, 401, { error: 'device-token-required' })
          return
        }
        const conn = ctx.get('connection')
        if (!conn || typeof conn.authenticatedUrl !== 'function') {
          sendJson(res, 501, { error: 'connection-unavailable' })
          return
        }
        const origin = requestOriginOf(req)
        if (!origin) {
          sendJson(res, 400, { error: 'origin-unavailable' })
          return
        }
        let authority = ''
        try { authority = new URL(origin).host } catch (e) {
          sendJson(res, 400, { error: 'origin-invalid' })
          return
        }
        let launch = ''
        try { launch = String(conn.authenticatedUrl(origin) || '') } catch (e) { launch = '' }
        if (!launch) {
          sendJson(res, 500, { error: 'launch-url-unavailable' })
          return
        }
        let launchPath = '/'
        try {
          const u = new URL(launch)
          launchPath = u.pathname + u.search
        } catch (e) {
          sendJson(res, 500, { error: 'launch-url-invalid' })
          return
        }
        const port = ctx.webServer.port || 3080
        const setCookie = await new Promise((resolve) => {
          const inner = httpRequest({
            host: '127.0.0.1',
            port,
            path: launchPath,
            method: 'GET',
            headers: {
              host: authority,
              authorization: 'Bearer ' + bearer,
              'user-agent': 'dsh-webui-oauth/device-bridge',
            },
          }, (r2) => {
            const sc = r2.headers['set-cookie']
            r2.resume()
            resolve(sc || null)
          })
          inner.on('error', () => resolve(null))
          inner.setTimeout(5000, () => { inner.destroy(); resolve(null) })
          inner.end()
        })
        const list = Array.isArray(setCookie) ? setCookie : (setCookie ? [setCookie] : [])
        let picked = null
        for (const one of list) {
          const pair = String(one).split(';')[0]
          const eq = pair.indexOf('=')
          if (eq <= 0) continue
          const cookieName = pair.slice(0, eq).trim()
          const cookieValue = pair.slice(eq + 1)
          if (cookieName.startsWith('dsh-auth-')) { picked = { cookieName, cookieValue }; break }
          if (!picked) picked = { cookieName, cookieValue }
        }
        if (!picked) {
          sendJson(res, 502, { error: 'core-session-unavailable' })
          return
        }
        const meta = requestMeta(req)
        await auditLog(ctx, 'device_core_session', { username: null, ip: meta.ip, ua: meta.ua, detail: picked.cookieName })
        sendJson(res, 200, {
          ok: true,
          cookie_name: picked.cookieName,
          cookie_value: picked.cookieValue,
          authority,
        })
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-oauth: device core session')

  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/status',
    handler: async (req, res) => {
      try {
        if (req.method !== 'GET' && req.method !== 'HEAD') {
          sendJson(res, 405, { error: '仅支持 GET' })
          return
        }
        if (enabledFlag && !checkRequest(req)) {
          sendJson(res, 401, { error: 'unauthorized' })
          return
        }
        const creds = await readCredentials(ctx)
        const enabled = isEnabled(creds)
        const oidcCfg = await oidcOf(creds)
        const oidcOn = !!(oidcCfg && oidcCfg.enabled === true && typeof oidcCfg.issuer === 'string' && typeof oidcCfg.clientId === 'string' && typeof oidcCfg.clientSecret === 'string')
        sendJson(res, 200, {
          enabled,
          username: enabled ? creds.username : null,
          ttl: ttlOf(creds),
          sessionsPersisted: sessions.ok,
          // 远程访问信任（可选）：是否已注入 ownsHost。
          remoteTrust: remoteTrustFlag,
          // 当前会话是否在 2 分钟内通过过 SSO 复验（保存/禁用/解绑可直接进行）。
          reauthActive: sessionReauthOk(req),
          // 设备会话（App / CLI）：与浏览器会话独立的列表，仅主动吊销失效。
          deviceSessions: devices.count(),
          // 核心兜底席位形态（handler | resource | absent | unknown）：核心升级后
          // 如果这里变成 unknown，文档请求会 404 —— 排查时先看这个字段。
          fallback: fallbackShape(ctx.webServer),
          gate: {
            ok: gate.ok(),
            problems: gate.problems().slice(0, 3),
            mode: 'deny-by-default',
            // 让运维能核对"到底包了哪些、放行了哪些"，而不是只看一句"闸门已开"。
            stats: gate.stats(),
          },
          trustedOrigin: (() => {
            try {
              const pol = trustedOriginPolicy(ctx, oidcCfg)
              return { trustBrowserOrigin: pol.trust, configuredOrigin: configuredOrigin(ctx) }
            } catch (e) { return null }
          })(),
          // bound/boundSubHint 供设置页展示绑定状态。
          // 只回传 sub 的**脱敏短标识**：sub 是 IdP 侧的稳定标识符，全量回传给前端
          // 没有功能需要（绑定只需显示"已绑定到谁"），却会把它暴露在浏览器里。
          oidc: oidcOn
            ? {
                enabled: true,
                issuer: oidcCfg.issuer,
                clientId: oidcCfg.clientId,
                scope: oidcCfg.scope,
                redirectBase: oidcCfg.redirectBase,
                trustBrowserOrigin: oidcCfg.trustBrowserOrigin !== false,
                bound: isOidcBound(creds),
                boundSubHint: isOidcBound(creds) ? maskSubForDisplay(boundSubOf(creds)) : null,
                // prompt 是可选参数，回传当前值供设置页回显（缺省为空 = 不发送）。
                prompt: typeof oidcCfg.prompt === 'string' ? oidcCfg.prompt : '',
                // 「仅允许 SSO」：ssoOnly 是配置值，ssoOnlyActive 是**实际生效值**
                // （还要求 OIDC 已启用且已绑定）。两者分开回显，便于排查
                // "勾了但没生效"——通常是绑定被解除或 OIDC 参数不全。
                ssoOnly: oidcCfg.ssoOnly === true,
                ssoOnlyActive: ssoOnlyActiveFlag,
                // 提供给 IdP 登记用的确切回调地址。原生 OIDC 要求 redirect_uri 精确匹配，
                // 部署者必须把它抄进 IdP 的允许列表，因此这里直接算好给他。
                // 不能只给路径：IdP 侧需要完整的 scheme + host + port。
                redirectUri: resolveOidcRedirectUri(ctx, oidcCfg),
                callbackPath: OIDC_CALLBACK_PATH,
              }
            : { enabled: false, bound: isOidcBound(creds), boundSubHint: isOidcBound(creds) ? maskSubForDisplay(boundSubOf(creds)) : null, redirectUri: null, callbackPath: OIDC_CALLBACK_PATH, ssoOnly: false, ssoOnlyActive: false },
        })
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-oauth: status')

  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/audit',
    handler: async (req, res) => {
      try {
        if (req.method !== 'GET' && req.method !== 'HEAD') {
          sendJson(res, 405, { error: '仅支持 GET' })
          return
        }
        if (enabledFlag && !checkRequest(req)) {
          sendJson(res, 401, { error: 'unauthorized' })
          return
        }
        let limit = 10
        if (typeof req.url === 'string') {
          const m = /[?&]limit=(\d+)/.exec(req.url)
          if (m) limit = Math.min(Math.max(Number(m[1]), 1), 100)
        }
        const entries = await readAuditEntries(ctx, limit)
        sendJson(res, 200, { ok: true, entries })
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-oauth: audit')

  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/configure',
    handler: async (req, res) => {
      try {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: '仅支持 POST' })
          return
        }
        if (enabledFlag && !checkRequest(req)) {
          sendJson(res, 401, { error: 'unauthorized' })
          return
        }
        const body = await readJsonBody(req, res)
        if (body === null) return
        const username = String(body.username || '').trim()
        const password = String(body.password || '')
        const current = String(body.current || '')
        const creds = await readCredentials(ctx)
        const meta = requestMeta(req)
        const nameErr = usernameError(username)
        if (nameErr) {
          await auditLog(ctx, 'configure_failure', { username: username || null, ip: meta.ip, ua: meta.ua, detail: '用户名格式不合法' })
          sendJson(res, 200, { ok: false, error: 'username-invalid' })
          return
        }
        const wasEnabled = isEnabled(creds)
        const hashIsScrypt = creds !== null && typeof creds.hash === 'string' && creds.hash.startsWith(SCRYPT_PREFIX)
        const keepPassword = wasEnabled && !password && hashIsScrypt
        if (wasEnabled && !password && !hashIsScrypt) {
          await auditLog(ctx, 'configure_failure', { username, ip: meta.ip, ua: meta.ua, detail: '旧版哈希不支持保留，必须设置新密码' })
          sendJson(res, 200, { ok: false, error: 'legacy-hash' })
          return
        }
        if (!keepPassword) {
          const st = passwordStrength(password)
          if (!st.ok) {
            await auditLog(ctx, 'configure_failure', { username, ip: meta.ip, ua: meta.ua, detail: '密码强度不足' })
            sendJson(res, 200, { ok: false, error: 'weak-password', reason: st.reason })
            return
          }
        }
        if (wasEnabled) {
          // 支持 SSO 复验（「仅允许 SSO」时密码登录入口不可用）：复验结果记在会话上
          const reauthOk = sessionReauthOk(req)
          const curValid = reauthOk || (current && typeof creds.hash === 'string' && await verifyPassword(current, creds.hash))
          if (!curValid) {
            await auditLog(ctx, 'configure_failure', { username, ip: meta.ip, ua: meta.ua, detail: '当前密码不正确' })
            sendJson(res, 200, { ok: false, error: 'current-invalid' })
            return
          }
        }
        // H2 fail-closed：闸门不完整时拒绝启用
        if (!wasEnabled && !gate.ok()) {
          await auditLog(ctx, 'configure_failure', { username, ip: meta.ip, ua: meta.ua, detail: '路由闸门不完整，拒绝启用' })
          sendJson(res, 200, { ok: false, error: 'gate-incomplete', problem: gate.problems()[0] || '' })
          return
        }
        let ttl = wasEnabled ? ttlOf(creds) : TTL_DEFAULT
        if (body.ttl !== undefined) {
          ttl = Number(body.ttl)
          if (!Number.isInteger(ttl) || !TTL_OPTIONS.includes(ttl)) {
            sendJson(res, 200, { ok: false, error: 'ttl-invalid' })
            return
          }
        }
        // OIDC 配置（可选）
        const oidcIn = body.oidc && typeof body.oidc === 'object' ? body.oidc : null
        if (oidcIn && typeof oidcIn.enabled === 'boolean' && typeof oidcIn.issuer === 'string' && typeof oidcIn.clientId === 'string') {
          if (oidcIn.trustBrowserOrigin !== undefined && typeof oidcIn.trustBrowserOrigin !== 'boolean') {
            await auditLog(ctx, 'configure_failure', { username, ip: meta.ip, ua: meta.ua, detail: 'OIDC 配置：trustBrowserOrigin 须为 boolean' })
            sendJson(res, 200, { ok: false, error: 'oidc-invalid', reason: 'trustBrowserOrigin 须为 boolean' })
            return
          }
          // clientSecret：留空表示「保留原值」（见下方合并逻辑与 UI 提示）。
          // 早先这里把空串也当非法值拒掉，导致"第二次保存配置"必然失败——
          // 而设置页的输入框每次打开都是空的（secret 不回传前端），
          // 于是「改了 issuer/scope 再保存」这条路根本走不通，用户只能反复重填 secret。
          // 只有【类型不对】才算非法；空串/全空白按"未提供"处理。
          if (oidcIn.clientSecret !== undefined && typeof oidcIn.clientSecret !== 'string') {
            await auditLog(ctx, 'configure_failure', { username, ip: meta.ip, ua: meta.ua, detail: 'OIDC 配置：clientSecret 须为字符串' })
            sendJson(res, 200, { ok: false, error: 'oidc-invalid', reason: 'clientSecret 须为字符串' })
            return
          }
          // ssoOnly：「仅允许 SSO」。类型校验 + 防锁死校验。
          // 勾选它等于关掉唯一的备用入口（密码登录），因此必须确认 SSO 这条路
          // 真的能走通：OIDC 启用、参数齐全、且已经绑定了一个 IdP 身份。
          // 否则用户会在下一次打开页面时被送进一个必然失败的 SSO 跳转。
          if (oidcIn.ssoOnly !== undefined && typeof oidcIn.ssoOnly !== 'boolean') {
            await auditLog(ctx, 'configure_failure', { username, ip: meta.ip, ua: meta.ua, detail: 'OIDC 配置：ssoOnly 须为 boolean' })
            sendJson(res, 200, { ok: false, error: 'oidc-invalid', reason: 'ssoOnly 须为 boolean' })
            return
          }
          if (oidcIn.ssoOnly === true) {
            if (oidcIn.enabled === false) {
              await auditLog(ctx, 'configure_failure', { username, ip: meta.ip, ua: meta.ua, detail: 'OIDC 配置：未启用 OIDC 时不能仅允许 SSO' })
              sendJson(res, 200, { ok: false, error: 'oidc-sso-only-invalid', reason: '未启用 OIDC 时不能勾选「仅允许 SSO」' })
              return
            }
            const prev = (await readOidcConfig(ctx, creds)).oidc
            const prevSecret = (prev && typeof prev.clientSecret === 'string') ? prev.clientSecret : ''
            const effectiveSecret = (typeof oidcIn.clientSecret === 'string' && oidcIn.clientSecret) ? oidcIn.clientSecret : prevSecret
            if (!String(oidcIn.issuer || '').trim() || !String(oidcIn.clientId || '').trim() || !String(effectiveSecret || '').trim()) {
              await auditLog(ctx, 'configure_failure', { username, ip: meta.ip, ua: meta.ua, detail: 'OIDC 配置：仅允许 SSO 需先补全 OIDC 参数' })
              sendJson(res, 200, { ok: false, error: 'oidc-sso-only-invalid', reason: '勾选「仅允许 SSO」前需先填写完整的 Issuer / Client ID / Client Secret' })
              return
            }
            if (!isOidcBound(creds)) {
              await auditLog(ctx, 'configure_failure', { username, ip: meta.ip, ua: meta.ua, detail: 'OIDC 配置：仅允许 SSO 需先绑定身份' })
              sendJson(res, 200, {
                ok: false,
                error: 'oidc-sso-only-unbound',
                reason: '勾选「仅允许 SSO」前需要先在下方绑定 OIDC 身份，否则会把自己锁在门外',
              })
              return
            }
          }
          // 首次配置（尚无旧 secret）时必须提供：否则会存下一个没有 secret 的配置，
          // oidcEnabled() 判定为未启用，用户会看到莫名其妙的 oidc-not-configured。
          if (oidcIn.enabled === true && !String(oidcIn.clientSecret || '').trim()) {
            const prev = (await readOidcConfig(ctx, creds)).oidc
            const hasPrev = !!(prev && typeof prev.clientSecret === 'string' && prev.clientSecret.trim())
            if (!hasPrev) {
              await auditLog(ctx, 'configure_failure', { username, ip: meta.ip, ua: meta.ua, detail: 'OIDC 配置：首次启用必须提供 clientSecret' })
              sendJson(res, 200, { ok: false, error: 'oidc-invalid', reason: '首次启用 OIDC 必须填写 clientSecret' })
              return
            }
          }
        }
        // 合并 OIDC 配置：oidcIn 提供时整段替换（secret 留空则保留旧值）；否则关闭。
        let oidcOut = null
        if (oidcIn && typeof oidcIn.enabled === 'boolean' && typeof oidcIn.issuer === 'string' && typeof oidcIn.clientId === 'string') {
          // 旧值可能来自旧布局（凭据文件内的 oidc 段），readOidcConfig 已做回落。
          const prevCfg = (await readOidcConfig(ctx, creds)).oidc
          const prevSecret = (prevCfg && typeof prevCfg.clientSecret === 'string') ? prevCfg.clientSecret : ''
          oidcOut = {
            enabled: oidcIn.enabled,
            issuer: oidcIn.issuer,
            clientId: oidcIn.clientId,
            clientSecret: (typeof oidcIn.clientSecret === 'string' && oidcIn.clientSecret) ? oidcIn.clientSecret : prevSecret,
            scope: typeof oidcIn.scope === 'string' ? oidcIn.scope : undefined,
            redirectBase: typeof oidcIn.redirectBase === 'string' && oidcIn.redirectBase.trim() ? oidcIn.redirectBase.trim() : undefined,
            trustBrowserOrigin: oidcIn.trustBrowserOrigin !== undefined ? oidcIn.trustBrowserOrigin : true,
            // prompt 默认不发（留空即 undefined）。仅在部署者显式填写时才带给 IdP，
            // 因为不少 IdP 会因不认识的 prompt 值直接拒绝授权。
            prompt: typeof oidcIn.prompt === 'string' && oidcIn.prompt.trim() ? oidcIn.prompt.trim() : undefined,
            // 仅允许 SSO：显式存布尔值，便于设置页回显与运维手改。
            ssoOnly: oidcIn.ssoOnly === true,
          }
        } else if (oidcIn && oidcIn.enabled === false) {
          oidcOut = { enabled: false }
        }
        // 这里曾经只重建 { v, username, hash, ttl }，把 boundSub 一并丢掉——
        // 结果是"每次保存设置都会静默解绑 OIDC"。绑定关系属于账号的一部分，
        // 改密码/改 TTL 时没有理由动它，必须原样带过去。
        const keptBoundSub = typeof creds.boundSub === 'string' && creds.boundSub ? creds.boundSub : null
        let credsOut
        if (keepPassword && typeof creds.hash === 'string') {
          credsOut = { v: 3, username, hash: creds.hash, ttl }
        } else {
          credsOut = { v: 3, username, hash: await hashPassword(password), ttl }
        }
        if (keptBoundSub) credsOut.boundSub = keptBoundSub
        // 凭据文件只保留账号字段（OIDC 走独立文件）；写入时自然剥掉历史遗留的 oidc 段，
        // 完成旧布局 → 新布局迁移，不让旧 secret 继续躺在凭据文件里。
        await writeCredentials(ctx, credsOut)
        // OIDC 仅当本次请求涉及它时才写，避免"只改密码"把 OIDC 配置意外清掉。
        if (oidcOut) await writeOidcConfig(ctx, oidcOut)
        // 配置可能改变了 ssoOnly / 绑定状态，立即重算生效值，
        // 不必等后台定时器（否则用户保存后要最多 60 秒才看到效果）。
        await refreshSsoOnly(credsOut)
        enabledFlag = true
        coreDropPeer('anon')
        let revoked = 0
        if (wasEnabled) {
          // 只有**改密码**才需要吊销其它浏览器会话；只改 TTL/OIDC 配置不应该
          // 把人从别的浏览器里踢出去。设备会话始终不受影响（它们由设备列表单独吊销）。
          if (!keepPassword) {
            const keepToken = cookieOf(req, COOKIE_NAME)
            let before = 0
            for (const _ of sessions.live) before += 1
            destroyAllSessionsExcept(keepToken)
            let after = 0
            for (const _ of sessions.live) after += 1
            revoked = Math.max(0, before - after)
          }
        } else {
          const s = createSession(username, ttl, req)
          res.setHeader('Set-Cookie', [sessionCookie(s.token, s.maxAge), USED_COOKIE])
        }
        const detailParts = []
        if (!keepPassword) detailParts.push('密码已修改')
        if (body.ttl !== undefined) detailParts.push('有效期已修改')
        await auditLog(ctx, 'configure_success', { username, ip: meta.ip, ua: meta.ua, detail: detailParts.length ? detailParts.join('，') : null })
        clearSessionReauth(req)
        sendJson(res, 200, { ok: true, revoked, passwordChanged: !keepPassword })
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-oauth: configure')

  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/disable',
    handler: async (req, res) => {
      try {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: '仅支持 POST' })
          return
        }
        if (enabledFlag && !checkRequest(req)) {
          sendJson(res, 401, { error: 'unauthorized' })
          return
        }
        const body = await readJsonBody(req, res)
        if (body === null) return
        const current = String(body.current || '')
        const creds = await readCredentials(ctx)
        const meta = requestMeta(req)
        if (!isEnabled(creds)) {
          sendJson(res, 200, { ok: true })
          return
        }
        const reauthOk = sessionReauthOk(req)
        const curValid = reauthOk || (current && typeof creds.hash === 'string' && await verifyPassword(current, creds.hash))
        if (!curValid) {
          await auditLog(ctx, 'disable_failure', { username: creds.username, ip: meta.ip, ua: meta.ua, detail: '当前密码不正确' })
          sendJson(res, 200, { ok: false, error: 'current-invalid' })
          return
        }
        await writeCredentials(ctx, { v: 1, enabled: false })
        sessions.clear()
        for (const key of [...corePeers.keys()]) {
          if (key.startsWith('s:')) coreDropPeer(key)
        }
        res.setHeader('Set-Cookie', clearSessionCookie())
        enabledFlag = false
        await auditLog(ctx, 'disable_success', { username: creds.username, ip: meta.ip, ua: meta.ua })
        sendJson(res, 200, { ok: true })
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-oauth: disable')

  // ---------------- OIDC SSO 端点 ----------------

  /**
   * 发起一次 OIDC 授权往返，302 到 IdP。登录与绑定共用（唯一区别是 purpose）。
   *
   * purpose 会随 state 一起暂存，回调据此决定这是"登录"还是"绑定"：
   *   - 'login'：校验 sub 必须等于已绑定值，否则拒绝；
   *   - 'bind' ：把校验通过的 sub 写入 boundSub。
   * 把用途放在服务端 state 表里而不是 query 参数：query 由浏览器可控，
   * 若能通过改 URL 把绑定流程变成登录流程，绑定就形同虚设。
   *
   * @returns {Promise<void>} 直接写响应，不返回内容
   */
  /**
   * 把浏览器送回应用，并带上一个回执码。
   *
   * 为什么需要它：OIDC 回调是**浏览器主导的顶层导航**——用户点「绑定」/「SSO 登录」，
   * 浏览器 302 到 IdP，IdP 再 302 回本回调。如果这里渲染 JSON，用户就停在一个
   * 死页面上，只能手动按后退键，而且不知道操作到底成没成功。
   * 因此成功与失败都应 302 回应用，用 query 参数带上结果，由前端提示。
   *
   * 与登录路径一致地复用 postLoginRedirect()：既回到应用根，又能顺带完成
   * 核心的 launch-token → cookie 交换（否则回到首页仍会被核心 401 拦住）。
   *
   * @param res 响应对象
   * @param code 回执码，前端据此展示提示（如 oidcbound=1 / oidcerr=...）
   * @param extraHeaders 额外的响应头（如清除一次性 state Cookie）
   */
  function redirectBackToApp(ctx2, req, res, code, extraHeaders) {
    let target = '/'
    try { target = postLoginRedirect(ctx2, req) || '/' } catch (e) { target = '/' }
    const sep = target.includes('?') ? '&' : '?'
    res.writeHead(302, { location: target + sep + code, ...(extraHeaders || {}) })
    res.end()
  }

  async function startOidcAuthorize(ctx2, req, res, purpose) {
    const creds = await readCredentials(ctx2)
    const o = await oidcOf(creds)
    if (!(await oidcEnabled(creds))) {
      sendJson(res, 200, { ok: false, error: 'oidc-not-configured' })
      return
    }
    // 决定回调 base：与登录后 token 跳转共用 remote-web-ui 段的统一开关。
    let frontendBase = null
    if (typeof req.url === 'string') {
      const m = /[?&]base=([^&]+)/.exec(req.url)
      if (m) { try { frontendBase = decodeURIComponent(m[1]) } catch (e) { frontendBase = null } }
    }
    const base = resolveOidcBase(o, frontendBase, trustedOriginPolicy(ctx2, o))
    if (!base) {
      sendJson(res, 200, { ok: false, error: 'oidc-base-unresolvable', hint: '请在设置中配置 redirectBase（反代场景），或让浏览器从登录页发起 SSO 登录' })
      return
    }
    const redirectUri = base.replace(/\/$/, '') + OIDC_CALLBACK_PATH
    // 拉取 Discovery（缓存）；失败则引导检查 issuer 配置。
    const disc = await oidcDiscovery.get(o.issuer)
    if (!disc.ok || !disc.metadata) {
      const meta = requestMeta(req)
      await auditLog(ctx2, 'oidc_discovery_failure', { issuer: o.issuer, ip: meta.ip, ua: meta.ua, detail: disc.error })
      sendJson(res, 200, { ok: false, error: 'oidc-discovery-failed', detail: disc.error })
      return
    }
    // 生成 state / nonce / PKCE verifier，按 TTL 暂存（含容量上限，防灌爆）。
    const state = oidcRandom(24)
    const nonce = oidcRandom(24)
    const verifier = oidcRandom(32)
    // 复验要绑定到发起它的浏览器的**会话**：回调时直接把 reauthAt 记在该会话上，
    // 不再签发独立令牌、也不把令牌放进 URL。
    const sessionToken = purpose === 'reauth' ? cookieOf(req, COOKIE_NAME) : null
    // 复验可以由设置页的弹窗发起（popup=1）：回调时回一个"验证成功，请关闭窗口"
    // 的小页面，而不是把整个应用加载进弹窗。
    let popup = false
    try {
      popup = new URL(req.url || '/', 'http://x').searchParams.get('popup') === '1'
    } catch (e) { popup = false }
    let next = null
    try { next = safeNextPath(new URL(req.url || '/', 'http://x').searchParams.get('next')) } catch (e) { next = null }
    oidcStateStore.put(state, { nonce, verifier, redirectUri, purpose, sessionToken, popup, next })
    const authUrl = new URL(disc.metadata.authorization_endpoint)
    authUrl.searchParams.set('response_type', 'code')
    authUrl.searchParams.set('client_id', o.clientId)
    authUrl.searchParams.set('redirect_uri', redirectUri)
    authUrl.searchParams.set('scope', typeof o.scope === 'string' && o.scope.trim() ? o.scope.trim() : 'openid profile email')
    authUrl.searchParams.set('state', state)
    authUrl.searchParams.set('nonce', nonce)
    authUrl.searchParams.set('code_challenge', oidcChallenge(verifier))
    authUrl.searchParams.set('code_challenge_method', 'S256')
    // prompt 是 OIDC 的【可选】参数，且不同 IdP 支持度差异极大：
    // 部分 IdP（如某些企业 SSO）对不认识的 prompt 值直接回
    // error=invalid_request&error_description=unsupported prompt value requested，
    // 导致授权根本发不出去——表现就是"点绑定立刻失败"。
    // 因此这里【默认不发送】：多数 IdP 的登录页本来就会让用户选账号，
    // 显式 select_account 只对"已登录且想强制切换账号"的场景有意义。
    // 需要该行为的部署可通过 oidc.prompt 显式声明（见 README）。
    const promptValue = typeof o.prompt === 'string' ? o.prompt.trim() : ''
    if (promptValue) authUrl.searchParams.set('prompt', promptValue)
    // 登录 CSRF 绑定：把 state 同时写进一个 HttpOnly 短时效 Cookie。回调时两者必须
    // 同时匹配——否则攻击者可先在自己的浏览器发起授权拿到 state，再诱导受害者带着
    // 该 state 完成回调，把受害者的浏览器登录进攻击者的账号（会话固定/登录 CSRF）。
    res.setHeader('Set-Cookie', COOKIE_OIDC_STATE + '=' + state + '; HttpOnly; SameSite=Lax; Path=/; Max-Age=' + Math.floor(OIDC_STATE_TTL_MS / 1000))
    res.writeHead(302, { location: authUrl.href })
    res.end()
  }

  // 发起 OIDC 登录授权：GET /dsh-webui-oauth/oidc/login?base=<前端origin>
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/oidc/login',
    auth: 'anonymous',
    handler: async (req, res) => {
      try {
        if (req.method !== 'GET' && req.method !== 'HEAD') {
          sendJson(res, 405, { error: '仅支持 GET' })
          return
        }
        // 未绑定任何 sub 时不允许发起登录：绑定是访问前提，先挡在最前面，
        // 免得用户走完整个 IdP 往返才被拒（体验差且浪费一次授权）。
        const creds0 = await readCredentials(ctx)
        if (!isOidcBound(creds0)) {
          sendJson(res, 200, { ok: false, error: 'oidc-not-bound', hint: '请先用本地账号登录，在设置页「身份认证」中绑定 OIDC 身份' })
          return
        }
        await startOidcAuthorize(ctx, req, res, 'login')
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-oauth: oidc login')

  // OIDC 复验：GET /dsh-webui-oauth/oidc/reauth
  //
  // 用于「保存认证配置 / 禁用认证 / 解绑」前的二次验证。要求已登录会话；
  // 走一次 IdP 授权后，回调只签发一次性复验令牌（2 分钟），不新建会话。
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/oidc/reauth',
    handler: async (req, res) => {
      try {
        if (req.method !== 'GET' && req.method !== 'HEAD') {
          sendJson(res, 405, { error: '仅支持 GET' })
          return
        }
        if (!checkRequest(req)) {
          sendJson(res, 401, { error: 'unauthorized' })
          return
        }
        const creds0 = await readCredentials(ctx)
        if (!(await oidcEnabled(creds0))) {
          sendJson(res, 200, { ok: false, error: 'oidc-not-configured' })
          return
        }
        if (!isOidcBound(creds0)) {
          sendJson(res, 200, { ok: false, error: 'oidc-not-bound' })
          return
        }
        await startOidcAuthorize(ctx, req, res, 'reauth')
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-oauth: oidc reauth')

  // 发起 OIDC 绑定授权：GET /dsh-webui-oauth/oidc/bind
  //
  // 必须先持有有效的本地会话（已登录）——绑定语义是"把我这个管理员账号
  // 与某个 IdP 身份关联起来"，不能让未认证者触发。
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/oidc/bind',
    handler: async (req, res) => {
      try {
        if (req.method !== 'GET' && req.method !== 'HEAD') {
          sendJson(res, 405, { error: '仅支持 GET' })
          return
        }
        if (!checkRequest(req)) {
          sendJson(res, 401, { error: 'unauthorized' })
          return
        }
        await startOidcAuthorize(ctx, req, res, 'bind')
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-oauth: oidc bind')

  // 解除 OIDC 绑定：POST /dsh-webui-oauth/oidc/unbind
  //
  // 清空 boundSub 后，OIDC 登录立即回到"一律拒绝"（见回调里的 bound 判空）。
  // 需要当前密码，避免会话被盗后攻击者悄悄解绑（解绑本身是安全降级操作，
  // 但仍属于"改认证配置"，与 disable/configure 保持一致的验证强度）。
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/oidc/unbind',
    handler: async (req, res) => {
      try {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: '仅支持 POST' })
          return
        }
        if (!checkRequest(req)) {
          sendJson(res, 401, { error: 'unauthorized' })
          return
        }
        const body = await readJsonBody(req, res)
        if (body === null) return
        const creds = await readCredentials(ctx)
        const meta = requestMeta(req)
        const current = String(body.current || '')
        const reauthOk = sessionReauthOk(req)
        const curValid = reauthOk || (current && creds && typeof creds.hash === 'string' && await verifyPassword(current, creds.hash))
        if (!curValid) {
          await auditLog(ctx, 'oidc_unbind_failure', { username: creds && creds.username ? creds.username : null, ip: meta.ip, ua: meta.ua, detail: '当前密码不正确' })
          sendJson(res, 200, { ok: false, error: 'current-invalid' })
          return
        }
        if (!isOidcBound(creds)) {
          sendJson(res, 200, { ok: true, bound: false, alreadyUnbound: true })
          return
        }
        // 仅允许 SSO 时禁止解绑：绑定是唯一入口，解绑等于把所有人锁在门外
        // （此时密码登录已被禁用，且解绑后连 SSO 也会因未绑定而拒绝）。
        // 要求先关闭开关，是有意的两步操作——不做静默降级，避免安全策略被
        // 一个顺手点击悄悄改掉。
        {
          const cfg = await oidcOf(creds)
          if (cfg && cfg.ssoOnly === true) {
            await auditLog(ctx, 'oidc_unbind_failure', { username: creds.username, ip: meta.ip, ua: meta.ua, detail: '仅允许 SSO 生效时禁止解绑' })
            sendJson(res, 200, {
              ok: false,
              error: 'sso-only-active',
              hint: '请先在设置中关闭「仅允许 SSO」，再解除绑定。',
            })
            return
          }
        }
        // 只删 boundSub，其余字段原样保留。
        const next = { ...creds }
        delete next.boundSub
        await writeCredentials(ctx, next)
        await refreshSsoOnly(next)
        await auditLog(ctx, 'oidc_unbind_success', { username: creds.username, ip: meta.ip, ua: meta.ua })
        clearSessionReauth(req)
        sendJson(res, 200, { ok: true, bound: false })
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-oauth: oidc unbind')

  // OIDC 回调：GET /dsh-webui-oauth/oidc/callback?code&state
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/oidc/callback',
    auth: 'anonymous',
    handler: async (req, res) => {
      try {
        if (req.method !== 'GET' && req.method !== 'HEAD') {
          sendJson(res, 405, { error: '仅支持 GET' })
          return
        }
        const params = new URL(req.url || '/', 'http://dsh.invalid').searchParams
        const code = params.get('code')
        const state = params.get('state')
        const meta = requestMeta(req)
        const creds = await readCredentials(ctx)
        const o = await oidcOf(creds)
        if (!(await oidcEnabled(creds))) {
          await auditLog(ctx, 'oidc_login_failure', { ip: meta.ip, ua: meta.ua, detail: 'OIDC 未配置' })
          sendJson(res, 200, { ok: false, error: 'oidc-not-configured' })
          return
        }
        // state 校验（防 CSRF/重放）：读取时同步判定 TTL 并消费。
        // 区分"未知/已用"与"已过期"，便于审计与用户排查；两者都拒绝。
        const known = oidcStateStore.has(state)
        const st = oidcStateStore.take(state)
        // 无论成功与否都清掉绑定 Cookie：它只服务于这一次授权往返。
        const clearStateCookie = { 'Set-Cookie': COOKIE_OIDC_STATE + '=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0' }
        if (!st) {
          const why = known ? 'state 已过期（TTL ' + Math.round(OIDC_STATE_TTL_MS / 60000) + ' 分钟）' : 'state 无效、已使用或不存在'
          await auditLog(ctx, 'oidc_login_failure', { ip: meta.ip, ua: meta.ua, detail: why })
          redirectBackToApp(ctx, req, res, 'oidcerr=invalid-state', clearStateCookie)
          return
        }
        // 登录 CSRF 绑定：回调必须由发起授权的同一浏览器完成（携带同值 Cookie）。
        // 只校验 state 存在于服务端集合不足以阻止“攻击者取 state、受害者完成回调”。
        if (cookieOf(req, COOKIE_OIDC_STATE) !== state) {
          await auditLog(ctx, 'oidc_login_failure', { ip: meta.ip, ua: meta.ua, detail: 'state Cookie 不匹配（疑似登录 CSRF）' })
          redirectBackToApp(ctx, req, res, 'oidcerr=invalid-state', clearStateCookie)
          return
        }
        if (!code) {
          const err = params.get('error') || 'missing-code'
          await auditLog(ctx, 'oidc_login_failure', { ip: meta.ip, ua: meta.ua, detail: '授权被拒或缺少 code: ' + sanitizeSub(err) })
          redirectBackToApp(ctx, req, res, 'oidcerr=' + encodeURIComponent(err), clearStateCookie)
          return
        }
        // 换 token（authorization_code + PKCE verifier + client_secret）
        const disc = await oidcDiscovery.get(o.issuer)
        if (!disc.ok || !disc.metadata) {
          await auditLog(ctx, 'oidc_login_failure', { ip: meta.ip, ua: meta.ua, detail: 'Discovery 失败 ' + disc.error })
          sendJson(res, 200, { ok: false, error: 'oidc-discovery-failed' })
          return
        }
        const tokParams = new URLSearchParams({
          grant_type: 'authorization_code',
          code,
          redirect_uri: st.redirectUri,
          client_id: o.clientId,
          client_secret: o.clientSecret,
          code_verifier: st.verifier,
        })
        let tokenRes
        try {
          tokenRes = await fetch(disc.metadata.token_endpoint, {
            method: 'POST',
            headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
            body: tokParams,
            redirect: 'error',
          })
        } catch (e) {
          await auditLog(ctx, 'oidc_login_failure', { ip: meta.ip, ua: meta.ua, detail: 'token 端点连接失败' })
          sendJson(res, 200, { ok: false, error: 'oidc-token-failed' })
          return
        }
        const tokenText = await tokenRes.text()
        let tokenBody = null
        try { tokenBody = JSON.parse(tokenText) } catch (e) { /* ignore */ }
        const idToken = tokenBody && typeof tokenBody.id_token === 'string' ? tokenBody.id_token : null
        if (!idToken) {
          await auditLog(ctx, 'oidc_login_failure', { ip: meta.ip, ua: meta.ua, detail: 'token 响应缺少 id_token' })
          sendJson(res, 200, { ok: false, error: 'oidc-no-id-token' })
          return
        }
        // 验证 id_token
        let vres = validateIdToken(idToken, { issuer: o.issuer, clientId: o.clientId, nonce: st.nonce, jwks: disc.jwks })
        // IdP 轮换签名密钥（或更换签名算法）后，进程内缓存的 JWKS 会在最长 1 小时内
        // 找不到 token 的 kid/alg。这类失败是可自愈的，但缓存不失效就让每个用户先坏一小时。
        // 因此：签名相关失败时强制绕过缓存重取一次 JWKS，再验一次。
        // 只在签名类错误上重试（no-signing-key / bad-signature）；claims 类错误重试没有意义。
        if (!vres.ok && (vres.error === 'no-signing-key' || vres.error === 'bad-signature')) {
          const originalError = vres.error   // 先记下原错误，后面 vres 会被覆盖
          const fresh = await oidcDiscovery.refresh(o.issuer)
          if (fresh.ok && fresh.jwks) {
            const retry = validateIdToken(idToken, { issuer: o.issuer, clientId: o.clientId, nonce: st.nonce, jwks: fresh.jwks })
            if (retry.ok) {
              vres = retry
              // 审计一次，便于运维发现 IdP 确实发生了密钥轮换（而非每次登录都触发）。
              await auditLog(ctx, 'oidc_jwks_refreshed', { ip: meta.ip, ua: meta.ua, detail: '缓存 JWKS 未命中，已强制刷新并验签通过（原错误: ' + originalError + '）' })
            }
          }
        }
        if (!vres.ok) {
          await auditLog(ctx, 'oidc_login_failure', { ip: meta.ip, ua: meta.ua, detail: 'id_token 验证失败: ' + vres.error })
          redirectBackToApp(ctx, req, res, 'oidcerr=' + encodeURIComponent(vres.error), clearStateCookie)
          return
        }
        const rawSub = vres.payload.sub
        const auditName = sanitizeSub(rawSub)

        // 用途分支：绑定 vs 登录。purpose 来自服务端 state 表（见 startOidcAuthorize），
        // 浏览器无法通过改 URL 把绑定流程降级成登录流程。
        // SSO 复验：用于保存配置/禁用/解绑的二次验证，不新建会话。
        if (st.purpose === 'reauth') {
          const bound = boundSubOf(creds)
          if (!bound) {
            await auditLog(ctx, 'oidc_login_failure', { username: auditName, ip: meta.ip, ua: meta.ua, detail: '复验时尚未绑定身份' })
            redirectBackToApp(ctx, req, res, 'oidcerr=not-bound', clearStateCookie)
            return
          }
          if (!safeTokenEquals(String(rawSub), bound)) {
            await auditLog(ctx, 'oidc_login_failure', { username: auditName, ip: meta.ip, ua: meta.ua, detail: '复验身份不匹配' })
            redirectBackToApp(ctx, req, res, 'oidcerr=sub-mismatch', clearStateCookie)
            return
          }
          // 把复验结果记到发起登录的那个会话上（2 分钟内有效）。
          const target = st.sessionToken ? sessions.get(st.sessionToken) : null
          if (!target || target.expiresAt <= Date.now()) {
            await auditLog(ctx, 'oidc_login_failure', { username: auditName, ip: meta.ip, ua: meta.ua, detail: '复验时会话已失效' })
            redirectBackToApp(ctx, req, res, 'oidcerr=session-expired', clearStateCookie)
            return
          }
          target.reauthAt = Date.now()
          await auditLog(ctx, 'oidc_reauth_success', { username: auditName, ip: meta.ip, ua: meta.ua })
          // 弹窗发起：回一个自我关闭的页面，避免把整个应用加载进小窗口。
          if (st.popup) {
            res.writeHead(200, {
              'content-type': 'text/html; charset=utf-8',
              'cache-control': 'no-store',
              'x-content-type-options': 'nosniff',
              'set-cookie': clearStateCookie['Set-Cookie'],
            })
            res.end(REAUTH_POPUP_HTML)
            return
          }
          redirectBackToApp(ctx, req, res, 'oidcreauth=1', clearStateCookie)
          return
        }

        if (st.purpose === 'bind') {
          // 绑定：把本次校验通过的 sub 记进凭据文件。
          // 保留原有 username/hash/ttl，只加 boundSub —— 用 spread 以免漏字段。
          await writeCredentials(ctx, { ...creds, boundSub: rawSub })
          await auditLog(ctx, 'oidc_bind_success', { username: auditName, ip: meta.ip, ua: meta.ua })
          // 弹窗发起：回一个自我关闭的页面；否则把浏览器送回应用。
          if (st.popup) {
            res.writeHead(200, {
              'content-type': 'text/html; charset=utf-8',
              'cache-control': 'no-store',
              'x-content-type-options': 'nosniff',
              'set-cookie': clearStateCookie['Set-Cookie'],
            })
            res.end(BIND_POPUP_HTML)
            return
          }
          redirectBackToApp(ctx, req, res, 'oidcbound=1', clearStateCookie)
          return
        }

        // 登录：sub 必须与已绑定值完全一致，否则拒绝。
        // 这一步是访问控制的核心——没有它，任何能通过该 IdP 的人都能进 WebUI。
        // 用恒定时间比较，避免通过响应时间侧信道逐字节猜出 boundSub。
        const bound = boundSubOf(creds)
        if (!bound) {
          await auditLog(ctx, 'oidc_login_failure', { username: auditName, ip: meta.ip, ua: meta.ua, detail: '尚未绑定 OIDC 身份，拒绝登录' })
          redirectBackToApp(ctx, req, res, 'oidcerr=not-bound', clearStateCookie)
          return
        }
        if (!safeTokenEquals(String(rawSub), bound)) {
          await auditLog(ctx, 'oidc_login_failure', { username: auditName, ip: meta.ip, ua: meta.ua, detail: 'sub 与已绑定身份不匹配，拒绝登录' })
          redirectBackToApp(ctx, req, res, 'oidcerr=sub-mismatch', clearStateCookie)
          return
        }

        // 建本地会话。身份用**原始 sub**（sanitize 是有损的：'a/b' 与 'a_b' 会塌成同一个
        // 本地用户名，拿它当身份会张冠李戴）；审计里才用 sanitizeSub 过滤后的短标识。
        const s = createSession(rawSub, ttlOf(creds), req)
        await auditLog(ctx, 'oidc_login_success', { username: auditName, ip: meta.ip, ua: meta.ua })
        // 授权往返结束：直接 302 回应用，并同时下发会话 Cookie、清除一次性 state Cookie。
        //
        // 不能返回 {"ok":true,"redirect":...} 让前端去跳：OIDC 回调是浏览器主导的
        // 顶层导航，此时页面上并没有我们的 JS 在运行（用户是从登录页点了 SSO 按钮
        // 被 302 到 IdP 再 302 回来的），渲染 JSON 就停在死页面上了。
        // Set-Cookie 必须一次带两条（会话 + 清除 state），缺任一条都会出问题。
        res.writeHead(302, {
          // 有 next（例如设备批准页）就回原页面；否则回应用根并带核心 launch token。
          location: st.next || postLoginRedirect(ctx, req),
          'Set-Cookie': [sessionCookie(s.token, s.maxAge), clearStateCookie['Set-Cookie'], USED_COOKIE],
        })
        res.end()
      } catch (e) {
        // 这里可能带上用户可控内容（如 code 解码、payload 结构异常），
        // 若原样回显会变成反射型注入的落点，因此固定文案、细节只进服务端日志。
        ctx.logger?.warn?.('[dsh-webui-oauth] oidc callback 处理失败:', e)
        sendJson(res, 500, { error: 'oidc-callback-failed' })
      }
    },
  }), 'dsh-webui-oauth: oidc callback')

  // 简单版 OIDC 登出：POST /dsh-webui-oauth/oidc/logout
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/oidc/logout',
    handler: async (req, res) => {
      try {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: '仅支持 POST' })
          return
        }
        if (enabledFlag && !checkRequest(req)) {
          sendJson(res, 401, { error: 'unauthorized' })
          return
        }
        const token = cookieOf(req, COOKIE_NAME)
        const s = token ? sessions.get(token) : null
        destroySession(req)
        res.setHeader('Set-Cookie', clearSessionCookie())
        const meta = requestMeta(req)
        await auditLog(ctx, 'oidc_logout', { username: s ? s.username : null, ip: meta.ip, ua: meta.ua })
        sendJson(res, 200, { ok: true })
      } catch (e) {
        sendJson(res, 500, { error: e && e.message ? e.message : String(e) })
      }
    },
  }), 'dsh-webui-oauth: oidc logout')

  // 远程访问信任开关：POST /dsh-webui-oauth/remote-trust
  //
  // 设置页按钮调用。写插件配置（不碰核心 settings），并动态安装/移除 index tap。
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/remote-trust',
    handler: async (req, res) => {
      try {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: '仅支持 POST' })
          return
        }
        if (!checkRequest(req)) {
          sendJson(res, 401, { error: 'unauthorized' })
          return
        }
        const body = await readJsonBody(req, res)
        if (body === null) return
        if (typeof body.enabled !== 'boolean') {
          sendJson(res, 200, { ok: false, error: 'invalid', reason: 'enabled 须为 boolean' })
          return
        }
        await writePluginConfigFile(ctx, { remoteTrust: body.enabled })
        const applied = setRemoteTrustEnabled(body.enabled)
        if (!applied) {
          sendJson(res, 200, {
            ok: false,
            error: 'tap-index-unavailable',
            reason: '当前核心不支持 webServer.tapIndex，无法注入 ownsHost',
          })
          return
        }
        const meta = requestMeta(req)
        await auditLog(ctx, 'remote_trust', {
          username: null, ip: meta.ip, ua: meta.ua,
          detail: body.enabled ? '已开启远程访问信任' : '已关闭远程访问信任',
        })
        sendJson(res, 200, { ok: true, enabled: remoteTrustFlag })
      } catch (e) {
        sendJson(res, 500, { error: 'remote-trust-failed' })
      }
    },
  }), 'dsh-webui-oauth: remote trust toggle')

  // 官方 DeepSeek 登录的「回调中转」：POST /dsh-webui-oauth/oauth-relay
  //
  // 远程部署下，浏览器授权后会被重定向到 http://127.0.0.1:<port>/oauth/callback
  // （上游只允许回环回调），用户机器上通常没有这个服务。设置页让用户把地址栏
  // 里的完整 URL 粘贴回来，这里在服务端内部重放给账号平台注册的 handler。
  //
  // 安全性：
  //   - 端点本身要求插件会话（SELF_GATED_EXACT_PATHS，不公开）；
  //   - 只接受本机端口的 /oauth/callback + 单个 code/state（防 SSRF/开放重定向）；
  //   - state 与 PKCE 由账号平台校验，且一次性。
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/dsh-webui-oauth/oauth-relay',
    handler: async (req, res) => {
      try {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: '仅支持 POST' })
          return
        }
        if (!checkRequest(req)) {
          sendJson(res, 401, { error: 'unauthorized' })
          return
        }
        const body = await readJsonBody(req, res)
        if (body === null) return
        const parsed = parseOAuthRelayUrl(body.url, ctx.webServer.port)
        if (!parsed.ok) {
          sendJson(res, 200, { ok: false, error: parsed.error, hint: '请粘贴浏览器地址栏里完整的 http://127.0.0.1:<端口>/oauth/callback?... 地址' })
          return
        }
        const route = ctx.webServer.exact && ctx.webServer.exact.get
          ? ctx.webServer.exact.get('/oauth/callback')
          : undefined
        const handler = route && route.handler
          ? (route.handler.__dshWuaOriginal || route.handler)
          : null
        if (typeof handler !== 'function') {
          sendJson(res, 200, { ok: false, error: 'no-pending', hint: '没有进行中的官方登录，请先在设置 → 账号里点登录，再粘贴回调地址' })
          return
        }
        const fakeReq = {
          method: 'GET',
          url: '/oauth/callback?' + parsed.query,
          headers: Object.assign({}, req.headers || {}, { host: '127.0.0.1:' + ctx.webServer.port }),
          socket: { remoteAddress: '127.0.0.1' },
        }
        const fakeRes = {
          statusCode: 200, headers: {}, body: null,
          writeHead(s, h) { this.statusCode = s; if (h) for (const k of Object.keys(h)) this.headers[String(k).toLowerCase()] = h[k] },
          setHeader(k, v) { this.headers[String(k).toLowerCase()] = v },
          getHeader(k) { return this.headers[String(k).toLowerCase()] },
          end(b) { this.body = b === undefined ? '' : String(b) },
          destroy() {},
          on() { return this },
        }
        await handler(fakeReq, fakeRes)
        const meta = requestMeta(req)
        await auditLog(ctx, 'oauth_relay', {
          username: null, ip: meta.ip, ua: meta.ua,
          detail: '已重放官方登录回调（状态 ' + fakeRes.statusCode + '）',
        })
        sendJson(res, 200, { ok: true, accepted: true })
      } catch (e) {
        sendJson(res, 500, { error: 'oauth-relay-failed' })
      }
    },
  }), 'dsh-webui-oauth: oauth relay')

  // ---------------- 传输层拦截 ----------------

  // 兜底拦截：所有未被 exact / 更长前缀认领的请求（index.html、/assets/*、SPA 路由等）
  let rootRouteOff = null
  const rootRouteRegister = () => ctx.webServer.register({
    kind: 'prefix',
    path: '',
    handler: async (req, res, peer) => {
      try {
        // ─────── 宿主适配层（DSH Desktop）· 整体摘除时删掉本块 ───────
        // 必须在认证判定之前：退出登录是客户端自己 location.href = '/'，
        // 服务端看不到带标记的 URL 被放弃，只能在加载时提前记住。
        // 注意：remember() 只写 Cookie，不参与放行；门禁仍由 checkRequest 决定。
        desktopAdapter.remember(req, res)
        // ──────────────────────────────────────────────────────────
        if (checkRequest(req)) {
          // ─────── 宿主适配层（DSH Desktop）· 整体摘除时删掉本块 ───────
          // 核心 token→cookie 交换会把浏览器 303 到干净的 "/"，桌面端
          // advanced / extended 模式依赖 URL 上的 dsh-desktop-* 标记才会接管
          // layout 服务，这里把记住的标记补回 URL 再放行。
          // 只在 checkRequest 通过之后调用：未认证请求绝不会走到这里。
          if (desktopAdapter.restore(req, res)) return
          // ──────────────────────────────────────────────────────────
          // alpha.2+：插件会话通过后，核心 BrowserAuth 可能仍未认领该浏览器
          // （核心 cookie 缺失/过期）。主动引导去带 launch token 的根 URL 完成
          // 核心 token→cookie 交换，否则 fallback 的 authorizeIndex 会 401 死锁。
          // 请求已带 token（核心正在交换中/前端保留 query）时不再跳转。
          const connection = ctx.get('connection')
          if (connection && typeof connection.requestRejection === 'function') {
            let hasToken = false
            try { hasToken = new URL(req.url || '/', 'http://x').searchParams.has('token') } catch (e) { /* ignore */ }
            if (!hasToken && connection.requestRejection(req) === 401) {
              res.writeHead(302, { location: postLoginRedirect(ctx, req) })
              res.end()
              return
            }
          }
          // fallback 可能是函数，也可能是 { resource }（0.2.2-rc.1+）。
          // 交给 serveFallback 统一分派，避免 TypeError → 500 空响应。
          if (await serveFallback(ctx, req, res, peer)) return
          // 形态不认识 / 核心还没注册：明确报一次，并回带说明的 404，
          // 不要留一个空 body 让运维去猜。
          reportFallbackProblem(ctx)
          sendFallbackUnavailable(res)
          return
        }
        res.writeHead(302, { location: loginLocation(req) })
        res.end()
      } catch (e) {
        ctx.logger.warn('[dsh-webui-oauth] intercept error: ' + (e && e.message ? e.message : String(e)))
        if (!res.headersSent) {
          res.writeHead(500)
          res.end()
        } else {
          res.destroy()
        }
      }
    },
  })
  ctx.effect(() => {
    const off = rootRouteRegister()
    rootRouteOff = typeof off === 'function' ? off : null
    return () => {
      if (typeof off === 'function') {
        try { off() } catch (e) { /* ignore */ }
      }
    }
  }, 'dsh-webui-oauth: transport gate')

  // 0.3.0 的 remote-connection 注册了 exact '/' route，并调用 webServer.readResource('index.html')。
  // 如果本插件还占着 prefix '' 的 handler，readResource 会匹配到这个 handler（不是 resource），
  // 直接返回 404。核心已有 '/' 时让出根前缀，由核心的 '/' + frontend-static 处理。
  // 0.3.0 的核心 401 页（remote-connection 的 "Connect to this Host"）没有 oauth 入口。
  // 包一层 exact '/' 的 resource，在 401 HTML 的 </body> 前追加一个按钮，交给本插件登录。
  let coreRootWrapped = false
  let coreRootRestore = null
  const oauthLoginSnippet = '<div id="dsh-wua-oauth-login" style="margin:18px auto 0;max-width:360px;text-align:center">'
    + '<p style="margin:0 0 8px;font-size:13px;opacity:.7">或</p>'
    + '<a href="/dsh-webui-oauth/login" style="display:inline-block;padding:9px 18px;border:1px solid currentColor;border-radius:8px;text-decoration:none;font-size:13px;color:inherit">交由 OAuth 插件登录</a>'
    + '</div>'
  const injectOauthLogin = (html) => {
    if (typeof html !== 'string' || html.length === 0) return html
    if (html.includes('id="dsh-wua-oauth-login"')) return html
    // 必须放进 auth-card 里：核心 401 页的 body 是居中布局，追加在 </body> 前
    // 会变成 main 的兄弟节点（横向/视口外），用户根本看不到。
    const section = html.indexOf('</section>')
    if (html.includes('id="auth-card"') && section > 0) {
      return html.slice(0, section) + oauthLoginSnippet + html.slice(section)
    }
    const main = html.indexOf('</main>')
    if (main > 0) return html.slice(0, main) + oauthLoginSnippet + html.slice(main)
    if (/<\/body>/i.test(html)) return html.replace(/<\/body>/i, oauthLoginSnippet + '</body>')
    return html + oauthLoginSnippet
  }
  const wrapCoreRoot = () => {
    if (coreRootWrapped) return true
    try {
      const exact = ctx.webServer && ctx.webServer.exact
      const root = exact && typeof exact.get === 'function' ? exact.get('/') : undefined
      if (!root || typeof root.resource !== 'function') return false
      const original = root.resource
      root.resource = async (request, admitted) => {
        const response = await original(request, admitted)
        try {
          const reqLike = authRequestOf(request)
          if (response && response.status === 401) {
            // 已有本插件会话（OAuth/密码登录过）：不显示核心登录页，交给插件做
            // 正常的全链路跳转（登录页检测到有效会话 → 回 postLoginRedirect）。
            if (enabledFlag && checkRequest(reqLike)) {
              return new Response(null, {
                status: 302,
                headers: { location: '/dsh-webui-oauth/login', 'cache-control': 'no-store' },
              })
            }
            // 以前用过插件登录、但会话已注销：同样回插件登录页，而不是核心登录页。
            if (enabledFlag && usedPlugin(reqLike)) {
              return new Response(null, {
                status: 302,
                headers: { location: '/dsh-webui-oauth/login', 'cache-control': 'no-store' },
              })
            }
            const ct = response.headers && typeof response.headers.get === 'function'
              ? (response.headers.get('content-type') || '')
              : ''
            if (ct.includes('text/html')) {
              const html = await response.clone().text()
              return new Response(injectOauthLogin(html), {
                status: response.status,
                statusText: response.statusText,
                headers: response.headers,
              })
            }
          }
          // 回填标记：已有有效会话但还没带 dsh_wua_used 的老浏览器，第一次访问 / 时补上。
          if (response && response.status !== 401 && enabledFlag && checkRequest(reqLike) && !usedPlugin(reqLike)) {
            const headers = new Headers(response.headers)
            headers.append('set-cookie', USED_COOKIE)
            return new Response(response.body, {
              status: response.status,
              statusText: response.statusText,
              headers,
            })
          }
        } catch (e) { /* 保持原响应 */ }
        return response
      }
      coreRootWrapped = true
      coreRootRestore = () => {
        try { root.resource = original } catch (e) { /* ignore */ }
        coreRootWrapped = false
        coreRootRestore = null
      }
      if (typeof ctx.effect === 'function') {
        ctx.effect(() => () => { if (coreRootRestore) coreRootRestore() }, 'dsh-webui-oauth: oauth login button on core page')
      }
      return true
    } catch (e) {
      return false
    }
  }
  const releaseRootIfCoreOwns = () => {
    try {
      const exact = ctx.webServer && ctx.webServer.exact
      if (!exact || typeof exact.has !== 'function' || !exact.has('/')) return false
      if (rootRouteOff !== null) {
        const off = rootRouteOff
        rootRouteOff = null
        try { off() } catch (e) { /* ignore */ }
      }
      wrapCoreRoot()
      return true
    } catch (e) {
      return false
    }
  }
  if (!releaseRootIfCoreOwns()) {
    const rootTimer = setInterval(() => {
      if (releaseRootIfCoreOwns()) clearInterval(rootTimer)
    }, 1000)
    // 0.2.x 没有 exact '/'：5 秒后确认不是"晚注册"，停掉定时器，保留根前缀闸门。
    const rootGiveUp = setTimeout(() => {
      if (!releaseRootIfCoreOwns()) clearInterval(rootTimer)
    }, 5000)
    ctx.effect(() => () => {
      clearInterval(rootTimer)
      clearTimeout(rootGiveUp)
    }, 'dsh-webui-oauth: root route release timer')
  }
}

// ---------------- CLI：node index.js audit [--limit N] ----------------

let metaFilePath = null
try {
  let u = import.meta.url
  const q = u.indexOf('?')
  if (q !== -1) u = u.slice(0, q)
  const h = u.indexOf('#')
  if (h !== -1) u = u.slice(0, h)
  metaFilePath = fileURLToPath(u)
} catch (e) { /* not a file URL */ }

const isCliEntry = metaFilePath !== null && (() => {
  try {
    const entry = process.argv[1]
    if (!entry) return false
    const self = process.platform === 'win32' ? metaFilePath.toLowerCase() : metaFilePath
    const resolved = resolvePath(entry)
    return (process.platform === 'win32' ? resolved.toLowerCase() : resolved) === self
  } catch (e) {
    return false
  }
})()

if (isCliEntry) {
  const cmd = process.argv[2]
  if (cmd === 'audit') {
    const li = process.argv.indexOf('--limit')
    let limit = 20
    if (li >= 0 && process.argv[li + 1] !== undefined) {
      const n = Number(process.argv[li + 1])
      if (Number.isFinite(n) && n > 0) limit = Math.min(Math.floor(n), 200)
    }
    const file = auditFileForCli()
    const rows = []
    if (file) {
      try {
        const lines = readFileSync(file, 'utf8').split('\n').filter((l) => l.trim())
        for (let i = lines.length - 1; i >= 0 && rows.length < limit; i--) {
          try { rows.push(JSON.parse(lines[i])) } catch (e) { /* skip malformed */ }
        }
      } catch (e) { /* 文件尚不存在 */ }
    }
    console.log('[dsh-webui-oauth] 审计日志：最近 ' + rows.length + ' 条' + (file ? '（文件: ' + file + '）' : ''))
    if (rows.length === 0) {
      console.log('（暂无审计记录；登录/配置等安全事件会追加写入插件目录的 audit.jsonl）')
    }
    for (const r of rows) {
      const parts = [r.ts || '?', r.event || '?']
      if (r.username) parts.push('user=' + r.username)
      if (r.ip) parts.push('ip=' + r.ip)
      if (r.detail) parts.push('detail=' + String(r.detail))
      console.log('  ' + parts.join('  '))
    }
  } else {
    console.log('[dsh-webui-oauth] 用法: node index.js audit [--limit N]')
  }
  process.exit(0)
}
