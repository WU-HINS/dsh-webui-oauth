/**
 * 路由闸门：默认拒绝（白名单）回归测试。
 *
 * 背景（真实事故）：0.6.6 及以前，闸门只包装 /api 与 /plugins——那是一份黑名单。
 * 第三方插件注册的 exact/prefix 路由比本插件的 "" 前缀更具体，会在路由匹配时
 * 抢先命中，于是完全绕过鉴权。实测未登录即可读取：
 *   - /dsh-550c-boot/update         （版本 / 镜像指纹）
 *   - /dsh-any-background/font      （用户上传字体，12MB）
 *   - /dsh-any-background/wallpaper （用户壁纸）
 * 而写端点因为走 connection RPC 通道反而 401 —— "写保护、读裸奔"。
 *
 * 本测试锁定修复后的语义：**默认拒绝一切路由，只放行显式白名单**。
 * 新增插件路由即使不改本仓库代码，也必须自动被闸门覆盖。
 *
 * 运行：node test/gate-default-deny.test.mjs   （或 npm test）
 */
import {
  installRouteGate, matchesPublicPath, PUBLIC_EXACT_PATHS, SELF_GATED_EXACT_PATHS,
} from '../index.js'

let pass = 0
let fail = 0
function eq(name, got, want) {
  if (got === want) {
    pass++
    console.log('  ok   ' + name + '  -> ' + JSON.stringify(got))
  } else {
    fail++
    console.log('  FAIL ' + name + '  got ' + JSON.stringify(got) + ' want ' + JSON.stringify(want))
  }
}

// ---------------- 宿主桩 ----------------
function makeWebServer() {
  return {
    exact: new Map(),
    prefixes: new Map(),
    upgrades: new Map(),
    fallback: undefined,
    registerFallback(handler) {
      if (this.fallback !== undefined) throw new Error('fallback already registered')
      this.fallback = handler
      return () => { this.fallback = undefined }
    },
  }
}

/** 造一个"任意插件注册的路由"骨架。 */
const route = (kind, path, reply = 200) => ({
  kind,
  path,
  handler: async (req, res) => {
    res.writeHead(reply, { 'content-type': 'text/plain' })
    res.end('ok:' + path)
  },
})

function makeRes() {
  return {
    status: null, headers: {}, body: null,
    writeHead(s, h) { this.status = s; if (h) for (const k of Object.keys(h)) this.headers[k] = h[k] },
    end(b) { this.body = b === undefined ? '' : String(b) },
  }
}
const anon = (extra = {}) => ({ method: 'GET', url: '/', headers: { ...extra }, socket: {} })
const authed = () => ({ method: 'GET', url: '/', headers: { cookie: 'dsh_wua_session=sid-ok' }, socket: {} })
const checkRequest = (req) => req.headers.cookie === 'dsh_wua_session=sid-ok'

function makeCtx(webServer, settingsSection) {
  return {
    webServer,
    get(ns) {
      if (ns === 'settings') return { get: () => settingsSection }
      if (ns === 'connection') return undefined
      return undefined
    },
    logger: { info() {}, warn() {}, error() {} },
  }
}

// ---------------- 1. 纯函数：公开路径匹配 ----------------
console.log('— 1. 公开路径匹配（精确 + /* 前缀）—')
eq('精确命中', matchesPublicPath('/oauth/callback', ['/oauth/callback']), true)
eq('精确不命中前缀', matchesPublicPath('/oauth/callback/x', ['/oauth/callback']), false)
eq('前缀命中子路径', matchesPublicPath('/api/webhooks/github', ['/api/webhooks/*']), true)
eq('前缀命中自身', matchesPublicPath('/api/webhooks', ['/api/webhooks/*']), true)
eq('前缀不误伤同名前缀', matchesPublicPath('/api/webhooksx', ['/api/webhooks/*']), false)
eq('空模式列表一律不命中', matchesPublicPath('/x', []), false)
eq('空路径不命中', matchesPublicPath('', ['/a']), false)

// ---------------- 2. 预先注册的路由：安装时即被包 ----------------
console.log('\n— 2. 已注册的第三方读接口必须被默认拒绝 —')
{
  const ws = makeWebServer()
  // 用户实际报告的三个裸奔端点
  const update = route('exact', '/dsh-550c-boot/update')
  const font = route('exact', '/dsh-any-background/font')
  const wallpaper = route('exact', '/dsh-any-background/wallpaper')
  const upload = route('exact', '/dsh-any-background/font/upload')
  // 核心
  const api = route('prefix', '/api')
  const plugins = route('prefix', '/plugins')
  // 第三方前缀（启动动画、RPC 通道）
  const ueg = route('prefix', '/ueg')
  const bg = route('prefix', '/dsh-any-background')
  // 本插件自己的路由（自管）
  const login = route('exact', '/dsh-webui-oauth/login')
  const loginOrig = login.handler
  const configure = route('exact', '/dsh-webui-oauth/configure')
  const configureOrig = configure.handler
  // 账号平台 OAuth 回跳
  const oauthCb = route('exact', '/oauth/callback')
  const oauthOrig = oauthCb.handler
  // 0.3.0 核心声明 auth:'anonymous' 的路由（如 /pairing/client.js）：不应叠加插件闸门
  const anonRoute = route('exact', '/pairing/client.js')
  anonRoute.auth = 'anonymous'
  const anonOrig = anonRoute.handler
  // 核心 0.3.0 会把 admission Peer 作为第三个参数传给路由；闸门必须透传，
  // 否则 /api 与 WebSocket 会在核心侧拿不到身份而挂起。
  let seenPeer = null
  const peerRoute = {
    kind: 'exact',
    path: '/peer-check',
    handler: async (req, res, peer) => { seenPeer = peer; res.writeHead(200); res.end('ok') },
  }
  let seenUpgradePeer = null
  const peerUpgrade = {
    kind: 'upgrade',
    path: '/peer-ws',
    handler: (req, socket, head, peer) => { seenUpgradePeer = peer },
  }

  for (const r of [update, font, wallpaper, upload, login, configure, oauthCb, anonRoute, peerRoute]) ws.exact.set(r.path, r)
  for (const r of [api, plugins, ueg, bg]) ws.prefixes.set(r.path, r)
  ws.upgrades.set('/api/remote.mux', route('upgrade', '/api/remote.mux'))
  ws.upgrades.set('/third-party/ws', route('upgrade', '/third-party/ws'))
  ws.fallback = async (req, res) => { res.writeHead(200, { 'content-type': 'text/plain' }); res.end('ok:fallback') }

  const gate = installRouteGate(makeCtx(ws, undefined), checkRequest, () => {})

  eq('闸门判定为 ok（/api 与 /plugins 均就位）', gate.ok(), true)

  const call = async (r, req = anon()) => {
    const res = makeRes()
    await r.handler(req, res)
    return res
  }

  console.log('  · 匿名读：全部 401')
  for (const r of [update, font, wallpaper, upload, ueg, bg, api, plugins]) {
    const res = await call(r)
    eq('匿名访问 ' + r.path + ' 被拒', res.status, 401)
  }

  console.log('  · 已登录：正常放行')
  for (const r of [update, font, wallpaper, upload, ueg, bg, api, plugins]) {
    const res = await call(r, authed())
    eq('已登录访问 ' + r.path + ' 放行', res.status, 200)
  }

  console.log('  · 公开白名单：匿名放行')
  eq('登录页匿名可访问', (await call(login)).status, 200)

  console.log('  · 核心 auth:anonymous 路由：不叠加插件闸门')
  eq('匿名路由匿名放行', (await call(anonRoute)).status, 200)
  eq('匿名路由未被替换', anonRoute.handler, anonOrig)

  console.log('  · 核心 admission Peer 必须透传（/api、WebSocket）')
  {
    const peerRes = makeRes()
    await peerRoute.handler(authed(), peerRes, { id: 'peer-1' })
    eq('HTTP 路由收到核心 Peer', seenPeer && seenPeer.id, 'peer-1')
    eq('HTTP 路由正常响应', peerRes.status, 200)
  }
  {
    ws.upgrades.set(peerUpgrade.path, peerUpgrade)
    peerUpgrade.handler(authed(), {}, Buffer.alloc(0), { id: 'peer-2' })
    eq('upgrade 路由收到核心 Peer', seenUpgradePeer && seenUpgradePeer.id, 'peer-2')
  }

  console.log('  · 官方登录回调：受会话保护，不放行匿名')
  eq('OAuth 回跳匿名被拒', (await call(oauthCb)).status, 401)
  eq('OAuth 回跳带会话放行', (await call(oauthCb, authed())).status, 200)

  console.log('  · 本插件自管端点：不套通用闸门（内部自行鉴权）')
  eq('login 未被通用闸门替换', login.handler, loginOrig)
  eq('configure 未被通用闸门替换（其 handler 自带 checkRequest）', configure.handler, configureOrig)
  eq('oauth/callback 被闸门包装（可通过 __dshWuaOriginal 重放）',
    oauthCb.handler !== oauthOrig && typeof oauthCb.handler.__dshWuaOriginal, 'function')

  console.log('  · fallback 也必须上闸门')
  eq('匿名落到 fallback 被拒', (await call({ handler: ws.fallback })).status, 401)
  eq('已登录落到 fallback 放行', (await call({ handler: ws.fallback }, authed())).status, 200)

  console.log('  · WebSocket upgrade：全部拒绝，不再只认 /api/*')
  {
    const socket = { writes: [], destroyed: false, write(s) { this.writes.push(s) }, destroy() { this.destroyed = true } }
    ws.upgrades.get('/third-party/ws').handler(anon(), socket, null)
    eq('匿名第三方 upgrade 被拒（写入 401）', /401 Unauthorized/.test(socket.writes.join('')), true)
    eq('匿名 upgrade 连接被销毁', socket.destroyed, true)
  }
  {
    const socket = { writes: [], destroyed: false, write(s) { this.writes.push(s) }, destroy() { this.destroyed = true } }
    let reached = false
    ws.upgrades.get('/third-party/ws').handler(authed(), socket, null)
    // 原始 handler 是骨架 route()，签名是 (req,res)；这里只说明确实没被 401 拦。
    eq('已登录 upgrade 未被闸门拒绝', /401 Unauthorized/.test(socket.writes.join('')), false)
  }

  console.log('  · 统计信息可供 status 回显')
  const st = gate.stats()
  eq('报告了包装的 exact 数量', st.wrappedExact >= 4, true)
  eq('报告了包装的 prefix 数量', st.wrappedPrefix >= 4, true)
  eq('报告了包装的 upgrade 数量', st.wrappedUpgrade, 3)
  eq('报告了 fallback 已包装', st.wrappedFallback, 1)

  gate.undo()
}

// ---------------- 2b. 未认证时的响应形态：面板 302 / 接口 401 ----------------
//
// 同一个闸门要服务两类客户端：
//   - 浏览器直接导航（Accept: text/html）→ 302 回登录页，用户看到登录界面；
//   - fetch/XHR（JSON）→ 401，由前端决定跳转（客户端插件会拦截）。
// 若一律 401，面板会变成写着 unauthorized 的空白页；若一律 302，
// fetch 会跟随到 HTML，JSON 解析失败。
console.log('\n— 2b. 未认证响应形态：页面跳登录、接口 401 —')
{
  const ws = makeWebServer()
  const panel = route('exact', '/dsh-market/panel')
  ws.exact.set(panel.path, panel)
  ws.prefixes.set('/api', route('prefix', '/api'))
  ws.prefixes.set('/plugins', route('prefix', '/plugins'))
  ws.upgrades.set('/api/remote.mux', route('upgrade', '/api/remote.mux'))

  const gate = installRouteGate(makeCtx(ws, undefined), checkRequest, () => {})

  const htmlReq = {
    method: 'GET', url: '/dsh-market/panel',
    headers: { accept: 'text/html,application/xhtml+xml' }, socket: {},
  }
  const res1 = makeRes()
  await panel.handler(htmlReq, res1)
  eq('面板导航被 302 回登录页', res1.status, 302)
  eq('Location 指向登录页', res1.headers.location, '/dsh-webui-oauth/login')

  const apiReq = {
    method: 'POST', url: '/api',
    headers: { accept: 'application/json', 'content-type': 'application/json' }, socket: {},
  }
  const res2 = makeRes()
  await ws.prefixes.get('/api').handler(apiReq, res2)
  eq('接口调用仍返回 401（不跟随 302）', res2.status, 401)

  gate.undo()
}

// ---------------- 2c. 官方 DeepSeek 登录回调：晚注册，且**不公开** ----------------
//
// deepseek-account-platform 在用户点击登录时才注册 /oauth/callback（exact）。
// 它不在白名单里：匿名访问必须被闸门拦下（远程部署由插件的中转端点代为完成）。
// 闸门包装时会把原始 handler 挂到 __dshWuaOriginal 上，供中转端点直接调用。
console.log('\n— 2c. 官方登录回调（晚注册）必须受会话保护 —')
{
  const ws = makeWebServer()
  ws.prefixes.set('/api', route('prefix', '/api'))
  ws.prefixes.set('/plugins', route('prefix', '/plugins'))
  ws.upgrades.set('/api/remote.mux', route('upgrade', '/api/remote.mux'))

  const gate = installRouteGate(makeCtx(ws, undefined), checkRequest, () => {})

  // 模拟登录开始时动态注册
  const cb = route('exact', '/oauth/callback')
  ws.exact.set(cb.path, cb)          // 走被接管的 Map#set

  const res = makeRes()
  await cb.handler(anon(), res)
  eq('匿名访问晚注册的 /oauth/callback 被拒', res.status, 401)
  eq('已计入已包装路由', gate.stats().wrappedExact, 1)

  const res2 = makeRes()
  await cb.handler(authed(), res2)
  eq('带会话可通过', res2.status, 200)

  eq('包装器保留了原始 handler（供中转重放）',
    typeof cb.handler.__dshWuaOriginal, 'function')

  gate.undo()
}

// ---------------- 3. 安装之后才注册的路由：注册即上闸门 ----------------
console.log('\n— 3. 晚注册的路由不能有窗口期 —')
{
  const ws = makeWebServer()
  ws.prefixes.set('/api', route('prefix', '/api'))
  ws.prefixes.set('/plugins', route('prefix', '/plugins'))
  ws.upgrades.set('/api/remote.mux', route('upgrade', '/api/remote.mux'))

  const gate = installRouteGate(makeCtx(ws, undefined), checkRequest, () => {})

  // 模拟插件热加载：安装之后才 register
  const late = route('exact', '/dsh-late-plugin/secret')
  ws.exact.set(late.path, late)          // 走被接管的 Map#set
  const res = makeRes()
  await late.handler(anon(), res)
  eq('晚注册的 exact 路由立即被拒（无 2s 窗口）', res.status, 401)

  const latePrefix = route('prefix', '/late-prefix')
  ws.prefixes.set(latePrefix.path, latePrefix)
  const res2 = makeRes()
  await latePrefix.handler(anon(), res2)
  eq('晚注册的 prefix 路由立即被拒', res2.status, 401)

  const lateWs = route('upgrade', '/late-ws')
  ws.upgrades.set(lateWs.path, lateWs)
  const socket = { writes: [], destroyed: false, write(s) { this.writes.push(s) }, destroy() { this.destroyed = true } }
  lateWs.handler(anon(), socket, null)
  eq('晚注册的 upgrade 立即被拒', /401 Unauthorized/.test(socket.writes.join('')), true)

  // 晚注册的 fallback 同样上闸门
  ws.registerFallback(async (req, res) => { res.writeHead(200); res.end('fb') })
  const res3 = makeRes()
  await ws.fallback(anon(), res3)
  eq('晚注册的 fallback 被拒', res3.status, 401)

  gate.undo()
}

// ---------------- 4. 部署方追加白名单 ----------------
console.log('\n— 4. 部署方可追加公开路径（webhook 等机器调用）—')
{
  const ws = makeWebServer()
  ws.prefixes.set('/api', route('prefix', '/api'))
  ws.prefixes.set('/plugins', route('prefix', '/plugins'))
  ws.upgrades.set('/api/remote.mux', route('upgrade', '/api/remote.mux'))

  const hook = route('exact', '/api/webhooks/github')
  const other = route('exact', '/api/webhooks/other')
  ws.exact.set(hook.path, hook)
  ws.exact.set(other.path, other)

  const gate = installRouteGate(
    makeCtx(ws, { publicPaths: ['/api/webhooks/github'] }),
    checkRequest, () => {})

  const res = makeRes()
  await hook.handler(anon(), res)
  eq('显式放行的 webhook 匿名可达', res.status, 200)

  const res2 = makeRes()
  await other.handler(anon(), res2)
  eq('未显式放行的相邻路径仍被拒', res2.status, 401)

  eq('status 回显放行清单', gate.stats().publicPaths.includes('/api/webhooks/github'), true)

  gate.undo()
}

// ---------------- 4b. 配置热更新：新增公开路径会解包已包装的路由 ----------------
console.log('\n— 4b. 配置热更新（publicPaths 追加）—')
{
  const ws = makeWebServer()
  ws.prefixes.set('/api', route('prefix', '/api'))
  ws.prefixes.set('/plugins', route('prefix', '/plugins'))
  ws.upgrades.set('/api/remote.mux', route('upgrade', '/api/remote.mux'))
  const secret = route('exact', '/late/public')
  ws.exact.set(secret.path, secret)

  // 同一个对象被 mutate，模拟 settings 热更新
  const settings = { publicPaths: [] }
  const gate = installRouteGate(makeCtx(ws, settings), checkRequest, () => {})

  let res = makeRes()
  await secret.handler(anon(), res)
  eq('未声明前匿名被拒', res.status, 401)
  eq('未声明前计入已包装', gate.stats().wrappedExact, 1)

  settings.publicPaths = ['/late/public']
  gate.refresh()

  res = makeRes()
  await secret.handler(anon(), res)
  eq('声明后匿名放行（无需重启）', res.status, 200)
  eq('解包后不再计入已包装', gate.stats().wrappedExact, 0)

  gate.undo()
}

// ---------------- 4c. /api 的 loopback 伪装必须按请求判定 ----------------
//
// 回归（0.6.7 实测事故）：闸门接管了路由表的 set，会在路由"注册那一刻"包装。
// 如果此时 client-connection 服务对本插件上下文尚不可见，包装时算出的
// coreHasRequestGate=false 会被永久固化，之后每个 /api 请求都被改写成回环 Host；
// 而 alpha.2+ 核心的浏览器 Cookie 按 authority 绑定，改写后必然失配 ——
// 表现为"登录成功后 /api 恒 401"。修法：每次请求现查，不在包装时定死。
console.log('\n— 4c. /api loopback 伪装：按请求判定，不固化 —')
{
  const ws = makeWebServer()
  let seen = null
  ws.prefixes.set('/api', {
    kind: 'prefix',
    path: '/api',
    handler: async (req, res) => { seen = { ...req.headers }; res.writeHead(200); res.end('ok') },
  })
  ws.prefixes.set('/plugins', route('prefix', '/plugins'))
  ws.upgrades.set('/api/remote.mux', route('upgrade', '/api/remote.mux'))

  let connectionReady = false
  const ctx = {
    webServer: ws,
    get(ns) {
      if (ns === 'connection') {
        return connectionReady
          ? { requestRejection: () => undefined, authenticatedUrl: (b) => b }
          : undefined
      }
      if (ns === 'settings') return { get: () => undefined }
      return undefined
    },
    logger: { info() {}, warn() {}, error() {} },
  }

  const gate = installRouteGate(ctx, () => true, () => {})
  // 安装（并包装）之后，core 的 connection 服务才就绪
  connectionReady = true

  const req = {
    method: 'POST',
    url: '/api',
    headers: { host: '127.0.0.1:13095', origin: 'http://127.0.0.1:13095', cookie: 'dsh_wua_session=x' },
    socket: {},
  }
  const res = makeRes()
  await ws.prefixes.get('/api').handler(req, res)
  eq('服务就绪后不再改写 Host（否则 Cookie 失配 → 401）', seen.host, '127.0.0.1:13095')
  eq('Origin 被保留', seen.origin, 'http://127.0.0.1:13095')
  eq('请求正常放行', res.status, 200)

  gate.undo()
}

// 旧核心（始终没有 requestRejection）仍然需要 loopback 伪装，不能被这次修复误伤
console.log('\n— 4d. 旧核心仍保留 loopback 伪装 —')
{
  const ws = makeWebServer()
  let seen = null
  ws.prefixes.set('/api', {
    kind: 'prefix',
    path: '/api',
    handler: async (req, res) => { seen = { ...req.headers }; res.writeHead(200); res.end('ok') },
  })
  ws.prefixes.set('/plugins', route('prefix', '/plugins'))
  ws.upgrades.set('/api/remote.mux', route('upgrade', '/api/remote.mux'))

  const ctx = {
    webServer: ws,
    get(ns) {
      if (ns === 'settings') return { get: () => undefined }
      return undefined          // 没有 connection 服务 = 旧核心
    },
    logger: { info() {}, warn() {}, error() {} },
  }

  const gate = installRouteGate(ctx, () => true, () => {})
  const req = {
    method: 'POST',
    url: '/api',
    headers: { host: 'dsh.example.com', origin: 'https://dsh.example.com', cookie: 'x' },
    socket: {},
  }
  const res = makeRes()
  await ws.prefixes.get('/api').handler(req, res)
  eq('旧核心：Host 改写成回环', seen.host, '127.0.0.1')
  eq('旧核心：Origin 被移除', seen.origin, undefined)
  eq('旧核心：请求放行', res.status, 200)

  gate.undo()
}

// ---------------- 5. 卸载可逆 ----------------
console.log('\n— 5. undo 必须完全可逆 —')
{
  const ws = makeWebServer()
  const api = route('prefix', '/api')
  const original = api.handler
  ws.prefixes.set('/api', api)
  ws.prefixes.set('/plugins', route('prefix', '/plugins'))
  ws.upgrades.set('/api/remote.mux', route('upgrade', '/api/remote.mux'))
  const originalSet = ws.exact.set

  const gate = installRouteGate(makeCtx(ws, undefined), checkRequest, () => {})
  eq('安装后 handler 被替换', api.handler !== original, true)

  gate.undo()
  eq('undo 后 handler 复原', api.handler, original)
  eq('undo 后 Map#set 复原', ws.exact.set, originalSet)
}

// ---------------- 6. 常量自检 ----------------
console.log('\n— 6. 白名单常量自检 —')
eq('登录页在公开清单', PUBLIC_EXACT_PATHS.has('/dsh-webui-oauth/login'), true)
eq('登录页在自管清单', SELF_GATED_EXACT_PATHS.has('/dsh-webui-oauth/login'), true)
eq('configure 不得出现在公开清单', PUBLIC_EXACT_PATHS.has('/dsh-webui-oauth/configure'), false)
eq('status 不得出现在公开清单', PUBLIC_EXACT_PATHS.has('/dsh-webui-oauth/status'), false)
eq('公开清单不含通配前缀 /api', PUBLIC_EXACT_PATHS.has('/api'), false)

console.log('\n' + pass + ' passed, ' + fail + ' failed')
process.exit(fail === 0 ? 0 : 1)
