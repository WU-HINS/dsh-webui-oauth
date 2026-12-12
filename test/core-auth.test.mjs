/**
 * dsh 0.3.0 认证门适配测试。
 *
 * 覆盖：
 *  - 公开端点注册为 auth:'anonymous'（登录/初始化/OIDC/设备页/中转子窗口）
 *  - connection.authentication provider 把 dsh_wua_session / 设备 Bearer 映射为 Peer
 *  - 会话登出、设备吊销时 Peer 被释放，provider 返回 undefined
 *  - 认证关闭时 provider 返回匿名 Peer
 *
 * 运行：node test/core-auth.test.mjs
 */
import { existsSync, readFileSync, writeFileSync, unlinkSync } from 'node:fs'
import { join } from 'node:path'
import { apply as applyPlugin, DATA_DIR, hashPassword } from '../index.js'

let pass = 0, fail = 0
function eq(name, got, want) {
  if (got === want) { pass++; console.log('  ok   ' + name + '  -> ' + JSON.stringify(got)) }
  else { fail++; console.log('  FAIL ' + name + '  got ' + JSON.stringify(got) + ' want ' + JSON.stringify(want)) }
}

const RUNTIME = ['setup-token', 'sessions.jsonl', 'audit.jsonl', 'dsh-webui-auth.json', 'dsh-webui-oauth.json', 'devices.jsonl']
const snapshots = new Map()
for (const f of RUNTIME) {
  const p = join(DATA_DIR, f)
  snapshots.set(p, existsSync(p) ? readFileSync(p) : null)
}
function restore() {
  for (const [p, content] of snapshots) {
    try { if (content === null) { if (existsSync(p)) unlinkSync(p) } else writeFileSync(p, content) } catch (e) { /* ignore */ }
  }
}
for (const f of RUNTIME) { try { unlinkSync(join(DATA_DIR, f)) } catch (e) { /* ignore */ } }

function makeHarness(options = {}) {
  const coreRoot = options.coreRoot === true
  let credsText = null
  let oidcText = null
  const routes = new Map()
  const providers = []
  const peers = []
  const listeners = []
  let peerSeq = 0
  const connection = {
    authentication: {
      register(provider) {
        providers.push(provider)
        return async () => {
          const i = providers.indexOf(provider)
          if (i >= 0) providers.splice(i, 1)
        }
      },
    },
    createPeer(options) {
      const peer = {
        id: 'peer-' + (++peerSeq),
        principal: options && options.principal,
        signal: new AbortController().signal,
        disposed: false,
        dispose: async () => { peer.disposed = true },
      }
      peers.push(peer)
      return peer
    },
  }
  const webServer = {
    port: 3080,
    prefixes: new Map([['/api', {}], ['', {}], ['/plugins', {}]]),
    upgrades: new Map([['/api/remote.mux', {}]]),
    exact: new Map(coreRoot ? [['/', { kind: 'exact', path: '/', auth: 'anonymous', resource: async () => new Response('index') }]] : []),
    fallback: undefined,
    register(r) { routes.set(r.path, r); return () => routes.delete(r.path) },
  }
  const ctx = {
    fs: {
      async resolve(p) { return { displayPath: p } },
      async readText(target) {
        const p = typeof target === 'string' ? target : (target && target.displayPath) || ''
        if (p.endsWith('dsh-webui-auth.json')) return credsText
        if (p.endsWith('dsh-webui-oauth.json')) return oidcText
        try { return readFileSync(p, 'utf8') } catch (e) { return null }
      },
      async writeText(target, data) {
        const p = typeof target === 'string' ? target : (target && target.displayPath) || ''
        if (p.endsWith('dsh-webui-auth.json')) { credsText = data; return }
        if (p.endsWith('dsh-webui-oauth.json')) { oidcText = data; return }
        writeFileSync(p, data)
      },
    },
    webServer,
    get(ns) {
      if (ns === 'settings') return { get: () => undefined }
      if (ns === 'connection') return { authenticatedUrl: (b) => b + '/?token=launch' }
      return undefined
    },
    logger: { info() {}, warn() {}, error() {} },
    effect(fn) { return fn() },
    inject(deps, cb) { cb({ connection, effect: ctx.effect, logger: ctx.logger }) },
    on(event, handler) {
      const slot = { event, handler }
      listeners.push(slot)
      return () => {
        const i = listeners.indexOf(slot)
        if (i >= 0) listeners.splice(i, 1)
      }
    },
  }
  return { ctx, webServer, providers, peers, connection, routes, listeners, setCreds: (v) => { credsText = v } }
}

function makeReq(url, headers = {}, body) {
  const listeners = new Map()
  const req = {
    method: 'GET', url,
    headers: { host: '127.0.0.1:3080', 'user-agent': 'core-auth-test', ...headers },
    socket: { remoteAddress: '203.0.113.7' },
    on(ev, fn) { if (!listeners.has(ev)) listeners.set(ev, []); listeners.get(ev).push(fn); return req },
  }
  if (body !== undefined) {
    setImmediate(() => {
      for (const fn of listeners.get('data') || []) fn(Buffer.from(String(body)))
      for (const fn of listeners.get('end') || []) fn()
    })
  }
  return req
}
function makeRes() {
  return {
    status: null, headers: {}, body: null,
    writeHead(s, h) { this.status = s; if (h) for (const k of Object.keys(h)) this.headers[k] = h[k] },
    setHeader(k, v) { this.headers[k] = v },
    end(b) { this.body = b },
  }
}
const cookieOf = (res, name) => {
  const sc = res.headers && res.headers['Set-Cookie']
  if (!sc) return null
  for (const one of (Array.isArray(sc) ? sc : [sc])) {
    const m = new RegExp('(?:^|;\\s*)' + name + '=([^;]*)').exec(one)
    if (m) return m[1]
  }
  return null
}
async function call(h, path, { url, headers, method, body } = {}) {
  const r = makeRes()
  const req = makeReq(url || path, headers || {}, body)
  if (method) req.method = method
  await h.routes.get(path).handler(req, r)
  let json = null
  try { json = JSON.parse(r.body || '{}') } catch (e) { json = null }
  return { res: r, status: r.status, json, cookie: cookieOf(r, 'dsh_wua_session') }
}
const jsonHeaders = (session) => ({ 'content-type': 'application/json', ...(session ? { cookie: 'dsh_wua_session=' + session } : {}) })

function authRequest(cookie, authorization) {
  const headers = new Headers()
  if (cookie) headers.set('cookie', 'dsh_wua_session=' + cookie)
  if (authorization) headers.set('authorization', authorization)
  return {
    headers,
    url: new URL('http://dsh.test/'),
    method: 'GET',
    socket: { remoteAddress: '203.0.113.7' },
  }
}

try {
  console.log('— 1. 公开端点的 auth 策略 —')
  const h = makeHarness()
  h.setCreds(JSON.stringify({ v: 3, username: 'admin', hash: await hashPassword('Admin#Passw0rd!'), ttl: 12 }))
  await applyPlugin(h.ctx)

  eq('注册了一个认证 provider', h.providers.length, 1)
  const route = (p) => h.routes.get('/dsh-webui-oauth' + p)
  for (const p of ['/login', '/setup', '/oidc/login', '/oidc/callback', '/device', '/device/authorize', '/device/token', '/relay-window']) {
    eq('匿名端点 ' + p, route(p) && route(p).auth, 'anonymous')
  }
  for (const p of ['/status', '/configure', '/logout', '/sessions', '/devices', '/device/approve']) {
    eq('受保护端点 ' + p, route(p) && route(p).auth, undefined)
  }

  console.log('\n— 2. Cookie → Peer（缓存 / 无效 / 登出释放）—')
  const login = await call(h, '/dsh-webui-oauth/login', {
    method: 'POST', headers: jsonHeaders(),
    body: JSON.stringify({ username: 'admin', password: 'Admin#Passw0rd!' }),
  })
  const session = login.cookie
  eq('登录会话', !!session, true)
  eq('登录设置 dsh_wua_used 标记', String(login.res.headers['Set-Cookie'] || '').includes('dsh_wua_used=1'), true)

  const provider = h.providers[0]
  eq('无凭据 → undefined', provider.authenticate(authRequest(null)), undefined)
  eq('无效 Cookie → undefined', provider.authenticate(authRequest('bogus')), undefined)
  const peer1 = provider.authenticate(authRequest(session))
  eq('有效 Cookie → Peer', !!peer1, true)
  const peer2 = provider.authenticate(authRequest(session))
  eq('同一会话复用 Peer', peer2 === peer1, true)
  await call(h, '/dsh-webui-oauth/logout', { method: 'POST', headers: jsonHeaders(session) })
  eq('登出后 → undefined', provider.authenticate(authRequest(session)), undefined)
  eq('登出后 Peer 已释放', peer1.disposed, true)

  console.log('\n— 3. 设备 Bearer → Peer（吊销释放）—')
  const login2 = await call(h, '/dsh-webui-oauth/login', {
    method: 'POST', headers: jsonHeaders(),
    body: JSON.stringify({ username: 'admin', password: 'Admin#Passw0rd!' }),
  })
  const session2 = login2.cookie
  const authz = await call(h, '/dsh-webui-oauth/device/authorize', {
    method: 'POST', headers: jsonHeaders(),
    body: JSON.stringify({ client_id: 'dsh-app', client_name: 'core-auth-test' }),
  })
  const deviceCode = authz.json.device_code
  const userCode = authz.json.user_code
  await call(h, '/dsh-webui-oauth/device/approve', {
    method: 'POST', headers: jsonHeaders(session2),
    body: JSON.stringify({ user_code: userCode, action: 'approve' }),
  })
  const tokenRes = await call(h, '/dsh-webui-oauth/device/token', {
    method: 'POST', headers: jsonHeaders(),
    body: JSON.stringify({ grant_type: 'urn:ietf:params:oauth:grant-type:device_code', device_code: deviceCode, client_id: 'dsh-app' }),
  })
  const accessToken = tokenRes.json.access_token
  const devicePeer = provider.authenticate(authRequest(null, 'Bearer ' + accessToken))
  eq('设备 Bearer → Peer', !!devicePeer, true)

  const list = await call(h, '/dsh-webui-oauth/devices', { headers: { cookie: 'dsh_wua_session=' + session2 } })
  const deviceId = list.json.devices[0].id
  await call(h, '/dsh-webui-oauth/devices/revoke', {
    method: 'POST', headers: jsonHeaders(session2),
    body: JSON.stringify({ id: deviceId }),
  })
  eq('设备吊销后 → undefined', provider.authenticate(authRequest(null, 'Bearer ' + accessToken)), undefined)
  eq('设备 Peer 已释放', devicePeer.disposed, true)

  console.log('\n— 4. 核心已有 / 时让出根前缀 —')
  {
    const h3 = makeHarness({ coreRoot: true })
    h3.setCreds(JSON.stringify({ v: 3, username: 'admin', hash: await hashPassword('Admin#Passw0rd!'), ttl: 12 }))
    await applyPlugin(h3.ctx)
    eq('根前缀已让出（避免 readResource 404）', h3.routes.has(''), false)
    eq('exact / 仍在核心', h3.webServer.exact.has('/'), true)
  }

  console.log('\n— 5. 核心 401 页注入 OAuth 按钮 —')
  {
    const h401 = makeHarness({ coreRoot: true })
    h401.setCreds(JSON.stringify({ v: 3, username: 'admin', hash: await hashPassword('Admin#Passw0rd!'), ttl: 12 }))
    h401.webServer.exact.get('/').resource = async () => new Response(
      '<html><body><main><section id="auth-card"><h1>Connect to this Host</h1></section></main></body></html>',
      { status: 401, headers: { 'content-type': 'text/html; charset=utf-8' } },
    )
    await applyPlugin(h401.ctx)
    const res = await h401.webServer.exact.get('/').resource(new Request('http://dsh.test/'), undefined)
    const body = await res.text()
    eq('401 仍为 401', res.status, 401)
    eq('注入 OAuth 登录按钮', body.includes('id="dsh-wua-oauth-login"'), true)
    eq('按钮指向插件登录页', body.includes('/dsh-webui-oauth/login'), true)
    const btnAt = body.indexOf('id="dsh-wua-oauth-login"')
    const cardEnd = body.indexOf('</section>')
    eq('按钮位于 auth-card 内（不在视口外）', btnAt > 0 && btnAt < cardEnd, true)

    const markerReq = new Request('http://dsh.test/', { headers: { cookie: 'dsh_wua_used=1' } })
    const markerRes = await h401.webServer.exact.get('/').resource(markerReq, undefined)
    eq('用过插件但无会话 → 302', markerRes.status, 302)
    eq('跳转插件登录页', markerRes.headers.get('location'), '/dsh-webui-oauth/login')
  }
  {
    const hBack = makeHarness({ coreRoot: true })
    hBack.setCreds(JSON.stringify({ v: 3, username: 'admin', hash: await hashPassword('Admin#Passw0rd!'), ttl: 12 }))
    await applyPlugin(hBack.ctx)
    const login = await call(hBack, '/dsh-webui-oauth/login', {
      method: 'POST', headers: jsonHeaders(),
      body: JSON.stringify({ username: 'admin', password: 'Admin#Passw0rd!' }),
    })
    const req = new Request('http://dsh.test/', { headers: { cookie: 'dsh_wua_session=' + login.cookie } })
    const res = await hBack.webServer.exact.get('/').resource(req, undefined)
    eq('200 页面回填 used 标记', String(res.headers.get('set-cookie') || '').includes('dsh_wua_used=1'), true)
  }
  {
    const h200 = makeHarness({ coreRoot: true })
    h200.setCreds(null)
    await applyPlugin(h200.ctx)
    const res = await h200.webServer.exact.get('/').resource(new Request('http://dsh.test/'), undefined)
    eq('200 页面不注入', await res.text(), 'index')
  }
  {
    const h401b = makeHarness({ coreRoot: true })
    h401b.setCreds(JSON.stringify({ v: 3, username: 'admin', hash: await hashPassword('Admin#Passw0rd!'), ttl: 12 }))
    h401b.webServer.exact.get('/').resource = async () => new Response(
      '<html><body>Connect to this Host</body></html>',
      { status: 401, headers: { 'content-type': 'text/html; charset=utf-8' } },
    )
    await applyPlugin(h401b.ctx)
    const login = await call(h401b, '/dsh-webui-oauth/login', {
      method: 'POST', headers: jsonHeaders(),
      body: JSON.stringify({ username: 'admin', password: 'Admin#Passw0rd!' }),
    })
    eq('已有会话登录成功', !!login.cookie, true)
    const req = new Request('http://dsh.test/', { headers: { cookie: 'dsh_wua_session=' + login.cookie } })
    const res = await h401b.webServer.exact.get('/').resource(req, undefined)
    eq('已有会话时 401 交给插件', res.status, 302)
    eq('跳转到插件登录页', res.headers.get('location'), '/dsh-webui-oauth/login')
  }

  console.log('\n— 6. 跨站顶层导航兼容 —')
  {
    const h4 = makeHarness()
    h4.setCreds(null)
    await applyPlugin(h4.ctx)
    const slot = h4.listeners.find((x) => x.event === 'webserver/request')
    eq('注册了 webserver/request hook', !!slot, true)
    if (slot) {
      const req = { method: 'GET', headers: { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate' } }
      let next = false
      await slot.handler(req, {}, () => { next = true })
      eq('GET 导航去掉 cross-site', req.headers['sec-fetch-site'], undefined)
      eq('继续 next', next, true)

      const post = { method: 'POST', headers: { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'cors' } }
      await slot.handler(post, {}, () => {})
      eq('POST 保留 cross-site（CSRF 不回退）', post.headers['sec-fetch-site'], 'cross-site')
    }
  }

  console.log('\n— 7. 会话吊销正常 —')
  {
    const h7 = makeHarness()
    h7.setCreds(JSON.stringify({ v: 3, username: 'admin', hash: await hashPassword('Admin#Passw0rd!'), ttl: 12 }))
    await applyPlugin(h7.ctx)
    const provider = h7.providers[0]
    const login = (body) => call(h7, '/dsh-webui-oauth/login', { method: 'POST', headers: jsonHeaders(), body: JSON.stringify(body) })
    const a = await login({ username: 'admin', password: 'Admin#Passw0rd!' })
    const b = await login({ username: 'admin', password: 'Admin#Passw0rd!' })
    eq('两个会话都建立', !!a.cookie && !!b.cookie, true)
    const peerA = provider.authenticate(authRequest(a.cookie))
    const peerB = provider.authenticate(authRequest(b.cookie))
    eq('两个会话都有 Peer', !!peerA && !!peerB, true)

    const list = await call(h7, '/dsh-webui-oauth/sessions', { headers: { cookie: 'dsh_wua_session=' + a.cookie } })
    const dup = list.json && list.json.sessions[0] && list.json.sessions[0].duplicateIds
    eq('同指纹旧会话被列出', Array.isArray(dup) && dup.length >= 1, true)
    const revoked = await call(h7, '/dsh-webui-oauth/sessions/revoke-one', {
      method: 'POST', headers: jsonHeaders(a.cookie),
      body: JSON.stringify({ id: dup[0] }),
    })
    eq('单条吊销成功', revoked.json && revoked.json.ok, true)
    eq('被吊销会话 provider 拒绝', provider.authenticate(authRequest(b.cookie)), undefined)
    eq('被吊销的 Peer 已释放', peerB.disposed, true)
    eq('当前会话 Peer 保持', provider.authenticate(authRequest(a.cookie)) === peerA, true)

    const c = await login({ username: 'admin', password: 'Admin#Passw0rd!' })
    const peerC = provider.authenticate(authRequest(c.cookie))
    eq('新会话 Peer', !!peerC, true)
    const revokeAll = await call(h7, '/dsh-webui-oauth/sessions/revoke', {
      method: 'POST', headers: jsonHeaders(a.cookie),
      body: JSON.stringify({ current: 'Admin#Passw0rd!' }),
    })
    eq('吊销其他会话成功', revokeAll.json && revokeAll.json.ok, true)
    eq('其他会话 provider 拒绝', provider.authenticate(authRequest(c.cookie)), undefined)
    eq('其他会话 Peer 已释放', peerC.disposed, true)
    const still = await call(h7, '/dsh-webui-oauth/status', { headers: { cookie: 'dsh_wua_session=' + a.cookie } })
    eq('当前会话仍然有效', still.status, 200)
  }

  console.log('\n— 8. 认证关闭时返回匿名 Peer —')
  const h2 = makeHarness()
  h2.setCreds(null)
  await applyPlugin(h2.ctx)
  eq('关闭时也注册 provider', h2.providers.length, 1)
  const anonPeer = h2.providers[0].authenticate(authRequest(null))
  eq('关闭时任意请求 → Peer', !!anonPeer, true)
  eq('匿名 Peer 复用', h2.providers[0].authenticate(authRequest(null)) === anonPeer, true)
} finally {
  restore()
}

console.log('\n' + pass + ' passed, ' + fail + ' failed')
process.exit(fail === 0 ? 0 : 1)
