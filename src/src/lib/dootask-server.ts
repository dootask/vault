import { getDb } from '#/lib/db'
import type { DepartmentLite, UserLite } from '#/lib/types'

const TOKEN_TTL_MS = 60_000
const DEFAULT_BOT_NAME = '密钥保险箱'

function serverUrl(): string {
  return (process.env.DOOTASK_SERVER || 'http://nginx').replace(/\/+$/, '')
}

function appId(): string {
  return process.env.DOOTASK_APP_ID || 'vault'
}

export function normalizeAvatar(raw?: string): string | undefined {
  if (!raw) return undefined
  let s = raw.trim()
  if (!s) return undefined
  s = s.replace(/^\{\{RemoteURL\}\}\/?/, '/')
  const origin = serverUrl().replace(/\/+$/, '')
  if (origin && s.startsWith(origin)) s = s.slice(origin.length)
  s = s.replace(/^https?:\/\/(nginx|localhost|127\.0\.0\.1)(:\d+)?/i, '')
  return s || undefined
}

type DTClient = {
  get: <T = unknown>(api: string, params?: unknown) => Promise<T>
  post: <T = unknown>(api: string, body?: unknown) => Promise<T>
  sendBotMessage: <T = unknown>(message: {
    userid: number
    text: string
    bot_type?: string
    bot_name?: string
    silence?: boolean
  }) => Promise<T>
  setAppBadge: (
    userid: number,
    options: { count?: number; dot?: boolean; menuKey?: string },
  ) => Promise<unknown>
  getUserBasic: (userid: number) => Promise<{
    userid: number
    nickname?: string
    email?: string
    userimg?: string
  }>
  getUserInfo: (noCache?: boolean) => Promise<{
    userid: number
    identity?: Array<string>
    department?: Array<number>
    nickname?: string
    email?: string
    userimg?: string
  }>
}

async function makeClient(
  token: string,
  extra?: { appid?: string; secret?: string },
): Promise<DTClient | null> {
  try {
    const mod = await import('@dootask/tools')
    const Ctor = (
      mod as unknown as { DooTaskClient: new (o: unknown) => DTClient }
    ).DooTaskClient
    return new Ctor({
      token,
      server: serverUrl(),
      timeoutMs: 8000,
      ...(extra ?? {}),
    })
  } catch {
    return null
  }
}

export interface VerifiedUser {
  userid: number
  nickname: string
  email?: string
  avatar?: string
  identity: Array<string>
  departments: Array<number>
}

interface ServerState {
  tokenCache: Map<string, { value: VerifiedUser; expiresAt: number }>
  userCache: Map<number, UserLite>
  customTokenVerifier: ((token: string) => Promise<VerifiedUser | null>) | null
  customNotifySender:
    | ((
        userid: number,
        text: string,
        operatorToken: string | null,
      ) => Promise<boolean>)
    | null
  customBadgeSetter:
    | ((userid: number, count: number) => Promise<void>)
    | null
  customDepartmentsLoader:
    | ((token: string | null) => Promise<Array<DepartmentLite>>)
    | null
}

const SERVER_STATE_KEY = Symbol.for('vault.server-state')

function serverState(): ServerState {
  const g = globalThis as unknown as Record<symbol, ServerState | undefined>
  return (g[SERVER_STATE_KEY] ??= {
    tokenCache: new Map(),
    userCache: new Map(),
    customTokenVerifier: null,
    customNotifySender: null,
    customBadgeSetter: null,
    customDepartmentsLoader: null,
  })
}

export function setTokenVerifierForTesting(
  fn: ((token: string) => Promise<VerifiedUser | null>) | null,
): void {
  const s = serverState()
  s.customTokenVerifier = fn
  s.tokenCache.clear()
}

export function setNotifySenderForTesting(
  fn:
    | ((
        userid: number,
        text: string,
        operatorToken: string | null,
      ) => Promise<boolean>)
    | null,
): void {
  serverState().customNotifySender = fn
}

export function setBadgeSetterForTesting(
  fn: ((userid: number, count: number) => Promise<void>) | null,
): void {
  serverState().customBadgeSetter = fn
}

export function setDepartmentsLoaderForTesting(
  fn: ((token: string | null) => Promise<Array<DepartmentLite>>) | null,
): void {
  serverState().customDepartmentsLoader = fn
}

export function getBotConfig(): {
  userid: number | null
  token: string
  name: string
} {
  const db = getDb()
  const row = db
    .prepare("SELECT value FROM sys_settings WHERE key = 'bot_config'")
    .get() as { value: string } | undefined
  if (!row) return { userid: null, token: '', name: DEFAULT_BOT_NAME }
  try {
    const parsed = JSON.parse(row.value) as {
      userid?: number | null
      token?: string
      name?: string
    }
    return {
      userid: typeof parsed.userid === 'number' ? parsed.userid : null,
      token: typeof parsed.token === 'string' ? parsed.token : '',
      name:
        typeof parsed.name === 'string' && parsed.name.trim()
          ? parsed.name.trim()
          : DEFAULT_BOT_NAME,
    }
  } catch {
    return { userid: null, token: '', name: DEFAULT_BOT_NAME }
  }
}

export function setBotConfig(cfg: {
  userid: number | null
  token: string
  name?: string
}): void {
  const db = getDb()
  db.prepare(
    "INSERT OR REPLACE INTO sys_settings (key, value) VALUES ('bot_config', ?)",
  ).run(
    JSON.stringify({
      userid: cfg.userid,
      token: cfg.token,
      name: cfg.name || DEFAULT_BOT_NAME,
    }),
  )
}

export function recordKnownAdminId(userid: number): void {
  if (!Number.isInteger(userid) || userid <= 0) return
  const db = getDb()
  const row = db
    .prepare("SELECT value FROM sys_settings WHERE key = 'known_admin_ids'")
    .get() as { value: string } | undefined
  let ids: Array<number> = []
  if (row) {
    try {
      const parsed = JSON.parse(row.value)
      if (Array.isArray(parsed)) {
        ids = parsed.map((n) => Number(n)).filter((n) => Number.isInteger(n) && n > 0)
      }
    } catch {
      // ignore
    }
  }
  if (!ids.includes(userid)) {
    ids.push(userid)
    db.prepare(
      "INSERT OR REPLACE INTO sys_settings (key, value) VALUES ('known_admin_ids', ?)",
    ).run(JSON.stringify(ids))
  }
}

export function getKnownAdminIds(): Array<number> {
  const db = getDb()
  const row = db
    .prepare("SELECT value FROM sys_settings WHERE key = 'known_admin_ids'")
    .get() as { value: string } | undefined
  if (!row) return []
  try {
    const parsed = JSON.parse(row.value)
    return Array.isArray(parsed)
      ? parsed.map((n) => Number(n)).filter((n) => Number.isInteger(n) && n > 0)
      : []
  } catch {
    return []
  }
}

export async function verifyUserToken(
  token: string | null,
): Promise<VerifiedUser | null> {
  if (!token) return null
  const s = serverState()
  if (s.customTokenVerifier) {
    return s.customTokenVerifier(token)
  }

  const now = Date.now()
  const hit = s.tokenCache.get(token)
  if (hit && hit.expiresAt > now) {
    return hit.value
  }

  try {
    const client = await makeClient(token)
    if (!client) return null
    const info = await client.getUserInfo(true)
    const userid = Number(info.userid)
    if (!Number.isFinite(userid) || userid <= 0) return null

    const rawDepts = Array.isArray(info.department) ? info.department : []
    const departments = rawDepts
      .map((d) => Number(d))
      .filter((d) => Number.isInteger(d) && d > 0)

    const value: VerifiedUser = {
      userid,
      nickname: info.nickname?.trim() || `用户#${userid}`,
      email: info.email || undefined,
      avatar: normalizeAvatar(info.userimg),
      identity: Array.isArray(info.identity) ? info.identity : [],
      departments,
    }
    s.tokenCache.set(token, { value, expiresAt: now + TOKEN_TTL_MS })
    s.userCache.set(userid, {
      userid,
      nickname: value.nickname,
      email: value.email,
      avatar: value.avatar,
    })
    return value
  } catch {
    return null
  }
}

export async function listDooTaskDepartments(
  operatorToken: string | null,
): Promise<Array<DepartmentLite>> {
  const s = serverState()
  if (s.customDepartmentsLoader) {
    return s.customDepartmentsLoader(operatorToken)
  }

  if (!operatorToken) {
    if (process.env.NODE_ENV !== 'production') {
      return [
        { id: 1, name: '技术研发部', parentId: 0, level: 0, memberCount: 12, totalCount: 18 },
        { id: 2, name: '运维与安全组', parentId: 1, level: 1, memberCount: 6, totalCount: 6 },
        { id: 3, name: '品牌与新媒体部', parentId: 0, level: 0, memberCount: 8, totalCount: 8 },
        { id: 4, name: '财务与行政部', parentId: 0, level: 0, memberCount: 5, totalCount: 5 },
      ]
    }
    return []
  }

  try {
    const client = await makeClient(operatorToken)
    if (!client) return []
    const res = await client.get<{
      departments?: Array<{
        id?: number
        name?: string
        parent_id?: number
        level?: number
        member_count?: number
        total_count?: number
      }>
    }>('/api/contacts/departments')

    const rawList = Array.isArray(res?.departments) ? res.departments : []
    return rawList
      .filter((d) => Number(d.id) > 0 && d.name)
      .map((d) => ({
        id: Number(d.id),
        name: String(d.name),
        parentId: Number(d.parent_id) || 0,
        level: Number(d.level) || 0,
        memberCount: Number(d.member_count) || 0,
        totalCount: Number(d.total_count) || 0,
      }))
  } catch (e) {
    console.error('[vault] listDooTaskDepartments failed:', (e as Error).message)
    return []
  }
}

function delay(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms))
}

async function fetchBotToken(
  client: DTClient,
  botUserId: number,
): Promise<string | null> {
  try {
    const dlg = await client.post<{ id?: number }>('/api/dialog/open/user', {
      userid: botUserId,
    })
    const dialogId = Number(dlg.id) || null
    if (!dialogId) return null

    await client.post('/api/dialog/msg/sendtext', {
      dialog_id: dialogId,
      text: '/token',
    })

    for (let i = 0; i < 6; i++) {
      await delay(1500)
      const res = await client.get<{
        list?: Array<{
          type?: string
          msg?: { type?: string; data?: { token?: string } }
        }>
      }>('/api/dialog/msg/list', { dialog_id: dialogId, take: 10 })
      const list = Array.isArray(res.list) ? res.list : []
      for (const m of list) {
        if (
          m.type === 'template' &&
          m.msg?.type === '/token' &&
          m.msg.data?.token
        ) {
          return String(m.msg.data.token)
        }
      }
    }
    return null
  } catch (e) {
    console.error('[vault] fetchBotToken failed:', (e as Error).message)
    return null
  }
}

let ensureBotInFlight: Promise<{ userid: number | null; token: string } | null> | null =
  null

export async function ensureBot(
  operatorToken: string | null,
): Promise<{ userid: number | null; token: string } | null> {
  const cached = getBotConfig()
  if (cached.token) {
    return { userid: cached.userid, token: cached.token }
  }
  if (!operatorToken) return null
  if (ensureBotInFlight) return ensureBotInFlight

  ensureBotInFlight = (async () => {
    try {
      const client = await makeClient(operatorToken)
      if (!client) return null
      const name = cached.name || DEFAULT_BOT_NAME

      let botId: number | null = null
      try {
        const list = await client.get<{
          list?: Array<{ id?: number; name?: string }>
        }>('/api/users/bot/list')
        const found = (list.list ?? []).find((b) => b.name === name)
        if (found) botId = Number(found.id) || null
      } catch {
        // fallback to create
      }

      if (!botId) {
        const created = await client.post<{ id?: number }>(
          '/api/users/bot/edit',
          { name },
        )
        botId = Number(created.id) || null
      }
      if (!botId) return null

      const token = await fetchBotToken(client, botId)
      if (!token) return null

      setBotConfig({ userid: botId, token, name })
      return { userid: botId, token }
    } catch (e) {
      console.error('[vault] ensureBot failed:', (e as Error).message)
      return null
    } finally {
      ensureBotInFlight = null
    }
  })()

  return ensureBotInFlight
}

export async function notifyUser(
  userid: number,
  text: string,
  operatorToken: string | null = null,
): Promise<boolean> {
  if (!userid || userid <= 0 || !text) return false
  const s = serverState()
  if (s.customNotifySender) {
    return s.customNotifySender(userid, text, operatorToken)
  }

  try {
    const bot = await ensureBot(operatorToken)
    if (bot?.token) {
      const client = await makeClient(bot.token)
      if (client) {
        const dlg = await client.post<{ id?: number }>(
          '/api/dialog/open/user',
          { userid },
        )
        const dialogId = Number(dlg.id) || null
        if (dialogId) {
          await client.post('/api/dialog/msg/sendtext', {
            dialog_id: dialogId,
            text,
            text_type: 'md',
          })
          return true
        }
      }
    }

    if (operatorToken) {
      const client = await makeClient(operatorToken)
      if (client) {
        await client.sendBotMessage({
          userid,
          text,
          bot_name: DEFAULT_BOT_NAME,
        })
        return true
      }
    }

    return false
  } catch (e) {
    console.error('[vault] notifyUser failed:', (e as Error).message)
    return false
  }
}

export async function syncUserBadge(
  userid: number,
  count: number,
): Promise<void> {
  if (!userid || userid <= 0) return
  const s = serverState()
  if (s.customBadgeSetter) {
    await s.customBadgeSetter(userid, count)
    return
  }

  const secret = process.env.APP_SECRET?.trim()
  if (!secret) return
  try {
    const client = await makeClient('', { appid: appId(), secret })
    if (!client) return
    if (count > 0) {
      await client.setAppBadge(userid, { count, menuKey: 'home' })
    } else {
      await client.setAppBadge(userid, {
        count: 0,
        dot: false,
        menuKey: 'home',
      })
    }
  } catch (e) {
    console.error('[vault] syncUserBadge failed:', (e as Error).message)
  }
}

/** 构造 DooTask 聊天卡片内的 open-micro-app 按钮（复用主入口 home） */
export function buildOpenCredentialCard(
  itemId: string | null | undefined,
  label: string,
): string {
  const id = appId()
  const cleanId = itemId?.trim() ?? ''
  const query = cleanId ? { itemId: cleanId } : { tab: 'credentials' }
  const encoded = JSON.stringify(query)
  return `> <div class="open-micro-app" data-app-id="${id}" data-app-key="home" data-app-query='${encoded}'>${label}</div>`
}
