import { verifyUserToken } from '#/lib/dootask-server'
import type { AuthUser, VaultRole } from '#/lib/types'

const ROLE_WEIGHT: Record<VaultRole, number> = {
  viewer: 1,
  editor: 2,
  admin: 3,
}

export function roleAtLeast(
  actual: VaultRole | null | undefined,
  required: VaultRole,
): boolean {
  if (!actual) return false
  return ROLE_WEIGHT[actual] >= ROLE_WEIGHT[required]
}

export function maxRole(
  a: VaultRole | null,
  b: VaultRole | null,
): VaultRole | null {
  if (!a) return b
  if (!b) return a
  return ROLE_WEIGHT[a] >= ROLE_WEIGHT[b] ? a : b
}

export function getConfiguredAdminIds(): Array<number> {
  return (process.env.VAULT_ADMINS || '')
    .split(',')
    .map((s) => Number.parseInt(s.trim(), 10))
    .filter((n) => Number.isInteger(n) && n > 0)
}

export function resolveIsGlobalAdmin(
  userid: number,
  identity: Array<string>,
  configuredAdmins: Array<number>,
): boolean {
  const isSysAdmin = identity.includes('admin')
  if (configuredAdmins.length > 0) {
    return configuredAdmins.includes(userid) || isSysAdmin
  }
  return isSysAdmin
}

/** 仅认 Authorization: Bearer <token>，不信任客户端自报头 */
export function tokenFrom(request: Request): string | null {
  const m = /^Bearer\s+(\S+)$/i.exec(request.headers.get('authorization') ?? '')
  return m ? m[1] : null
}

export function unauthorized(error = '未提供有效的身份令牌'): Response {
  return Response.json({ error, code: 'UNAUTHORIZED' }, { status: 401 })
}

export function forbidden(error = '无权访问该保险库或执行此操作'): Response {
  return Response.json({ error, code: 'FORBIDDEN' }, { status: 403 })
}

export function badRequest(
  error: string,
  code = 'BAD_REQUEST',
  details?: unknown,
): Response {
  const body: Record<string, unknown> = { error, code }
  if (details !== undefined) body.details = details
  return Response.json(body, { status: 400 })
}

export function notFound(error = '资源不存在', code = 'NOT_FOUND'): Response {
  return Response.json({ error, code }, { status: 404 })
}

export async function requireUser(
  request: Request,
): Promise<AuthUser | Response> {
  const token = tokenFrom(request)
  const configured = getConfiguredAdminIds()

  if (token) {
    const verified = await verifyUserToken(token)
    if (!verified) {
      return unauthorized('身份令牌无效或已过期')
    }
    const isGlobalAdmin = resolveIsGlobalAdmin(
      verified.userid,
      verified.identity,
      configured,
    )
    return {
      userid: verified.userid,
      nickname: verified.nickname,
      email: verified.email,
      avatar: verified.avatar,
      departments: verified.departments,
      isGlobalAdmin,
    }
  }

  if (process.env.NODE_ENV !== 'production') {
    const fallbackId = configured[0] ?? 1
    return {
      userid: fallbackId,
      nickname: '本地管理员',
      email: 'admin@local',
      avatar: '',
      departments: [1],
      isGlobalAdmin: true,
    }
  }

  return unauthorized('未提供有效的身份令牌')
}

export async function readJson<T = Record<string, unknown>>(
  request: Request,
): Promise<T | null> {
  try {
    return (await request.json()) as T
  } catch {
    return null
  }
}
