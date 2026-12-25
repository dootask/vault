import crypto from 'node:crypto'
import { getDb } from '#/lib/db'
import { getAccessibleVaultRoles } from '#/lib/repo/vaults'
import type { AuditAction, AuditLogEntry, AuthUser } from '#/lib/types'

interface AuditRow {
  id: string
  vault_id: string | null
  vault_name: string
  item_id: string | null
  item_title: string
  action: AuditAction
  detail: string
  actor_id: number | null
  actor_name: string
  actor_avatar: string
  created_at: string
}

/**
 * 不可篡改审计日志：仅提供追加写入，不提供任何修改或删除方法。
 */
export function writeAuditLog(input: {
  vaultId?: string | null
  vaultName?: string
  itemId?: string | null
  itemTitle?: string
  action: AuditAction
  detail?: string
  actor: AuthUser
}): AuditLogEntry {
  const db = getDb()
  const id = `aud_${crypto.randomBytes(6).toString('hex')}`
  const createdAt = new Date().toISOString()

  db.prepare(
    `INSERT INTO audit_logs (
       id, vault_id, vault_name, item_id, item_title, action, detail,
       actor_id, actor_name, actor_avatar, created_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    id,
    input.vaultId ?? null,
    input.vaultName ?? '',
    input.itemId ?? null,
    input.itemTitle ?? '',
    input.action,
    input.detail ?? '',
    input.actor.userid,
    input.actor.nickname,
    input.actor.avatar ?? '',
    createdAt,
  )

  return {
    id,
    vaultId: input.vaultId ?? null,
    vaultName: input.vaultName ?? '',
    itemId: input.itemId ?? null,
    itemTitle: input.itemTitle ?? '',
    action: input.action,
    detail: input.detail ?? '',
    actorId: input.actor.userid,
    actorName: input.actor.nickname,
    actorAvatar: input.actor.avatar ?? '',
    createdAt,
  }
}

export function listAuditLogs(
  user: AuthUser,
  params?: {
    vaultId?: string
    action?: string
    keyword?: string
    limit?: number
  },
): { items: Array<AuditLogEntry>; total: number } {
  const db = getDb()
  const limit = Math.max(1, Math.min(200, params?.limit ?? 100))

  // 权限隔离：全局管理员看全部；否则仅看自己担任 admin 的保险库日志
  let allowedVaultIds: Set<string> | null = null
  if (!user.isGlobalAdmin) {
    const roleMap = getAccessibleVaultRoles(user)
    const adminIds = Array.from(roleMap.entries())
      .filter(([, role]) => role === 'admin')
      .map(([id]) => id)
    if (adminIds.length === 0) {
      return { items: [], total: 0 }
    }
    allowedVaultIds = new Set(adminIds)
  }

  const rows = db
    .prepare('SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 500')
    .all() as Array<AuditRow>

  const kw = (params?.keyword ?? '').trim().toLowerCase()
  const filtered = rows.filter((r) => {
    if (allowedVaultIds && (!r.vault_id || !allowedVaultIds.has(r.vault_id))) {
      return false
    }
    if (
      params?.vaultId &&
      params.vaultId !== 'all' &&
      r.vault_id !== params.vaultId
    ) {
      return false
    }
    if (
      params?.action &&
      params.action !== 'all' &&
      r.action !== params.action
    ) {
      return false
    }
    if (kw) {
      const hay =
        `${r.item_title} ${r.vault_name} ${r.actor_name} ${r.detail}`.toLowerCase()
      if (!hay.includes(kw)) return false
    }
    return true
  })

  return {
    total: filtered.length,
    items: filtered.slice(0, limit).map((r) => ({
      id: r.id,
      vaultId: r.vault_id,
      vaultName: r.vault_name,
      itemId: r.item_id,
      itemTitle: r.item_title,
      action: r.action,
      detail: r.detail,
      actorId: r.actor_id,
      actorName: r.actor_name,
      actorAvatar: r.actor_avatar,
      createdAt: r.created_at,
    })),
  }
}
