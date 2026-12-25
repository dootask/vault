import crypto from 'node:crypto'
import { maxRole, roleAtLeast } from '#/lib/auth'
import { getDb } from '#/lib/db'
import { evaluateExpiry } from '#/lib/expiry'
import type {
  AuthUser,
  MemberTargetType,
  VaultItem,
  VaultMember,
  VaultRole,
} from '#/lib/types'

interface VaultRow {
  id: string
  name: string
  description: string
  color: string
  created_by: number | null
  created_at: string
  updated_at: string
}

interface MemberRow {
  id: string
  vault_id: string
  target_type: MemberTargetType
  target_id: number
  target_name: string
  target_avatar: string
  role: VaultRole
  added_by: number | null
  created_at: string
}

/**
 * 解析用户在指定保险库中的最高有效角色（全局管理员 > 成员直授/部门授权最高角色）。
 * 未授权返回 null。
 */
export function resolveUserVaultRole(
  user: AuthUser,
  vaultId: string,
): VaultRole | null {
  if (user.isGlobalAdmin) return 'admin'
  const db = getDb()
  const rows = db
    .prepare(
      `SELECT target_type, target_id, role
       FROM vault_members
       WHERE vault_id = ?`,
    )
    .all(vaultId) as Array<{
    target_type: MemberTargetType
    target_id: number
    role: VaultRole
  }>

  const deptSet = new Set(user.departments)
  let best: VaultRole | null = null
  for (const row of rows) {
    if (row.target_type === 'user' && row.target_id === user.userid) {
      best = maxRole(best, row.role)
    } else if (
      row.target_type === 'department' &&
      deptSet.has(row.target_id)
    ) {
      best = maxRole(best, row.role)
    }
  }
  return best
}

export function getAccessibleVaultRoles(
  user: AuthUser,
): Map<string, VaultRole> {
  const db = getDb()
  const vaults = db
    .prepare('SELECT id FROM vaults ORDER BY created_at ASC')
    .all() as Array<{ id: string }>

  const map = new Map<string, VaultRole>()
  if (user.isGlobalAdmin) {
    for (const v of vaults) {
      map.set(v.id, 'admin')
    }
    return map
  }

  const allMembers = db
    .prepare('SELECT vault_id, target_type, target_id, role FROM vault_members')
    .all() as Array<{
    vault_id: string
    target_type: MemberTargetType
    target_id: number
    role: VaultRole
  }>

  const deptSet = new Set(user.departments)
  for (const m of allMembers) {
    const matched =
      (m.target_type === 'user' && m.target_id === user.userid) ||
      (m.target_type === 'department' && deptSet.has(m.target_id))
    if (!matched) continue
    const prev = map.get(m.vault_id) ?? null
    const next = maxRole(prev, m.role)
    if (next) map.set(m.vault_id, next)
  }
  return map
}

export function listAccessibleVaults(user: AuthUser): Array<VaultItem> {
  const db = getDb()
  const roleMap = getAccessibleVaultRoles(user)
  if (roleMap.size === 0) return []

  const rows = db
    .prepare('SELECT * FROM vaults ORDER BY created_at ASC')
    .all() as Array<VaultRow>

  const credRows = db
    .prepare('SELECT vault_id, expires_at, remind_days FROM credentials')
    .all() as Array<{
    vault_id: string
    expires_at: string | null
    remind_days: number
  }>

  const memberCounts = db
    .prepare(
      'SELECT vault_id, COUNT(*) AS cnt FROM vault_members GROUP BY vault_id',
    )
    .all() as Array<{ vault_id: string; cnt: number }>

  const memberCountMap = new Map(memberCounts.map((r) => [r.vault_id, r.cnt]))
  const itemCountMap = new Map<string, number>()
  const expiringCountMap = new Map<string, number>()

  for (const c of credRows) {
    itemCountMap.set(c.vault_id, (itemCountMap.get(c.vault_id) ?? 0) + 1)
    const exp = evaluateExpiry(c.expires_at, c.remind_days)
    if (exp.status === 'expiring' || exp.status === 'expired') {
      expiringCountMap.set(
        c.vault_id,
        (expiringCountMap.get(c.vault_id) ?? 0) + 1,
      )
    }
  }

  const list: Array<VaultItem> = []
  for (const row of rows) {
    const role = roleMap.get(row.id)
    if (!role) continue
    list.push({
      id: row.id,
      name: row.name,
      description: row.description,
      color: row.color,
      myRole: role,
      itemCount: itemCountMap.get(row.id) ?? 0,
      expiringCount: expiringCountMap.get(row.id) ?? 0,
      memberCount: memberCountMap.get(row.id) ?? 0,
      createdBy: row.created_by,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    })
  }
  return list
}

export function getVaultById(vaultId: string): VaultRow | null {
  const db = getDb()
  return (
    (db.prepare('SELECT * FROM vaults WHERE id = ?').get(vaultId) as
      | VaultRow
      | undefined) ?? null
  )
}

export function createVault(input: {
  name: string
  description?: string
  color?: string
  createdBy: number
}): VaultItem {
  const db = getDb()
  const nowIso = new Date().toISOString()
  const id = `v_${crypto.randomBytes(6).toString('hex')}`
  const name = input.name.trim()
  const description = (input.description ?? '').trim()
  const color = (input.color ?? '#84C56A').trim() || '#84C56A'

  db.prepare(
    `INSERT INTO vaults (id, name, description, color, created_by, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
  ).run(id, name, description, color, input.createdBy, nowIso, nowIso)

  return {
    id,
    name,
    description,
    color,
    myRole: 'admin',
    itemCount: 0,
    expiringCount: 0,
    memberCount: 0,
    createdBy: input.createdBy,
    createdAt: nowIso,
    updatedAt: nowIso,
  }
}

export function updateVault(
  vaultId: string,
  patch: { name?: string; description?: string; color?: string },
): VaultRow | null {
  const db = getDb()
  const existing = getVaultById(vaultId)
  if (!existing) return null

  const nowIso = new Date().toISOString()
  const name = patch.name !== undefined ? patch.name.trim() : existing.name
  const description =
    patch.description !== undefined
      ? patch.description.trim()
      : existing.description
  const color = patch.color !== undefined ? patch.color.trim() : existing.color

  db.prepare(
    `UPDATE vaults SET name = ?, description = ?, color = ?, updated_at = ?
     WHERE id = ?`,
  ).run(name, description, color, nowIso, vaultId)

  return getVaultById(vaultId)
}

export function deleteVault(vaultId: string): boolean {
  const db = getDb()
  const res = db.prepare('DELETE FROM vaults WHERE id = ?').run(vaultId)
  return res.changes > 0
}

export function listVaultMembers(vaultId: string): Array<VaultMember> {
  const db = getDb()
  const rows = db
    .prepare(
      `SELECT * FROM vault_members
       WHERE vault_id = ?
       ORDER BY target_type ASC, created_at ASC`,
    )
    .all(vaultId) as Array<MemberRow>

  return rows.map((r) => ({
    id: r.id,
    vaultId: r.vault_id,
    targetType: r.target_type,
    targetId: r.target_id,
    targetName: r.target_name,
    targetAvatar: r.target_avatar,
    role: r.role,
    addedBy: r.added_by,
    createdAt: r.created_at,
  }))
}

export function upsertVaultMember(input: {
  vaultId: string
  targetType: MemberTargetType
  targetId: number
  targetName: string
  targetAvatar?: string
  role: VaultRole
  addedBy: number
}): VaultMember {
  const db = getDb()
  const nowIso = new Date().toISOString()

  const existing = db
    .prepare(
      `SELECT id FROM vault_members
       WHERE vault_id = ? AND target_type = ? AND target_id = ?`,
    )
    .get(input.vaultId, input.targetType, input.targetId) as
    | { id: string }
    | undefined

  if (existing) {
    db.prepare(
      `UPDATE vault_members
       SET role = ?, target_name = ?, target_avatar = ?
       WHERE id = ?`,
    ).run(
      input.role,
      input.targetName.trim() || `#${input.targetId}`,
      input.targetAvatar ?? '',
      existing.id,
    )
    const row = db
      .prepare('SELECT * FROM vault_members WHERE id = ?')
      .get(existing.id) as MemberRow
    return {
      id: row.id,
      vaultId: row.vault_id,
      targetType: row.target_type,
      targetId: row.target_id,
      targetName: row.target_name,
      targetAvatar: row.target_avatar,
      role: row.role,
      addedBy: row.added_by,
      createdAt: row.created_at,
    }
  }

  const id = `vm_${crypto.randomBytes(6).toString('hex')}`
  db.prepare(
    `INSERT INTO vault_members (
       id, vault_id, target_type, target_id, target_name, target_avatar,
       role, added_by, created_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    id,
    input.vaultId,
    input.targetType,
    input.targetId,
    input.targetName.trim() || `#${input.targetId}`,
    input.targetAvatar ?? '',
    input.role,
    input.addedBy,
    nowIso,
  )

  return {
    id,
    vaultId: input.vaultId,
    targetType: input.targetType,
    targetId: input.targetId,
    targetName: input.targetName.trim() || `#${input.targetId}`,
    targetAvatar: input.targetAvatar ?? '',
    role: input.role,
    addedBy: input.addedBy,
    createdAt: nowIso,
  }
}

export function removeVaultMember(
  vaultId: string,
  memberId: string,
): VaultMember | null {
  const db = getDb()
  const row = db
    .prepare('SELECT * FROM vault_members WHERE id = ? AND vault_id = ?')
    .get(memberId, vaultId) as MemberRow | undefined
  if (!row) return null

  db.prepare('DELETE FROM vault_members WHERE id = ? AND vault_id = ?').run(
    memberId,
    vaultId,
  )
  return {
    id: row.id,
    vaultId: row.vault_id,
    targetType: row.target_type,
    targetId: row.target_id,
    targetName: row.target_name,
    targetAvatar: row.target_avatar,
    role: row.role,
    addedBy: row.added_by,
    createdAt: row.created_at,
  }
}

export function getVaultManagerUserIds(vaultId: string): Array<number> {
  const db = getDb()
  const rows = db
    .prepare(
      `SELECT target_id FROM vault_members
       WHERE vault_id = ? AND target_type = 'user' AND role IN ('admin', 'editor')`,
    )
    .all(vaultId) as Array<{ target_id: number }>
  return rows.map((r) => r.target_id)
}

export function countUserManagedExpiringItems(user: AuthUser): number {
  const vaults = listAccessibleVaults(user)
  let total = 0
  for (const v of vaults) {
    if (roleAtLeast(v.myRole, 'editor')) {
      total += v.expiringCount
    }
  }
  return total
}

export function countExpiringItemsForUserId(
  userid: number,
  isGlobalAdmin: boolean,
): number {
  const db = getDb()
  if (isGlobalAdmin) {
    const rows = db
      .prepare('SELECT expires_at, remind_days FROM credentials WHERE expires_at IS NOT NULL')
      .all() as Array<{ expires_at: string | null; remind_days: number }>
    return rows.filter((r) => {
      const s = evaluateExpiry(r.expires_at, r.remind_days).status
      return s === 'expiring' || s === 'expired'
    }).length
  }

  const managedVaults = db
    .prepare(
      `SELECT DISTINCT vault_id FROM vault_members
       WHERE target_type = 'user' AND target_id = ? AND role IN ('admin', 'editor')`,
    )
    .all(userid) as Array<{ vault_id: string }>
  if (managedVaults.length === 0) return 0

  const ids = new Set(managedVaults.map((v) => v.vault_id))
  const rows = db
    .prepare('SELECT vault_id, expires_at, remind_days FROM credentials WHERE expires_at IS NOT NULL')
    .all() as Array<{
    vault_id: string
    expires_at: string | null
    remind_days: number
  }>

  return rows.filter((r) => {
    if (!ids.has(r.vault_id)) return false
    const s = evaluateExpiry(r.expires_at, r.remind_days).status
    return s === 'expiring' || s === 'expired'
  }).length
}
