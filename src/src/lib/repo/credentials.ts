import crypto from 'node:crypto'
import {
  decryptPayload,
  encryptPayload,
  evaluatePasswordStrength,
} from '#/lib/crypto'
import { getDb } from '#/lib/db'
import { evaluateExpiry } from '#/lib/expiry'
import { getAccessibleVaultRoles, resolveUserVaultRole } from '#/lib/repo/vaults'
import type {
  AuthUser,
  CredentialMeta,
  CredentialType,
  PasswordStrength,
  SecretPayload,
  VaultRole,
} from '#/lib/types'

interface CredentialJoinRow {
  id: string
  vault_id: string
  vault_name: string
  vault_color: string
  type: CredentialType
  title: string
  username: string
  url: string
  host: string
  port: string
  tags_json: string
  has_totp: number
  has_password: number
  has_api_key: number
  has_private_key: number
  has_certificate: number
  has_notes: number
  password_strength: PasswordStrength
  expires_at: string | null
  remind_days: number
  secret_ciphertext: string
  created_by: number | null
  updated_by: number | null
  created_at: string
  updated_at: string
}

function parseTags(json: string): Array<string> {
  try {
    const parsed = JSON.parse(json)
    if (Array.isArray(parsed)) {
      return parsed
        .map((s) => String(s).trim())
        .filter((s) => s.length > 0)
        .slice(0, 12)
    }
  } catch {
    // ignore
  }
  return []
}

function toMeta(row: CredentialJoinRow, myRole: VaultRole): CredentialMeta {
  const exp = evaluateExpiry(row.expires_at, row.remind_days)
  return {
    id: row.id,
    vaultId: row.vault_id,
    vaultName: row.vault_name,
    vaultColor: row.vault_color,
    myRole,
    type: row.type,
    title: row.title,
    username: row.username,
    url: row.url,
    host: row.host,
    port: row.port,
    tags: parseTags(row.tags_json),
    hasTotp: row.has_totp === 1,
    hasPassword: row.has_password === 1,
    hasApiKey: row.has_api_key === 1,
    hasPrivateKey: row.has_private_key === 1,
    hasCertificate: row.has_certificate === 1,
    hasNotes: row.has_notes === 1,
    passwordStrength: row.password_strength,
    expiresAt: row.expires_at,
    remindDays: row.remind_days,
    expiryStatus: exp.status,
    daysLeft: exp.daysLeft,
    createdBy: row.created_by,
    updatedBy: row.updated_by,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  }
}

/**
 * 查询凭据元数据列表：绝不查询或返回任何明文敏感字段！
 */
export function listCredentialsMeta(
  user: AuthUser,
  params?: {
    vaultId?: string
    type?: string
    filter?: string
    keyword?: string
  },
): {
  items: Array<CredentialMeta>
  total: number
  counts: { all: number; totp: number; expiring: number }
} {
  const roleMap = getAccessibleVaultRoles(user)
  if (roleMap.size === 0) {
    return { items: [], total: 0, counts: { all: 0, totp: 0, expiring: 0 } }
  }

  const db = getDb()
  const rows = db
    .prepare(
      `SELECT c.id, c.vault_id, v.name AS vault_name, v.color AS vault_color,
              c.type, c.title, c.username, c.url, c.host, c.port, c.tags_json,
              c.has_totp, c.has_password, c.has_api_key, c.has_private_key,
              c.has_certificate, c.has_notes, c.password_strength,
              c.expires_at, c.remind_days, '' AS secret_ciphertext,
              c.created_by, c.updated_by, c.created_at, c.updated_at
       FROM credentials c
       JOIN vaults v ON v.id = c.vault_id
       ORDER BY c.updated_at DESC`,
    )
    .all() as Array<CredentialJoinRow>

  const accessible: Array<CredentialMeta> = []
  for (const r of rows) {
    const role = roleMap.get(r.vault_id)
    if (!role) continue
    accessible.push(toMeta(r, role))
  }

  const byVault =
    params?.vaultId && params.vaultId !== 'all'
      ? accessible.filter((item) => item.vaultId === params.vaultId)
      : accessible

  const counts = {
    all: byVault.length,
    totp: byVault.filter((i) => i.hasTotp).length,
    expiring: byVault.filter(
      (i) => i.expiryStatus === 'expiring' || i.expiryStatus === 'expired',
    ).length,
  }

  const kw = (params?.keyword ?? '').trim().toLowerCase()
  const filtered = byVault.filter((item) => {
    if (params?.type && params.type !== 'all' && item.type !== params.type) {
      return false
    }
    if (params?.filter === 'totp' && !item.hasTotp) return false
    if (
      params?.filter === 'expiring' &&
      item.expiryStatus !== 'expiring' &&
      item.expiryStatus !== 'expired'
    ) {
      return false
    }
    if (kw) {
      const hay =
        `${item.title} ${item.username} ${item.url} ${item.host} ${item.vaultName} ${item.tags.join(' ')}`.toLowerCase()
      if (!hay.includes(kw)) return false
    }
    return true
  })

  return { items: filtered, total: filtered.length, counts }
}

export function getCredentialRowWithVault(
  itemId: string,
): CredentialJoinRow | null {
  const db = getDb()
  return (
    (db
      .prepare(
        `SELECT c.*, v.name AS vault_name, v.color AS vault_color
         FROM credentials c
         JOIN vaults v ON v.id = c.vault_id
         WHERE c.id = ?`,
      )
      .get(itemId) as CredentialJoinRow | undefined) ?? null
  )
}

export function getCredentialMetaForUser(
  user: AuthUser,
  itemId: string,
): { meta: CredentialMeta; role: VaultRole } | 'not_found' | 'forbidden' {
  const row = getCredentialRowWithVault(itemId)
  if (!row) return 'not_found'
  const role = resolveUserVaultRole(user, row.vault_id)
  if (!role) return 'forbidden'
  return { meta: toMeta(row, role), role }
}

export function createCredential(input: {
  vaultId: string
  type: CredentialType
  title: string
  username?: string
  url?: string
  host?: string
  port?: string
  tags?: Array<string>
  expiresAt?: string | null
  remindDays?: number
  secrets: SecretPayload
  actor: AuthUser
}): CredentialMeta {
  const db = getDb()
  const id = `cred_${crypto.randomBytes(6).toString('hex')}`
  const nowIso = new Date().toISOString()

  const ciphertext = encryptPayload(input.secrets, id)
  const strength = evaluatePasswordStrength(
    input.secrets.password || input.secrets.apiKey,
  )
  const cleanTags = (input.tags ?? [])
    .map((t) => t.trim())
    .filter((t) => t.length > 0)
    .slice(0, 12)
  const remindDays = Math.max(
    1,
    Math.min(365, Math.floor(input.remindDays ?? 14)),
  )
  const expiresAt = input.expiresAt?.trim() ? input.expiresAt.trim() : null

  db.prepare(
    `INSERT INTO credentials (
       id, vault_id, type, title, username, url, host, port, tags_json,
       has_totp, has_password, has_api_key, has_private_key, has_certificate, has_notes,
       password_strength, expires_at, remind_days, secret_ciphertext,
       created_by, updated_by, created_at, updated_at
     ) VALUES (
       ?, ?, ?, ?, ?, ?, ?, ?, ?,
       ?, ?, ?, ?, ?, ?,
       ?, ?, ?, ?,
       ?, ?, ?, ?
     )`,
  ).run(
    id,
    input.vaultId,
    input.type,
    input.title.trim(),
    (input.username ?? '').trim(),
    (input.url ?? '').trim(),
    (input.host ?? '').trim(),
    (input.port ?? '').trim(),
    JSON.stringify(cleanTags),
    input.secrets.totpSecret?.trim() ? 1 : 0,
    input.secrets.password ? 1 : 0,
    input.secrets.apiKey ? 1 : 0,
    input.secrets.privateKey ? 1 : 0,
    input.secrets.certificate ? 1 : 0,
    input.secrets.notes ? 1 : 0,
    strength,
    expiresAt,
    remindDays,
    ciphertext,
    input.actor.userid,
    input.actor.userid,
    nowIso,
    nowIso,
  )

  const row = getCredentialRowWithVault(id)!
  const role = resolveUserVaultRole(input.actor, input.vaultId) ?? 'editor'
  return toMeta(row, role)
}

export function updateCredential(
  itemId: string,
  patch: {
    vaultId?: string
    type?: CredentialType
    title?: string
    username?: string
    url?: string
    host?: string
    port?: string
    tags?: Array<string>
    expiresAt?: string | null
    remindDays?: number
    /** 仅传入需要更新的敏感字段；传 null 表示清空，不传/undefined 表示保留原加密值 */
    secrets?: Partial<{
      [K in keyof SecretPayload]: string | null
    }>
  },
  actor: AuthUser,
): CredentialMeta | null {
  const existing = getCredentialRowWithVault(itemId)
  if (!existing) return null

  const currentSecrets = decryptPayload(existing.secret_ciphertext, itemId)
  const nextSecrets: SecretPayload = { ...currentSecrets }

  if (patch.secrets) {
    const keys: Array<keyof SecretPayload> = [
      'password',
      'apiKey',
      'totpSecret',
      'privateKey',
      'certificate',
      'passphrase',
      'notes',
    ]
    for (const k of keys) {
      const val = patch.secrets[k]
      if (val === null) {
        delete nextSecrets[k]
      } else if (typeof val === 'string') {
        if (val.length === 0) delete nextSecrets[k]
        else nextSecrets[k] = val
      }
    }
  }

  const ciphertext = encryptPayload(nextSecrets, itemId)
  const strength = evaluatePasswordStrength(
    nextSecrets.password || nextSecrets.apiKey,
  )

  const nowIso = new Date().toISOString()
  const vaultId = patch.vaultId ?? existing.vault_id
  const type = patch.type ?? existing.type
  const title = patch.title !== undefined ? patch.title.trim() : existing.title
  const username =
    patch.username !== undefined ? patch.username.trim() : existing.username
  const url = patch.url !== undefined ? patch.url.trim() : existing.url
  const host = patch.host !== undefined ? patch.host.trim() : existing.host
  const port = patch.port !== undefined ? patch.port.trim() : existing.port
  const tagsJson =
    patch.tags !== undefined
      ? JSON.stringify(
          patch.tags
            .map((t) => t.trim())
            .filter((t) => t.length > 0)
            .slice(0, 12),
        )
      : existing.tags_json
  const expiresAt =
    patch.expiresAt !== undefined
      ? patch.expiresAt?.trim() || null
      : existing.expires_at
  const remindDays =
    patch.remindDays !== undefined
      ? Math.max(1, Math.min(365, Math.floor(patch.remindDays)))
      : existing.remind_days

  const resetReminder = expiresAt !== existing.expires_at

  const db = getDb()
  db.prepare(
    `UPDATE credentials SET
       vault_id = ?, type = ?, title = ?, username = ?, url = ?, host = ?, port = ?,
       tags_json = ?,
       has_totp = ?, has_password = ?, has_api_key = ?, has_private_key = ?,
       has_certificate = ?, has_notes = ?, password_strength = ?,
       expires_at = ?, remind_days = ?,
       last_reminded_at = CASE WHEN ? THEN NULL ELSE last_reminded_at END,
       last_expired_reminded_at = CASE WHEN ? THEN NULL ELSE last_expired_reminded_at END,
       secret_ciphertext = ?, updated_by = ?, updated_at = ?
     WHERE id = ?`,
  ).run(
    vaultId,
    type,
    title,
    username,
    url,
    host,
    port,
    tagsJson,
    nextSecrets.totpSecret?.trim() ? 1 : 0,
    nextSecrets.password ? 1 : 0,
    nextSecrets.apiKey ? 1 : 0,
    nextSecrets.privateKey ? 1 : 0,
    nextSecrets.certificate ? 1 : 0,
    nextSecrets.notes ? 1 : 0,
    strength,
    expiresAt,
    remindDays,
    resetReminder ? 1 : 0,
    resetReminder ? 1 : 0,
    ciphertext,
    actor.userid,
    nowIso,
    itemId,
  )

  const updated = getCredentialRowWithVault(itemId)!
  const role = resolveUserVaultRole(actor, updated.vault_id) ?? 'editor'
  return toMeta(updated, role)
}

export function deleteCredential(itemId: string): boolean {
  const db = getDb()
  const res = db.prepare('DELETE FROM credentials WHERE id = ?').run(itemId)
  return res.changes > 0
}

export function revealCredentialSecret(itemId: string): SecretPayload | null {
  const row = getCredentialRowWithVault(itemId)
  if (!row) return null
  return decryptPayload(row.secret_ciphertext, itemId)
}
