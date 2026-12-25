import { z } from 'zod'
import {
  badRequest,
  forbidden,
  notFound,
  readJson,
  requireUser,
  roleAtLeast,
  tokenFrom,
} from '#/lib/auth'
import { getMasterKeyStatus } from '#/lib/crypto'
import {
  ensureBot,
  getBotConfig,
  listDooTaskDepartments,
  recordKnownAdminId,
  syncUserBadge,
} from '#/lib/dootask-server'
import {
  refreshManagerBadges,
  sendTestExpiryReminder,
} from '#/lib/notifications'
import { listAuditLogs, writeAuditLog } from '#/lib/repo/audit'
import {
  createCredential,
  deleteCredential,
  getCredentialMetaForUser,
  getCredentialRowWithVault,
  listCredentialsMeta,
  revealCredentialSecret,
  updateCredential,
} from '#/lib/repo/credentials'
import {
  countUserManagedExpiringItems,
  createVault,
  deleteVault,
  getVaultById,
  listAccessibleVaults,
  listVaultMembers,
  removeVaultMember,
  resolveUserVaultRole,
  updateVault,
  upsertVaultMember,
} from '#/lib/repo/vaults'
import { generateTotp, isValidTotpInput } from '#/lib/totp'
import type { SecretPayload } from '#/lib/types'

const vaultCreateSchema = z.object({
  name: z.string().trim().min(1, '保险库名称不能为空').max(60),
  description: z.string().trim().max(240).optional(),
  color: z
    .string()
    .trim()
    .regex(/^#[0-9a-fA-F]{6}$/)
    .optional(),
})

const vaultPatchSchema = z.object({
  name: z.string().trim().min(1).max(60).optional(),
  description: z.string().trim().max(240).optional(),
  color: z
    .string()
    .trim()
    .regex(/^#[0-9a-fA-F]{6}$/)
    .optional(),
})

const memberUpsertSchema = z.object({
  targetType: z.enum(['user', 'department']),
  targetId: z.number().int().positive(),
  targetName: z.string().trim().min(1).max(80),
  targetAvatar: z.string().trim().max(300).optional(),
  role: z.enum(['viewer', 'editor', 'admin']),
})

const credentialTypeEnum = z.enum([
  'login',
  'api_key',
  'server',
  'ssl_cert',
  'secure_note',
])

const credentialCreateSchema = z.object({
  vaultId: z.string().trim().min(1),
  type: credentialTypeEnum,
  title: z.string().trim().min(1, '凭据名称不能为空').max(120),
  username: z.string().trim().max(160).optional(),
  url: z.string().trim().max(500).optional(),
  host: z.string().trim().max(200).optional(),
  port: z.string().trim().max(20).optional(),
  tags: z.array(z.string().trim().max(32)).max(12).optional(),
  expiresAt: z
    .string()
    .trim()
    .regex(/^\d{4}-\d{2}-\d{2}$/, '到期日期格式需为 YYYY-MM-DD')
    .nullable()
    .optional()
    .or(z.literal('')),
  remindDays: z.number().int().min(1).max(365).optional(),
  secrets: z
    .object({
      password: z.string().max(4096).optional(),
      apiKey: z.string().max(8192).optional(),
      totpSecret: z.string().max(1024).optional(),
      privateKey: z.string().max(32768).optional(),
      certificate: z.string().max(32768).optional(),
      passphrase: z.string().max(4096).optional(),
      notes: z.string().max(32768).optional(),
    })
    .optional(),
})

const credentialPatchSchema = z.object({
  vaultId: z.string().trim().min(1).optional(),
  type: credentialTypeEnum.optional(),
  title: z.string().trim().min(1).max(120).optional(),
  username: z.string().trim().max(160).optional(),
  url: z.string().trim().max(500).optional(),
  host: z.string().trim().max(200).optional(),
  port: z.string().trim().max(20).optional(),
  tags: z.array(z.string().trim().max(32)).max(12).optional(),
  expiresAt: z
    .string()
    .trim()
    .regex(/^\d{4}-\d{2}-\d{2}$/)
    .nullable()
    .optional()
    .or(z.literal('')),
  remindDays: z.number().int().min(1).max(365).optional(),
  secrets: z
    .object({
      password: z.string().max(4096).nullable().optional(),
      apiKey: z.string().max(8192).nullable().optional(),
      totpSecret: z.string().max(1024).nullable().optional(),
      privateKey: z.string().max(32768).nullable().optional(),
      certificate: z.string().max(32768).nullable().optional(),
      passphrase: z.string().max(4096).nullable().optional(),
      notes: z.string().max(32768).nullable().optional(),
    })
    .optional(),
})

const revealSchema = z.object({
  action: z.enum(['view', 'copy']).optional(),
  field: z.string().trim().max(40).optional(),
})

const totpSchema = z.object({
  action: z.enum(['totp', 'copy']).optional(),
})

// ---- GET /api/me ----
export async function handleGetMe(request: Request): Promise<Response> {
  const user = await requireUser(request)
  if (user instanceof Response) return user

  if (user.isGlobalAdmin) {
    recordKnownAdminId(user.userid)
    const tok = tokenFrom(request)
    if (tok && !getBotConfig().token) {
      void ensureBot(tok)
    }
  }

  const vaults = listAccessibleVaults(user)
  const expiringBadgeCount = countUserManagedExpiringItems(user)
  const canViewAudit =
    user.isGlobalAdmin || vaults.some((v) => v.myRole === 'admin')

  // 后台异步对齐当前用户菜单角标
  void syncUserBadge(user.userid, expiringBadgeCount)

  return Response.json({
    user,
    version: process.env.VAULT_VERSION || '0.1.0',
    vaults,
    expiringBadgeCount,
    canViewAudit,
    botReady: Boolean(getBotConfig().token),
    encryption: {
      algorithm: 'AES-256-GCM',
      ...getMasterKeyStatus(),
    },
  })
}

// ---- Vaults ----
export async function handleListVaults(request: Request): Promise<Response> {
  const user = await requireUser(request)
  if (user instanceof Response) return user
  return Response.json({ vaults: listAccessibleVaults(user) })
}

export async function handleCreateVault(request: Request): Promise<Response> {
  const user = await requireUser(request)
  if (user instanceof Response) return user
  if (!user.isGlobalAdmin) {
    return forbidden('仅保险箱管理员可创建新保险库')
  }

  const raw = await readJson(request)
  const parsed = vaultCreateSchema.safeParse(raw)
  if (!parsed.success) {
    return badRequest(parsed.error.issues[0]?.message || '参数无效')
  }

  const vault = createVault({
    ...parsed.data,
    createdBy: user.userid,
  })
  writeAuditLog({
    vaultId: vault.id,
    vaultName: vault.name,
    action: 'vault_create',
    detail: `创建保险库「${vault.name}」`,
    actor: user,
  })

  return Response.json(
    { vault, vaults: listAccessibleVaults(user) },
    { status: 201 },
  )
}

export async function handlePatchVault(
  request: Request,
  vaultId: string,
): Promise<Response> {
  const user = await requireUser(request)
  if (user instanceof Response) return user

  const existing = getVaultById(vaultId)
  if (!existing) return notFound('保险库不存在')
  const role = resolveUserVaultRole(user, vaultId)
  if (!roleAtLeast(role, 'admin')) {
    return forbidden('仅保险库管理员可修改保险库设置')
  }

  const raw = await readJson(request)
  const parsed = vaultPatchSchema.safeParse(raw)
  if (!parsed.success) {
    return badRequest(parsed.error.issues[0]?.message || '参数无效')
  }

  const updated = updateVault(vaultId, parsed.data)
  if (!updated) return notFound('保险库不存在')

  writeAuditLog({
    vaultId: updated.id,
    vaultName: updated.name,
    action: 'vault_update',
    detail: `更新保险库信息「${updated.name}」`,
    actor: user,
  })

  return Response.json({
    vault: updated,
    vaults: listAccessibleVaults(user),
  })
}

export async function handleDeleteVault(
  request: Request,
  vaultId: string,
): Promise<Response> {
  const user = await requireUser(request)
  if (user instanceof Response) return user

  const existing = getVaultById(vaultId)
  if (!existing) return notFound('保险库不存在')
  const role = resolveUserVaultRole(user, vaultId)
  if (!roleAtLeast(role, 'admin')) {
    return forbidden('仅保险库管理员可删除保险库')
  }

  deleteVault(vaultId)
  writeAuditLog({
    vaultId: existing.id,
    vaultName: existing.name,
    action: 'vault_delete',
    detail: `删除保险库「${existing.name}」及其全部凭据`,
    actor: user,
  })
  void refreshManagerBadges([user.userid])

  return Response.json({
    deleted: true,
    vaults: listAccessibleVaults(user),
  })
}

// ---- Vault Members ----
export async function handleListVaultMembers(
  request: Request,
  vaultId: string,
): Promise<Response> {
  const user = await requireUser(request)
  if (user instanceof Response) return user

  const existing = getVaultById(vaultId)
  if (!existing) return notFound('保险库不存在')
  const role = resolveUserVaultRole(user, vaultId)
  if (!roleAtLeast(role, 'admin')) {
    return forbidden('仅保险库管理员可查看成员权限列表')
  }

  return Response.json({ members: listVaultMembers(vaultId) })
}

export async function handleUpsertVaultMember(
  request: Request,
  vaultId: string,
): Promise<Response> {
  const user = await requireUser(request)
  if (user instanceof Response) return user

  const existing = getVaultById(vaultId)
  if (!existing) return notFound('保险库不存在')
  const role = resolveUserVaultRole(user, vaultId)
  if (!roleAtLeast(role, 'admin')) {
    return forbidden('仅保险库管理员可配置成员与部门权限')
  }

  const raw = await readJson(request)
  const parsed = memberUpsertSchema.safeParse(raw)
  if (!parsed.success) {
    return badRequest(parsed.error.issues[0]?.message || '参数无效')
  }

  const member = upsertVaultMember({
    vaultId,
    ...parsed.data,
    addedBy: user.userid,
  })

  const targetKind = member.targetType === 'department' ? '部门' : '成员'
  writeAuditLog({
    vaultId: existing.id,
    vaultName: existing.name,
    action: 'member_change',
    detail: `授予${targetKind}「${member.targetName}」角色 ${member.role}`,
    actor: user,
  })

  if (member.targetType === 'user') {
    void refreshManagerBadges([member.targetId])
  }

  return Response.json(
    { member, members: listVaultMembers(vaultId) },
    { status: 201 },
  )
}

export async function handleRemoveVaultMember(
  request: Request,
  vaultId: string,
  memberId: string,
): Promise<Response> {
  const user = await requireUser(request)
  if (user instanceof Response) return user

  const existing = getVaultById(vaultId)
  if (!existing) return notFound('保险库不存在')
  const role = resolveUserVaultRole(user, vaultId)
  if (!roleAtLeast(role, 'admin')) {
    return forbidden('仅保险库管理员可移除授权')
  }

  const removed = removeVaultMember(vaultId, memberId)
  if (!removed) return notFound('授权记录不存在')

  const targetKind = removed.targetType === 'department' ? '部门' : '成员'
  writeAuditLog({
    vaultId: existing.id,
    vaultName: existing.name,
    action: 'member_change',
    detail: `移除${targetKind}「${removed.targetName}」（原角色 ${removed.role}）`,
    actor: user,
  })

  if (removed.targetType === 'user') {
    void refreshManagerBadges([removed.targetId])
  }

  return Response.json({
    deleted: true,
    members: listVaultMembers(vaultId),
  })
}

// ---- DooTask Departments ----
export async function handleListDepartments(
  request: Request,
): Promise<Response> {
  const user = await requireUser(request)
  if (user instanceof Response) return user
  const departments = await listDooTaskDepartments(tokenFrom(request))
  return Response.json({ departments })
}

// ---- Credentials ----
export async function handleListItems(request: Request): Promise<Response> {
  const user = await requireUser(request)
  if (user instanceof Response) return user

  const url = new URL(request.url)
  const vaultId = url.searchParams.get('vaultId') || undefined
  const type = url.searchParams.get('type') || undefined
  const filter = url.searchParams.get('filter') || undefined
  const keyword = url.searchParams.get('keyword') || undefined

  if (vaultId && vaultId !== 'all') {
    const existing = getVaultById(vaultId)
    if (!existing) return notFound('保险库不存在')
    const role = resolveUserVaultRole(user, vaultId)
    if (!role) return forbidden('无权访问该保险库')
  }

  return Response.json(
    listCredentialsMeta(user, { vaultId, type, filter, keyword }),
  )
}

export async function handleCreateItem(request: Request): Promise<Response> {
  const user = await requireUser(request)
  if (user instanceof Response) return user

  const raw = await readJson(request)
  const parsed = credentialCreateSchema.safeParse(raw)
  if (!parsed.success) {
    return badRequest(parsed.error.issues[0]?.message || '参数无效')
  }

  const vault = getVaultById(parsed.data.vaultId)
  if (!vault) return notFound('目标保险库不存在')

  const role = resolveUserVaultRole(user, vault.id)
  if (!roleAtLeast(role, 'editor')) {
    return forbidden('需要保险库编辑或管理员权限才能新建凭据')
  }

  const secrets: SecretPayload = parsed.data.secrets ?? {}
  if (secrets.totpSecret?.trim() && !isValidTotpInput(secrets.totpSecret)) {
    return badRequest('TOTP 密钥格式无效，请输入合法的 Base32 Secret 或 otpauth://totp/ URI')
  }

  const item = createCredential({
    vaultId: vault.id,
    type: parsed.data.type,
    title: parsed.data.title,
    username: parsed.data.username,
    url: parsed.data.url,
    host: parsed.data.host,
    port: parsed.data.port,
    tags: parsed.data.tags,
    expiresAt: parsed.data.expiresAt || null,
    remindDays: parsed.data.remindDays,
    secrets,
    actor: user,
  })

  writeAuditLog({
    vaultId: vault.id,
    vaultName: vault.name,
    itemId: item.id,
    itemTitle: item.title,
    action: 'create',
    detail: `新增凭据（类型：${item.type}${item.hasTotp ? '，含 2FA' : ''}）`,
    actor: user,
  })
  void refreshManagerBadges([user.userid])

  return Response.json({ item }, { status: 201 })
}

export async function handleGetItem(
  request: Request,
  itemId: string,
): Promise<Response> {
  const user = await requireUser(request)
  if (user instanceof Response) return user

  const res = getCredentialMetaForUser(user, itemId)
  if (res === 'not_found') return notFound('凭据不存在')
  if (res === 'forbidden') return forbidden('无权查看该凭据')

  return Response.json({ item: res.meta })
}

export async function handlePatchItem(
  request: Request,
  itemId: string,
): Promise<Response> {
  const user = await requireUser(request)
  if (user instanceof Response) return user

  const existing = getCredentialRowWithVault(itemId)
  if (!existing) return notFound('凭据不存在')

  const currentRole = resolveUserVaultRole(user, existing.vault_id)
  if (!roleAtLeast(currentRole, 'editor')) {
    return forbidden('需要保险库编辑或管理员权限才能修改凭据')
  }

  const raw = await readJson(request)
  const parsed = credentialPatchSchema.safeParse(raw)
  if (!parsed.success) {
    return badRequest(parsed.error.issues[0]?.message || '参数无效')
  }

  if (parsed.data.vaultId && parsed.data.vaultId !== existing.vault_id) {
    const targetVault = getVaultById(parsed.data.vaultId)
    if (!targetVault) return notFound('目标保险库不存在')
    const targetRole = resolveUserVaultRole(user, targetVault.id)
    if (!roleAtLeast(targetRole, 'editor')) {
      return forbidden('无权将凭据移动至目标保险库')
    }
  }

  if (
    typeof parsed.data.secrets?.totpSecret === 'string' &&
    parsed.data.secrets.totpSecret.trim() &&
    !isValidTotpInput(parsed.data.secrets.totpSecret)
  ) {
    return badRequest('TOTP 密钥格式无效，请输入合法的 Base32 Secret 或 otpauth://totp/ URI')
  }

  const updated = updateCredential(
    itemId,
    {
      ...parsed.data,
      expiresAt:
        parsed.data.expiresAt === ''
          ? null
          : parsed.data.expiresAt,
    },
    user,
  )
  if (!updated) return notFound('凭据不存在')

  writeAuditLog({
    vaultId: updated.vaultId,
    vaultName: updated.vaultName,
    itemId: updated.id,
    itemTitle: updated.title,
    action: 'update',
    detail: '更新凭据信息或密钥内容',
    actor: user,
  })
  void refreshManagerBadges([user.userid])

  return Response.json({ item: updated })
}

export async function handleDeleteItem(
  request: Request,
  itemId: string,
): Promise<Response> {
  const user = await requireUser(request)
  if (user instanceof Response) return user

  const existing = getCredentialRowWithVault(itemId)
  if (!existing) return notFound('凭据不存在')

  const role = resolveUserVaultRole(user, existing.vault_id)
  if (!roleAtLeast(role, 'admin')) {
    return forbidden('仅保险库管理员可删除凭据')
  }

  deleteCredential(itemId)
  writeAuditLog({
    vaultId: existing.vault_id,
    vaultName: existing.vault_name,
    itemId: existing.id,
    itemTitle: existing.title,
    action: 'delete',
    detail: `删除凭据「${existing.title}」`,
    actor: user,
  })
  void refreshManagerBadges([user.userid])

  return Response.json({ deleted: true })
}

/**
 * 显式查看/复制敏感明文：校验权限 → 服务端解密 → 同步写入不可篡改审计日志 → 返回
 */
export async function handleRevealItem(
  request: Request,
  itemId: string,
): Promise<Response> {
  const user = await requireUser(request)
  if (user instanceof Response) return user

  const res = getCredentialMetaForUser(user, itemId)
  if (res === 'not_found') return notFound('凭据不存在')
  if (res === 'forbidden') return forbidden('无权解密查看该凭据')

  const raw = await readJson(request).catch(() => ({}))
  const parsed = revealSchema.safeParse(raw ?? {})
  const action = parsed.success ? (parsed.data.action ?? 'view') : 'view'
  const field = parsed.success ? parsed.data.field : undefined

  const secrets = revealCredentialSecret(itemId)
  if (!secrets) return notFound('凭据不存在')

  const detail =
    action === 'copy'
      ? `复制敏感字段${field ? `（${field}）` : ''}`
      : `显式解密查看敏感字段${field ? `（${field}）` : ''}`

  // 同步写入不可篡改审计日志
  writeAuditLog({
    vaultId: res.meta.vaultId,
    vaultName: res.meta.vaultName,
    itemId: res.meta.id,
    itemTitle: res.meta.title,
    action,
    detail,
    actor: user,
  })

  return Response.json({
    itemId: res.meta.id,
    secrets,
    auditedAt: new Date().toISOString(),
  })
}

/**
 * 共享 TOTP 动态验证码计算：校验权限 → 解密 TOTP Secret → 计算 RFC 6238 动态码 → 同步写审计日志
 */
export async function handleItemTotp(
  request: Request,
  itemId: string,
): Promise<Response> {
  const user = await requireUser(request)
  if (user instanceof Response) return user

  const res = getCredentialMetaForUser(user, itemId)
  if (res === 'not_found') return notFound('凭据不存在')
  if (res === 'forbidden') return forbidden('无权获取该凭据动态验证码')

  const secrets = revealCredentialSecret(itemId)
  if (!secrets?.totpSecret?.trim()) {
    return badRequest('该凭据未配置 TOTP 2FA 密钥', 'NO_TOTP')
  }

  const raw = await readJson(request).catch(() => ({}))
  const parsed = totpSchema.safeParse(raw ?? {})
  const action = parsed.success ? (parsed.data.action ?? 'totp') : 'totp'

  let totp
  try {
    totp = generateTotp(secrets.totpSecret)
  } catch {
    return badRequest('该凭据的 TOTP 密钥配置损坏，请重新编辑', 'INVALID_TOTP')
  }

  writeAuditLog({
    vaultId: res.meta.vaultId,
    vaultName: res.meta.vaultName,
    itemId: res.meta.id,
    itemTitle: res.meta.title,
    action,
    detail:
      action === 'copy'
        ? '复制 2FA 动态验证码（TOTP）'
        : '获取 2FA 动态验证码（TOTP）',
    actor: user,
  })

  return Response.json({
    itemId: res.meta.id,
    totp,
  })
}

// ---- Audit Logs ----
export async function handleListAudit(request: Request): Promise<Response> {
  const user = await requireUser(request)
  if (user instanceof Response) return user

  const vaults = listAccessibleVaults(user)
  const canView =
    user.isGlobalAdmin || vaults.some((v) => v.myRole === 'admin')
  if (!canView) {
    return forbidden('仅全局管理员或保险库管理员可查看审计日志')
  }

  const url = new URL(request.url)
  const vaultId = url.searchParams.get('vaultId') || undefined
  const action = url.searchParams.get('action') || undefined
  const keyword = url.searchParams.get('keyword') || undefined
  const limitRaw = Number.parseInt(url.searchParams.get('limit') || '100', 10)
  const limit = Number.isFinite(limitRaw) ? limitRaw : 100

  return Response.json(
    listAuditLogs(user, { vaultId, action, keyword, limit }),
  )
}

// ---- Test Notification ----
export async function handleTestNotify(request: Request): Promise<Response> {
  const user = await requireUser(request)
  if (user instanceof Response) return user

  const sent = await sendTestExpiryReminder(user.userid, tokenFrom(request))
  const count = countUserManagedExpiringItems(user)
  await syncUserBadge(user.userid, count)

  return Response.json({
    sent,
    botReady: Boolean(getBotConfig().token),
    badgeCount: count,
  })
}
