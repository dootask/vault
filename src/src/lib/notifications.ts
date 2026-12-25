import { getConfiguredAdminIds } from '#/lib/auth'
import { getDb } from '#/lib/db'
import {
  buildOpenCredentialCard,
  getKnownAdminIds,
  notifyUser,
  syncUserBadge,
} from '#/lib/dootask-server'
import { evaluateExpiry } from '#/lib/expiry'
import {
  countExpiringItemsForUserId,
  getVaultManagerUserIds,
} from '#/lib/repo/vaults'

const REMIND_COOLDOWN_MS = 24 * 60 * 60 * 1000

function getVaultAlertRecipients(vaultId: string): Array<number> {
  const ids = new Set<number>([
    ...getVaultManagerUserIds(vaultId),
    ...getConfiguredAdminIds(),
    ...getKnownAdminIds(),
  ])
  return Array.from(ids)
    .filter((id) => Number.isInteger(id) && id > 0)
    .slice(0, 20)
}

export async function refreshManagerBadges(
  extraUserIds: Array<number> = [],
): Promise<void> {
  const db = getDb()
  const adminIds = new Set<number>([
    ...getConfiguredAdminIds(),
    ...getKnownAdminIds(),
  ])
  const memberRows = db
    .prepare(
      `SELECT DISTINCT target_id FROM vault_members
       WHERE target_type = 'user' AND role IN ('admin', 'editor')`,
    )
    .all() as Array<{ target_id: number }>

  const allUserIds = new Set<number>([
    ...adminIds,
    ...memberRows.map((r) => r.target_id),
    ...extraUserIds.filter((id) => Number.isInteger(id) && id > 0),
  ])

  for (const uid of allUserIds) {
    try {
      const count = countExpiringItemsForUserId(uid, adminIds.has(uid))
      await syncUserBadge(uid, count)
    } catch {
      // ignore badge sync errors
    }
  }
}

interface ScanCredRow {
  id: string
  vault_id: string
  vault_name: string
  title: string
  type: string
  expires_at: string | null
  remind_days: number
  last_reminded_at: string | null
  last_expired_reminded_at: string | null
}

/**
 * 定时扫描即将到期与已过期的凭据，通过机器人推送不含任何敏感明文的轮换预警卡片。
 */
export async function runExpiryScan(
  nowMs = Date.now(),
): Promise<{ scanned: number; expiringAlerts: number; expiredAlerts: number }> {
  const db = getDb()
  const rows = db
    .prepare(
      `SELECT c.id, c.vault_id, v.name AS vault_name, c.title, c.type,
              c.expires_at, c.remind_days,
              c.last_reminded_at, c.last_expired_reminded_at
       FROM credentials c
       JOIN vaults v ON v.id = c.vault_id
       WHERE c.expires_at IS NOT NULL`,
    )
    .all() as Array<ScanCredRow>

  const nowIso = new Date(nowMs).toISOString()
  let expiringAlerts = 0
  let expiredAlerts = 0

  for (const row of rows) {
    const exp = evaluateExpiry(row.expires_at, row.remind_days, nowMs)
    const recipients = getVaultAlertRecipients(row.vault_id)
    if (recipients.length === 0) continue

    if (exp.status === 'expired') {
      const last = row.last_expired_reminded_at
        ? Date.parse(row.last_expired_reminded_at)
        : 0
      if (last && nowMs - last < REMIND_COOLDOWN_MS) continue

      db.prepare(
        'UPDATE credentials SET last_expired_reminded_at = ? WHERE id = ?',
      ).run(nowIso, row.id)
      expiredAlerts += 1

      const overdueDays = Math.abs(exp.daysLeft ?? 0)
      const md = [
        `**【密钥已过期】${row.title}**`,
        `- **所属保险库**：${row.vault_name}`,
        `- **到期日期**：${row.expires_at}（已过期 ${overdueDays} 天）`,
        `- **安全建议**：请尽快登录对应平台完成轮换并更新保险箱记录`,
        '',
        buildOpenCredentialCard(row.id, '查看凭据并安排轮换'),
      ].join('\n')

      for (const uid of recipients) {
        await notifyUser(uid, md, null)
      }
    } else if (exp.status === 'expiring') {
      const last = row.last_reminded_at ? Date.parse(row.last_reminded_at) : 0
      if (last && nowMs - last < REMIND_COOLDOWN_MS) continue

      db.prepare(
        'UPDATE credentials SET last_reminded_at = ? WHERE id = ?',
      ).run(nowIso, row.id)
      expiringAlerts += 1

      const md = [
        `**【密钥即将到期】${row.title}**`,
        `- **所属保险库**：${row.vault_name}`,
        `- **到期日期**：${row.expires_at}（剩余 ${exp.daysLeft ?? 0} 天）`,
        `- **安全建议**：建议提前完成证书/密钥轮换，避免业务中断`,
        '',
        buildOpenCredentialCard(row.id, '查看凭据并创建轮换任务'),
      ].join('\n')

      for (const uid of recipients) {
        await notifyUser(uid, md, null)
      }
    }
  }

  if (expiringAlerts > 0 || expiredAlerts > 0) {
    await refreshManagerBadges()
  }

  return {
    scanned: rows.length,
    expiringAlerts,
    expiredAlerts,
  }
}

export async function sendTestExpiryReminder(
  userid: number,
  operatorToken: string | null,
): Promise<boolean> {
  const md = [
    '**【测试提醒】密钥保险箱轮换预警通道正常**',
    '- **加密状态**：AES-256-GCM 服务端加密运行中',
    '- **提醒策略**：系统定时扫描即将到期与已过期凭据，推送卡片绝不含任何明文密钥',
    '',
    buildOpenCredentialCard(null, '打开密钥保险箱'),
  ].join('\n')
  return notifyUser(userid, md, operatorToken)
}
