import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import {
  decryptPayload,
  decryptSecret,
  encryptPayload,
  encryptSecret,
  evaluatePasswordStrength,
  generateStrongPassword,
} from '#/lib/crypto'
import { getDb, resetDbForTesting } from '#/lib/db'
import {
  setBadgeSetterForTesting,
  setNotifySenderForTesting,
  setTokenVerifierForTesting,
  type VerifiedUser,
} from '#/lib/dootask-server'
import { evaluateExpiry } from '#/lib/expiry'
import {
  handleCreateItem,
  handleCreateVault,
  handleDeleteItem,
  handleGetItem,
  handleItemTotp,
  handleListAudit,
  handleListItems,
  handlePatchItem,
  handleRevealItem,
  handleUpsertVaultMember,
} from '#/lib/handlers/vault'
import { runExpiryScan } from '#/lib/notifications'
import { base32Decode, generateTotp, parseOtpAuthUri } from '#/lib/totp'

const ADMIN_USER: VerifiedUser = {
  userid: 1,
  nickname: '安全管理员',
  identity: ['admin'],
  departments: [1],
}

const OPS_VIEWER_USER: VerifiedUser = {
  userid: 20,
  nickname: '运维小王',
  identity: [],
  departments: [10], // 运维部门
}

const MEDIA_EDITOR_USER: VerifiedUser = {
  userid: 30,
  nickname: '运营小李',
  identity: [],
  departments: [20], // 新媒体部门
}

const OUTSIDER_USER: VerifiedUser = {
  userid: 99,
  nickname: '未授权成员',
  identity: [],
  departments: [99],
}

const TOKEN_MAP: Record<string, VerifiedUser> = {
  'tok-admin': ADMIN_USER,
  'tok-ops': OPS_VIEWER_USER,
  'tok-media': MEDIA_EDITOR_USER,
  'tok-outsider': OUTSIDER_USER,
}

function authedReq(
  url: string,
  token: string,
  options?: { method?: string; body?: unknown },
): Request {
  const headers: Record<string, string> = {
    Authorization: `Bearer ${token}`,
  }
  if (options?.body !== undefined) {
    headers['Content-Type'] = 'application/json'
  }
  return new Request(url, {
    method: options?.method ?? 'GET',
    headers,
    body:
      options?.body !== undefined ? JSON.stringify(options.body) : undefined,
  })
}

describe('AES-256-GCM encryption & tamper detection', () => {
  beforeEach(() => {
    process.env.VAULT_MASTER_KEY =
      'unit-test-master-key-0123456789abcdefghijklmnopqrstuvwxyzABCDEF'
  })

  it('encrypts with unique random IVs and decrypts cleanly', () => {
    const plain = 'S3cr3t!P@ssw0rd#2026'
    const c1 = encryptSecret(plain, 'cred:item-1')
    const c2 = encryptSecret(plain, 'cred:item-1')
    expect(c1).not.toBe(c2)
    expect(c1.startsWith('v1:')).toBe(true)
    expect(c1).not.toContain(plain)
    expect(decryptSecret(c1, 'cred:item-1')).toBe(plain)
    expect(decryptSecret(c2, 'cred:item-1')).toBe(plain)
  })

  it('detects ciphertext tampering, auth tag tampering, and AAD mismatch', () => {
    const env = encryptSecret('top-secret-api-key', 'cred:row-A')
    const parts = env.split(':')
    expect(parts).toHaveLength(4)

    // Flip a byte in ciphertext
    const ctBuf = Buffer.from(parts[3], 'base64')
    ctBuf[0] ^= 0xff
    const tamperedCt = `${parts[0]}:${parts[1]}:${parts[2]}:${ctBuf.toString('base64')}`
    expect(() => decryptSecret(tamperedCt, 'cred:row-A')).toThrow()

    // Flip a byte in AuthTag
    const tagBuf = Buffer.from(parts[2], 'base64')
    tagBuf[0] ^= 0x01
    const tamperedTag = `${parts[0]}:${parts[1]}:${tagBuf.toString('base64')}:${parts[3]}`
    expect(() => decryptSecret(tamperedTag, 'cred:row-A')).toThrow()

    // Transplanted to another row (wrong AAD)
    expect(() => decryptSecret(env, 'cred:row-B')).toThrow()
  })

  it('encrypts and decrypts structured secret payloads bound to itemId', () => {
    const blob = encryptPayload(
      { password: 'pw1', apiKey: 'ak_live_999', totpSecret: 'JBSWY3DPEHPK3PXP' },
      'cred_abc',
    )
    expect(blob).not.toContain('ak_live_999')
    expect(decryptPayload(blob, 'cred_abc')).toEqual({
      password: 'pw1',
      apiKey: 'ak_live_999',
      totpSecret: 'JBSWY3DPEHPK3PXP',
    })
    expect(() => decryptPayload(blob, 'cred_other')).toThrow()
  })

  it('generates strong passwords and scores strength accurately', () => {
    const pwd = generateStrongPassword({
      length: 24,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: true,
    })
    expect(pwd).toHaveLength(24)
    expect(evaluatePasswordStrength(pwd)).toBe('strong')
    expect(evaluatePasswordStrength('12345')).toBe('weak')
    expect(evaluatePasswordStrength('')).toBe('none')
  })
})

describe('RFC 6238 TOTP authenticator', () => {
  // RFC 6238 Appendix B test secret: ASCII "12345678901234567890"
  const RFC_SECRET_SHA1_B32 = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'

  it('matches official RFC 6238 Appendix B SHA1 8-digit test vectors', () => {
    expect(base32Decode(RFC_SECRET_SHA1_B32).toString('ascii')).toBe(
      '12345678901234567890',
    )

    const uri = `otpauth://totp/RFC:Test?secret=${RFC_SECRET_SHA1_B32}&algorithm=SHA1&digits=8&period=30`
    // T = 59s -> 94287082
    expect(generateTotp(uri, 59 * 1000).code).toBe('94287082')
    // T = 1111111109s -> 07081804
    expect(generateTotp(uri, 1111111109 * 1000).code).toBe('07081804')
    // T = 1234567890s -> 89005924
    expect(generateTotp(uri, 1234567890 * 1000).code).toBe('89005924')
    // T = 2000000000s -> 69279037
    expect(generateTotp(uri, 2000000000 * 1000).code).toBe('69279037')
  })

  it('parses otpauth URI and raw Base32 secret with remaining seconds', () => {
    const parsed = parseOtpAuthUri(
      `otpauth://totp/WeChatMP:ops@example.com?secret=${RFC_SECRET_SHA1_B32}&issuer=WeChatMP&digits=6&period=30`,
    )
    expect(parsed.issuer).toBe('WeChatMP')
    expect(parsed.account).toBe('ops@example.com')
    expect(parsed.digits).toBe(6)
    expect(parsed.period).toBe(30)

    const res = generateTotp(RFC_SECRET_SHA1_B32, 59 * 1000)
    expect(res.code).toBe('287082')
    expect(res.remainingSeconds).toBe(1)
  })

  it('rejects malformed Base32 secrets', () => {
    expect(() => parseOtpAuthUri('NOT-VALID-BASE32-0189!')).toThrow()
  })
})

describe('Vault RBAC, zero-plaintext list, audited reveal/TOTP, and expiry scan', () => {
  beforeEach(() => {
    process.env.VAULT_MASTER_KEY =
      'unit-test-master-key-0123456789abcdefghijklmnopqrstuvwxyzABCDEF'
    resetDbForTesting({ seed: false })
    setTokenVerifierForTesting(async (tok) => TOKEN_MAP[tok] ?? null)
    setNotifySenderForTesting(async () => true)
    setBadgeSetterForTesting(async () => {})
  })

  afterEach(() => {
    setTokenVerifierForTesting(null)
    setNotifySenderForTesting(null)
    setBadgeSetterForTesting(null)
  })

  it('enforces multi-vault user & department RBAC, keeps list zero-plaintext, and writes audit logs', async () => {
    // 1. Admin creates vault
    const vRes = await handleCreateVault(
      authedReq('http://localhost/apps/vault/api/vaults', 'tok-admin', {
        method: 'POST',
        body: { name: '生产运维库', description: '核心密钥', color: '#2F7AE5' },
      }),
    )
    expect(vRes.status).toBe(201)
    const { vault } = (await vRes.json()) as { vault: { id: string } }

    // 2. Grant department #10 (OPS_VIEWER_USER) viewer role & user #30 (MEDIA_EDITOR_USER) editor role
    const m1 = await handleUpsertVaultMember(
      authedReq(
        `http://localhost/apps/vault/api/vaults/${vault.id}/members`,
        'tok-admin',
        {
          method: 'POST',
          body: {
            targetType: 'department',
            targetId: 10,
            targetName: '运维部门',
            role: 'viewer',
          },
        },
      ),
      vault.id,
    )
    expect(m1.status).toBe(201)

    const m2 = await handleUpsertVaultMember(
      authedReq(
        `http://localhost/apps/vault/api/vaults/${vault.id}/members`,
        'tok-admin',
        {
          method: 'POST',
          body: {
            targetType: 'user',
            targetId: 30,
            targetName: '运营小李',
            role: 'editor',
          },
        },
      ),
      vault.id,
    )
    expect(m2.status).toBe(201)

    // 3. Editor creates a credential with password + TOTP
    const secretPwd = 'UltraSecret#Prod2026!'
    const cRes = await handleCreateItem(
      authedReq('http://localhost/apps/vault/api/items', 'tok-media', {
        method: 'POST',
        body: {
          vaultId: vault.id,
          type: 'login',
          title: '生产云主控台',
          username: 'root-ops',
          url: 'https://console.example.com',
          expiresAt: '2026-12-30',
          remindDays: 14,
          secrets: {
            password: secretPwd,
            totpSecret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
          },
        },
      }),
    )
    expect(cRes.status).toBe(201)
    const { item } = (await cRes.json()) as { item: { id: string; hasTotp: boolean } }
    expect(item.hasTotp).toBe(true)

    // 4. Verify raw SQLite storage contains ZERO plaintext
    const rawRow = getDb()
      .prepare('SELECT secret_ciphertext FROM credentials WHERE id = ?')
      .get(item.id) as { secret_ciphertext: string }
    expect(rawRow.secret_ciphertext).not.toContain(secretPwd)
    expect(rawRow.secret_ciphertext).not.toContain('GEZDGNBVGY3TQOJQ')

    // 5. Department-authorized viewer lists items -> zero plaintext in response
    const listRes = await handleListItems(
      authedReq('http://localhost/apps/vault/api/items', 'tok-ops'),
    )
    expect(listRes.status).toBe(200)
    const listBody = await listRes.text()
    expect(listBody).toContain('生产云主控台')
    expect(listBody).not.toContain(secretPwd)
    expect(listBody).not.toContain('GEZDGNBVGY3TQOJQ')
    expect(listBody).not.toContain('secret_ciphertext')

    // 6. Outsider is completely blocked (empty list + 403 on direct access/reveal/totp)
    const outList = await handleListItems(
      authedReq('http://localhost/apps/vault/api/items', 'tok-outsider'),
    )
    const outJson = (await outList.json()) as { items: Array<unknown> }
    expect(outJson.items).toHaveLength(0)

    const outGet = await handleGetItem(
      authedReq(`http://localhost/apps/vault/api/items/${item.id}`, 'tok-outsider'),
      item.id,
    )
    expect(outGet.status).toBe(403)

    const outReveal = await handleRevealItem(
      authedReq(
        `http://localhost/apps/vault/api/items/${item.id}/reveal`,
        'tok-outsider',
        { method: 'POST', body: { action: 'view' } },
      ),
      item.id,
    )
    expect(outReveal.status).toBe(403)

    // 7. Viewer CANNOT create, patch, or delete (403)
    const viewerPatch = await handlePatchItem(
      authedReq(
        `http://localhost/apps/vault/api/items/${item.id}`,
        'tok-ops',
        { method: 'PATCH', body: { title: '试图篡改' } },
      ),
      item.id,
    )
    expect(viewerPatch.status).toBe(403)

    // 8. Editor CANNOT delete (403)
    const editorDelete = await handleDeleteItem(
      authedReq(
        `http://localhost/apps/vault/api/items/${item.id}`,
        'tok-media',
        { method: 'DELETE' },
      ),
      item.id,
    )
    expect(editorDelete.status).toBe(403)

    // 9. Viewer explicitly reveals & fetches TOTP -> succeeds and writes immutable audit logs
    const revRes = await handleRevealItem(
      authedReq(
        `http://localhost/apps/vault/api/items/${item.id}/reveal`,
        'tok-ops',
        { method: 'POST', body: { action: 'copy', field: '密码' } },
      ),
      item.id,
    )
    expect(revRes.status).toBe(200)
    const revJson = (await revRes.json()) as { secrets: { password: string } }
    expect(revJson.secrets.password).toBe(secretPwd)

    const totpRes = await handleItemTotp(
      authedReq(
        `http://localhost/apps/vault/api/items/${item.id}/totp`,
        'tok-ops',
        { method: 'POST', body: { action: 'totp' } },
      ),
      item.id,
    )
    expect(totpRes.status).toBe(200)
    const totpJson = (await totpRes.json()) as { totp: { code: string } }
    expect(totpJson.totp.code).toMatch(/^\d{6}$/)

    // 10. Audit log contains create, member_change, copy, totp — and viewer cannot view audit logs
    const viewerAudit = await handleListAudit(
      authedReq('http://localhost/apps/vault/api/audit', 'tok-ops'),
    )
    expect(viewerAudit.status).toBe(403)

    const adminAudit = await handleListAudit(
      authedReq('http://localhost/apps/vault/api/audit', 'tok-admin'),
    )
    expect(adminAudit.status).toBe(200)
    const auditJson = (await adminAudit.json()) as {
      items: Array<{ action: string; actorId: number }>
    }
    const actions = auditJson.items.map((a) => a.action)
    expect(actions).toContain('copy')
    expect(actions).toContain('totp')
    expect(actions).toContain('create')
    expect(actions).toContain('member_change')
  })

  it('evaluates expiry statuses and sends sanitized bot alert cards without plaintext', async () => {
    const nowMs = Date.parse('2026-12-25T00:00:00Z')
    expect(evaluateExpiry('2026-12-20', 14, nowMs).status).toBe('expired')
    expect(evaluateExpiry('2026-12-30', 14, nowMs).status).toBe('expiring')
    expect(evaluateExpiry('2027-03-01', 14, nowMs).status).toBe('ok')
    expect(evaluateExpiry(null, 14, nowMs).status).toBe('none')

    // Seed demo data (includes 1 expiring SSL cert)
    resetDbForTesting({ seed: true })
    process.env.VAULT_ADMINS = '1'

    const sentMessages: Array<{ userid: number; text: string }> = []
    setNotifySenderForTesting(async (userid, text) => {
      sentMessages.push({ userid, text })
      return true
    })

    const scan1 = await runExpiryScan()
    expect(scan1.expiringAlerts).toBeGreaterThanOrEqual(1)
    expect(sentMessages.length).toBeGreaterThanOrEqual(1)
    const card = sentMessages[0].text
    expect(card).toContain('open-micro-app')
    // Must NEVER leak plaintext secret in alert cards
    expect(card).not.toContain('DEMO-AK-LTAI5t')
    expect(card).not.toContain('DEMO-PRIVATE-KEY')

    // Second scan within 24h cooldown does not duplicate
    const scan2 = await runExpiryScan()
    expect(scan2.expiringAlerts).toBe(0)
    expect(scan2.expiredAlerts).toBe(0)
  })
})
