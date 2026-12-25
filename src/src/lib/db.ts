import fs from 'node:fs'
import path from 'node:path'
import Database from 'better-sqlite3'
import { encryptPayload, evaluatePasswordStrength } from '#/lib/crypto'
import type { SecretPayload } from '#/lib/types'

const DB_SYMBOL = Symbol.for('vault.db.singleton')

function resolveDbPath(): string {
  if (process.env.VAULT_DB_PATH) {
    return process.env.VAULT_DB_PATH
  }
  const prodDir = '/app/data'
  if (process.env.NODE_ENV === 'production' || fs.existsSync(prodDir)) {
    return path.join(prodDir, 'vault.db')
  }
  return path.join(process.cwd(), 'data', 'vault.db')
}

function initSchema(db: Database.Database): void {
  db.pragma('journal_mode = WAL')
  db.pragma('foreign_keys = ON')

  db.exec(`
    CREATE TABLE IF NOT EXISTS vaults (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      color TEXT NOT NULL DEFAULT '#84C56A',
      created_by INTEGER,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS vault_members (
      id TEXT PRIMARY KEY,
      vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
      target_type TEXT NOT NULL CHECK(target_type IN ('user', 'department')),
      target_id INTEGER NOT NULL,
      target_name TEXT NOT NULL DEFAULT '',
      target_avatar TEXT NOT NULL DEFAULT '',
      role TEXT NOT NULL CHECK(role IN ('viewer', 'editor', 'admin')),
      added_by INTEGER,
      created_at TEXT NOT NULL,
      UNIQUE(vault_id, target_type, target_id)
    );

    CREATE INDEX IF NOT EXISTS idx_vault_members_vault
      ON vault_members(vault_id);

    CREATE INDEX IF NOT EXISTS idx_vault_members_target
      ON vault_members(target_type, target_id);

    CREATE TABLE IF NOT EXISTS credentials (
      id TEXT PRIMARY KEY,
      vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
      type TEXT NOT NULL CHECK(type IN ('login', 'api_key', 'server', 'ssl_cert', 'secure_note')),
      title TEXT NOT NULL,
      username TEXT NOT NULL DEFAULT '',
      url TEXT NOT NULL DEFAULT '',
      host TEXT NOT NULL DEFAULT '',
      port TEXT NOT NULL DEFAULT '',
      tags_json TEXT NOT NULL DEFAULT '[]',
      has_totp INTEGER NOT NULL DEFAULT 0,
      has_password INTEGER NOT NULL DEFAULT 0,
      has_api_key INTEGER NOT NULL DEFAULT 0,
      has_private_key INTEGER NOT NULL DEFAULT 0,
      has_certificate INTEGER NOT NULL DEFAULT 0,
      has_notes INTEGER NOT NULL DEFAULT 0,
      password_strength TEXT NOT NULL DEFAULT 'none',
      expires_at TEXT,
      remind_days INTEGER NOT NULL DEFAULT 14,
      last_reminded_at TEXT,
      last_expired_reminded_at TEXT,
      secret_ciphertext TEXT NOT NULL,
      created_by INTEGER,
      updated_by INTEGER,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_credentials_vault
      ON credentials(vault_id, updated_at DESC);

    CREATE INDEX IF NOT EXISTS idx_credentials_expires
      ON credentials(expires_at);

    CREATE TABLE IF NOT EXISTS audit_logs (
      id TEXT PRIMARY KEY,
      vault_id TEXT,
      vault_name TEXT NOT NULL DEFAULT '',
      item_id TEXT,
      item_title TEXT NOT NULL DEFAULT '',
      action TEXT NOT NULL,
      detail TEXT NOT NULL DEFAULT '',
      actor_id INTEGER,
      actor_name TEXT NOT NULL DEFAULT '',
      actor_avatar TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_audit_created
      ON audit_logs(created_at DESC);

    CREATE INDEX IF NOT EXISTS idx_audit_vault
      ON audit_logs(vault_id, created_at DESC);

    CREATE TABLE IF NOT EXISTS sys_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
  `)
}

function offsetDaysIso(days: number): string {
  return new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10)
}

function seedDemoDataIfEmpty(db: Database.Database): void {
  if (process.env.VAULT_SKIP_SEED === 'true') return

  const vaultCount = (
    db.prepare('SELECT COUNT(*) AS cnt FROM vaults').get() as { cnt: number }
  ).cnt
  if (vaultCount > 0) return

  const nowIso = new Date().toISOString()

  const insertVault = db.prepare(`
    INSERT INTO vaults (id, name, description, color, created_by, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `)

  const insertCred = db.prepare(`
    INSERT INTO credentials (
      id, vault_id, type, title, username, url, host, port, tags_json,
      has_totp, has_password, has_api_key, has_private_key, has_certificate, has_notes,
      password_strength, expires_at, remind_days, secret_ciphertext,
      created_by, updated_by, created_at, updated_at
    ) VALUES (
      ?, ?, ?, ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?,
      ?, ?, ?, ?
    )
  `)

  const insertAudit = db.prepare(`
    INSERT INTO audit_logs (
      id, vault_id, vault_name, item_id, item_title, action, detail,
      actor_id, actor_name, actor_avatar, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `)

  const tx = db.transaction(() => {
    insertVault.run(
      'v_demo_ops',
      '运维与云服务（示例）',
      '存放云平台密钥、生产服务器 SSH、SSL 证书与数据库连接（演示保险库）',
      '#2F7AE5',
      null,
      nowIso,
      nowIso,
    )
    insertVault.run(
      'v_demo_media',
      '运营社媒账号（示例）',
      '存放微信公众号、小红书、抖音等团队共享运营账号与 2FA 动态码（演示保险库）',
      '#84C56A',
      null,
      nowIso,
      nowIso,
    )

    const items: Array<{
      id: string
      vaultId: string
      type: 'login' | 'api_key' | 'server' | 'ssl_cert' | 'secure_note'
      title: string
      username: string
      url: string
      host: string
      port: string
      tags: Array<string>
      expiresAt: string | null
      remindDays: number
      payload: SecretPayload
    }> = [
      {
        id: 'cred_demo_wechat_2fa',
        vaultId: 'v_demo_media',
        type: 'login',
        title: '微信公众号主号（示例 · 含 2FA 动态码）',
        username: 'media-demo@example.com',
        url: 'https://mp.weixin.qq.com',
        host: '',
        port: '',
        tags: ['示例数据', '2FA', '公众号'],
        expiresAt: offsetDaysIso(90),
        remindDays: 14,
        payload: {
          password: 'Demo#WeChat2026!Safe',
          // RFC 6238 standard test secret (ASCII "12345678901234567890")
          totpSecret:
            'otpauth://totp/WeChatMP:media-demo@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=WeChatMP&algorithm=SHA1&digits=6&period=30',
          notes:
            '【演示数据】配置了标准 RFC 6238 测试密钥，点击「获取动态验证码」可实时体验 6 位 2FA 验证码与 30 秒倒计时。',
        },
      },
      {
        id: 'cred_demo_ssl_expiring',
        vaultId: 'v_demo_ops',
        type: 'ssl_cert',
        title: '阿里云 *.example.com SSL 证书与 API Key（示例 · 即将到期）',
        username: 'ops-cert-bot',
        url: 'https://yundun.console.aliyun.com',
        host: '*.example.com',
        port: '443',
        tags: ['示例数据', '即将到期', 'SSL'],
        expiresAt: offsetDaysIso(5),
        remindDays: 14,
        payload: {
          apiKey: 'DEMO-AK-LTAI5tExampleKeyOnlyNotReal001',
          certificate:
            '-----BEGIN CERTIFICATE-----\nDEMO-WILDCARD-CERT-EXAMPLE-ONLY\n-----END CERTIFICATE-----',
          privateKey:
            '-----BEGIN PRIVATE KEY-----\nDEMO-PRIVATE-KEY-EXAMPLE-ONLY-DO-NOT-USE\n-----END PRIVATE KEY-----',
          notes: '【演示数据】距到期仅剩 5 天，用于演示到期轮换预警与角标计数。',
        },
      },
      {
        id: 'cred_demo_prod_ssh',
        vaultId: 'v_demo_ops',
        type: 'server',
        title: '生产跳板机 Bastion SSH（示例）',
        username: 'deploy',
        url: '',
        host: 'bastion.demo.internal',
        port: '2222',
        tags: ['示例数据', 'SSH', '生产环境'],
        expiresAt: offsetDaysIso(120),
        remindDays: 30,
        payload: {
          password: 'Demo$Bastion99!RotateMe',
          privateKey:
            '-----BEGIN OPENSSH PRIVATE KEY-----\nDEMO-SSH-KEY-FOR-TESTING-ONLY\n-----END OPENSSH PRIVATE KEY-----',
          passphrase: 'DemoPassphrase#2026',
          notes: '【演示数据】仅限堡垒机白名单 IP 访问，每季度轮换一次密钥。',
        },
      },
      {
        id: 'cred_demo_social_xhs',
        vaultId: 'v_demo_media',
        type: 'login',
        title: '小红书 / 抖音品牌蓝 V 矩阵账号（示例）',
        username: 'brand-official-demo',
        url: 'https://creator.xiaohongshu.com',
        host: '',
        port: '',
        tags: ['示例数据', '社媒', '品牌运营'],
        expiresAt: null,
        remindDays: 14,
        payload: {
          password: 'Demo@BrandMedia2026*',
          notes: '【演示数据】新媒体运营团队日常发布内容使用，请勿外泄。',
        },
      },
    ]

    for (const item of items) {
      const ciphertext = encryptPayload(item.payload, item.id)
      const strength = evaluatePasswordStrength(
        item.payload.password || item.payload.apiKey,
      )
      insertCred.run(
        item.id,
        item.vaultId,
        item.type,
        item.title,
        item.username,
        item.url,
        item.host,
        item.port,
        JSON.stringify(item.tags),
        item.payload.totpSecret ? 1 : 0,
        item.payload.password ? 1 : 0,
        item.payload.apiKey ? 1 : 0,
        item.payload.privateKey ? 1 : 0,
        item.payload.certificate ? 1 : 0,
        item.payload.notes ? 1 : 0,
        strength,
        item.expiresAt,
        item.remindDays,
        ciphertext,
        null,
        null,
        nowIso,
        nowIso,
      )
    }

    insertAudit.run(
      'aud_demo_init',
      'v_demo_ops',
      '运维与云服务（示例）',
      null,
      '系统初始化',
      'vault_create',
      '首次启动自动创建 2 个演示保险库与 4 条 AES-256-GCM 加密示例凭据',
      null,
      '系统',
      '',
      nowIso,
    )
  })

  tx()
}

export function getDb(): Database.Database {
  const g = globalThis as unknown as Record<symbol, Database.Database | undefined>
  if (g[DB_SYMBOL]) {
    return g[DB_SYMBOL]!
  }

  const dbPath = resolveDbPath()
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true })
  }

  const db = new Database(dbPath)
  initSchema(db)
  seedDemoDataIfEmpty(db)

  g[DB_SYMBOL] = db
  return db
}

/** 仅用于单元测试重置内存库 */
export function resetDbForTesting(options?: {
  seed?: boolean
}): Database.Database {
  const g = globalThis as unknown as Record<symbol, Database.Database | undefined>
  if (g[DB_SYMBOL]) {
    try {
      g[DB_SYMBOL]!.close()
    } catch {
      // ignore
    }
  }
  const db = new Database(':memory:')
  initSchema(db)
  if (options?.seed) {
    seedDemoDataIfEmpty(db)
  }
  g[DB_SYMBOL] = db
  return db
}
