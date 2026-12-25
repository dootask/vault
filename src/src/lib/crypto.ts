import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import type { PasswordStrength, SecretPayload } from '#/lib/types'

const ENVELOPE_PREFIX = 'v1'
const IV_LENGTH = 12
const TAG_LENGTH = 16
const KEY_CACHE_SYMBOL = Symbol.for('vault.master-key.cache')

interface KeyCache {
  rawSource: string
  derivedKey: Buffer
}

function resolveKeyFilePath(): string {
  if (process.env.VAULT_MASTER_KEY_FILE) {
    return process.env.VAULT_MASTER_KEY_FILE
  }
  const prodDir = '/app/data'
  if (process.env.NODE_ENV === 'production' || fs.existsSync(prodDir)) {
    return path.join(prodDir, '.master.key')
  }
  return path.join(process.cwd(), 'data', '.master.key')
}

function readOrCreateFallbackMasterKey(): string {
  const filePath = resolveKeyFilePath()
  if (fs.existsSync(filePath)) {
    const existing = fs.readFileSync(filePath, 'utf8').trim()
    if (existing.length >= 32) {
      return existing
    }
  }
  fs.mkdirSync(path.dirname(filePath), { recursive: true })
  const generated = crypto.randomBytes(48).toString('base64url')
  fs.writeFileSync(filePath, `${generated}\n`, { mode: 0o600 })
  try {
    fs.chmodSync(filePath, 0o600)
  } catch {
    // ignore on filesystems that don't support chmod
  }
  return generated
}

function getMasterKey(): Buffer {
  const envRaw = process.env.VAULT_MASTER_KEY?.trim()
  const rawSource = envRaw && envRaw.length >= 16 ? envRaw : readOrCreateFallbackMasterKey()

  const g = globalThis as unknown as Record<symbol, KeyCache | undefined>
  const cached = g[KEY_CACHE_SYMBOL]
  if (cached && cached.rawSource === rawSource) {
    return cached.derivedKey
  }

  const derived = Buffer.from(
    crypto.hkdfSync(
      'sha256',
      Buffer.from(rawSource, 'utf8'),
      Buffer.from('dootask-vault-v1-salt', 'utf8'),
      Buffer.from('aes-256-gcm-master-key', 'utf8'),
      32,
    ),
  )
  g[KEY_CACHE_SYMBOL] = { rawSource, derivedKey: derived }
  return derived
}

export function getMasterKeyStatus(): {
  source: 'env' | 'file'
  configured: boolean
} {
  const envRaw = process.env.VAULT_MASTER_KEY?.trim()
  if (envRaw && envRaw.length >= 16) {
    return { source: 'env', configured: true }
  }
  return { source: 'file', configured: true }
}

export function encryptSecret(plaintext: string, aad?: string): string {
  const key = getMasterKey()
  const iv = crypto.randomBytes(IV_LENGTH)
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, {
    authTagLength: TAG_LENGTH,
  })
  if (aad) {
    cipher.setAAD(Buffer.from(aad, 'utf8'))
  }
  const encrypted = Buffer.concat([
    cipher.update(plaintext, 'utf8'),
    cipher.final(),
  ])
  const tag = cipher.getAuthTag()
  return `${ENVELOPE_PREFIX}:${iv.toString('base64')}:${tag.toString('base64')}:${encrypted.toString('base64')}`
}

export function decryptSecret(envelope: string, aad?: string): string {
  const parts = envelope.split(':')
  if (parts.length !== 4 || parts[0] !== ENVELOPE_PREFIX) {
    throw new Error('Invalid ciphertext envelope')
  }
  const iv = Buffer.from(parts[1], 'base64')
  const tag = Buffer.from(parts[2], 'base64')
  const ciphertext = Buffer.from(parts[3], 'base64')
  if (iv.length !== IV_LENGTH || tag.length !== TAG_LENGTH) {
    throw new Error('Malformed ciphertext metadata')
  }

  const key = getMasterKey()
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv, {
    authTagLength: TAG_LENGTH,
  })
  if (aad) {
    decipher.setAAD(Buffer.from(aad, 'utf8'))
  }
  decipher.setAuthTag(tag)
  const decrypted = Buffer.concat([
    decipher.update(ciphertext),
    decipher.final(),
  ])
  return decrypted.toString('utf8')
}

export function encryptPayload(payload: SecretPayload, itemId: string): string {
  const cleaned: SecretPayload = {}
  if (payload.password) cleaned.password = payload.password
  if (payload.apiKey) cleaned.apiKey = payload.apiKey
  if (payload.totpSecret) cleaned.totpSecret = payload.totpSecret
  if (payload.privateKey) cleaned.privateKey = payload.privateKey
  if (payload.certificate) cleaned.certificate = payload.certificate
  if (payload.passphrase) cleaned.passphrase = payload.passphrase
  if (payload.notes) cleaned.notes = payload.notes
  return encryptSecret(JSON.stringify(cleaned), `cred:${itemId}`)
}

export function decryptPayload(
  envelope: string,
  itemId: string,
): SecretPayload {
  const json = decryptSecret(envelope, `cred:${itemId}`)
  const parsed = JSON.parse(json) as unknown
  if (!parsed || typeof parsed !== 'object') {
    return {}
  }
  return parsed as SecretPayload
}

export function evaluatePasswordStrength(password?: string): PasswordStrength {
  if (!password || password.length === 0) return 'none'
  let score = 0
  if (password.length >= 8) score += 1
  if (password.length >= 12) score += 1
  if (password.length >= 16) score += 1
  if (/[a-z]/.test(password) && /[A-Z]/.test(password)) score += 1
  if (/\d/.test(password)) score += 1
  if (/[^a-zA-Z0-9]/.test(password)) score += 1

  if (password.length < 8 || score <= 2) return 'weak'
  if (score === 3) return 'fair'
  if (score === 4) return 'good'
  return 'strong'
}

export function generateStrongPassword(options?: {
  length?: number
  uppercase?: boolean
  lowercase?: boolean
  numbers?: boolean
  symbols?: boolean
}): string {
  const length = Math.max(8, Math.min(64, options?.length ?? 20))
  const upper = options?.uppercase ?? true
  const lower = options?.lowercase ?? true
  const numbers = options?.numbers ?? true
  const symbols = options?.symbols ?? true

  const pools: Array<string> = []
  if (upper) pools.push('ABCDEFGHJKLMNPQRSTUVWXYZ')
  if (lower) pools.push('abcdefghijkmnopqrstuvwxyz')
  if (numbers) pools.push('23456789')
  if (symbols) pools.push('!@#$%^&*()-_=+[]{}')
  if (pools.length === 0) {
    pools.push('abcdefghijkmnopqrstuvwxyz23456789')
  }

  const allChars = pools.join('')
  const chars: Array<string> = []

  // Ensure at least one character from each enabled pool
  for (const pool of pools) {
    if (chars.length < length) {
      chars.push(pool[crypto.randomInt(0, pool.length)])
    }
  }
  while (chars.length < length) {
    chars.push(allChars[crypto.randomInt(0, allChars.length)])
  }

  // Fisher-Yates shuffle with CSPRNG
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1)
    const tmp = chars[i]
    chars[i] = chars[j]
    chars[j] = tmp
  }
  return chars.join('')
}
