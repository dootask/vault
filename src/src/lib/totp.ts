import crypto from 'node:crypto'
import type { TotpResult } from '#/lib/types'

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

export type TotpAlgorithm = 'SHA1' | 'SHA256' | 'SHA512'

export interface ParsedTotpConfig {
  secret: string
  algorithm: TotpAlgorithm
  digits: number
  period: number
  issuer?: string
  account?: string
}

export function base32Decode(input: string): Buffer {
  const cleaned = input
    .toUpperCase()
    .replace(/[\s-]+/g, '')
    .replace(/=+$/g, '')

  if (!cleaned) {
    throw new Error('Empty Base32 secret')
  }

  let bits = 0
  let value = 0
  const bytes: Array<number> = []

  for (const ch of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(ch)
    if (idx === -1) {
      throw new Error(`Invalid Base32 character: ${ch}`)
    }
    value = (value << 5) | idx
    bits += 5
    if (bits >= 8) {
      bits -= 8
      bytes.push((value >>> bits) & 0xff)
    }
  }

  if (bytes.length === 0) {
    throw new Error('Base32 secret too short')
  }
  return Buffer.from(bytes)
}

export function parseOtpAuthUri(rawInput: string): ParsedTotpConfig {
  const trimmed = rawInput.trim()
  if (!trimmed) {
    throw new Error('TOTP secret is empty')
  }

  if (trimmed.toLowerCase().startsWith('otpauth://')) {
    const url = new URL(trimmed)
    if (url.hostname.toLowerCase() !== 'totp') {
      throw new Error('Only otpauth://totp URIs are supported')
    }

    const secret = url.searchParams.get('secret')?.trim() || ''
    if (!secret) {
      throw new Error('Missing secret parameter in otpauth URI')
    }
    // Validate base32 immediately
    base32Decode(secret)

    const rawAlgo = (url.searchParams.get('algorithm') || 'SHA1')
      .toUpperCase()
      .replace(/^HMAC-/, '')
    const algorithm: TotpAlgorithm =
      rawAlgo === 'SHA256' || rawAlgo === 'SHA512' ? rawAlgo : 'SHA1'

    const rawDigits = Number.parseInt(
      url.searchParams.get('digits') || '6',
      10,
    )
    const digits =
      Number.isInteger(rawDigits) && rawDigits >= 6 && rawDigits <= 8
        ? rawDigits
        : 6

    const rawPeriod = Number.parseInt(
      url.searchParams.get('period') || '30',
      10,
    )
    const period =
      Number.isInteger(rawPeriod) && rawPeriod >= 10 && rawPeriod <= 120
        ? rawPeriod
        : 30

    const label = decodeURIComponent(url.pathname.replace(/^\/+/, ''))
    let issuer = url.searchParams.get('issuer')?.trim() || undefined
    let account: string | undefined
    if (label.includes(':')) {
      const [labelIssuer, ...rest] = label.split(':')
      if (!issuer && labelIssuer.trim()) issuer = labelIssuer.trim()
      account = rest.join(':').trim() || undefined
    } else if (label) {
      account = label
    }

    return {
      secret: secret.toUpperCase().replace(/[\s-]+/g, ''),
      algorithm,
      digits,
      period,
      issuer,
      account,
    }
  }

  // Raw Base32 secret
  base32Decode(trimmed)
  return {
    secret: trimmed.toUpperCase().replace(/[\s-]+/g, ''),
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
  }
}

export function isValidTotpInput(rawInput: string): boolean {
  try {
    parseOtpAuthUri(rawInput)
    return true
  } catch {
    return false
  }
}

function hmacAlgoName(algo: TotpAlgorithm): string {
  switch (algo) {
    case 'SHA256':
      return 'sha256'
    case 'SHA512':
      return 'sha512'
    default:
      return 'sha1'
  }
}

/**
 * RFC 6238 TOTP 计算（基于 RFC 4226 HOTP 动态截断）
 */
export function generateTotp(
  secretOrUri: string,
  nowMs = Date.now(),
): TotpResult {
  const cfg = parseOtpAuthUri(secretOrUri)
  const key = base32Decode(cfg.secret)
  const epochSeconds = Math.floor(nowMs / 1000)
  const counter = BigInt(Math.floor(epochSeconds / cfg.period))

  const counterBuf = Buffer.alloc(8)
  counterBuf.writeBigUInt64BE(counter, 0)

  const hmac = crypto
    .createHmac(hmacAlgoName(cfg.algorithm), key)
    .update(counterBuf)
    .digest()

  const offset = hmac[hmac.length - 1] & 0x0f
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff)

  const mod = 10 ** cfg.digits
  const code = String(binary % mod).padStart(cfg.digits, '0')
  const elapsed = ((epochSeconds % cfg.period) + cfg.period) % cfg.period
  const remainingSeconds = cfg.period - elapsed

  return {
    code,
    period: cfg.period,
    remainingSeconds,
    digits: cfg.digits,
    algorithm: cfg.algorithm,
    issuer: cfg.issuer,
    account: cfg.account,
  }
}
