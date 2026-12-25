import type { ExpiryStatus } from '#/lib/types'

const DAY_MS = 86_400_000

export interface ExpiryEvaluation {
  status: ExpiryStatus
  daysLeft: number | null
}

export function evaluateExpiry(
  expiresAt: string | null | undefined,
  remindDays = 14,
  nowMs = Date.now(),
): ExpiryEvaluation {
  if (!expiresAt || !expiresAt.trim()) {
    return { status: 'none', daysLeft: null }
  }
  const ts = Date.parse(expiresAt)
  if (!Number.isFinite(ts)) {
    return { status: 'none', daysLeft: null }
  }

  const diffMs = ts - nowMs
  const daysLeft = Math.ceil(diffMs / DAY_MS)
  const threshold = Math.max(1, Math.min(365, Math.floor(remindDays || 14)))

  if (diffMs <= 0) {
    return { status: 'expired', daysLeft }
  }
  if (daysLeft <= threshold) {
    return { status: 'expiring', daysLeft }
  }
  return { status: 'ok', daysLeft }
}
