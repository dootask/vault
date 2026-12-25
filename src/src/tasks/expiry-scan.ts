import { defineTask } from 'nitro/task'
import { runExpiryScan } from '#/lib/notifications'

export default defineTask({
  meta: {
    name: 'vault:expiry-scan',
    description: '定时扫描即将到期与已过期凭据并推送机器人轮换预警',
  },
  async run() {
    const result = await runExpiryScan()
    if (result.expiringAlerts > 0 || result.expiredAlerts > 0) {
      console.log('[vault] expiry-scan:', JSON.stringify(result))
    }
    return { result }
  },
})
