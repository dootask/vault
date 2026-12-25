import { createFileRoute } from '@tanstack/react-router'
import { handleListAudit } from '#/lib/handlers/vault'

export const Route = createFileRoute('/api/audit')({
  server: {
    handlers: {
      GET: ({ request }: { request: Request }) => handleListAudit(request),
    },
  },
})
