import { createFileRoute } from '@tanstack/react-router'
import { handleTestNotify } from '#/lib/handlers/vault'

export const Route = createFileRoute('/api/settings/test-notify')({
  server: {
    handlers: {
      POST: ({ request }: { request: Request }) => handleTestNotify(request),
    },
  },
})
