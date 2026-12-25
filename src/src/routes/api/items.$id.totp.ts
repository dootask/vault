import { createFileRoute } from '@tanstack/react-router'
import { handleItemTotp } from '#/lib/handlers/vault'

export const Route = createFileRoute('/api/items/$id/totp')({
  server: {
    handlers: {
      POST: ({ request, params }: { request: Request; params: { id: string } }) =>
        handleItemTotp(request, params.id),
    },
  },
})
