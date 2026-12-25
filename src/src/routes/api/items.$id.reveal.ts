import { createFileRoute } from '@tanstack/react-router'
import { handleRevealItem } from '#/lib/handlers/vault'

export const Route = createFileRoute('/api/items/$id/reveal')({
  server: {
    handlers: {
      POST: ({ request, params }: { request: Request; params: { id: string } }) =>
        handleRevealItem(request, params.id),
    },
  },
})
