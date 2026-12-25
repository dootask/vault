import { createFileRoute } from '@tanstack/react-router'
import { handleCreateItem, handleListItems } from '#/lib/handlers/vault'

export const Route = createFileRoute('/api/items')({
  server: {
    handlers: {
      GET: ({ request }: { request: Request }) => handleListItems(request),
      POST: ({ request }: { request: Request }) => handleCreateItem(request),
    },
  },
})
