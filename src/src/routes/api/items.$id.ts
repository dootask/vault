import { createFileRoute } from '@tanstack/react-router'
import {
  handleDeleteItem,
  handleGetItem,
  handlePatchItem,
} from '#/lib/handlers/vault'

export const Route = createFileRoute('/api/items/$id')({
  server: {
    handlers: {
      GET: ({ request, params }: { request: Request; params: { id: string } }) =>
        handleGetItem(request, params.id),
      PATCH: ({ request, params }: { request: Request; params: { id: string } }) =>
        handlePatchItem(request, params.id),
      DELETE: ({ request, params }: { request: Request; params: { id: string } }) =>
        handleDeleteItem(request, params.id),
    },
  },
})
