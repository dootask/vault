import { createFileRoute } from '@tanstack/react-router'
import { handleDeleteVault, handlePatchVault } from '#/lib/handlers/vault'

export const Route = createFileRoute('/api/vaults/$id')({
  server: {
    handlers: {
      PATCH: ({ request, params }: { request: Request; params: { id: string } }) =>
        handlePatchVault(request, params.id),
      DELETE: ({ request, params }: { request: Request; params: { id: string } }) =>
        handleDeleteVault(request, params.id),
    },
  },
})
