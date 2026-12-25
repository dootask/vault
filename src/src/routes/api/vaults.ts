import { createFileRoute } from '@tanstack/react-router'
import { handleCreateVault, handleListVaults } from '#/lib/handlers/vault'

export const Route = createFileRoute('/api/vaults')({
  server: {
    handlers: {
      GET: ({ request }: { request: Request }) => handleListVaults(request),
      POST: ({ request }: { request: Request }) => handleCreateVault(request),
    },
  },
})
