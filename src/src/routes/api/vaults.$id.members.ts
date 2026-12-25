import { createFileRoute } from '@tanstack/react-router'
import {
  handleListVaultMembers,
  handleUpsertVaultMember,
} from '#/lib/handlers/vault'

export const Route = createFileRoute('/api/vaults/$id/members')({
  server: {
    handlers: {
      GET: ({ request, params }: { request: Request; params: { id: string } }) =>
        handleListVaultMembers(request, params.id),
      POST: ({ request, params }: { request: Request; params: { id: string } }) =>
        handleUpsertVaultMember(request, params.id),
    },
  },
})
