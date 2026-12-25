import { createFileRoute } from '@tanstack/react-router'
import { handleRemoveVaultMember } from '#/lib/handlers/vault'

export const Route = createFileRoute('/api/vaults/$id/members/$memberId')({
  server: {
    handlers: {
      DELETE: ({
        request,
        params,
      }: {
        request: Request
        params: { id: string; memberId: string }
      }) => handleRemoveVaultMember(request, params.id, params.memberId),
    },
  },
})
