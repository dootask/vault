import { createFileRoute } from '@tanstack/react-router'
import { handleListDepartments } from '#/lib/handlers/vault'

export const Route = createFileRoute('/api/dootask/departments')({
  server: {
    handlers: {
      GET: ({ request }: { request: Request }) =>
        handleListDepartments(request),
    },
  },
})
