import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { Toaster } from 'sonner'
import { App } from '#/App'
import { DooTaskProvider, useDooTask } from '#/lib/dootask'
import { LocaleProvider } from '#/lib/i18n'
import '#/styles.css'

function AppToaster() {
  const { theme } = useDooTask()
  return (
    <Toaster
      position="bottom-center"
      theme={theme}
      richColors
      toastOptions={{
        style: {
          marginBottom: 'var(--safe-bottom)',
        },
      }}
    />
  )
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <LocaleProvider>
      <DooTaskProvider>
        <App />
        <AppToaster />
      </DooTaskProvider>
    </LocaleProvider>
  </StrictMode>,
)
