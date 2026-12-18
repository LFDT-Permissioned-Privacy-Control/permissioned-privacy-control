import { useContext, type ReactNode } from 'react'
import type { ConfigurationViewer, ConfigurationView } from './configurationViewer'
import { SourceView } from './sourceViewState'
export function SourceViewProvider({ viewer, view, children }: { viewer: ConfigurationViewer; view: ConfigurationView; children: ReactNode }) {
  return <SourceView.Provider value={{ viewer, view, prefix: '' }}>{children}</SourceView.Provider>
}
export function SourceViewScope({ id, children }: { id: string; children: ReactNode }) {
  const parent = useContext(SourceView)
  return parent ? <SourceView.Provider value={{ ...parent, prefix: parent.prefix + '/' + encodeURIComponent(id) }}>{children}</SourceView.Provider> : <>{children}</>
}
