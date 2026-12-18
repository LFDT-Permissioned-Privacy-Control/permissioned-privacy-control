import { createContext, useContext, useState } from 'react'
import type { ConfigurationViewer, ConfigurationView } from './configurationViewer'
export interface SourceViewContext { viewer: ConfigurationViewer; view: ConfigurationView; prefix: string }
export const SourceView = createContext<SourceViewContext | null>(null)
export function useSourceViewState<T>(name: string, initial: T | (() => T)): [T, (value: T) => void] {
  const context = useContext(SourceView)
  const [local, setLocal] = useState(initial)
  if (!context) return [local, setLocal]
  const key = context.prefix + '/' + encodeURIComponent(name)
  const value = Object.prototype.hasOwnProperty.call(context.view.viewState, key) ? context.view.viewState[key] as T : typeof initial === 'function' ? (initial as () => T)() : initial
  return [value, replacement => context.viewer.setViewState(key, replacement, context.view.observation)]
}
export function useSourceObservation(): number { return useContext(SourceView)?.view.observation ?? 0 }
