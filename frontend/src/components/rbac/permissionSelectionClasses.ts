import { cn } from '../../lib/utils'

// Pure selection visuals extracted from GroupAccessForm. Controllers retain
// their own source/authority semantics; these helpers perform no state changes.
export function permissionClaimClasses(selected: boolean, interactive = true, implied = false) {
  return cn(
    'flex items-start gap-3 p-3 rounded-lg border transition-colors',
    selected ? 'border-primary bg-white shadow-sm' : 'border-neutral-200 bg-white',
    interactive && !selected && 'hover:border-primary-200',
    interactive && 'focus-within:outline-none focus-within:ring-2 focus-within:ring-primary/40 focus-within:ring-offset-2 cursor-pointer',
    implied && 'opacity-60 cursor-not-allowed',
  )
}
export function permissionPresetClasses(selected: boolean, interactive = true) {
  return cn(
    'flex flex-col items-start gap-1 p-3 rounded-lg border-2 text-left transition-all',
    selected ? 'border-primary bg-primary-50' : 'border-neutral-200',
    interactive && !selected && 'hover:border-primary-200',
    interactive && 'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/40 focus-visible:ring-offset-2',
  )
}
export function permissionMethodClasses(interactive = true, locked = false) {
  return cn(
    'flex items-center gap-2 p-1.5 rounded border border-transparent transition-colors',
    interactive && 'hover:bg-primary-50 hover:border-neutral-100 focus-within:outline-none focus-within:ring-2 focus-within:ring-primary/40 cursor-pointer',
    locked && 'opacity-60 cursor-not-allowed',
  )
}
