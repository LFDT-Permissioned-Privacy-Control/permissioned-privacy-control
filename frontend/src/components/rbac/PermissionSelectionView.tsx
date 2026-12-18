import { Check } from 'lucide-react'
import { cn } from '../../lib/utils'

// Pure selection visuals extracted from GroupAccessForm. Controllers retain
// their own source/authority semantics; these helpers perform no state changes.
export function PermissionCheck({ checked, size = 'method' }: { checked: boolean; size?: 'claim' | 'method' }) {
  return <span aria-hidden="true" data-state={checked ? 'checked' : 'unchecked'} className={cn(
    'rounded border flex items-center justify-center flex-shrink-0 transition-colors',
    size === 'claim' ? 'w-4 h-4 mt-0.5' : 'w-3.5 h-3.5',
    checked ? 'bg-primary border-primary' : 'border-neutral-300 bg-white',
  )}>{checked && <Check className={cn('text-white stroke-[3]', size === 'claim' ? 'w-3 h-3' : 'w-2.5 h-2.5')} />}</span>
}
export function PermissionCount({ selected, total, label }: { selected: number; total: number; label?: string }) {
  return <span aria-label={label} className="text-xs px-2 py-0.5 rounded-full bg-primary-50 text-primary">{selected} / {total}</span>
}
