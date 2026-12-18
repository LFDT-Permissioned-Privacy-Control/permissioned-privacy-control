import { useState } from 'react'

const clearedAmountNotice = 'Amount cleared after changing units or entry mode. Enter the amount again.'
export function useExactAmountState(unitsKey: string, decimals: number | undefined) {
  const defaultMode = decimals === undefined ? 'base' : 'human'
  const [stored, setStored] = useState({ unitsKey, amount: '', mode: defaultMode, notice: null as string | null })
  // Adjust before rendering a new asset/catalog generation. Retained input may
  // never acquire a different decimal meaning, even before effects run.
  let current = stored
  if (stored.unitsKey !== unitsKey) {
    current = { unitsKey, amount: '', mode: defaultMode, notice: stored.amount ? clearedAmountNotice : stored.notice }
    setStored(current)
  }
  return {
    amount: current.amount, mode: current.mode, notice: current.notice,
    setAmount(amount: string) { setStored({ ...current, amount, notice: null }) },
    setMode(value: string) {
      const mode = value === 'human' && decimals !== undefined ? 'human' : 'base'
      if (mode !== current.mode) setStored({ ...current, mode, amount: '', notice: current.amount ? clearedAmountNotice : current.notice })
    },
  }
}
