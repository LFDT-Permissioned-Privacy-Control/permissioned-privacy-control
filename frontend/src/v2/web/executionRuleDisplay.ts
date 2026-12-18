import { abiChoices } from './executionABI'
import { object, type JSONObject } from './sourceProject'

export function assertRuleDisplay(rule: JSONObject): void {
  const bad = () => { throw Error('Unsupported execution rule fields. Inspect the original source file.') }
  if (typeof rule.selector !== 'string' || typeof rule.storageAddress !== 'string' && typeof rule.targetClass !== 'string') bad()
  for (const key of ['storageAddress', 'codeAddress', 'targetClass', 'abiDigest', 'callerAddress', 'maxValue']) if (rule[key] !== undefined && typeof rule[key] !== 'string') bad()
  for (const key of ['minDepth', 'maxDepth']) if (rule[key] !== undefined && (!Number.isSafeInteger(rule[key]) || Number(rule[key]) < 0)) bad()
  if (rule.allowUpgrade !== undefined && typeof rule.allowUpgrade !== 'boolean' || rule.callTypes !== undefined && (!Array.isArray(rule.callTypes) || rule.callTypes.some(v => typeof v !== 'string'))) bad()
  if (rule.args !== undefined) {
    if (!Array.isArray(rule.args)) return bad()
    for (const raw of rule.args) {
      const arg = object(raw)
      if (!Number.isSafeInteger(arg.index) || Number(arg.index) < 0 || arg.uintAtMost !== undefined && typeof arg.uintAtMost !== 'string') bad()
      if (arg.addressEquals !== undefined) { const match = object(arg.addressEquals); if (typeof match.source !== 'string' || match.value !== undefined && typeof match.value !== 'string') bad() }
    }
  }
}
export function ruleFunctionLabel(rule: JSONObject, contracts: JSONObject[]): string {
  const target = String(rule.codeAddress || rule.storageAddress).toLowerCase(), code = contracts.find(c => String(c.address).toLowerCase() === target)
  if (rule.selector === '*') return 'Any input'
  if (rule.selector === '0x') return 'Empty input only'
  try { return abiChoices(code?.abi).functions.find(f => f.selector === rule.selector)?.signature ?? 'Unresolved ABI function' } catch { return 'Unresolved ABI function' }
}
