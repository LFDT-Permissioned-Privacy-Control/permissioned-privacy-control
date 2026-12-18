import type { JSONObject } from './sourceProject'

export function abiSummary(abi: unknown) { const rows = Array.isArray(abi) ? abi : []; return { entries: rows.length, functions: rows.filter(e => e && typeof e === 'object' && (e as JSONObject).type === 'function').length, events: rows.filter(e => e && typeof e === 'object' && (e as JSONObject).type === 'event').length } }
