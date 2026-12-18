import { record } from './operationsModels'

export interface Observation { state: string; sampledAt?: string; latencyMs?: number }
export interface Health { organizationId: string; build: { version: string; commit: string; builtAt: string }; process: 'running'; observedAt: string; readiness: Observation; node: Observation }
const exact = (value: unknown, allowed: string[], required = allowed) => { const out = record(value); if (Object.keys(out).some(key => !allowed.includes(key)) || required.some(key => !(key in out))) throw Error('Invalid diagnostics response.'); return out }
const timestamp = (value: unknown): value is string => typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(value) && Number.isFinite(Date.parse(value))
function observation(value: unknown, node: boolean, at: number): Observation {
  const out = exact(value, ['state', 'sampledAt', 'latencyMs'], ['state'])
  if (!['unknown', 'unavailable', node ? 'connected' : 'ready'].includes(String(out.state))) throw Error('Invalid diagnostics state.')
  if (out.state === 'unknown') { if ('sampledAt' in out || 'latencyMs' in out) throw Error('Unknown status cannot claim a sample.'); return { state: 'unknown' } }
  if (!timestamp(out.sampledAt) || Date.parse(out.sampledAt) > at || at - Date.parse(out.sampledAt) > 1000 || out.latencyMs !== undefined && (!node || !Number.isSafeInteger(out.latencyMs) || Number(out.latencyMs) < 0 || Number(out.latencyMs) > 3000)) throw Error('Invalid diagnostics observation.')
  return out as unknown as Observation
}
export function parseHealth(value: unknown, org: string): Health {
  const out = exact(value, ['organizationId', 'build', 'process', 'observedAt', 'readiness', 'node']), build = exact(out.build, ['version', 'commit', 'builtAt'])
  if (out.organizationId !== org || out.process !== 'running' || !timestamp(out.observedAt) || typeof build.version !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$/.test(build.version) || typeof build.commit !== 'string' || !/^(?:[0-9a-f]{7,64}|none|unknown)$/.test(build.commit) || build.builtAt !== 'unknown' && !timestamp(build.builtAt)) throw Error('Invalid diagnostics identity.')
  return { organizationId: org, build: build as unknown as Health['build'], process: 'running', observedAt: out.observedAt, readiness: observation(out.readiness, false, Date.parse(out.observedAt)), node: observation(out.node, true, Date.parse(out.observedAt)) }
}
