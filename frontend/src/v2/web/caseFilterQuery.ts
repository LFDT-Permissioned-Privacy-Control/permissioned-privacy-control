import { actorID } from './operationsModels'

export interface CaseFilterValues { status: string; privacyLevel: string; recipientActorId: string; createdFrom: string; createdTo: string }
export const emptyCaseFilters: CaseFilterValues = { status: '', privacyLevel: '', recipientActorId: '', createdFrom: '', createdTo: '' }
export function caseFilterQuery(value: CaseFilterValues): Record<string, string> {
  const query: Record<string, string> = {}
  for (const key of ['status', 'privacyLevel', 'recipientActorId'] as const) if (value[key].trim()) query[key] = value[key].trim()
  if (query.recipientActorId && !actorID(query.recipientActorId)) throw Error('Enter a complete OPS actor ID.')
  for (const key of ['createdFrom', 'createdTo'] as const) if (value[key]) {
    const stamp = Date.parse(value[key] + 'Z') / 1000
    if (!Number.isSafeInteger(stamp) || stamp <= 0) throw Error('Enter a valid UTC creation time.')
    query[key] = String(stamp)
  }
  if (query.createdFrom && query.createdTo && Number(query.createdFrom) >= Number(query.createdTo)) throw Error('Created from must be earlier than Created before.')
  return query
}
