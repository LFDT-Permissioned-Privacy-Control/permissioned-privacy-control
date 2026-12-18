import { useLiveOrganizationScope } from './useLiveOrganizationScope'
import { useOperationContext } from './useOperationContext'
import { useEffect, useRef, useState, type MutableRefObject, type ReactNode } from 'react'
import { CaseFilters } from './CaseFilters'
import { emptyCaseFilters } from './caseFilterQuery'
import { CopyValue } from '../../components/auth/AccountPresentation'
import { Checkbox } from '../../components/ui/checkbox'
import { Link } from 'react-router-dom'
import { Badge } from '../../components/ui/badge'
import { Button } from '../../components/ui/button'
import { Card, CardContent } from '../../components/ui/card'
import { Archive, CheckCircle, Clock, FileText, XCircle } from 'lucide-react'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '../../components/ui/dialog'
import type { OperationScope } from './controller'
import { readNarrowing } from './disclosureEvidence'
import { caseDisplayStatus, useCaseDisplayClock } from './caseDisplay'
import { DisclosureEventCards } from './DisclosureEventCards'
import {
  actorID,
  address,
  casePage,
  caseRecord,
  instant,
  optionalText,
  protectedData,
  quantity,
  record,
  rows,
  text,
  type NativeCase,
  type ObjectValue,
  type ProtectedData,
} from './operationsModels'
import {
  DataTable,
  Field,
  More,
  Panel,
  SelectField,
  TaskError,
  type Column,
} from './operationsUI'
import { saveJSON } from './saveJSON'
import { useNativeTask } from './useNativeTask'

const base = '/api/v1/disclosure/cases'
const resourceOptions = [
  { value: 'transactions', label: 'Transactions' },
  { value: 'events', label: 'Events' },
  { value: 'addresses', label: 'Wallet history' },
  { value: 'activity_logs', label: 'Access logs' },
  { value: 'activity_summary', label: 'Activity summary' },
  { value: 'sanctions_report', label: 'Sanctions report' },
  { value: 'compliance_report', label: 'Compliance report' },
]
const auditViewLabels: Record<string, string> = { list: 'List', detail: 'Detail', report: 'Report', resolve: 'Resolve' }
export function NativeDisclosures({
  scope,
  logsOnly = false,
}: {
  scope: OperationScope
  logsOnly?: boolean
}) {
  const admins = scope.self.organizations.filter(o => o.isOrgAdmin || o.isOrgReadonlyAdmin)
  const [role, setRole] = useState('recipient'), [org, setOrg] = useLiveOrganizationScope(admins)
  const [draft, setDraft] = useState(emptyCaseFilters), [filters, setFilters] = useState<Record<string, string>>({})
  return <DisclosureContext key={JSON.stringify([role, org, filters])} scope={scope} logsOnly={logsOnly} role={role} org={org} setRole={setRole} setOrg={setOrg} filters={filters} filterForm={<CaseFilters value={draft} onChange={setDraft} onSearch={setFilters} />} />
}
function DisclosureContext(props: { scope: OperationScope; logsOnly: boolean; role: string; org: string; setRole(value: string): void; setOrg(value: string): void; filters: Record<string, string>; filterForm: ReactNode }) {
  const owned = useOperationContext(props.scope)
  return owned ? <DisclosureView {...props} scope={owned} /> : <p role="status" className="py-8 text-neutral-500">Preparing the selected disclosure view…</p>
}
function DisclosureView({ scope, logsOnly, role, org, setRole, setOrg, filters, filterForm }: Parameters<typeof DisclosureContext>[0]) {
  const task = useNativeTask(scope), admins = scope.self.organizations.filter(o => o.isOrgAdmin || o.isOrgReadonlyAdmin)
  const [items, setItems] = useState<NativeCase[]>([]),
    [cursor, setCursor] = useState(''),
    [visited, setVisited] = useState<{ cursor: string; number: number }[]>([]),
    [pageNumber, setPageNumber] = useState(1),
    [scanComplete, setScanComplete] = useState(true),
    [hasList, setHasList] = useState(false),
    [loadingList, setLoadingList] = useState(false),
    [creating, setCreating] = useState(false),
    [selected, setSelected] = useState<NativeCase>()
  const statusNow = useCaseDisplayClock(selected ? [...items, selected] : items, scope.identity.expires)
  const createBody = useRef<string>(),
    createInFlight = useRef(false),
    detailTrigger = useRef<HTMLButtonElement | null>(null),
    detailTitle = useRef<HTMLHeadingElement | null>(null),
    listError = useRef<HTMLDivElement | null>(null),
    pageTitle = useRef<HTMLHeadingElement | null>(null)
  useEffect(() => {
    if (task.error && !selected && !creating) {
      listError.current?.focus({ preventScroll: true })
      listError.current?.scrollIntoView?.({ block: 'center' })
    }
  }, [task.error, selected, creating])
  const list = async (next = '', number = 1) => {
    const query = new URLSearchParams({ role, limit: '25' })
    if (role === 'data-org-admin') query.set('organizationId', org)
    if (next) query.set('cursor', next)
    for (const [key, value] of Object.entries(filters)) query.set(key, value)
    setLoadingList(true)
    try {
      const page = casePage(await scope.request(base + '?' + query.toString()))
      scope.check()
      setItems(page.items)
      setHasList(true)
      setCursor(page.nextCursor)
      setScanComplete(page.scanComplete)
      setPageNumber(number)
      setVisited(previous => number === 1 ? [{ cursor: next, number }] : previous.some(value => value.number === number) ? previous : [...previous, { cursor: next, number }].slice(-10))
    } finally { if (!scope.signal.aborted) setLoadingList(false) }
  }
  useEffect(() => {
    setItems([])
    setSelected(undefined)
    setCursor('')
    if (role === 'recipient' || org) void task.run(() => list())
    // eslint-disable-next-line react-hooks/exhaustive-deps -- one initial list per role/org (the parent also keys this view by them); list/task are recreated every render
  }, [role, org])
  return (
    <section className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 ref={pageTitle} tabIndex={-1} className="text-2xl font-semibold">{logsOnly ? 'Access Logs' : 'Disclosure'}</h2>
          <p className="mt-1 text-sm text-neutral-500">
            {logsOnly
              ? 'Inspect recorded requests through an authorized disclosure case.'
              : 'Cases use standing rules approved in Git. Customers do not approve individual disclosures.'}
          </p>
        </div>
        <div className="flex gap-2">
          <Button
            variant="outline"
            disabled={task.busy || (role === 'data-org-admin' && !org)}
            onClick={() => void task.run(() => list())}
          >
            Refresh
          </Button>
          {(role !== 'data-org-admin' || admins.some(value => value.id === org && value.isOrgAdmin)) && <Button onClick={(event) => { detailTrigger.current = event.currentTarget; setCreating(true) }} disabled={task.busy}>
            Create case
          </Button>}
        </div>
      </div>
      {!logsOnly && admins.length > 0 && (
        <div className="grid gap-3 sm:grid-cols-2">
          <SelectField
            label="Case view"
            disabled={task.busy}
            value={role}
            onChange={setRole}
            options={[
              { value: 'recipient', label: 'My received cases' },
              { value: 'data-org-admin', label: 'Organization administration' },
            ]}
          />
          {role === 'data-org-admin' && (
            <SelectField
              label="Data organization"
              disabled={task.busy}
              value={org}
              onChange={setOrg}
              options={[
                { value: '', label: 'Select an organization' },
                ...admins.map((o) => ({ value: o.id, label: o.name })),
              ]}
            />
          )}
        </div>
      )}
      {task.error && <div ref={listError} tabIndex={-1}><TaskError message={task.error} /></div>}
      {filterForm}
      <CasePageSummary items={items} now={statusNow} loading={loadingList || !hasList} scanComplete={scanComplete} />
      <Panel title={logsOnly ? 'Choose an access-log case' : 'Disclosure cases'}>
        <DataTable
          loading={loadingList}
          empty={scanComplete ? 'No disclosure cases match this view and these filters.' : 'No eligible cases on this scanned page. Continue scanning before concluding that no cases match.'}
          items={items as unknown as ObjectValue[]}
          columns={[
            { key: 'caseReference', label: 'Reference' },
            { key: 'purpose', label: 'Purpose', className: 'min-w-[14rem]' },
            { key: 'recipientActorId', label: 'Recipient', render: row => <div className="flex items-center gap-1"><code className="max-w-40 truncate text-xs" title={text(row.recipientActorId)}>{text(row.recipientActorId)}</code><CopyValue value={text(row.recipientActorId)} label="Copy recipient ID" /></div> },
            {
              key: 'status',
              label: 'Status',
              render: (r) => {
                const display = caseDisplayStatus({ status: text(r.status), expiresAt: Number(r.expiresAt) }, statusNow)
                return <Badge variant={display.variant}>{display.label}</Badge>
              },
            },
            { key: 'expiresAt', label: 'Expires', nowrap: true, render: (r) => instant(r.expiresAt) },
            { key: 'ruleId', label: 'Standing rule' },
            {
              key: 'actions',
              label: 'Actions',
              render: (r) => (
                <Button
                  variant="outline"
                  size="sm"
                  disabled={task.busy}
                  onClick={(event) => {
                    detailTrigger.current = event.currentTarget
                    void task.run(async () => {
                      const value = caseRecord(await scope.request(base + '/' + text(r.caseId)))
                      scope.check()
                      setSelected(value)
                    })
                  }}
                >
                  Open case
                </Button>
              ),
            },
          ]}
        />
        {!scanComplete && !cursor && (
          <p className="text-xs text-warning-dark">
            This scan is incomplete. Refresh before concluding that no other cases exist.
          </p>
        )}
        <div className="mt-4 flex flex-wrap items-center justify-between gap-3"><p className="text-xs text-neutral-500">Page {pageNumber}{!scanComplete ? ' · Continue scanning for more cases' : ' · End of the available cases'}</p><div className="flex gap-2"><Button variant="outline" disabled={task.busy || !visited.some(value => value.number === pageNumber - 1)} onClick={() => { const previous = visited.find(value => value.number === pageNumber - 1); if (previous) void task.run(() => list(previous.cursor, previous.number)) }}>Previous page</Button><Button variant="outline" disabled={task.busy || !cursor} onClick={() => void task.run(() => list(cursor, pageNumber + 1))}>Next page</Button></div>{visited[0]?.number > 1 && <p className="w-full text-xs text-neutral-500">Up to 10 visited page positions are kept in this tab. Refresh starts again at page 1.</p>}</div>
      </Panel>
      <Dialog open={!!selected} onOpenChange={(open) => { if (!open) setSelected(undefined) }}>
        <DialogContent className="max-w-6xl" onOpenAutoFocus={(event) => {
          event.preventDefault()
          detailTitle.current?.focus()
        }} onCloseAutoFocus={(event) => {
          event.preventDefault()
          const trigger = detailTrigger.current
          if (trigger?.isConnected && !trigger.disabled) trigger.focus()
          else pageTitle.current?.focus()
        }}>
          <DialogHeader><DialogTitle ref={detailTitle} tabIndex={-1}>Disclosure case details</DialogTitle></DialogHeader>
          <TaskError message={task.error} />
          {selected && <CaseDetail
            key={`${selected.caseId}:${selected.version}`}
            scope={scope}
            selected={selected}
            statusNow={statusNow}
            logsOnly={logsOnly}
            onChanged={async () => {
              setSelected(undefined)
              await task.run(() => list())
            }}
          />}
        </DialogContent>
      </Dialog>
      <Dialog
        open={creating}
        onOpenChange={(open) => {
          if (!createInFlight.current) setCreating(open)
        }}
      >
        <DialogContent onCloseAutoFocus={(event) => { if (selected) event.preventDefault() }}>
          <DialogHeader>
            <DialogTitle>Create disclosure case</DialogTitle>
          </DialogHeader>
          <CreateCase
            scope={scope}
            pending={createBody}
            onPending={(value) => {
              createInFlight.current = value
            }}
            onCreated={async (value) => {
              createBody.current = undefined
              setCreating(false)
              setSelected(value)
              await task.run(() => list())
            }}
            onCancel={() => setCreating(false)}
          />
        </DialogContent>
      </Dialog>
    </section>
  )
}

export function CasePageSummary({ items, now, loading, scanComplete }: { items: readonly NativeCase[]; now: number; loading: boolean; scanComplete: boolean }) {
  const count = (status: string) => items.filter(item => caseDisplayStatus(item, now).label === status).length
  const cards = [
    { id: 'total', label: 'Cases on this page', count: items.length, icon: FileText, color: 'text-primary' },
    { id: 'open', label: 'Open (not expired)', count: count('Open'), icon: CheckCircle, color: 'text-success' },
    { id: 'expired', label: 'Expired', count: count('Expired'), icon: Clock, color: 'text-warning-dark' },
    { id: 'revoked', label: 'Revoked', count: count('Revoked'), icon: XCircle, color: 'text-error-dark' },
    { id: 'closed', label: 'Closed', count: count('Closed'), icon: Archive, color: 'text-neutral-500' },
  ]
  return <section aria-label="Case counts on this page" className="space-y-2"><div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">{cards.map(card => <Card key={card.id} data-testid={'case-summary-' + card.id}><CardContent className="flex items-center justify-between gap-3 p-5"><div><p className="text-xs text-neutral-500">{card.label}</p><p className="mt-1 text-2xl font-semibold text-neutral-900">{loading ? '—' : card.count}</p></div><card.icon className={'h-7 w-7 shrink-0 ' + card.color} /></CardContent></Card>)}</div><p className="text-xs text-neutral-500">Counts cover only this loaded page and its filters, not the organization total.{!scanComplete && ' The scan is incomplete; more cases may follow.'} An open case still needs permission for each data read.</p></section>
}
function CreateCase({
  scope,
  pending,
  onPending,
  onCreated,
  onCancel,
}: {
  scope: OperationScope
  pending: MutableRefObject<string | undefined>
  onPending: (value: boolean) => void
  onCreated: (value: NativeCase) => Promise<void>
  onCancel: () => void
}) {
  const task = useNativeTask(scope),
    [rule, setRule] = useState(''),
    [recipient, setRecipient] = useState(scope.identity.actor),
    [reference, setReference] = useState(''),
    [purpose, setPurpose] = useState(''),
    [basis, setBasis] = useState(''),
    [targets, setTargets] = useState(''),
    [level, setLevel] = useState('redacted'),
    [mode, setMode] = useState('all-target-addresses'),
    [addresses, setAddresses] = useState(''),
    [resources, setResources] = useState(['transactions']),
    [start, setStart] = useState(new Date(Date.now() - 86400000).toISOString().slice(0, 16)),
    [end, setEnd] = useState(new Date().toISOString().slice(0, 16)),
    [until, setUntil] = useState(new Date(Date.now() + 900000).toISOString().slice(0, 16)),
    [submitted, setSubmitted] = useState(!!pending.current)
  const split = (value: string) => value.split(/[\s,]+/).filter(Boolean)
  async function submit(e: React.FormEvent) {
    e.preventDefault()
    await task.run(async () => {
      if (!pending.current) {
        if (
          !actorID(recipient) ||
          !split(targets).length ||
          split(targets).some((v) => !actorID(v)) ||
          (mode === 'list' &&
            (!split(addresses).length || split(addresses).some((v) => !address(v))))
        )
          throw Error('Check the recipient, target actor IDs and lowercase wallet addresses.')
        const seconds = (value: string) => Math.floor(Date.parse(value + 'Z') / 1000),
          from = seconds(start),
          to = seconds(end),
          expiresAt = seconds(until)
        if (
          !Number.isSafeInteger(from) ||
          !Number.isSafeInteger(to) ||
          to <= from ||
          !Number.isSafeInteger(expiresAt) ||
          expiresAt <= Date.now() / 1000 ||
          !resources.length
        )
          throw Error('Check the UTC times and selected resources.')
        pending.current = JSON.stringify({
          ruleId: rule,
          recipientActorId: recipient,
          caseReference: reference,
          purpose,
          legalBasis: basis,
          scope: {
            targetActors: split(targets),
            resources,
            addresses: { mode, values: mode === 'list' ? split(addresses) : [] },
            dataTime: { start: from, end: to },
            level,
          },
          expiresAt,
          idempotencyKey: crypto.randomUUID(),
        })
      }
      setSubmitted(true)
      onPending(true)
      let result: NativeCase
      try {
        result = caseRecord(
          await scope.request(base, { method: 'POST', body: pending.current }),
        )
        scope.check()
      } finally {
        onPending(false)
      }
      await onCreated(result)
    })
  }
  return (
    <form onSubmit={(e) => void submit(e)} className="space-y-4">
      <p className="text-sm text-neutral-500">
        OPS checks this complete scope against one approved standing rule. Case creation does not
        grant permission beyond that rule.
      </p>
      <Link className="text-sm text-primary" to="/admin/disclosure/rules">
        Inspect or propose standing rules
      </Link>
      {!submitted && (
        <fieldset disabled={task.busy} className="space-y-4">
          <Field label="Standing rule ID" value={rule} onChange={setRule} required />
          <Field
            label="Recipient OPS actor ID"
            value={recipient}
            onChange={setRecipient}
            required
            hint="Eligible recipients may create for themselves. An organization admin may name another recipient."
          />
          <Field label="Case reference" value={reference} onChange={setReference} required />
          <Field label="Purpose" value={purpose} onChange={setPurpose} required />
          <Field label="Legal basis" value={basis} onChange={setBasis} required />
          <Field
            label="Target OPS actor IDs"
            value={targets}
            onChange={setTargets}
            required
            hint="Separate concrete target identities with spaces. No user search or customer approval is performed."
          />
          <SelectField
            label="Privacy level"
            value={level}
            onChange={setLevel}
            options={['redacted', 'pseudonymous', 'full'].map((value) => ({ value, label: value }))}
          />
          <SelectField
            label="Wallet scope"
            value={mode}
            onChange={setMode}
            options={[
              { value: 'all-target-addresses', label: 'All qualified target wallets' },
              { value: 'list', label: 'Specific target wallets' },
            ]}
          />
          {mode === 'list' && (
            <Field
              label="Target wallet addresses"
              value={addresses}
              onChange={setAddresses}
              required
            />
          )}
          <fieldset>
            <legend className="mb-2 text-sm font-medium">Resources</legend>
            <div className="grid gap-2 sm:grid-cols-2">
              {resourceOptions.map((option) => (
                <label key={option.value} className="flex gap-2 text-sm">
                  <Checkbox
                    checked={resources.includes(option.value)}
                    onCheckedChange={(checked) =>
                      setResources((old) =>
                        checked === true
                          ? [...old, option.value]
                          : old.filter((v) => v !== option.value),
                      )
                    }
                  />
                  {option.label}
                </label>
              ))}
            </div>
          </fieldset>
          {resources.includes('events') && <p className="text-sm text-neutral-500">Events needs explicit authority in the standing rule and case. It covers same-organization emitters in transactions whose sender or recipient is a target wallet. {level === 'full' ? 'Full Events reveals the whole event payload and may include other parties’ data.' : 'Topics, raw data and hashes will be withheld.'}</p>}
          <div className="grid gap-3 sm:grid-cols-2">
            <Field
              label="Data starts (UTC)"
              type="datetime-local"
              value={start}
              onChange={setStart}
              required
            />
            <Field
              label="Data ends (UTC, inclusive)"
              type="datetime-local"
              value={end}
              onChange={setEnd}
              required
            />
            <Field
              label="Case expires (UTC)"
              type="datetime-local"
              value={until}
              onChange={setUntil}
              required
            />
          </div>
        </fieldset>
      )}
      {submitted && pending.current && <SubmittedCaseReview body={pending.current} />}
      {submitted && (
        <p className="text-xs text-warning-dark">
          The submitted scope and idempotency key are fixed. If the outcome was uncertain, this
          button checks the same request; it cannot create a different case.
        </p>
      )}
      <TaskError message={task.error} />
      <div className="flex justify-end gap-2"><Button type="button" variant="outline" disabled={task.busy} onClick={onCancel}>Cancel</Button><Button type="submit" disabled={task.busy}>
        {task.busy ? 'Checking…' : submitted ? 'Check same submitted case' : 'Create case'}
      </Button></div>
    </form>
  )
}
function SubmittedCaseReview({ body }: { body: string }) {
  const value = record(JSON.parse(body)),
    scope = record(value.scope),
    at = record(scope.dataTime)
  return (
    <dl className="grid gap-3 rounded-lg bg-neutral-50 p-4 text-sm sm:grid-cols-2">
      {[
        ['Submitted reference', text(value.caseReference)],
        ['Standing rule', text(value.ruleId)],
        ['Recipient', text(value.recipientActorId)],
        ['Purpose', text(value.purpose)],
        ['Legal basis', text(value.legalBasis)],
        ['Privacy level', text(scope.level)],
        [
          'Targets',
          Array.isArray(scope.targetActors) ? scope.targetActors.map(String).join(', ') : '',
        ],
        ['Resources', Array.isArray(scope.resources) ? scope.resources.map(String).join(', ') : ''],
        ['Data begins', instant(at.start)],
        ['Data ends', instant(at.end)],
        ['Case expires', instant(value.expiresAt)],
        ['Idempotency key', text(value.idempotencyKey)],
      ].map(([label, text]) => (
        <div key={label}>
          <dt className="text-xs text-neutral-500">{label}</dt>
          <dd className="break-all">{text}</dd>
        </div>
      ))}
    </dl>
  )
}
function CaseDetail({
  scope,
  selected,
  statusNow,
  logsOnly,
  onChanged,
}: {
  scope: OperationScope
  selected: NativeCase
  statusNow: number
  logsOnly: boolean
  onChanged: () => Promise<void>
}) {
  const task = useNativeTask(scope),
    [resource, setResource] = useState(
      logsOnly
        ? 'activity_logs'
        : (selected.scope.resources.find((v) => resourceOptions.some((o) => o.value === v)) ?? ''),
    ),
    [data, setData] = useState<ProtectedData>(),
    [cursor, setCursor] = useState(''),
    [audit, setAudit] = useState<ObjectValue[]>([]),
    [auditCursor, setAuditCursor] = useState(''),
    [reason, setReason] = useState(''),
    [revoking, setRevoking] = useState(false),
    [filter, setFilter] = useState(''),
    [readView, setReadView] = useState('list'),
    [target, setTarget] = useState(''),
    [from, setFrom] = useState(''),
    [to, setTo] = useState(''),
    [history, setHistory] = useState<ProtectedData[]>([]),
    [historyIndex, setHistoryIndex] = useState(0),
    [historyTrimmed, setHistoryTrimmed] = useState(false)
  const displayStatus = caseDisplayStatus(selected, statusNow)
  const queryRevision = useRef(0), alive = useRef(true)
  useEffect(() => {
    // queryRevision is a revision counter, not a DOM ref: cleanup must advance its latest value.
    const revisions = queryRevision
    alive.current = true
    return () => { alive.current = false; revisions.current++ }
  }, [])
  const clearRead = () => {
    queryRevision.current++
    setData(undefined); setCursor(''); setHistory([]); setHistoryIndex(0); setHistoryTrimmed(false)
    task.clearError()
  }
  const recipient = selected.recipientActorId === scope.identity.actor
  const canManage = recipient || scope.self.organizations.some(value => value.id === selected.dataOrganizationId && value.isOrgAdmin)
  const read = async (next = '', view = readView) => {
    const revision = queryRevision.current
    setData(undefined)
    const narrowed = readNarrowing(selected.scope, target, from, to)
    const report = resource === 'compliance_report' ? view === 'report' : resource.endsWith('_report') || resource === 'activity_summary'
    const body = {
      v: 1,
      resource,
      view: report ? 'report' : 'list',
      ...(report ? {} : { limit: 25, ...(next ? { cursor: next } : {}) }),
      ...narrowed.body,
    }
    try {
      const value = protectedData(
        await scope.request(base + '/' + selected.caseId + '/read', { method: 'POST', body: JSON.stringify(body) }),
        selected, resource, { view: body.view, dataTime: narrowed.dataTime, limit: 25, sessionExpiresAt: scope.identity.expires },
      )
      scope.check()
      if (!alive.current || revision !== queryRevision.current) return
      const loaded = next ? [...history.slice(0, historyIndex + 1), value] : [value]
      if (loaded.length > 10) setHistoryTrimmed(true)
      setHistory(loaded.slice(-10)); setHistoryIndex(Math.min(loaded.length, 10) - 1)
      setData(value); setCursor(optionalText(value.result.nextCursor))
    } catch (error) {
      if (!alive.current || revision !== queryRevision.current) return
      setData(undefined); setCursor(''); setHistory([]); setHistoryIndex(0); setHistoryTrimmed(false)
      throw error
    }
  }
  const cachedPage = (index: number) => {
    scope.check()
    const page = history[index]
    if (!page || Math.min(page.effectiveUntil, scope.identity.expires) <= Date.now() / 1000) { clearRead(); return }
    setHistoryIndex(index); setData(page); setCursor(optionalText(page.result.nextCursor))
  }
  const loadAudit = async (next = '') => {
    const value = record(
      await scope.request(
        base +
          '/' +
          selected.caseId +
          '/audit?limit=25' +
          (next ? '&cursor=' + encodeURIComponent(next) : ''),
      ),
    )
    scope.check()
    setAudit(rows(value.items))
    setAuditCursor(text(value.nextCursor))
  }
  useEffect(() => {
    if (!data && !history.length) return
    const timer = setTimeout(
      () => { clearRead() },
      Math.max(1, Math.min(...history.map(p => p.effectiveUntil), data?.effectiveUntil ?? Infinity, scope.identity.expires) * 1000 - Date.now()),
    )
    return () => clearTimeout(timer)
    // eslint-disable-next-line react-hooks/exhaustive-deps -- re-arm only when a deadline input changes; clearRead is recreated every render but only advances a ref and calls state setters
  }, [data, history, scope.identity.expires])
  const allowed =
    selected.status === 'open' &&
    selected.expiresAt > Date.now() / 1000 &&
    recipient &&
    selected.scope.resources.includes(resource)
  return (
    <div className="space-y-4">
      <Panel
        title={`Case: ${selected.caseReference}`}
        actions={
          <Badge variant={displayStatus.variant}>
            {displayStatus.label}
          </Badge>
        }
      >
        <dl className="grid gap-4 text-sm sm:grid-cols-2">
          {[
            ['Case ID', selected.caseId],
            ['Purpose', selected.purpose],
            ['Legal basis', selected.legalBasis],
            ['Recipient', selected.recipientActorId],
            ['Created by', selected.creatorActorId],
            ['Privacy level', selected.scope.level],
            ['Created', instant(selected.createdAt)],
            ['Expires', instant(selected.expiresAt)],
            ...(selected.status === 'revoked' ? [['Revoked', selected.revokedAt === undefined ? 'Not available' : instant(selected.revokedAt)]] : []),
            ['Data begins', instant(selected.scope.dataTime.start)],
            ['Data ends (inclusive)', instant(selected.scope.dataTime.end)],
          ].map(([label, value]) => (
            <div key={label}>
              <dt className="text-xs text-neutral-500">{label}</dt>
              <dd className="mt-1 flex items-center gap-1 break-all">{value}{(label === 'Case ID' || label === 'Recipient' || label === 'Created by') && <CopyValue value={value} label={'Copy ' + label.toLowerCase()} />}</dd>
            </div>
          ))}
        </dl>
        <div className="mt-4 space-y-3 text-sm">
          <div><p className="text-xs text-neutral-500">Target identities</p><ul className="mt-1 space-y-1">{selected.scope.targetActors.map(actor => <li key={actor} className="break-all font-mono text-xs">{actor}</li>)}</ul></div>
          <div><p className="text-xs text-neutral-500">Permitted data</p><div className="mt-1 flex flex-wrap gap-1">{selected.scope.resources.map(resource => <Badge key={resource} variant="outline">{resourceOptions.find(option => option.value === resource)?.label ?? resource}</Badge>)}</div></div>
          <div><p className="text-xs text-neutral-500">Wallet scope</p><p className="mt-1">{selected.scope.addresses.mode === 'list' ? 'Only the specified eligible wallets linked to the target identities.' : 'All eligible wallets linked to the target identities.'}</p><p className="mt-1 text-xs text-neutral-500">Wallet scope applies to wallet-based data; eligibility is checked using current verified wallet links.</p>{selected.scope.addresses.mode === 'list' && <ul className="mt-1 space-y-1">{selected.scope.addresses.values.map(address => <li key={address} className="break-all font-mono text-xs">{address}</li>)}</ul>}</div>
        </div>
        {!recipient && (
          <p className="mt-4 text-sm text-neutral-500">
            Organization administration can inspect case metadata. Only its authorized recipient can
            read protected data.
          </p>
        )}
        <div className="mt-4 flex flex-wrap items-end gap-3">
          <SelectField
            label="Data resource"
            value={resource}
            disabled={task.busy}
            onChange={(value) => {
              clearRead()
              setResource(value)
            }}
            options={resourceOptions.filter(
              (o) =>
                selected.scope.resources.includes(o.value) &&
                (!logsOnly || o.value === 'activity_logs' || o.value === 'activity_summary'),
            )}
          />
          {resource === 'compliance_report' && <SelectField label="Compliance view" value={readView} disabled={task.busy} onChange={value => { clearRead(); setReadView(value) }} options={[{ value: 'list', label: 'Admission decisions' }, { value: 'report', label: 'Summary report' }]} />}
          <Button disabled={task.busy || !allowed} onClick={() => void task.run(() => read())}>
            Read permitted data
          </Button>
          <Button
            variant="outline"
            disabled={task.busy}
            onClick={() => void task.run(() => loadAudit())}
          >
            Audit trail
          </Button>
          {selected.status === 'open' && canManage && (
            <Button variant="destructive" disabled={task.busy} onClick={() => setRevoking(true)}>
              Revoke case
            </Button>
          )}
        </div>
        {recipient && <fieldset disabled={task.busy} className="mt-4 rounded-lg border border-neutral-200 p-4 space-y-3"><legend className="px-1 text-sm font-medium">Narrow this read</legend><div className="grid gap-3 md:grid-cols-3"><SelectField label="Target actor" value={target} onChange={value => { clearRead(); setTarget(value) }} options={[{ value: '', label: 'All targets in this case' }, ...selected.scope.targetActors.map(value => ({ value, label: value }))]} /><Field label="From (UTC, inclusive)" type="datetime-local" step={1} value={from} onChange={value => { clearRead(); setFrom(value) }} /><Field label="Through (UTC, inclusive)" type="datetime-local" step={1} value={to} onChange={value => { clearRead(); setTo(value) }} /></div><p className="text-xs text-neutral-500">Blank dates use the case interval. Both endpoints are inclusive UTC instants; narrowing cannot extend the case. Changing a filter clears loaded pages.</p></fieldset>}
        {resource === 'events' && <p className="mt-3 text-sm text-neutral-500">Events from transactions covered by this case, emitted by contracts attributed to the data organization. This covers transactions whose sender or recipient is a target wallet; events mentioning a target only in their payload are outside this population. {selected.scope.level === 'full' ? 'Full Events reveals the whole event payload and may include other parties’ data.' : 'Topics, raw data and hashes are withheld at this privacy level.'}</p>}
        {!resourceOptions.some((o) => selected.scope.resources.includes(o.value)) && (
          <p className="mt-3 text-sm text-warning-dark">
            This case has no resource supported by the current protected-data API.
          </p>
        )}
        <TaskError message={task.error} />
      </Panel>
      {data && (
        <Panel
          title={data.resource === 'compliance_report' ? data.view === 'list' ? 'Admission decisions' : 'Compliance summary report' : resourceOptions.find((o) => o.value === data.resource)?.label ?? data.resource}
          actions={
            <Button
              variant="outline"
              size="sm"
              onClick={() =>
                void task.run(async () => {
                  const checkDownload = () => {
                    scope.check()
                    if (Math.min(data.effectiveUntil, scope.identity.expires) <= Date.now() / 1000) {
                      clearRead()
                      throw Error('The case data expired. Read again if still permitted.')
                    }
                  }
                  saveJSON(data.view === 'list' ? 'ops-disclosure-page.json' : 'ops-disclosure-report.json', data, checkDownload)
                })
              }
            >
              {data.view === 'list' ? 'Download this page' : data.resource === 'compliance_report' ? 'Download summary report' : 'Download report'}
            </Button>
          }
        >
          <p className="mb-4 text-xs text-neutral-500">
            Coverage: {text(data.coverage.status)} ·{' '}
            {data.coverage.populations instanceof Array
              ? data.coverage.populations.map(String).join(', ')
              : ''}{' '}
            · Case/rule cutoff {instant(data.effectiveUntil)}
            {' · '}Available in this session until {instant(Math.min(data.effectiveUntil, scope.identity.expires))}
          </p>
          {data.resource === 'compliance_report' && <p className="mb-4 text-sm text-neutral-600">Matching retained admission decisions: <strong>{quantity(data.view === 'list' ? data.result.matchingRetainedCount : record(data.result.finance).matchingRetainedCount)}</strong> as of <time dateTime={text(data.view === 'list' ? data.result.observedAt : record(data.result.finance).observedAt)}>{text(data.view === 'list' ? data.result.observedAt : record(data.result.finance).observedAt)}</time>. These are recorded decisions, not proof of mining. {data.view === 'list' ? 'Each page is a live retained read; counts can change. Refresh starts at the newest decisions.' : 'This summary includes aggregate counts. Open admission decisions to read individual records with these same filters.'}</p>}
          {data.resource === 'compliance_report' && data.view === 'report' && <Button variant="outline" disabled={task.busy} className="mb-4" onClick={() => void task.run(async () => { clearRead(); setReadView('list'); await read('', 'list') })}>View admission decisions</Button>}
          {data.resource === 'activity_logs' && (
            <div className="mb-3 max-w-md">
              <Field
                label="Filter this loaded page by method"
                value={filter}
                onChange={setFilter}
                hint="This searches the visible page only; it is not a search over all retained logs."
              />
            </div>
          )}
          <ProtectedResult data={data} filter={filter} />
          {data.view === 'list' && <div className="flex flex-wrap items-center justify-between gap-3 pt-4"><div className="text-xs text-neutral-500">{historyTrimmed ? 'Earlier pages were released; the latest 10 pages are kept in this tab.' : 'Up to 10 loaded pages are kept in this tab until expiry.'} Previous shows an already loaded page.</div><div className="flex gap-2">{data.resource === 'compliance_report' && <Button variant="outline" disabled={task.busy || !allowed} onClick={() => void task.run(async () => { clearRead(); await read() })}>Refresh admission decisions</Button>}<Button variant="outline" disabled={task.busy || historyIndex === 0} onClick={() => void task.run(async () => cachedPage(historyIndex - 1))}>Previous page</Button>{(cursor || historyIndex + 1 < history.length) && <Button variant="outline" disabled={task.busy} onClick={() => void task.run(async () => { if (historyIndex + 1 < history.length) cachedPage(historyIndex + 1); else await read(cursor) })}>{data.resource === 'events' && rows(data.result.items).length === 0 ? 'Continue' : 'Next page'}</Button>}</div></div>}
        </Panel>
      )}
      {!!audit.length && (
        <Panel title="Case audit trail">
          <DataTable
            items={audit}
            columns={[
              { key: 'time', label: 'Time', render: (r) => <span className="whitespace-nowrap">{instant(r.time)}</span> },
              { key: 'action', label: 'Action', render: r => <span className="whitespace-nowrap">{optionalText(r.action) || '—'}</span> },
              { key: 'resource', label: 'Resource', render: r => resourceOptions.find(option => option.value === r.resource)?.label ?? 'Not recorded' },
              { key: 'view', label: 'View', render: r => auditViewLabels[optionalText(r.view)] ?? 'Not recorded' },
              { key: 'outcome', label: 'Outcome', render: r => <span className="whitespace-nowrap">{optionalText(r.outcome) || '—'}</span> },
              { key: 'count', label: 'Count', render: (r) => String(r.count) },
              { key: 'actor', label: 'Actor', render: r => <ShortID value={optionalText(r.actor)} label="Copy actor ID" /> },
              { key: 'ruleDigest', label: 'Rule digest', render: r => <ShortID value={optionalText(r.ruleDigest)} label="Copy rule digest" /> },
            ]}
          />
          <More
            cursor={auditCursor}
            busy={task.busy}
            onNext={() => void task.run(() => loadAudit(auditCursor))}
          />
        </Panel>
      )}
      <Dialog
        open={revoking}
        onOpenChange={(open) => {
          if (!task.busy) setRevoking(open)
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Revoke this disclosure case?</DialogTitle>
          </DialogHeader>
          <p className="text-sm text-neutral-500">
            Further protected reads will be denied. Previously disclosed data cannot be recalled.
          </p>
          <form
            className="space-y-4"
            onSubmit={(e) => {
              e.preventDefault()
              void task.run(async () => {
                if (!reason.trim()) throw Error('Enter a revocation reason.')
                await scope.request(base + '/' + selected.caseId + '/revoke', {
                  method: 'POST',
                  body: JSON.stringify({ reason }),
                })
                scope.check()
                if (!alive.current) return
                await onChanged()
              })
            }}
          >
            <Field label="Reason for revocation" value={reason} onChange={setReason} required />
            <TaskError message={task.error} />
            <div className="flex justify-end gap-2">
              <Button
                variant="outline"
                type="button"
                disabled={task.busy}
                onClick={() => setRevoking(false)}
              >
                Cancel
              </Button>
              <Button variant="destructive" type="submit" disabled={task.busy}>
                Revoke case
              </Button>
            </div>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  )
}
function ProtectedResult({ data, filter }: { data: ProtectedData; filter: string }) {
  const result = data.result
  if (data.resource === 'events') return <DisclosureEventCards items={rows(result.items)} level={data.level} />
  if (Array.isArray(result.items)) {
    const columns: Column[] =
      data.resource === 'activity_logs'
        ? [
            { key: 'time', label: 'Time', nowrap: true, render: (r) => instant(r.time) },
            { key: 'method', label: 'Method' },
            { key: 'statusCode', label: 'Status', nowrap: true, render: (r) => String(r.statusCode) },
            { key: 'actorId', label: 'Actor' },
            { key: 'ipAddress', label: 'IP address' },
          ]
        : data.resource === 'compliance_report'
          ? [
              { key: 'id', label: 'Decision ID' },
              { key: 'time', label: 'Time', nowrap: true, render: r => instant(r.time) },
              { key: 'decision', label: 'Admission decision' },
              { key: 'monitored', label: 'Mode', nowrap: true, render: r => r.monitored ? 'Monitor' : 'Enforce' },
              { key: 'coverage', label: 'Recorded coverage' },
              { key: 'transactionHash', label: 'Transaction' },
              { key: 'reason', label: 'Reason', className: 'min-w-[14rem]' },
              { key: 'policyDigest', label: 'Policy digest' },
            ]
        : data.resource === 'addresses'
          ? [
              { key: 'display', label: 'Wallet' },
              { key: 'address', label: 'Address' },
              { key: 'ensName', label: 'ENS' },
            ]
          : [
              { key: 'blockNumber', label: 'Block', render: (r) => quantity(r.blockNumber) },
              { key: 'blockTime', label: 'Time', nowrap: true, render: (r) => instant(r.blockTime) },
              { key: 'transactionHash', label: 'Transaction' },
              { key: 'from', label: 'From' },
              { key: 'to', label: 'To' },
              { key: 'value', label: 'Value' },
              {
                key: 'status',
                label: 'Status',
                render: (r) =>
                  r.status === 1 ? 'Success' : r.status === 0 ? 'Reverted' : 'Unavailable',
              },
            ]
    const items = rows(result.items).filter(
      (r) =>
        data.resource !== 'activity_logs' ||
        text(r.method).toLowerCase().includes(filter.toLowerCase()),
    )
    return <DataTable items={items} columns={columns} />
  }
  if (data.resource === 'activity_summary') return <Summary data={result} />
  if (data.resource === 'sanctions_report') return <Sanctions data={result} />
  if (data.resource === 'compliance_report')
    return (
      <div className="space-y-4">
        <Summary data={record(result.activity)} />
        <Sanctions data={record(result.sanctions)} />
        <p className="text-sm">KYC: {text(result.kyc).replace(/_/g, ' ')}</p>
      </div>
    )
  throw Error('Unsupported protected report')
}
function Summary({ data }: { data: ObjectValue }) {
  return (
    <>
      <dl className="mb-4 grid grid-cols-3 gap-3">
        {[
          ['total', 'Requests'],
          ['successful', 'Successful'],
          ['failed', 'Failed'],
        ].map(([key, label]) => (
          <div key={key} className="rounded-lg bg-neutral-50 p-3">
            <dt className="text-xs text-neutral-500">{label}</dt>
            <dd className="mt-1 text-lg font-semibold">{quantity(data[key])}</dd>
          </div>
        ))}
      </dl>
      <DataTable
        items={rows(data.methodBreakdown, 512)}
        columns={[
          { key: 'method', label: 'Method' },
          { key: 'total', label: 'Requests' },
          { key: 'successful', label: 'Successful' },
          { key: 'failed', label: 'Failed' },
        ]}
      />
    </>
  )
}
function Sanctions({ data }: { data: ObjectValue }) {
  return (
    <div className="space-y-3">
      <div className="text-sm">
        Sanctions result:{' '}
        <Badge variant={data.status === 'hit' ? 'destructive' : 'secondary'}>
          {text(data.status)}
        </Badge>{' '}
        · Qualified addresses: {String(data.scopedAddressCount)}
      </div>
      <DataTable
        items={rows(data.matches, 4096)}
        columns={[
          { key: 'address', label: 'Wallet', render: (r) => text(record(r.address).display) },
          { key: 'sourceId', label: 'Source' },
          { key: 'reason', label: 'Reason', className: 'min-w-[14rem]' },
        ]}
      />
    </div>
  )
}
function ShortID({ value, label }: { value: string; label: string }) {
  if (!value) return <>—</>
  return <div className="flex items-center gap-1"><code className="max-w-40 truncate text-xs" title={value}>{value}</code><CopyValue value={value} label={label} /></div>
}
