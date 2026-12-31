import { createHash, randomUUID } from 'node:crypto'
import type { SessionListArchivedFilter, SessionListSyncRequest } from '@ds-harness-remote/protocol'
import { RpcError } from './safe-error.js'
import type { LocalTypertGateway, TypertRpcResult } from './typert-gateway-contract.js'

export const DEFAULT_SESSION_LIST_CACHE_TTL_MS = 30_000
export const DEFAULT_SESSION_LIST_SCAN_TIMEOUT_MS = 60_000
const RECENT_SESSION_LIST_REUSE_MS = 2_000
const CATALOG_REVALIDATE_MS = 120_000
const CATALOG_REFRESH_QUIET_MS = 500
const CATALOG_REFRESH_MIN_INTERVAL_MS = 15_000
const MAX_CATALOG_SNAPSHOT_BYTES = 8 * 1024 * 1024

export type SessionListCacheStatus = 'hit' | 'coalesced' | 'miss'
export type ReadArchivedSessionIds = () => readonly string[] | undefined

export function readArchivedSessionIdsSafe(reader?: ReadArchivedSessionIds): readonly string[] | undefined {
  if (reader === undefined) return undefined
  try {
    const ids = reader()
    return Array.isArray(ids) ? ids : undefined
  } catch {
    return undefined
  }
}

export interface FilterSessionListOptions {
  archivedSessionIds?: readonly string[]
  archivedFilter?: SessionListArchivedFilter
}

export interface SessionListLookupResult {
  result: TypertRpcResult
  cache: SessionListCacheStatus
  scannedCount: number
  returnedCount: number
  scanDurationMs: number
  syncFrom?: 'recent-scan' | 'event-snapshot' | 'scan' | 'in-flight-scan'
  diffDurationMs?: number
}

export interface HostSessionListCacheOptions {
  ttlMs?: number
  scanTimeoutMs?: number
  now?: () => number
  monotonicNow?: () => number
  readArchivedSessionIds?: ReadArchivedSessionIds
}

export interface SessionListPeer {
  identity: string
  afterEpoch: number
}

interface SessionListProjectionEntry {
  result: TypertRpcResult
  returnedCount: number
}

interface SessionListScanOutcome {
  sanitizedResult: TypertRpcResult
  workspaceRoots: ReadonlyMap<string, string>
  scannedCount: number
  scanDurationMs: number
  projections: Map<string, SessionListProjectionEntry>
  ownedRows?: true
}

interface CachedSessionList extends SessionListScanOutcome {
  expiresAt: number
  epoch: number
  completedAt: number
  catalogGeneration: number
}

interface SessionListCatalogSnapshot {
  outcome: SessionListScanOutcome
  epoch: number
  validatedAt: number
  bytes: number
  archiveRegistryAvailable: boolean
}

interface InFlightSessionListScan {
  key: DefaultSessionListPayloadKey
  epoch: number
  startedAt: number
  deadlineAt: number
  timedOut: boolean
  timer?: ReturnType<typeof setTimeout>
  controller: AbortController
  promise: Promise<SessionListScanOutcome>
}

interface SessionListRevision {
  scope: string
  expiresAt: number
  rows: Map<string, string>
}

const SESSION_PROJECTION_WHITELIST = new Set([
  'permissions',
  'remoteStatusKnown',
  'codexStatus',
  'inbox',
  'agentTeam',
  'turnOutline',
  'imageLimits',
  'turn',
  'turnState',
  'model',
  'status',
  'activeTurnId',
  'modelSelection',
  'userQuestions',
  'agentPreset',
  'sessionListMetadata',
  'title',
  'sessionTitle',
  'conversationTitle',
  'label',
  'name',
  'summary',
  'metadata',
  'session',
  'data',
  'view',
  'sessionStats',
  'tokenUsage',
  'contextPressure',
  // DSH 0.2.2-rc.4/0.3 moved the subagent roster out of `agentTeam.members`.
  // Clients (DSH Go and the Remote clients) only read the direct children from
  // the `session/list` rows, so these must not fall under the unknown-key cap:
  // a handful of children with real labels already exceeds 4 KiB.
  'subagentCatalog',
  'subagentTiming',
  'subagent',
])

const DANGEROUS_KEYS = new Set(['__proto__', 'prototype', 'constructor'])
const MAX_WHITELIST_PROJECTION_BYTES = 64 * 1024
const MAX_UNKNOWN_PROJECTION_BYTES = 4096

/**
 * A session catalogue above the client row bound cannot be listed at all: every
 * client validates the shared list against a fixed maximum (2 048 rows today)
 * before it filters by workspace, so one large account blanks the whole Remote
 * surface (measured 5 431 rows, 4 701 of them subagent Sessions). Degrade only
 * when the bound is actually exceeded, and degrade by dropping the rows that no
 * client lists as roots instead of failing the listing.
 */
const SESSION_LIST_ROW_BUDGET = 2_048
const REVISION_TTL_MS = 30 * 60_000
const MAX_REVISIONS = 32

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function filterSessionProjections(session: unknown): unknown {
  if (!isRecord(session) || !isRecord(session.projections) || !isRecord(session.projections.values)) {
    return session
  }
  const originalValues = session.projections.values
  const filteredValues: Record<string, unknown> = {}
  let changed = false

  for (const [key, value] of Object.entries(originalValues)) {
    if (DANGEROUS_KEYS.has(key)) {
      changed = true
      continue
    }
    const isWhitelisted = SESSION_PROJECTION_WHITELIST.has(key)
    const limitBytes = isWhitelisted ? MAX_WHITELIST_PROJECTION_BYTES : MAX_UNKNOWN_PROJECTION_BYTES
    try {
      const serialized = JSON.stringify(value)
      if (typeof serialized === 'string' && Buffer.byteLength(serialized, 'utf8') <= limitBytes) {
        filteredValues[key] = value
      } else {
        changed = true
      }
    } catch {
      changed = true
    }
  }

  if (!changed) return session

  return {
    ...session,
    projections: {
      ...session.projections,
      values: filteredValues,
    },
  }
}

function trimSessionCatalogRows(
  endpoint: string | undefined,
  items: unknown[],
  archivedSet?: ReadonlySet<string>,
): unknown[] {
  if (endpoint !== 'session/list' || items.length <= SESSION_LIST_ROW_BUDGET) return items
  const roots = items.filter(isListableRemoteSession)
  const kept = roots.length > 0 ? roots : items
  if (kept.length <= SESSION_LIST_ROW_BUDGET) return kept
  return kept.slice().sort((left, right) => {
    const leftArchived = isArchivedRow(left, archivedSet) ? 1 : 0
    const rightArchived = isArchivedRow(right, archivedSet) ? 1 : 0
    if (leftArchived !== rightArchived) return leftArchived - rightArchived
    return updatedAtOf(right) - updatedAtOf(left)
  }).slice(0, SESSION_LIST_ROW_BUDGET)
}

function isListableRemoteSession(session: unknown): boolean {
  return isRecord(session) && session.parentSessionId === undefined && session.origin === undefined
}

function updatedAtOf(session: unknown): number {
  return isRecord(session) && typeof session.updatedAt === 'number' ? session.updatedAt : 0
}

function normalizeArchivedSet(archivedSessionIds?: readonly string[]): Set<string> {
  if (archivedSessionIds === undefined || archivedSessionIds.length === 0) return new Set()
  const set = new Set<string>()
  for (const id of archivedSessionIds) {
    if (typeof id === 'string' && id.length > 0) set.add(id)
  }
  return set
}

function isArchivedRow(session: unknown, archivedSet?: ReadonlySet<string>): boolean {
  return isRecord(session)
    && typeof session.sessionId === 'string'
    && archivedSet !== undefined
    && archivedSet.has(session.sessionId)
}

function collectArchivedAndSubagentIds(items: unknown[], archivedSet: ReadonlySet<string>): Set<string> {
  const result = new Set<string>()
  if (archivedSet.size === 0) return result
  const rowById = new Map<string, Record<string, unknown>>()
  for (const item of items) {
    if (isRecord(item) && typeof item.sessionId === 'string' && item.sessionId.length > 0 && !rowById.has(item.sessionId)) {
      rowById.set(item.sessionId, item)
    }
  }
  for (const item of items) {
    if (!isRecord(item) || typeof item.sessionId !== 'string' || item.sessionId.length === 0) continue
    if (archivedSet.has(item.sessionId)) {
      result.add(item.sessionId)
      continue
    }
    if (item.origin !== 'subagent') continue
    const visited = new Set<string>([item.sessionId])
    let cursor = typeof item.parentSessionId === 'string' ? item.parentSessionId : undefined
    while (cursor !== undefined && cursor.length > 0 && !visited.has(cursor)) {
      visited.add(cursor)
      if (archivedSet.has(cursor)) {
        result.add(item.sessionId)
        break
      }
      const parent = rowById.get(cursor)
      if (parent === undefined || parent.origin !== 'subagent') break
      cursor = typeof parent.parentSessionId === 'string' ? parent.parentSessionId : undefined
    }
  }
  return result
}

function nonEmptyTitle(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim().length > 0 ? value : undefined
}

function extractArchivedTitle(session: Record<string, unknown>): string | undefined {
  const topTitle = nonEmptyTitle(session.title)
  if (topTitle !== undefined) return topTitle
  const values = isRecord(session.projections) && isRecord(session.projections.values)
    ? session.projections.values
    : undefined
  if (values === undefined) return undefined
  const directTitle = nonEmptyTitle(values.title)
  if (directTitle !== undefined) return directTitle
  const metadataTitle = isRecord(values.sessionListMetadata) ? nonEmptyTitle(values.sessionListMetadata.title) : undefined
  if (metadataTitle !== undefined) return metadataTitle
  return nonEmptyTitle(values.sessionTitle)
    ?? nonEmptyTitle(values.conversationTitle)
    ?? nonEmptyTitle(values.label)
    ?? nonEmptyTitle(values.name)
}

function stripArchivedSessionProjections(session: unknown): unknown {
  if (!isRecord(session)) return session
  const title = extractArchivedTitle(session)
  const hasTitle = typeof session.title === 'string' && session.title !== ''
  const hasProjectionValues = isRecord(session.projections) && isRecord(session.projections.values)
  if (!hasProjectionValues && (hasTitle || title === undefined)) return session
  return {
    ...session,
    ...(!hasTitle && title !== undefined ? { title } : {}),
    ...(hasProjectionValues
      ? {
          projections: {
            ...(session.projections as Record<string, unknown>),
            values: title === undefined ? {} : { title },
          },
        }
      : {}),
  }
}

function filterArchivedSessionRows(
  endpoint: string | undefined,
  items: unknown[],
  options?: FilterSessionListOptions,
  archivedSet?: ReadonlySet<string>,
  archivedOrSubagentIds?: ReadonlySet<string>,
): unknown[] {
  if (endpoint !== 'session/list') return items
  const archivedFilter = options?.archivedFilter ?? 'all'
  if (archivedFilter === 'all') return items
  if (options?.archivedSessionIds === undefined) {
    return archivedFilter === 'archived' ? [] : items
  }
  const effectiveSet = archivedSet ?? normalizeArchivedSet(options.archivedSessionIds)
  if (archivedFilter === 'archived') {
    return items.filter(session => isArchivedRow(session, effectiveSet))
  }
  if (effectiveSet.size === 0) return items
  const excluded = archivedOrSubagentIds ?? collectArchivedAndSubagentIds(items, effectiveSet)
  return items.filter(item => !isRecord(item) || typeof item.sessionId !== 'string' || !excluded.has(item.sessionId))
}

function transformSessionListResult(result: TypertRpcResult, transform: (items: unknown[]) => unknown[]): TypertRpcResult {
  if (!result || !result.ok) return result
  if (isRecord(result.value)) {
    let changed = false
    const updated = { ...result.value }
    if (Array.isArray(result.value.items)) {
      updated.items = transform(result.value.items)
      changed = true
    }
    if (Array.isArray(result.value.sessions)) {
      updated.sessions = transform(result.value.sessions)
      changed = true
    }
    if (changed) return { ...result, value: updated }
  }
  if (Array.isArray(result.value)) {
    return {
      ...result,
      value: transform(result.value),
    }
  }
  return result
}

/**
 * Harness 0.2.2 dropped the top-level `title` from SessionSummary rows; the
 * durable title stays in the projection block, so Remote lists render blank
 * names unless the Host lifts it back onto the row.
 */
function withSessionRowTitle(session: unknown): unknown {
  if (!isRecord(session) || (typeof session.title === 'string' && session.title !== '')) return session
  const values = isRecord(session.projections) ? session.projections.values : undefined
  const title = isRecord(values) ? values.title : undefined
  return typeof title === 'string' && title !== '' ? { ...session, title } : session
}

export function filterSessionListProjections(result: TypertRpcResult): TypertRpcResult
export function filterSessionListProjections(
  endpoint: string,
  result: TypertRpcResult,
  options?: FilterSessionListOptions,
): TypertRpcResult
export function filterSessionListProjections(
  resultOrEndpoint: TypertRpcResult | string,
  maybeResult?: TypertRpcResult,
  options?: FilterSessionListOptions,
): TypertRpcResult {
  const endpoint = typeof resultOrEndpoint === 'string' ? resultOrEndpoint : undefined
  const result = endpoint === undefined ? resultOrEndpoint as TypertRpcResult : maybeResult!
  if (endpoint !== undefined && endpoint !== 'session/list' && endpoint !== 'session/search') return result
  const archivedSet = options?.archivedSessionIds === undefined ? undefined : normalizeArchivedSet(options.archivedSessionIds)
  return transformSessionListResult(result, items => {
    const archivedOrSubagentIds = endpoint === 'session/list' && archivedSet !== undefined && archivedSet.size > 0
      ? collectArchivedAndSubagentIds(items, archivedSet)
      : undefined
    const filtered = trimSessionCatalogRows(
      endpoint,
      filterArchivedSessionRows(endpoint, items, options, archivedSet, archivedOrSubagentIds),
      archivedSet,
    )
      .map(filterSessionProjections)
      .map(withSessionRowTitle)
    return archivedOrSubagentIds !== undefined && archivedOrSubagentIds.size > 0
      ? filtered.map(item => isRecord(item) && typeof item.sessionId === 'string' && archivedOrSubagentIds.has(item.sessionId)
          ? stripArchivedSessionProjections(item)
          : item)
      : filtered
  })
}

function sanitizeSessionListResult(result: TypertRpcResult): TypertRpcResult {
  return transformSessionListResult(result, items => items
    .map(filterSessionProjections)
    .map(withSessionRowTitle))
}

function projectSessionListResult(
  sanitizedResult: TypertRpcResult,
  options?: FilterSessionListOptions,
): TypertRpcResult {
  const archivedSet = options?.archivedSessionIds === undefined ? undefined : normalizeArchivedSet(options.archivedSessionIds)
  return transformSessionListResult(sanitizedResult, items => {
    const archivedOrSubagentIds = archivedSet !== undefined && archivedSet.size > 0
      ? collectArchivedAndSubagentIds(items, archivedSet)
      : undefined
    const projected = trimSessionCatalogRows(
      'session/list',
      filterArchivedSessionRows('session/list', items, options, archivedSet, archivedOrSubagentIds),
      archivedSet,
    )
    return archivedOrSubagentIds !== undefined && archivedOrSubagentIds.size > 0
      ? projected.map(item => isRecord(item) && typeof item.sessionId === 'string' && archivedOrSubagentIds.has(item.sessionId)
          ? stripArchivedSessionProjections(item)
          : item)
      : projected
  })
}

function extractSessionRows(result: TypertRpcResult): unknown[] {
  if (!result || !result.ok) return []
  if (isRecord(result.value)) {
    if (Array.isArray(result.value.items)) return result.value.items
    if (Array.isArray(result.value.sessions)) return result.value.sessions
    return []
  }
  return Array.isArray(result.value) ? result.value : []
}

function validSessionListRows(items: unknown[]): boolean {
  const ids = new Set<string>()
  for (const item of items) {
    if (!isRecord(item) || typeof item.sessionId !== 'string') return false
    const id = item.sessionId.trim()
    if (id.length === 0 || id.length > 512 || ids.has(id)) return false
    ids.add(id)
  }
  return true
}

function isCompleteSessionListResult(result: TypertRpcResult, scannedCount: number): boolean {
  if (!result || result.ok !== true || result.attachments?.length
    || !isRecord(result.value) || Object.keys(result.value).length !== 1) return false
  return Array.isArray(result.value.items)
    && result.value.items.length === scannedCount
    && validSessionListRows(result.value.items)
}

export function countSessionListRows(result: TypertRpcResult): number {
  return extractSessionRows(result).length
}

export type DefaultSessionListPayloadKey = 'empty' | '_request'

/**
 * Only cache canonical zero-filter `session/list` requests so capability probes
 * and future scoped/paginated parameters pass straight through. Keep `'empty'`
 * (`{ args: {} }`) and `'_request'` (`{ args: { _request: {} } }`) isolated so
 * strict Typert gateways rejecting one shape never poison or bypass the other.
 */
export function defaultSessionListPayloadKey(payload: unknown): DefaultSessionListPayloadKey | undefined {
  if (!isRecord(payload)) return undefined
  const topKeys = Object.keys(payload)
  if (topKeys.length !== 1 || topKeys[0] !== 'args') return undefined
  const args = payload.args
  if (!isRecord(args)) return undefined
  const argKeys = Object.keys(args)
  if (argKeys.length === 0) return 'empty'
  if (argKeys.length !== 1 || argKeys[0] !== '_request') return undefined
  const inner = args._request
  return isRecord(inner) && Object.keys(inner).length === 0 ? '_request' : undefined
}

export function isDefaultSessionListPayload(payload: unknown): boolean {
  return defaultSessionListPayloadKey(payload) !== undefined
}

/**
 * Runtime-level short-TTL cache and single-flight coordinator for unfiltered
 * `session/list` scans across connected clients and Host workspace checks.
 */
export class HostSessionListCache {
  private readonly ttlMs: number
  private readonly scanTimeoutMs: number
  private readonly now: () => number
  private readonly monotonicNow: () => number
  private readonly readArchivedSessionIds?: ReadArchivedSessionIds
  private readonly lifetime = new AbortController()
  private readonly activeScans = new Set<InFlightSessionListScan>()
  private scanGateway?: LocalTypertGateway
  private ownedPeer?: LocalTypertGateway
  private closed = false
  private epoch = 0
  private minValidEpoch = 0
  private readonly cached = new Map<DefaultSessionListPayloadKey, CachedSessionList>()
  private readonly inFlight = new Map<DefaultSessionListPayloadKey, InFlightSessionListScan>()
  private syncAfterEpoch = 0
  private readonly latestScan = new Map<DefaultSessionListPayloadKey, number>()
  private readonly revisions = new Map<string, SessionListRevision>()
  private readonly catalogSnapshots = new Map<DefaultSessionListPayloadKey, SessionListCatalogSnapshot>()
  private readonly catalogFingerprints = new WeakMap<TypertRpcResult, Map<string, string>>()
  private readonly rowFingerprints = new WeakMap<object, string>()
  private catalogTracking = false
  private catalogGeneration = 0
  private keepCatalogWarmUntil = 0
  private nextCatalogRefreshAt = 0
  private catalogRefresh?: ReturnType<typeof setTimeout>

  constructor(
    private readonly localGateway?: LocalTypertGateway,
    options: HostSessionListCacheOptions = {},
  ) {
    this.ttlMs = options.ttlMs ?? DEFAULT_SESSION_LIST_CACHE_TTL_MS
    this.scanTimeoutMs = options.scanTimeoutMs ?? DEFAULT_SESSION_LIST_SCAN_TIMEOUT_MS
    this.now = options.now ?? (() => Date.now())
    this.monotonicNow = options.monotonicNow ?? (() => performance.now())
    this.readArchivedSessionIds = options.readArchivedSessionIds
  }

  async get(
    payload: unknown,
    signal: AbortSignal,
    archivedFilter: SessionListArchivedFilter = 'all',
  ): Promise<SessionListLookupResult> {
    signal.throwIfAborted()
    if (this.closed) {
      throw new DOMException('The session list cache is closed.', 'AbortError')
    }
    const key = defaultSessionListPayloadKey(payload)
    if (key === undefined) {
      throw new RpcError('INVALID_MESSAGE', 'Only canonical default session/list payloads can be cached.')
    }
    const cached = this.readValidCache(key)
    if (cached !== undefined) {
      const projected = this.projectOutcome(cached, archivedFilter)
      return {
        result: projected.result,
        cache: 'hit',
        scannedCount: cached.scannedCount,
        returnedCount: projected.returnedCount,
        scanDurationMs: 0,
      }
    }
    const waiter = this.createWaiterBudget(signal)
    try {
      const existing = this.inFlight.get(key)
      if (existing !== undefined) {
        this.extendScanTimeout(existing)
        try {
          const outcome = await waitWithSignal(existing.promise, waiter.signal)
          const projected = this.projectOutcome(outcome, archivedFilter)
          return {
            result: projected.result,
            cache: 'coalesced',
            scannedCount: outcome.scannedCount,
            returnedCount: projected.returnedCount,
            scanDurationMs: outcome.scanDurationMs,
          }
        } catch (error) {
          if (!existing.timedOut || waiter.signal.aborted || this.closed) {
            throw error
          }
          const refreshed = this.readValidCache(key)
          if (refreshed !== undefined) {
            const projected = this.projectOutcome(refreshed, archivedFilter)
            return {
              result: projected.result,
              cache: 'hit',
              scannedCount: refreshed.scannedCount,
              returnedCount: projected.returnedCount,
              scanDurationMs: 0,
            }
          }
        }
      }
      if (this.closed) {
        throw new DOMException('The session list cache is closed.', 'AbortError')
      }
      const nextExisting = this.inFlight.get(key)
      if (nextExisting !== undefined) {
        this.extendScanTimeout(nextExisting)
        const outcome = await waitWithSignal(nextExisting.promise, waiter.signal)
        const projected = this.projectOutcome(outcome, archivedFilter)
        return {
          result: projected.result,
          cache: 'coalesced',
          scannedCount: outcome.scannedCount,
          returnedCount: projected.returnedCount,
          scanDurationMs: outcome.scanDurationMs,
        }
      }
      const scan = this.startScan(key, payload)
      const outcome = await waitWithSignal(scan.promise, waiter.signal)
      const projected = this.projectOutcome(outcome, archivedFilter)
      return {
        result: projected.result,
        cache: 'miss',
        scannedCount: outcome.scannedCount,
        returnedCount: projected.returnedCount,
        scanDurationMs: outcome.scanDurationMs,
      }
    } finally {
      waiter.dispose()
    }
  }

  async resolveWorkspaceRoot(sessionId: string, signal: AbortSignal): Promise<string | undefined> {
    signal.throwIfAborted()
    const cachedRoot = this.readValidCache('_request')?.workspaceRoots.get(sessionId)
      ?? this.readValidCache('empty')?.workspaceRoots.get(sessionId)
    if (cachedRoot !== undefined) {
      return cachedRoot
    }
    if (this.closed) return undefined
    const waiter = this.createWaiterBudget(signal)
    try {
      const existing = this.inFlight.get('_request') ?? this.inFlight.get('empty')
      if (existing !== undefined) {
        this.extendScanTimeout(existing)
        try {
          const outcome = await waitWithSignal(existing.promise, waiter.signal)
          signal.throwIfAborted()
          if (existing.key === '_request' || outcome.sanitizedResult.ok === true) {
            return outcome.workspaceRoots.get(sessionId)
          }
        } catch (error) {
          if (!existing.timedOut || waiter.signal.aborted || this.closed) {
            throw error
          }
        }
        if (this.closed) return undefined
      }
      const nextExisting = this.inFlight.get('_request')
      if (nextExisting !== undefined) {
        this.extendScanTimeout(nextExisting)
        const outcome = await waitWithSignal(nextExisting.promise, waiter.signal)
        signal.throwIfAborted()
        return outcome.workspaceRoots.get(sessionId)
      }
      const scan = this.startScan('_request', { args: { _request: {} } })
      const outcome = await waitWithSignal(scan.promise, waiter.signal)
      signal.throwIfAborted()
      return outcome.workspaceRoots.get(sessionId)
    } finally {
      waiter.dispose()
    }
  }

  /** Only a matching revision may use the monitored cut from before this connection. */
  bindPeer(input: { peerDeviceId?: string; peerIdentityKey?: string; membershipId?: string }): SessionListPeer | undefined {
    const { peerDeviceId, peerIdentityKey, membershipId } = input
    if (!peerDeviceId || !peerIdentityKey || !membershipId) return undefined
    const identity = createHash('sha256')
      .update(JSON.stringify([peerDeviceId, peerIdentityKey, membershipId]))
      .digest('base64url')
    return { identity, afterEpoch: this.epoch }
  }

  /** Revalidate the catalogue; the ordinary lookup TTL is not a freshness guarantee. */
  async sync(
    payload: unknown,
    signal: AbortSignal,
    peer: SessionListPeer,
    request: SessionListSyncRequest,
  ): Promise<SessionListLookupResult> {
    signal.throwIfAborted()
    const key = defaultSessionListPayloadKey(payload)
    if (key === undefined || this.closed) {
      throw new RpcError('INVALID_MESSAGE', 'A canonical list and authenticated peer are required.')
    }
    if (key === '_request' && this.catalogTracking) {
      this.keepCatalogWarmUntil = this.monotonicNow() + CATALOG_REVALIDATE_MS
    }
    const warm = this.catalogSnapshots.get(key)
    const baseline = request.revision === undefined ? undefined : this.revisions.get(request.revision)
    const now = this.monotonicNow()
    if (this.catalogTracking && warm !== undefined && baseline?.scope === `${peer.identity}:${key}`
      && baseline.expiresAt > now && warm.epoch >= (this.latestScan.get(key) ?? 0)
      && now - warm.validatedAt < CATALOG_REVALIDATE_MS) {
      // Loss of the previously available archive authority is not "nothing archived".
      const archivedIds = readArchivedSessionIdsSafe(this.readArchivedSessionIds)
      if (!warm.archiveRegistryAvailable || archivedIds !== undefined) {
        return this.syncOutcome(warm.outcome, key, peer, request, 'hit', 'event-snapshot', archivedIds)
      }
      this.invalidate()
    }
    const cached = this.readValidCache(key)
    if (cached !== undefined && cached.epoch > Math.max(peer.afterEpoch, this.syncAfterEpoch)
      && cached.epoch === this.latestScan.get(key)
      && cached.catalogGeneration === this.catalogGeneration
      && now - cached.completedAt < RECENT_SESSION_LIST_REUSE_MS) {
      return this.syncOutcome(cached, key, peer, request, 'hit', 'recent-scan')
    }
    const waiter = this.createWaiterBudget(signal)
    try {
      for (;;) {
        waiter.signal.throwIfAborted()
        const existing = this.inFlight.get(key)
        const join = existing !== undefined
          && existing.epoch > Math.max(peer.afterEpoch, this.syncAfterEpoch)
        const scan = join ? existing! : this.startScan(key, payload)
        if (join) this.extendScanTimeout(scan)
        let outcome: SessionListScanOutcome
        try {
          outcome = await waitWithSignal(scan.promise, waiter.signal)
        } catch (error) {
          if (!scan.timedOut || waiter.signal.aborted || this.closed) throw error
          continue
        }
        waiter.signal.throwIfAborted()
        if (scan.epoch <= this.syncAfterEpoch || scan.epoch !== this.latestScan.get(key) || scan.timedOut) continue
        const snapshot = this.catalogSnapshots.get(key)
        return this.syncOutcome(snapshot?.epoch === scan.epoch ? snapshot.outcome : outcome,
          key, peer, request, join ? 'coalesced' : 'miss', join ? 'in-flight-scan' : 'scan')
      }
    } finally {
      waiter.dispose()
    }
  }

  private syncOutcome(
    outcome: SessionListScanOutcome,
    key: DefaultSessionListPayloadKey,
    peer: SessionListPeer,
    request: SessionListSyncRequest,
    cache: SessionListCacheStatus,
    syncFrom: NonNullable<SessionListLookupResult['syncFrom']>,
    archivedIds?: readonly string[],
  ): SessionListLookupResult {
    const projected = syncFrom === 'event-snapshot' ? this.projectOutcome(outcome, 'all', { archivedIds }) : this.projectOutcome(outcome, 'all')
    const diffStartedAt = this.monotonicNow()
    const result = this.versionedResult(projected.result, outcome.scannedCount, key, peer, request, outcome.ownedRows === true)
    return {
      result, cache, syncFrom,
      diffDurationMs: Math.round(this.monotonicNow() - diffStartedAt),
      scannedCount: outcome.scannedCount,
      returnedCount: countSessionListRows(result),
      scanDurationMs: cache === 'hit' ? 0 : outcome.scanDurationMs,
    }
  }

  /** Readiness is owned by the Host's passive observer, never by a remote peer. */
  setCatalogTracking(active: boolean): void {
    if (this.closed || active === this.catalogTracking) return
    this.catalogTracking = active
    if (!active) this.keepCatalogWarmUntil = 0
    this.invalidateSync()
  }

  get tracksLocalCatalog(): boolean {
    return this.catalogTracking
  }

  /** Unknown changes block warm publication, not the completion of an authoritative read. */
  markCatalogDirty(): void {
    if (this.closed) return
    this.catalogGeneration += 1
    this.catalogSnapshots.clear()
    this.scheduleCatalogRefresh()
  }

  /** Only the local API's complete live SessionSummary is safe to upsert. */
  observeCatalogSummary(input: unknown): void {
    if (this.closed) return
    const snapshots = [...this.catalogSnapshots]
    const row = readCatalogSummary(input)
    this.invalidate()
    if (!this.catalogTracking || row === undefined) return
    for (const [key, snapshot] of snapshots) {
      if (this.monotonicNow() - snapshot.validatedAt >= CATALOG_REVALIDATE_MS) continue
      const patched = patchCatalogSnapshot(snapshot, row, this.epoch)
      if (patched !== undefined) this.catalogSnapshots.set(key, patched)
    }
  }

  private scheduleCatalogRefresh(): void {
    if (this.catalogRefresh !== undefined) clearTimeout(this.catalogRefresh)
    this.catalogRefresh = undefined
    if (this.closed || !this.catalogTracking || this.monotonicNow() >= this.keepCatalogWarmUntil) return
    this.catalogRefresh = setTimeout(() => {
      this.catalogRefresh = undefined
      const key = '_request'
      if (this.closed || !this.catalogTracking || this.monotonicNow() >= this.keepCatalogWarmUntil
        || [...this.activeScans].some(scan => scan.key === key) || this.catalogSnapshots.has(key)) return
      try {
        // Only after a real versioned request; not a startup scan or a polling loop.
        this.nextCatalogRefreshAt = this.monotonicNow() + CATALOG_REFRESH_MIN_INTERVAL_MS
        this.startScan(key, { args: { _request: {} } })
      } catch { /* A later foreground read reports Gateway failure normally. */ }
    }, Math.max(CATALOG_REFRESH_QUIET_MS, this.nextCatalogRefreshAt - this.monotonicNow()))
    this.catalogRefresh.unref()
  }

  invalidateSync(): void {
    this.syncAfterEpoch = this.epoch
    this.markCatalogDirty()
  }

  invalidate(): void {
    this.invalidateSync()
    this.minValidEpoch = ++this.epoch
    this.cached.clear()
    this.inFlight.clear()
    this.latestScan.clear()
  }

  async close(): Promise<void> {
    if (this.closed) return
    this.closed = true
    if (this.catalogRefresh !== undefined) clearTimeout(this.catalogRefresh)
    this.catalogRefresh = undefined
    this.catalogSnapshots.clear()
    const closeError = new DOMException('The session list cache is closed.', 'AbortError')
    for (const scan of this.activeScans) {
      if (scan.timer !== undefined) {
        clearTimeout(scan.timer)
        scan.timer = undefined
      }
      if (!scan.controller.signal.aborted) {
        scan.controller.abort(closeError)
      }
    }
    this.activeScans.clear()
    this.invalidate()
    this.revisions.clear()
    if (!this.lifetime.signal.aborted) {
      this.lifetime.abort(closeError)
    }
    const peer = this.ownedPeer
    this.ownedPeer = undefined
    this.scanGateway = undefined
    await peer?.dispose?.().catch(() => undefined)
  }

  private versionedResult(
    result: TypertRpcResult,
    scannedCount: number,
    key: DefaultSessionListPayloadKey,
    peer: SessionListPeer,
    request: SessionListSyncRequest,
    ownedRows: boolean,
  ): TypertRpcResult {
    if (!isCompleteSessionListResult(result, scannedCount)) return result
    if (result.ok !== true || !isRecord(result.value) || !Array.isArray(result.value.items)) return result
    const items = result.value.items as unknown[]
    let rows = ownedRows ? this.catalogFingerprints.get(result) : undefined
    if (rows === undefined) {
      rows = new Map<string, string>()
      for (const item of items) {
        if (!isRecord(item) || typeof item.sessionId !== 'string') return result
        try {
          let fingerprint = ownedRows ? this.rowFingerprints.get(item) : undefined
          if (fingerprint === undefined) {
            fingerprint = createHash('sha256').update(JSON.stringify(item)).digest('base64url')
            if (ownedRows) this.rowFingerprints.set(item, fingerprint)
          }
          rows.set(item.sessionId, fingerprint)
        } catch {
          return result
        }
      }
      if (ownedRows) this.catalogFingerprints.set(result, rows)
    }
    const scope = `${peer.identity}:${key}`
    const now = this.monotonicNow()
    for (const [id, entry] of this.revisions) {
      if (entry.expiresAt <= now) this.revisions.delete(id)
    }
    const base = request.revision
    const previous = base === undefined ? undefined : this.revisions.get(base)
    const delta = previous?.scope === scope
      ? previous.rows === rows ? { items: [], removed: [], positions: [] } : diffRows(previous.rows, rows, items)
      : undefined
    const unchanged = delta !== undefined && delta.items.length === 0 && delta.removed.length === 0
    const revision = unchanged ? base! : randomUUID()
    if (unchanged) this.revisions.delete(revision)
    this.revisions.set(revision, { scope, expiresAt: now + REVISION_TTL_MS, rows })
    if (this.revisions.size > MAX_REVISIONS) {
      const oldest = this.revisions.keys().next().value
      if (typeof oldest === 'string') this.revisions.delete(oldest)
    }
    const snapshot = { items, listSync: { revision, count: rows.size } }
    if (delta === undefined || base === undefined) return { ok: true, value: snapshot }
    const listSync = { ...snapshot.listSync, base, removed: delta.removed, positions: delta.positions }
    const changes = { items: delta.items, listSync }
    const worthSending = unchanged
      || Buffer.byteLength(JSON.stringify(changes), 'utf8') < Buffer.byteLength(JSON.stringify(snapshot), 'utf8')
    return { ok: true, value: worthSending ? changes : snapshot }
  }

  private projectOutcome(
    outcome: SessionListScanOutcome,
    archivedFilter: SessionListArchivedFilter,
    archive?: { archivedIds?: readonly string[] },
  ): SessionListProjectionEntry {
    const archivedSessionIds = archive === undefined ? readArchivedSessionIdsSafe(this.readArchivedSessionIds) : archive.archivedIds
    const projectionKey = archivedSessionIds === undefined
      ? `${archivedFilter}:undefined`
      : `${archivedFilter}:${archivedSessionIds.length}:${archivedSessionIds.join('\u0000')}`
    const hit = outcome.projections.get(projectionKey)
    if (hit !== undefined) return hit
    const result = projectSessionListResult(outcome.sanitizedResult, { archivedSessionIds, archivedFilter })
    const entry: SessionListProjectionEntry = {
      result,
      returnedCount: countSessionListRows(result),
    }
    if (outcome.projections.size >= 8) {
      outcome.projections.clear()
    }
    outcome.projections.set(projectionKey, entry)
    return entry
  }

  private readValidCache(key: DefaultSessionListPayloadKey): CachedSessionList | undefined {
    const entry = this.cached.get(key)
    if (entry === undefined) return undefined
    if (entry.expiresAt > this.now()) return entry
    this.cached.delete(key)
    return undefined
  }

  private ensureGateway(): LocalTypertGateway {
    if (this.closed || this.localGateway?.supportsCarrier !== true) {
      throw new RpcError('HARNESS_UNAVAILABLE', 'The Host Harness gateway is unavailable.')
    }
    if (this.scanGateway !== undefined) return this.scanGateway
    const peer = this.localGateway.createPeer?.({ interactions: 'none' })
    if (peer !== undefined && peer !== this.localGateway) {
      this.ownedPeer = peer
      this.scanGateway = peer
    } else {
      this.scanGateway = this.localGateway
    }
    return this.scanGateway
  }

  private armScanTimer(scan: InFlightSessionListScan, delayMs: number): void {
    if (scan.timer !== undefined) {
      clearTimeout(scan.timer)
    }
    scan.timer = setTimeout(() => {
      scan.timer = undefined
      scan.timedOut = true
      if (this.inFlight.get(scan.key) === scan) {
        this.inFlight.delete(scan.key)
      }
      if (!scan.controller.signal.aborted) {
        scan.controller.abort(new DOMException('The operation was aborted due to timeout', 'TimeoutError'))
      }
    }, Math.max(0, delayMs))
    scan.timer.unref?.()
  }

  private extendScanTimeout(scan: InFlightSessionListScan): void {
    if (this.closed || scan.timedOut || scan.controller.signal.aborted) return
    const now = this.monotonicNow()
    const maxDeadline = scan.startedAt + this.scanTimeoutMs * 2
    const desiredDeadline = Math.min(now + this.scanTimeoutMs, maxDeadline)
    if (desiredDeadline <= scan.deadlineAt) return
    scan.deadlineAt = desiredDeadline
    this.armScanTimer(scan, desiredDeadline - now)
  }

  private createWaiterBudget(signal: AbortSignal): { signal: AbortSignal; dispose: () => void } {
    const controller = new AbortController()
    const timer = setTimeout(() => {
      if (!controller.signal.aborted) {
        controller.abort(new DOMException('The operation was aborted due to timeout', 'TimeoutError'))
      }
    }, this.scanTimeoutMs)
    timer.unref?.()
    return {
      signal: AbortSignal.any([signal, controller.signal]),
      dispose: () => clearTimeout(timer),
    }
  }

  private startScan(key: DefaultSessionListPayloadKey, payload: unknown): InFlightSessionListScan {
    const gateway = this.ensureGateway()
    const scanEpoch = ++this.epoch
    const controller = new AbortController()
    const scanSignal = AbortSignal.any([this.lifetime.signal, controller.signal])
    const scanStartedAt = this.monotonicNow()
    const catalogGeneration = this.catalogGeneration
    const scan: InFlightSessionListScan = {
      key,
      epoch: scanEpoch,
      startedAt: scanStartedAt,
      deadlineAt: scanStartedAt + this.scanTimeoutMs,
      timedOut: false,
      controller,
      promise: Promise.resolve() as unknown as Promise<SessionListScanOutcome>,
    }
    this.activeScans.add(scan)
    // An upsert arriving during this scan must not promote an older cut past it.
    this.catalogSnapshots.delete(key)
    this.latestScan.set(key, scanEpoch)
    this.armScanTimer(scan, this.scanTimeoutMs)
    scan.promise = (async (): Promise<SessionListScanOutcome> => {
      const rawResult = await gateway.dispatch('session/list', payload, scanSignal)
      const scanDurationMs = Math.max(0, Math.round(this.monotonicNow() - scanStartedAt))
      const rawRows = extractSessionRows(rawResult)
      const scannedCount = rawRows.length
      const workspaceRoots = buildWorkspaceRoots(rawRows)
      const sanitizedResult = sanitizeSessionListResult(rawResult)
      const outcome: SessionListScanOutcome = {
        sanitizedResult,
        workspaceRoots,
        scannedCount,
        scanDurationMs,
        projections: new Map(),
      }
      if (!this.closed && !scan.timedOut && isCompleteSessionListResult(rawResult, scannedCount)
        && scanEpoch > this.minValidEpoch && scanEpoch === this.latestScan.get(key) && this.ttlMs > 0) {
        const completedAt = this.monotonicNow()
        this.cached.set(key, {
          ...outcome,
          expiresAt: this.now() + this.ttlMs,
          epoch: scanEpoch,
          completedAt,
          catalogGeneration,
        })
        if (key === '_request' && this.catalogTracking && completedAt < this.keepCatalogWarmUntil
          && catalogGeneration === this.catalogGeneration && scanEpoch > this.syncAfterEpoch
          && scannedCount <= SESSION_LIST_ROW_BUDGET && completedAt - scanStartedAt < CATALOG_REVALIDATE_MS) {
          const archiveRegistryAvailable = readArchivedSessionIdsSafe(this.readArchivedSessionIds) !== undefined
          const snapshot = makeCatalogSnapshot(outcome, scanEpoch, scanStartedAt, archiveRegistryAvailable)
          if (snapshot !== undefined) this.catalogSnapshots.set(key, snapshot)
        }
      }
      return outcome
    })().finally(() => {
      if (scan.timer !== undefined) {
        clearTimeout(scan.timer)
        scan.timer = undefined
      }
      this.activeScans.delete(scan)
      if (this.inFlight.get(key) === scan) {
        this.inFlight.delete(key)
      }
    })
    void scan.promise.catch(() => undefined)
    this.inFlight.set(key, scan)
    return scan
  }
}

type CatalogSummary = Record<string, unknown> & {
  sessionId: string
  updatedAt: number
  projections: { asOfSeq: number }
}

function readCatalogSummary(input: unknown): CatalogSummary | undefined {
  if (!isRecord(input) || typeof input.sessionId !== 'string' || !input.sessionId || input.sessionId.length > 512
    || typeof input.updatedAt !== 'number' || !Number.isSafeInteger(input.updatedAt) || input.updatedAt < 0
    || input.formatStatus !== 'current' || typeof input.blank !== 'boolean' || typeof input.running !== 'boolean'
    || typeof input.agentAvailable !== 'boolean' || !isRecord(input.projections) || input.projections.kind !== 'sequenced'
    || !Number.isSafeInteger(input.projections.asOfSeq) || !isRecord(input.projections.values)) return undefined
  return input as CatalogSummary
}

function makeCatalogSnapshot(outcome: SessionListScanOutcome, epoch: number, validatedAt: number, archiveRegistryAvailable: boolean): SessionListCatalogSnapshot | undefined {
  try {
    // Gateway projection objects may be borrowed from live cells. Do not retain mutable values as an authoritative cut.
    const json = JSON.stringify(outcome.sanitizedResult)
    const bytes = Buffer.byteLength(json, 'utf8')
    if (bytes > MAX_CATALOG_SNAPSHOT_BYTES) return undefined
    const sanitizedResult = JSON.parse(json) as TypertRpcResult
    return { outcome: { ...outcome, sanitizedResult, projections: new Map(), ownedRows: true }, epoch, validatedAt, bytes, archiveRegistryAvailable }
  } catch { return undefined }
}

function patchCatalogSnapshot(
  snapshot: SessionListCatalogSnapshot,
  row: NonNullable<ReturnType<typeof readCatalogSummary>>,
  epoch: number,
): SessionListCatalogSnapshot | undefined {
  const rows = extractSessionRows(snapshot.outcome.sanitizedResult)
  const index = rows.findIndex(item => isRecord(item) && item.sessionId === row.sessionId)
  const previous = rows[index]
  const previousTime = previous === undefined ? undefined : updatedAtOf(previous)
  const previousProjections = isRecord(previous) && isRecord(previous.projections) ? previous.projections : undefined
  // Without the native corpus order we cannot place a new row in a recency tie. Also rescan on a projection rollback.
  if ((previousProjections?.kind === 'sequenced' && typeof previousProjections.asOfSeq === 'number'
    && previousProjections.asOfSeq > row.projections.asOfSeq)
    || (previousTime !== row.updatedAt && rows.some(item => updatedAtOf(item) === row.updatedAt))
    || (index < 0 && rows.length >= SESSION_LIST_ROW_BUDGET)) return undefined

  try {
    const json = JSON.stringify(withSessionRowTitle(filterSessionProjections(row)))
    const bytes = snapshot.bytes + Buffer.byteLength(json, 'utf8')
      - (previous === undefined ? -1 : Buffer.byteLength(JSON.stringify(previous), 'utf8'))
    if (bytes > MAX_CATALOG_SNAPSHOT_BYTES) return undefined
    const patched = rows.slice()
    const owned: unknown = JSON.parse(json)
    if (index < 0) patched.push(owned)
    else patched[index] = owned
    if (previousTime !== row.updatedAt) patched.sort((a, b) => updatedAtOf(b) - updatedAtOf(a))
    return {
      ...snapshot, epoch, bytes,
      outcome: {
        sanitizedResult: { ok: true, value: { items: patched } },
        // A display/sync snapshot is never used as workspace authority.
        workspaceRoots: new Map(),
        scannedCount: patched.length,
        scanDurationMs: 0,
        projections: new Map(),
        ownedRows: true,
      },
    }
  } catch { return undefined }
}

function diffRows(
  previous: Map<string, string>,
  current: Map<string, string>,
  items: unknown[],
): { items: unknown[]; removed: string[]; positions: number[] } {
  const removed = [...previous.keys()].filter(id => !current.has(id))
  const oldPositions = new Map([...previous.keys()].map((id, index) => [id, index]))
  // The client reinserts every row in `items` and preserves the relative order
  // of the remaining rows. Keep the longest in-order subsequence of unchanged rows;
  // a moved row then costs one ordinary upsert rather than a full snapshot.
  const tails: number[] = []
  const candidates: { old: number; at: number; predecessor: number | undefined }[] = []
  let at = 0
  for (const [id, fingerprint] of current) {
    const old = oldPositions.get(id)
    if (old !== undefined && previous.get(id) === fingerprint) {
      let low = 0
      let high = tails.length
      while (low < high) {
        const mid = (low + high) >>> 1
        if (candidates[tails[mid]!]!.old < old) low = mid + 1
        else high = mid
      }
      const index = candidates.length
      candidates.push({ old, at, predecessor: tails[low - 1] })
      tails[low] = index
    }
    at += 1
  }
  const kept = new Set<number>()
  for (let index = tails.at(-1); index !== undefined;) {
    const row = candidates[index]!
    kept.add(row.at)
    index = row.predecessor
  }
  const changed: unknown[] = []
  const positions: number[] = []
  for (let position = 0; position < items.length; position++) {
    if (!kept.has(position)) {
      changed.push(items[position])
      positions.push(position)
    }
  }
  return { items: changed, removed, positions }
}

function buildWorkspaceRoots(rows: readonly unknown[]): Map<string, string> {
  const roots = new Map<string, string>()
  for (const row of rows) {
    if (!isRecord(row) || typeof row.sessionId !== 'string' || row.sessionId.length === 0) continue
    if (typeof row.cwd !== 'string' || row.cwd.length === 0) continue
    if (!roots.has(row.sessionId)) {
      roots.set(row.sessionId, row.cwd)
    }
  }
  return roots
}

function waitWithSignal<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) {
    return Promise.reject(signal.reason ?? new DOMException('The operation was aborted.', 'AbortError'))
  }
  return new Promise<T>((resolve, reject) => {
    let settled = false
    const onAbort = () => {
      if (settled) return
      settled = true
      reject(signal.reason ?? new DOMException('The operation was aborted.', 'AbortError'))
    }
    signal.addEventListener('abort', onAbort, { once: true })
    promise.then(
      value => {
        if (settled) return
        settled = true
        signal.removeEventListener('abort', onAbort)
        resolve(value)
      },
      error => {
        if (settled) return
        settled = true
        signal.removeEventListener('abort', onAbort)
        reject(error)
      },
    )
  })
}
