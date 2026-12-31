import type { RemoteMessage } from '@ds-harness-remote/protocol'
import type { SafeLogger } from './logging.js'
import type { SessionListLookupResult } from './session-list-cache.js'

const STARTUP_WINDOW_MS = 60_000
const MAX_STREAMS = 256
const MAX_TRANSFERS = 64
const TRANSFER_READ = 'harness.remote.transfer.read'
const TRANSFER_COMMIT = 'harness.remote.transfer.commit'
type SessionCategory = 'sessionList' | 'sessionFollow' | 'sessionActivation' | 'sessionControl' | 'sessionProjections'
type Category = SessionCategory | 'sessionHistory' | 'filesAndFolders' | 'other'
type ListKind = 'full' | 'delta' | 'unchanged' | 'unversioned' | 'error'

export interface TrafficRequest {
  method: string
  category: Category
  stream?: string
  sync: boolean
  baseline: boolean
  startedAt: number
  rpcFinishedAt?: number
}

const counters = () => ({ responseBytes: 0, eventBytes: 0 })
const sessionCounters = () => ({ count: 0, maxRpcMs: 0, maxChannelMs: 0, maxQueueMs: 0, queueSamples: 0,
  projectionBytes: 0, gzipBase64Bytes: 0, reused: 0, recordBytes: 0, largestField: 'none', largestFieldBytes: 0 })
const projectionFields = new Set(['timeline', 'title', 'turnState', 'status', 'agentTeam', 'userQuestions', 'model',
  'modelSelection', 'permissions', 'turnOutline', 'agentPreset', 'actionCards', 'inbox', 'turn', 'sessionListMetadata'])
const openingFrames = new WeakMap<object, unknown>()
type OpeningWork = { openMs: number; firstItemMs: number; prepareUs: number }
const openingWork = new WeakMap<object, OpeningWork>()
export function noteOpeningWork(frame: object, work: OpeningWork): void { openingWork.set(frame, work) }
const compressedFields = new WeakMap<object, { largestField: string; largestFieldBytes: number }>()
const dequeueTimes = new WeakMap<Uint8Array, number>()

/** Retain only a whitelisted label and byte count, never the decompressed payload. */
export function noteCompressedFields(meta: object, values: Record<string, unknown>): void {
  const fields = { largestField: 'none', largestFieldBytes: 0 }
  measureFields(fields, values)
  compressedFields.set(meta, fields)
}

function measureFields(fields: { largestField: string; largestFieldBytes: number }, values: Record<string, unknown>): void {
  for (const [key, value] of Object.entries(values)) {
    const size = jsonBytes(value)
    if (size > fields.largestFieldBytes) {
      fields.largestFieldBytes = size
      fields.largestField = projectionFields.has(key) ? key : 'other'
    }
  }
}

/** Observe the real channel queue, without altering the send contract or encoded bytes. */
export function noteDequeued(encoded: Uint8Array): void {
  if (dequeueTimes.has(encoded)) dequeueTimes.set(encoded, performance.now())
}

export function trackDequeue(encoded: Uint8Array): void {
  dequeueTimes.set(encoded, 0)
}

export function dequeueTime(encoded: Uint8Array): number | undefined {
  const value = dequeueTimes.get(encoded)
  dequeueTimes.delete(encoded)
  return value || undefined
}

/** Link the transfer descriptor to its source frame without copying it into the message or log. */
export function noteOpeningFrame(offer: object, value: unknown): void {
  openingFrames.set(offer, value)
}
const listTotals = () => ({ count: 0, rows: 0, removed: 0, positions: 0, bytes: 0 })
const transferCategories = new WeakMap<object, Category>()
type ListWork = Pick<SessionListLookupResult, 'syncFrom' | 'scanDurationMs' | 'diffDurationMs'>
const listWork = new WeakMap<object, ListWork>()
let nextConnectionSample = 0

/** Associate a dispatched endpoint with its transfer result without adding a wire field. */
export function noteHarnessTransferEndpoint(result: object, endpoint: string): void {
  transferCategories.set(result, classify(endpoint, ''))
}

export function noteSessionListWork(result: object, work: ListWork): void {
  listWork.set(result, work)
}

/** Measures encoded application messages accepted by a single live channel, not TCP/RTC or OS byte counts. */
export class RemoteTrafficDiagnostics {
  private readonly startedAt = performance.now()
  private readonly connectionSample = ++nextConnectionSample
  private readonly streams = new Map<string, TrafficRequest>()
  private readonly seenFrames = new WeakSet<TrafficRequest>()
  private readonly transfers = new Map<string, Category>()
  private readonly byCategory = {
    sessionList: counters(), sessionFollow: counters(), sessionActivation: counters(), sessionControl: counters(), sessionProjections: counters(),
    sessionHistory: counters(), filesAndFolders: counters(), other: counters(),
  }
  private readonly sessionTiming = {
    sessionList: sessionCounters(), sessionFollow: sessionCounters(), sessionActivation: sessionCounters(),
    sessionControl: sessionCounters(), sessionProjections: sessionCounters(),
  }
  private readonly sessionList = { requested: 0, syncRequested: 0, hasBaseline: 0,
    full: listTotals(), delta: listTotals(), unchanged: listTotals(), unversioned: listTotals(), error: listTotals() }
  private readonly listTiming = {
    eventSnapshotReads: 0, recentScanReads: 0, scanReads: 0, joinedScanReads: 0,
    maxScanMs: 0, maxDiffMs: 0, maxHostBeforeSendMs: 0, maxSendMs: 0,
  }
  private readonly transfer = { readChunks: 0, readBytes: 0, followReadBytes: 0, listReadBytes: 0, unclassifiedReadBytes: 0, followChunkOffers: 0, listChunkOffers: 0 }
  private readonly followOpening = { snapshotBytes: 0, resumedBytes: 0 }
  private responseBytes = 0
  private eventBytes = 0
  private errorBytes = 0
  private acceptedRpcResponses = 0
  private rejectedRpcResponses = 0
  private oversizedResponses = 0
  private sendFailures = 0
  private timer?: ReturnType<typeof setTimeout>
  private flushed = false

  constructor(private readonly logger: SafeLogger) {
    this.timer = setTimeout(() => this.flush(), STARTUP_WINDOW_MS)
    this.timer.unref()
  }

  get active(): boolean { return !this.flushed }

  request(message: RemoteMessage): TrafficRequest | undefined {
    if (!this.active || message.type !== 'rpc.request') return undefined
    const payload = asRecord(message.payload)
    const method = typeof payload?.method === 'string' ? payload.method : ''
    const params = asRecord(payload?.params)
    const endpoint = method === 'harness.remote.call' || method === 'harness.remote.stream.open' ? params?.endpoint : undefined
    const transferId = boundedId(params?.transferId)
    const category = method === TRANSFER_READ && transferId !== undefined
      ? this.transfers.get(transferId) ?? 'other' : classify(endpoint, method)
    const stream = method === 'harness.remote.stream.open' ? boundedId(params?.streamId) : undefined
    const sync = category === 'sessionList' && asRecord(params?.listSync) !== undefined
    const baseline = sync && boundedId(asRecord(params?.listSync)?.revision) !== undefined
    if (category === 'sessionList') {
      this.sessionList.requested += 1
      if (sync) this.sessionList.syncRequested += 1
      if (baseline) this.sessionList.hasBaseline += 1
    }
    const request = { category, method, stream, sync, baseline, startedAt: performance.now() }
    // A stream frame may be sent before the handler's open acknowledgement.
    if (stream !== undefined && !this.streams.has(stream)) remember(this.streams, stream, request, MAX_STREAMS)
    return request
  }

  recordAccepted(message: RemoteMessage, bytes: number, request?: TrafficRequest, sendStartedAt?: number, dequeuedAt?: number): void {
    if (!this.active) return
    const envelope = asRecord(message.payload)
    if (message.type === 'event') {
      this.eventBytes += bytes
      const data = asRecord(envelope?.data)
      const stream = boundedId(data?.streamId)
      const streamRequest = stream === undefined ? undefined : this.streams.get(stream)
      const item = asRecord(data?.value ?? (data === undefined ? undefined : openingFrames.get(data)))
      if (streamRequest && streamRequest.category === 'sessionFollow' && asRecord(item?.projectionV1)?.activationOnly === true) {
        streamRequest.category = 'sessionActivation'
      }
      const category = streamRequest?.category ?? 'other'
      this.byCategory[category].eventBytes += bytes
      const id = boundedId(asRecord(data?.transfer)?.transferId)
      if (id !== undefined) remember(this.transfers, id, category, MAX_TRANSFERS)
      if (streamRequest && envelope?.event === 'harness.remote.frame' && !this.seenFrames.has(streamRequest)) {
        this.seenFrames.add(streamRequest)
        this.recordSession(category, streamRequest, item, sendStartedAt, dequeuedAt)
        const work = data === undefined ? undefined : openingWork.get(data)
        if (work !== undefined && sendStartedAt !== undefined) {
          this.log('info', 'host session first frame', {
            connectionSample: this.connectionSample, category, encodedBytes: bytes, chunked: id !== undefined,
            ...work, beforeChannelMs: Math.round(sendStartedAt - streamRequest.startedAt),
            channelSubmitMs: Math.round(performance.now() - sendStartedAt),
            ...(dequeuedAt === undefined ? {} : { queueMs: Math.round(dequeuedAt - sendStartedAt) }),
          })
        }
      }
      if (category === 'sessionFollow' && envelope?.event === 'harness.remote.frame') {
        if (id !== undefined) this.transfer.followChunkOffers += 1
        if (item?.type === 'snapshot') {
          const kind = typeof item.resumedFromSeq === 'number' ? 'resumedBytes' : 'snapshotBytes'
          this.followOpening[kind] += bytes
        }
      }
      if (stream !== undefined && envelope?.event === 'harness.remote.stream.closed') this.streams.delete(stream)
      return
    }
    const result = asRecord(envelope?.result)
    const category = (request?.method === TRANSFER_COMMIT && result !== undefined ? transferCategories.get(result) : undefined)
      ?? request?.category ?? 'other'
    if (message.type === 'rpc.error') {
      this.rejectedRpcResponses += 1
      this.errorBytes += bytes
      // Do not delete a still-active stream for a duplicate ID's REQUEST_CONFLICT.
      if (request?.stream !== undefined && envelope?.code !== 'REQUEST_CONFLICT') this.streams.delete(request.stream)
    } else if (message.type === 'rpc.response') {
      this.acceptedRpcResponses += 1
      this.responseBytes += bytes
      this.byCategory[category].responseBytes += bytes
    } else return

    if (request !== undefined && request.method !== TRANSFER_READ && (category === 'sessionList' || category === 'sessionProjections')) {
      const reply = result?.kind === 'inline' ? asRecord(result.response) : result
      this.recordSession(category, request, asRecord(reply?.value), sendStartedAt, dequeuedAt)
    }

    if (message.type === 'rpc.response' && request?.method === TRANSFER_COMMIT && result?.kind === 'chunked') {
      const id = boundedId(result.transferId)
      if (id !== undefined) remember(this.transfers, id, category, MAX_TRANSFERS)
      if (category === 'sessionList') this.transfer.listChunkOffers += 1
    }
    if (message.type === 'rpc.response' && request?.method === TRANSFER_READ) {
      this.transfer.readChunks += 1
      this.transfer.readBytes += bytes
      if (category === 'sessionFollow') this.transfer.followReadBytes += bytes
      else if (category === 'sessionList') this.transfer.listReadBytes += bytes
      else if (category === 'other') this.transfer.unclassifiedReadBytes += bytes
    }
    if (category === 'sessionList' && request !== undefined && request.method !== TRANSFER_READ && result?.kind !== 'chunked') {
      const reply = result?.kind === 'inline' ? asRecord(result.response) : result
      const work = reply === undefined ? undefined : listWork.get(reply)
      const sendDurationMs = sendStartedAt === undefined ? undefined : Math.round(performance.now() - sendStartedAt)
      this.listTiming.maxScanMs = Math.max(this.listTiming.maxScanMs, work?.scanDurationMs ?? 0)
      this.listTiming.maxDiffMs = Math.max(this.listTiming.maxDiffMs, work?.diffDurationMs ?? 0)
      if (work?.syncFrom === 'event-snapshot') this.listTiming.eventSnapshotReads += 1
      if (work?.syncFrom === 'recent-scan') this.listTiming.recentScanReads += 1
      if (work?.syncFrom === 'scan') this.listTiming.scanReads += 1
      if (work?.syncFrom === 'in-flight-scan') this.listTiming.joinedScanReads += 1
      if (sendStartedAt !== undefined) this.listTiming.maxHostBeforeSendMs = Math.max(this.listTiming.maxHostBeforeSendMs, Math.round(sendStartedAt - request.startedAt))
      this.listTiming.maxSendMs = Math.max(this.listTiming.maxSendMs, sendDurationMs ?? 0)
      const value = asRecord(reply?.value) ?? reply
      const sync = asRecord(value?.listSync)
      const rows = arrayLength(value?.items ?? value?.sessions)
      const removed = arrayLength(sync?.removed)
      const positions = arrayLength(sync?.positions)
      const kind: ListKind = message.type === 'rpc.error' || reply?.ok === false ? 'error'
        : typeof sync?.base === 'string' ? rows === 0 && removed === 0 ? 'unchanged' : 'delta'
          : typeof sync?.revision === 'string' ? 'full' : request.sync ? 'unversioned' : 'full'
      const totals = this.sessionList[kind]
      totals.count += 1
      totals.rows += rows
      totals.removed += removed
      totals.positions += positions
      totals.bytes += bytes
      this.log('debug', 'host session/list sent', {
        connectionSample: this.connectionSample, requestedSync: request.sync, baselinePresent: request.baseline,
        responseKind: kind, rows, removed, positions, encodedBytes: bytes,
        hostElapsedMs: Math.round(performance.now() - request.startedAt),
        ...(sendDurationMs === undefined ? {} : { sendDurationMs }),
        ...(work === undefined ? {} : work),
      })
    }
  }

  recordOversized(): void { if (this.active) this.oversizedResponses += 1 }
  recordSendFailure(): void { if (this.active) this.sendFailures += 1 }

  private recordSession(category: Category, request: TrafficRequest, item?: Record<string, unknown>, sendStartedAt?: number, dequeuedAt?: number): void {
    if (category !== 'sessionList' && category !== 'sessionFollow' && category !== 'sessionActivation'
      && category !== 'sessionProjections' && category !== 'sessionControl') return
    const counters = this.sessionTiming[category]
    counters.count += 1
    if (sendStartedAt !== undefined) {
      counters.maxRpcMs = Math.max(counters.maxRpcMs, Math.round((request.rpcFinishedAt ?? sendStartedAt) - request.startedAt))
      counters.maxChannelMs = Math.max(counters.maxChannelMs, Math.round(performance.now() - sendStartedAt))
      if (dequeuedAt !== undefined) {
        counters.queueSamples += 1
        counters.maxQueueMs = Math.max(counters.maxQueueMs, Math.round(dequeuedAt - sendStartedAt))
      }
    }
    if (!item) return
    const blocks = category === 'sessionControl' ? Object.values(asRecord(asRecord(item.value)?.projections) ?? {})
      : category === 'sessionProjections' ? [item] : category === 'sessionFollow' ? [item.projections] : []
    if (category === 'sessionFollow' && Array.isArray(item.records)) counters.recordBytes += jsonBytes(item.records)
    for (const entry of blocks) {
      const block = asRecord(entry)
      const meta = asRecord(category === 'sessionFollow' ? item.projectionV1 : block?.projectionV1)
      if (meta?.reuse === true) { counters.reused += 1; continue }
      if (typeof meta?.gzipBase64 === 'string' && typeof meta.rawBytes === 'number') {
        counters.gzipBase64Bytes += meta.gzipBase64.length
        counters.projectionBytes += meta.rawBytes
        const fields = compressedFields.get(meta)
        if (fields && fields.largestFieldBytes > counters.largestFieldBytes) {
          counters.largestFieldBytes = fields.largestFieldBytes
          counters.largestField = fields.largestField
        }
        continue
      }
      const values = asRecord(block?.values)
      if (!values) continue
      counters.projectionBytes += jsonBytes(values)
      measureFields(counters, values)
    }
  }

  flush(): void {
    if (!this.active) return
    this.flushed = true
    if (this.timer !== undefined) clearTimeout(this.timer)
    this.timer = undefined
    this.streams.clear()
    this.transfers.clear()
    if (!(this.responseBytes || this.errorBytes || this.eventBytes || this.sendFailures || this.oversizedResponses)) return
    this.log('info', 'host remote traffic summary', {
      connectionSample: this.connectionSample,
      windowMs: Math.round(performance.now() - this.startedAt),
      acceptedRpcResponses: this.acceptedRpcResponses, rejectedRpcResponses: this.rejectedRpcResponses,
      responseBytes: this.responseBytes, eventBytes: this.eventBytes, errorBytes: this.errorBytes,
      oversizedResponses: this.oversizedResponses, sendFailures: this.sendFailures,
      byCategory: this.byCategory, sessionList: this.sessionList, listTiming: this.listTiming, transfer: this.transfer, followOpening: this.followOpening,
      sessionTiming: this.sessionTiming,
    })
  }

  private log(level: 'info' | 'debug', message: string, fields: Record<string, unknown>): void {
    try { this.logger[level](message, fields) } catch { /* Telemetry must not interrupt transport. */ }
  }
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : undefined
}

function boundedId(value: unknown): string | undefined {
  return typeof value === 'string' && value.length > 0 && value.length <= 128 ? value : undefined
}

function arrayLength(value: unknown): number { return Array.isArray(value) ? value.length : 0 }

function jsonBytes(value: unknown): number {
  try { return Buffer.byteLength(JSON.stringify(value) ?? '') } catch { return 0 }
}

function remember<T>(entries: Map<string, T>, id: string, value: T, limit: number): void {
  entries.set(id, value)
  if (entries.size > limit) {
    const first = entries.keys().next().value
    if (first !== undefined) entries.delete(first)
  }
}

function classify(endpoint: unknown, method: string): Category {
  if (endpoint === 'session/list') return 'sessionList'
  if (endpoint === 'session/follow') return 'sessionFollow'
  if (endpoint === 'session/control') return 'sessionControl'
  if (endpoint === 'session/projections') return 'sessionProjections'
  if (endpoint === 'session/page' || endpoint === 'session/events' || endpoint === 'session/history' || endpoint === 'session/attachment') return 'sessionHistory'
  if ((typeof endpoint === 'string' && (endpoint.startsWith('workspace/') || endpoint.startsWith('workspaceFiles/')))
    || method === 'workspace.read.binary.open' || method === 'workspace.read.binary.chunk'
    || method === 'workspace.download.open' || method === 'workspace.download.chunk') return 'filesAndFolders'
  return 'other'
}
