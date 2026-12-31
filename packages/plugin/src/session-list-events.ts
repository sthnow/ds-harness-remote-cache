import type { HostSessionListCache } from './session-list-cache.js'

export interface SessionListCatalogEvents {
  on(name: string, listener: (...args: unknown[]) => void): () => void
}

/** Bind to the local Host bus, which keeps observing while the phone is away. */
export function bindSessionListCatalogEvents(events: SessionListCatalogEvents, cache: HostSessionListCache): (() => void) | undefined {
  const off: Array<() => void> = []
  const dispose = () => {
    cache.setCatalogTracking(false)
    for (const remove of off.splice(0).reverse()) {
      try { remove() } catch { /* One stale registration must not leak the others. */ }
    }
  }
  try {
    off.push(events.on('api-session/added', row => cache.observeCatalogSummary(row)))
    // A disposed live Session can still be present in persistence. Do not synthesize a deletion.
    off.push(events.on('api-session/removed', () => cache.invalidate()))
    off.push(events.on('api-session/updated', () => cache.invalidate()))
    off.push(events.on('api-session/status', () => cache.invalidate()))
    off.push(events.on('api-session/activity', () => cache.invalidateSync()))
    off.push(events.on('api-session/error', () => cache.invalidateSync()))
    for (const name of ['session/event', 'workspace/session-archived', 'workspace/session-unarchiving']) {
      off.push(events.on(name, () => cache.markCatalogDirty()))
    }
  } catch {
    dispose()
    return undefined
  }
  return dispose
}
