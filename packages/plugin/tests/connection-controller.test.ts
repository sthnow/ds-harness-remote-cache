import { runScenarios } from '../../../scripts/test-scenarios.mjs'
import { MAX_SECURE_MESSAGE_BYTES, NEGOTIATED_SECURE_MESSAGE_BYTES, createEvent, createRpcRequest, createRpcResponse, encodeMessage, type RemoteMessage } from '@ds-harness-remote/protocol'
import { describe, expect, it, vi } from 'vitest'
import { ConnectionController, ConnectionRejectedError } from '../src/connection-controller.js'
import { SafeLogger } from '../src/logging.js'
import { HarnessRemoteBridge } from '../src/harness-remote-bridge.js'
import type { IdentityStore } from '../src/identity-store.js'
import { RpcRouter } from '../src/rpc-router.js'
import type { AuthenticatedPeerChannel } from '../src/types.js'

describe('ConnectionController', () => {
  it('rejects an identity that is absent from local trust', async () => {
    const channel = fakeChannel()
    const controller = new ConnectionController(
      { isTrusted: () => false } as unknown as IdentityStore,
      () => ({ handle: vi.fn(), closePeerStreams: vi.fn() } as unknown as RpcRouter),
    )
    await expect(controller.accept(channel)).rejects.toBeInstanceOf(ConnectionRejectedError)
    expect(channel.close).toHaveBeenCalledWith('PEER_IDENTITY_MISMATCH')
  })

  it('isolates Client device channels and connection replacement', async () => {
    await runScenarios([
      {
        name: 'keeps different Client devices connected and routes responses to their own channel',
        run: async () => {
          const routers = new Map<string, RpcRouter>()
          const controller = new ConnectionController(
            { isTrusted: () => true } as unknown as IdentityStore,
            (context) => {
              const response = createRpcRequest('harness.api.call', {
                connectionId: context.connectionId,
              }) as RemoteMessage
              const router = {
                handle: vi.fn(async () => response),
                closePeerStreams: vi.fn(async () => undefined),
              } as unknown as RpcRouter
              routers.set(context.connectionId, router)
              return router
            },
          )
          const phone = fakeChannel('connection-phone', 'client-phone')
          const desktop = fakeChannel('connection-desktop', 'client-desktop')
          await controller.accept(phone)
          await controller.accept(desktop)

          expect(controller.connectionCount()).toBe(2)
          expect(controller.peerDeviceIds()).toEqual(['client-phone', 'client-desktop'])
          expect(controller.connectedPeers()).toEqual([
            { deviceId: 'client-phone' },
            { deviceId: 'client-desktop' },
          ])
          expect(controller.peerDeviceId()).toBeUndefined()
          expect(phone.close).not.toHaveBeenCalled()
          expect(desktop.close).not.toHaveBeenCalled()

          phone.push(createRpcRequest('harness.api.call', { method: 'session.list' }))
          desktop.push(createRpcRequest('harness.api.call', { method: 'host.describe' }))
          await vi.waitFor(() => {
            expect(phone.send).toHaveBeenCalledOnce()
            expect(desktop.send).toHaveBeenCalledOnce()
          })
          expect(routers.get('connection-phone')!.handle).toHaveBeenCalledOnce()
          expect(routers.get('connection-desktop')!.handle).toHaveBeenCalledOnce()
          expect(phone.send).toHaveBeenCalledWith(
            expect.objectContaining({
              payload: expect.objectContaining({ params: { connectionId: 'connection-phone' } }),
            }),
          )
          expect(desktop.send).toHaveBeenCalledWith(
            expect.objectContaining({
              payload: expect.objectContaining({ params: { connectionId: 'connection-desktop' } }),
            }),
          )
        },
      },
      {
        name: 'keeps browser tabs independent and revokes all channels of one device',
        run: async () => {
          const routers = new Map<
            string,
            { handle: ReturnType<typeof vi.fn>; closePeerStreams: ReturnType<typeof vi.fn> }
          >()
          const controller = new ConnectionController(
            { isTrusted: () => true } as unknown as IdentityStore,
            (context) => {
              const router = {
                handle: vi.fn(async () => createRpcRequest('harness.api.call', {}) as RemoteMessage),
                closePeerStreams: vi.fn(async () => undefined),
              }
              routers.set(context.connectionId, router)
              return router as unknown as RpcRouter
            },
          )
          const firstPhone = fakeChannel('connection-phone-1', 'client-phone')
          const desktop = fakeChannel('connection-desktop', 'client-desktop')
          const nextPhone = fakeChannel('connection-phone-2', 'client-phone')
          await controller.accept(firstPhone)
          await controller.accept(desktop)
          await controller.accept(nextPhone)

          expect(firstPhone.close).not.toHaveBeenCalled()
          expect(routers.get('connection-phone-1')!.closePeerStreams).not.toHaveBeenCalled()
          expect(desktop.close).not.toHaveBeenCalled()
          expect(routers.get('connection-desktop')!.closePeerStreams).not.toHaveBeenCalled()
          expect(nextPhone.close).not.toHaveBeenCalled()
          expect(controller.connectionCount()).toBe(3)
          expect(controller.peerDeviceIds()).toEqual(['client-phone', 'client-desktop'])

          firstPhone.push(createRpcRequest('harness.api.call', { method: 'session.list' }))
          desktop.push(createRpcRequest('harness.api.call', { method: 'session.list' }))
          nextPhone.push(createRpcRequest('harness.api.call', { method: 'session.list' }))
          await vi.waitFor(() => {
            expect(firstPhone.send).toHaveBeenCalledOnce()
            expect(desktop.send).toHaveBeenCalledOnce()
            expect(nextPhone.send).toHaveBeenCalledOnce()
          })
          await controller.revoke('client-phone')
          expect(firstPhone.close).toHaveBeenCalledWith('DEVICE_REVOKED')
          expect(nextPhone.close).toHaveBeenCalledWith('DEVICE_REVOKED')
          expect(controller.peerDeviceIds()).toEqual(['client-desktop'])
        },
      },
      {
        name: 'delivers stream events only through the connection that opened the stream',
        run: async () => {
          const publishers = new Map<string, (message: RemoteMessage) => Promise<void>>()
          const controller = new ConnectionController(
            { isTrusted: () => true } as unknown as IdentityStore,
            (context, send) => {
              publishers.set(context.connectionId, send)
              return {
                handle: vi.fn(),
                closePeerStreams: vi.fn(async () => undefined),
              } as unknown as RpcRouter
            },
          )
          const phone = fakeChannel('connection-phone', 'client-phone')
          const desktop = fakeChannel('connection-desktop', 'client-desktop')
          await controller.accept(phone)
          await controller.accept(desktop)

          const phoneFrame = createRpcRequest('harness.api.call', { streamId: 'phone-stream' }) as RemoteMessage
          await publishers.get('connection-phone')!(phoneFrame)

          expect(phone.send).toHaveBeenCalledWith(phoneFrame)
          expect(desktop.send).not.toHaveBeenCalled()
        },
      },
      {
        name: 'closes only the connection named by a Server connection error',
        run: async () => {
          const routers = new Map<string, { closePeerStreams: ReturnType<typeof vi.fn> }>()
          const controller = new ConnectionController(
            { isTrusted: () => true } as unknown as IdentityStore,
            (context) => {
              const router = {
                handle: vi.fn(),
                closePeerStreams: vi.fn(async () => undefined),
              }
              routers.set(context.connectionId, router)
              return router as unknown as RpcRouter
            },
          )
          const phone = fakeChannel('connection-phone', 'client-phone')
          const desktop = fakeChannel('connection-desktop', 'client-desktop')
          await controller.accept(phone)
          await controller.accept(desktop)

          await expect(controller.closeConnection('connection-phone', 'CONNECTION_FAILED')).resolves.toBe(true)

          expect(phone.close).toHaveBeenCalledWith('CONNECTION_FAILED')
          expect(routers.get('connection-phone')!.closePeerStreams).toHaveBeenCalledOnce()
          expect(desktop.close).not.toHaveBeenCalled()
          expect(routers.get('connection-desktop')!.closePeerStreams).not.toHaveBeenCalled()
          expect(controller.connectionCount()).toBe(1)
          await expect(controller.closeConnection('missing')).resolves.toBe(false)
        },
      },
    ])
  }, 20000)

  it('returns a small RPC error instead of silently dropping an oversized response', async () => {
    const oversized = createRpcResponse('request-1', { value: 'x'.repeat(MAX_SECURE_MESSAGE_BYTES) })
    const logger = new SafeLogger({ warn: vi.fn(), info: vi.fn(), debug: vi.fn(), error: vi.fn() })
    vi.spyOn(logger, 'warn')
    const controller = new ConnectionController(
      { isTrusted: () => true } as unknown as IdentityStore,
      () => ({
        handle: vi.fn(async () => oversized),
        closePeerStreams: vi.fn(async () => undefined),
      } as unknown as RpcRouter),
      logger,
    )
    const channel = fakeChannel()
    await controller.accept(channel)

    channel.push(createRpcRequest('harness.api.call', { method: 'session.history' }))

    await vi.waitFor(() => expect(channel.send).toHaveBeenCalledOnce())
    expect(channel.send).toHaveBeenCalledWith(expect.objectContaining({
      type: 'rpc.error',
      payload: expect.objectContaining({
        code: 'RESPONSE_TOO_LARGE',
        retryable: true,
      }),
    }))
    expect(logger.warn).toHaveBeenCalledWith('host response exceeds secure channel', expect.objectContaining({
      endpoint: 'session.history',
      bytes: expect.any(Number),
      limit: MAX_SECURE_MESSAGE_BYTES,
    }))
    expect(channel.close).not.toHaveBeenCalled()
  })

  it.each(['LAN', 'P2P', 'TURN', 'Relay'] as const)('enables larger RPC responses after negotiation on %s', async mode => {
    let limit = MAX_SECURE_MESSAGE_BYTES
    const large = 'x'.repeat(MAX_SECURE_MESSAGE_BYTES + 1)
    const channel = Object.assign(fakeChannel(), {
      mode,
      enableLargeSecureMessages: () => { limit = NEGOTIATED_SECURE_MESSAGE_BYTES },
    })
    Object.defineProperty(channel, 'maxSecureMessageBytes', { get: () => limit })
    const controller = new ConnectionController(
      { isTrusted: () => true } as unknown as IdentityStore,
      context => {
        const router = new RpcRouter(
          undefined, undefined, undefined,
          { call: async () => ({ ok: true, value: large }), closeAll: async () => undefined } as never,
          undefined, undefined, undefined, undefined, undefined, undefined,
          undefined, undefined, undefined, undefined, undefined, undefined, undefined, undefined, undefined,
          undefined, context.enableLargeSecureMessages,
        )
        return router
      },
    )
    await controller.accept(channel)
    const request = { endpoint: 'session/page', payload: { args: {} } }
    channel.push(createRpcRequest('harness.remote.call', request))
    await vi.waitFor(() => expect(channel.send).toHaveBeenCalledTimes(1))
    expect(channel.send).toHaveBeenLastCalledWith(expect.objectContaining({ type: 'rpc.error' }))
    channel.push(createRpcRequest('remote.secure.negotiate', { maxMessageBytes: NEGOTIATED_SECURE_MESSAGE_BYTES }))
    await vi.waitFor(() => expect(channel.send).toHaveBeenCalledTimes(2))
    expect(limit).toBe(NEGOTIATED_SECURE_MESSAGE_BYTES)
    channel.push(createRpcRequest('harness.remote.call', request))
    await vi.waitFor(() => expect(channel.send).toHaveBeenCalledTimes(3))
    expect(channel.send).toHaveBeenLastCalledWith(expect.objectContaining({ type: 'rpc.response' }))
    await controller.close()
  })

  it('logs a warning with the requested endpoint when a response exceeds the secure message limit', async () => {
    const oversized = createRpcResponse('req-oversized', { value: 'x'.repeat(MAX_SECURE_MESSAGE_BYTES) })
    const logger = new SafeLogger({ warn: vi.fn(), info: vi.fn(), debug: vi.fn(), error: vi.fn() })
    vi.spyOn(logger, 'warn')
    const controller = new ConnectionController(
      { isTrusted: () => true } as unknown as IdentityStore,
      () => ({
        handle: vi.fn(async () => oversized),
        closePeerStreams: vi.fn(async () => undefined),
      } as unknown as RpcRouter),
      logger,
    )
    const channel = fakeChannel()
    await controller.accept(channel)

    channel.push(createRpcRequest('harness.remote.call', { endpoint: 'session/list', payload: { args: {} } }))

    await vi.waitFor(() => expect(channel.send).toHaveBeenCalledOnce())
    expect(logger.warn).toHaveBeenCalledWith('host response exceeds secure channel', {
      endpoint: 'session/list',
      bytes: expect.any(Number),
      limit: MAX_SECURE_MESSAGE_BYTES,
    })
    expect(channel.send).toHaveBeenCalledWith(expect.objectContaining({
      type: 'rpc.error',
      payload: expect.objectContaining({
        code: 'RESPONSE_TOO_LARGE',
      }),
    }))
  })

  it('records accepted encoded session-list responses by baseline and response shape', async () => {
    const logger = new SafeLogger({ warn: vi.fn(), info: vi.fn(), debug: vi.fn(), error: vi.fn() })
    vi.spyOn(logger, 'info')
    const responses = [
      { items: [{ sessionId: 'session-a' }], listSync: { revision: '11111111-1111-4111-8111-111111111111', count: 1 } },
      { items: [{ sessionId: 'session-b' }], listSync: { revision: '22222222-2222-4222-8222-222222222222', count: 1, base: '11111111-1111-4111-8111-111111111111', removed: ['session-a'], positions: [0] } },
      { items: [], listSync: { revision: '22222222-2222-4222-8222-222222222222', count: 0, base: '22222222-2222-4222-8222-222222222222', removed: [], positions: [] } },
    ]
    let responseIndex = 0
    const controller = new ConnectionController(
      { isTrusted: () => true } as unknown as IdentityStore,
      () => ({
        handle: vi.fn(async () => createRpcResponse(`request-${responseIndex}`, responses[responseIndex++])),
        closePeerStreams: vi.fn(async () => undefined),
      } as unknown as RpcRouter),
      logger,
    )
    const channel = Object.assign(fakeChannel(), { sendEncoded: vi.fn(async () => undefined) })
    await controller.accept(channel)

    channel.push(createRpcRequest('harness.remote.call', { endpoint: 'session/list', payload: { args: {} } }, 'request-0'))
    channel.push(createRpcRequest('harness.remote.call', {
      endpoint: 'session/list',
      payload: { args: {} },
      listSync: { revision: '11111111-1111-4111-8111-111111111111' },
    }, 'request-1'))
    channel.push(createRpcRequest('harness.remote.call', {
      endpoint: 'session/list',
      payload: { args: {} },
      listSync: { revision: '22222222-2222-4222-8222-222222222222' },
    }, 'request-2'))

    await vi.waitFor(() => expect(channel.sendEncoded).toHaveBeenCalledTimes(3))
    const encodedBytes = (channel.sendEncoded.mock.calls as unknown as Array<[RemoteMessage, Uint8Array]>).reduce((sum, [, encoded]) => sum + encoded.byteLength, 0)
    await controller.close()

    expect(logger.info).toHaveBeenCalledWith('host remote traffic summary', expect.objectContaining({
      acceptedRpcResponses: 3,
      responseBytes: encodedBytes,
      sessionList: expect.objectContaining({
        requested: 3,
        hasBaseline: 2,
        full: expect.objectContaining({ count: 1, rows: 1 }),
        delta: expect.objectContaining({ count: 1, rows: 1 }),
        unchanged: expect.objectContaining({ count: 1, rows: 0 }),
      }),
    }))
  })

  it('does not count an oversized response and separates the accepted rejection bytes', async () => {
    const logger = new SafeLogger({ warn: vi.fn(), info: vi.fn(), debug: vi.fn(), error: vi.fn() })
    vi.spyOn(logger, 'info')
    const oversized = createRpcResponse('request-oversized', { value: 'x'.repeat(MAX_SECURE_MESSAGE_BYTES) })
    const controller = new ConnectionController(
      { isTrusted: () => true } as unknown as IdentityStore,
      () => ({
        handle: vi.fn(async () => oversized),
        closePeerStreams: vi.fn(async () => undefined),
      } as unknown as RpcRouter),
      logger,
    )
    const channel = Object.assign(fakeChannel(), { sendEncoded: vi.fn(async () => undefined) })
    await controller.accept(channel)

    channel.push(createRpcRequest('harness.remote.call', { endpoint: 'session/history', payload: { args: {} } }, 'request-oversized'))
    await vi.waitFor(() => expect(channel.sendEncoded).toHaveBeenCalledTimes(1))
    const rejectionBytes = (channel.sendEncoded.mock.calls as unknown as Array<[RemoteMessage, Uint8Array]>)[0]![1].byteLength
    await controller.close()

    expect(logger.info).toHaveBeenCalledWith('host remote traffic summary', expect.objectContaining({
      acceptedRpcResponses: 0,
      responseBytes: 0,
      rejectedRpcResponses: 1,
      errorBytes: rejectionBytes,
      oversizedResponses: 1,
      sendFailures: 0,
    }))
  })

  it('reuses supplied encoded bytes and only encodes unencoded sends when diagnostics can use sendEncoded', async () => {
    const logger = new SafeLogger({ warn: vi.fn(), info: vi.fn(), debug: vi.fn(), error: vi.fn() })
    let publish!: (message: RemoteMessage, encoded?: Uint8Array) => Promise<void>
    const controller = new ConnectionController(
      { isTrusted: () => true } as unknown as IdentityStore,
      (_context, send) => {
        publish = send
        return { handle: vi.fn(), closePeerStreams: vi.fn(async () => undefined) } as unknown as RpcRouter
      },
      logger,
    )
    const channel = Object.assign(fakeChannel(), { sendEncoded: vi.fn(async () => undefined) })
    await controller.accept(channel)
    const message = createRpcResponse('request', { value: 'ok' })
    const supplied = new Uint8Array([1, 2, 3])

    await publish(message, supplied)
    await publish(message)

    expect(channel.sendEncoded).toHaveBeenNthCalledWith(1, message, supplied)
    expect(channel.sendEncoded).toHaveBeenNthCalledWith(2, message, encodeMessage(message))
    await controller.close()
  })

  it.each([false, true])('summarizes first frames without private data; detailed timing=%s', async detailed => {
    vi.stubEnv('DSH_REMOTE_TIMING', detailed ? '1' : '0')
    const info = vi.fn<(message: string) => void>()
    const logger = new SafeLogger({ warn: vi.fn(), info, debug: vi.fn(), error: vi.fn() })
    const values = { timeline: '隐私文字'.repeat(3000), 'private-key': 'secret-value' }
    const projections = { asOfSeq: 9, values }
    const records = [{ text: 'private-message' }]
    const snapshot = { type: 'snapshot', header: { id: 'private-session' }, cursor: 9, records, projections }
    const sendEncoded = vi.fn(async (_message: RemoteMessage, _bytes: Uint8Array) => undefined)
    const channel = Object.assign(fakeChannel(), { sendEncoded })
    const controller = new ConnectionController({ isTrusted: () => true } as unknown as IdentityStore, (_context, send) => {
      const bridge = new HarnessRemoteBridge({
        supportsCarrier: true, invoke: async () => undefined,
        dispatch: async () => ({ ok: true, value: projections }),
        open: async endpoint => (async function* () {
          yield endpoint === 'session/control' ? { type: 'baseline', value: { projections: { 'private-session': projections } } } : snapshot
          yield { type: 'event', data: 'private-live' }
        })(),
        failure: () => ({ code: 'gateway/internal', message: '', details: {} }),
      }, (event, data) => send(createEvent(event, data)))
      return new RpcRouter({ harnessRemote: bridge })
    }, logger)
    await controller.accept(channel)
    try {
      const address = { kind: 'session', sessionId: 'private-session' }
      for (const [streamId, endpoint, payload] of [
        ['private-control', 'session/control', { args: {}, projectionV1: { gzip: true } }],
        ['private-follow', 'session/follow', { args: { request: { address } }, projectionV1: {} }],
        ['private-activation', 'session/follow', { args: { request: { address, activate: true, maxMessages: 1 } }, projectionV1: { activationOnly: true } }],
      ]) channel.push(createRpcRequest('harness.remote.stream.open', { endpoint, streamId, payload }))
      channel.push(createRpcRequest('harness.remote.call', { endpoint: 'session/projections', payload: { args: { request: { sessionId: address.sessionId } }, projectionV1: {} } }))
      await vi.waitFor(() => expect(sendEncoded).toHaveBeenCalledTimes(13))
      await controller.close()
      const summary = info.mock.calls.find(([line]) => line.includes('host remote traffic summary'))?.[0]
      expect(summary).toBeDefined()
      const data = JSON.parse(summary!.slice(summary!.indexOf('{')))
      const projectionBytes = Buffer.byteLength(JSON.stringify(values))
      const metrics = { count: 1, maxRpcMs: expect.any(Number), maxChannelMs: expect.any(Number), projectionBytes,
        largestField: 'timeline', largestFieldBytes: Buffer.byteLength(JSON.stringify(values.timeline)) }
      expect(data.sessionTiming).toMatchObject({
        sessionControl: { ...metrics, gzipBase64Bytes: expect.any(Number) }, sessionProjections: metrics,
        sessionFollow: { ...metrics, recordBytes: Buffer.byteLength(JSON.stringify(records)) },
        sessionActivation: { count: 1, projectionBytes: 0, recordBytes: 0, maxChannelMs: expect.any(Number) },
      })
      expect(data.sessionTiming.sessionControl.gzipBase64Bytes).toBeGreaterThan(0)
      const frames = info.mock.calls.filter(([line]) => line.includes('host session first frame')).map(([line]) => JSON.parse(line.slice(line.indexOf('{'))))
      if (detailed) {
        expect(frames).toHaveLength(3)
        expect(frames).toEqual(expect.arrayContaining(['sessionControl', 'sessionFollow', 'sessionActivation'].map(category =>
          expect.objectContaining({ category, encodedBytes: expect.any(Number), openMs: expect.any(Number),
            firstItemMs: expect.any(Number), prepareUs: expect.any(Number), channelSubmitMs: expect.any(Number), chunked: false }),
        )))
      } else expect(frames).toHaveLength(0)
      expect(JSON.stringify(info.mock.calls)).not.toMatch(/private-|secret-value|隐私文字|[0-9a-f]{64}/)
    } finally { vi.unstubAllEnvs(); await controller.close() }
  })

  it('attributes accepted follow frames and their transfer reads separately from control and workspace traffic', async () => {
    const info = vi.fn<(message: string) => void>()
    const logger = new SafeLogger({ warn: vi.fn(), info, debug: vi.fn(), error: vi.fn() })
    let publish!: (message: RemoteMessage, encoded?: Uint8Array) => Promise<void>
    const sendEncoded = vi.fn(async (_message: RemoteMessage, _bytes: Uint8Array) => undefined)
    const channel = Object.assign(fakeChannel(), { sendEncoded })
    const controller = new ConnectionController(
      { isTrusted: () => true } as unknown as IdentityStore,
      (_context, send) => {
        publish = send
        return {
          handle: async (request: RemoteMessage) => createRpcResponse(request.id, { ok: true }),
          closePeerStreams: async () => undefined,
        } as unknown as RpcRouter
      },
      logger,
    )
    await controller.accept(channel)
    try {
      for (const [endpoint, streamId] of [['session/follow', 'private-follow'], ['session/control', 'private-control'], ['workspace/follow', 'private-workspace']]) {
        channel.push(createRpcRequest('harness.remote.stream.open', { endpoint, streamId }))
      }
      await vi.waitFor(() => expect(sendEncoded).toHaveBeenCalledTimes(3))
      const frame = createEvent('harness.remote.frame', { streamId: 'private-follow', value: { type: 'snapshot', records: ['private-history'] } })
      const transfer = createEvent('harness.remote.frame', { streamId: 'private-follow', transfer: { kind: 'chunked', transferId: 'private-transfer' } })
      const control = createEvent('harness.remote.frame', { streamId: 'private-control', value: { type: 'baseline' } })
      const workspace = createEvent('harness.remote.frame', { streamId: 'private-workspace', value: { type: 'baseline' } })
      for (const event of [frame, transfer, control, workspace]) await publish(event)
      channel.push(createRpcRequest('harness.remote.transfer.read', { transferId: 'private-transfer', index: 0 }))
      await vi.waitFor(() => expect(sendEncoded).toHaveBeenCalledTimes(8))
      await controller.close()
      const followBytes = encodeMessage(frame).byteLength + encodeMessage(transfer).byteLength
      const chunkBytes = sendEncoded.mock.calls[7]![1].byteLength
      const summary = info.mock.calls.find(([line]) => line.startsWith('[ds-harness-remote] host remote traffic summary '))?.[0]
      expect(summary).toBeDefined()
      expect(JSON.parse(summary!.slice(summary!.indexOf('{')))).toMatchObject({
        byCategory: expect.objectContaining({
          sessionFollow: expect.objectContaining({ eventBytes: followBytes }),
          sessionControl: expect.objectContaining({ eventBytes: encodeMessage(control).byteLength }),
          filesAndFolders: expect.objectContaining({ eventBytes: encodeMessage(workspace).byteLength }),
        }),
        transfer: expect.objectContaining({ readChunks: 1, readBytes: chunkBytes, followReadBytes: chunkBytes }),
      })
      expect(JSON.stringify(info.mock.calls)).not.toMatch(/private-follow|private-history|private-transfer|private-workspace/)
    } finally {
      await controller.close()
    }
  })

  it('attributes an oversized list replay to the list without counting its unsent first response', async () => {
    const info = vi.fn<(line: string) => void>()
    const log = new SafeLogger({ warn: vi.fn(), info, debug: vi.fn(), error: vi.fn() })
    const logged = vi.spyOn(log, 'info')
    const sendEncoded = vi.fn(async (_message: RemoteMessage, _bytes: Uint8Array) => undefined)
    const channel = Object.assign(fakeChannel(), { sendEncoded, maxSecureMessageBytes: MAX_SECURE_MESSAGE_BYTES })
    // The legacy client retries an oversized read using transfer.commit, whose RPC params do not name the endpoint.
    const items = Array.from({ length: 100 }, (_, i) => ({ sessionId: `s${i}`, title: 'x'.repeat(45_000) }))
    const bridge = new HarnessRemoteBridge({
      supportsCarrier: true,
      invoke: async () => undefined,
      dispatch: async () => ({ ok: true, value: { items } }),
      open: async () => (async function* () {})(),
      failure: () => ({ code: 'gateway/internal', message: '', details: {} }),
    }, async () => undefined)
    const controller = new ConnectionController({ isTrusted: () => true } as unknown as IdentityStore,
      () => new RpcRouter({ harnessRemote: bridge }), log)
    const transferId = '00000000-0000-4000-8000-000000000001'
    const list = {
      endpoint: 'session/list',
      payload: { args: { _request: {} } },
      listSync: { revision: '11111111-1111-4111-8111-111111111111' },
    }
    const request = Buffer.from(JSON.stringify(list), 'utf8')
    const rpc = async (method: Parameters<typeof createRpcRequest>[0], params: unknown) => {
      const message = createRpcRequest(method, params)
      channel.push(message)
      return vi.waitFor(() => {
        const call = sendEncoded.mock.calls.find(([response]) => (response.payload as { requestId?: string }).requestId === message.id)
        expect(call).toBeDefined()
        return call!
      })
    }
    await controller.accept(channel)
    try {
      const [tooLarge] = await rpc('harness.remote.call', list)
      expect(tooLarge).toMatchObject({ type: 'rpc.error', payload: { code: 'RESPONSE_TOO_LARGE' } })
      await rpc('harness.remote.transfer.open', { transferId, totalBytes: request.length, totalChunks: 1 })
      await rpc('harness.remote.transfer.chunk', { transferId, index: 0, data: request.toString('base64') })
      const [offer, offerBytes] = await rpc('harness.remote.transfer.commit', { transferId })
      expect(offer).toMatchObject({ payload: { result: { kind: 'chunked' } } })
      const [, firstChunk] = await rpc('harness.remote.transfer.read', { transferId, index: 0 })
      await controller.close()
      expect(logged).toHaveBeenCalledWith('host remote traffic summary', expect.objectContaining({
        oversizedResponses: 1,
        byCategory: expect.objectContaining({ sessionList: { responseBytes: offerBytes.byteLength + firstChunk.byteLength, eventBytes: 0 } }),
        transfer: expect.objectContaining({ listReadBytes: firstChunk.byteLength }),
      }))
    } finally {
      await controller.close()
    }
  })

  describe('revocation and close serialization', () => {
    it('rejects an in-flight replacement when the peer is revoked during disconnect', async () => {
      const trusted = new Set(['client-1'])
      let releaseClosePeerStreams: (() => void) | undefined
      let markCloseStarted: (() => void) | undefined
      const closeStarted = new Promise<void>(resolve => { markCloseStarted = resolve })

      const createRouter = vi.fn((context: { connectionId: string }) => ({
        handle: vi.fn(),
        closePeerStreams: vi.fn(async () => {
          if (context.connectionId === 'connection-1') {
            markCloseStarted?.()
            await new Promise<void>(resolve => { releaseClosePeerStreams = resolve })
          }
        }),
      }) as unknown as RpcRouter)

      const controller = new ConnectionController(
        { isTrusted: (deviceId: string) => trusted.has(deviceId) } as unknown as IdentityStore,
        createRouter,
      )

      const conn1 = fakeChannel('connection-1', 'client-1')
      const conn2 = fakeChannel('connection-1', 'client-1')
      await controller.accept(conn1)
      expect(controller.connectionCount()).toBe(1)

      const acceptConn2 = controller.accept(conn2)
      await closeStarted

      // Revoke the peer while accept(conn2) is suspended in conn1.router.closePeerStreams()
      trusted.delete('client-1')
      let revokeSettled = false
      const revokePromise = controller.revoke('client-1').then(() => { revokeSettled = true })
      await Promise.resolve()
      expect(revokeSettled).toBe(false)

      releaseClosePeerStreams?.()

      await expect(acceptConn2).rejects.toMatchObject({
        code: 'PEER_IDENTITY_MISMATCH',
      })
      await expect(acceptConn2).rejects.toBeInstanceOf(ConnectionRejectedError)
      await revokePromise

      expect(conn1.close).toHaveBeenCalledWith('CONNECTION_REPLACED')
      expect(conn2.close).toHaveBeenCalledWith('PEER_IDENTITY_MISMATCH')
      expect(createRouter).toHaveBeenCalledTimes(1)
      expect(controller.connectionCount()).toBe(0)
      expect(controller.peerDeviceIds()).toEqual([])
    })

    it('serializes revoke behind queued accepts and leaves zero active connections for the revoked device', async () => {
      const trusted = new Set(['client-a', 'client-b'])
      let releaseSlowDisconnect: (() => void) | undefined
      let markSlowDisconnectStarted: (() => void) | undefined
      const slowDisconnectStarted = new Promise<void>(resolve => { markSlowDisconnectStarted = resolve })

      const createRouter = vi.fn((context: { connectionId: string }) => ({
        handle: vi.fn(),
        closePeerStreams: vi.fn(async () => {
          if (context.connectionId === 'conn-a-1' && !releaseSlowDisconnect) {
            markSlowDisconnectStarted?.()
            await new Promise<void>(resolve => { releaseSlowDisconnect = resolve })
          }
        }),
      }) as unknown as RpcRouter)

      const controller = new ConnectionController(
        { isTrusted: (deviceId: string) => trusted.has(deviceId) } as unknown as IdentityStore,
        createRouter,
      )

      const connA1 = fakeChannel('conn-a-1', 'client-a')
      const connA2 = fakeChannel('conn-a-1', 'client-a')
      const connB = fakeChannel('conn-b-1', 'client-b')
      await controller.accept(connA1)

      // Start a slow replacement for client-a, then queue client-b behind it
      const acceptA2 = controller.accept(connA2)
      await slowDisconnectStarted
      const acceptB = controller.accept(connB)

      // Revoke client-b while its accept is queued behind client-a's slow accept
      let revokeSettled = false
      const revokeB = controller.revoke('client-b').then(() => { revokeSettled = true })
      await Promise.resolve()
      expect(revokeSettled).toBe(false)

      releaseSlowDisconnect?.()
      await acceptA2
      await acceptB
      await revokeB

      expect(connB.close).toHaveBeenCalledWith('DEVICE_REVOKED')
      expect(controller.peerDeviceIds()).toEqual(['client-a'])
      expect(controller.connectionCount()).toBe(1)

      // Verify a rejected accept does not poison the queue for subsequent revoke/accept calls
      trusted.delete('client-b')
      const connB2 = fakeChannel('conn-b-2', 'client-b')
      await expect(controller.accept(connB2)).rejects.toBeInstanceOf(ConnectionRejectedError)
      await controller.revoke('client-a')
      expect(controller.connectionCount()).toBe(0)
    })

    it('rejects in-flight and queued accepts when close() is called without leaking routers or connections', async () => {
      let releaseClosePeerStreams: (() => void) | undefined
      let markCloseStarted: (() => void) | undefined
      const closeStarted = new Promise<void>(resolve => { markCloseStarted = resolve })

      const createRouter = vi.fn((context: { connectionId: string }) => ({
        handle: vi.fn(),
        closePeerStreams: vi.fn(async () => {
          if (context.connectionId === 'conn-1') {
            markCloseStarted?.()
            await new Promise<void>(resolve => { releaseClosePeerStreams = resolve })
          }
        }),
      }) as unknown as RpcRouter)

      const controller = new ConnectionController(
        { isTrusted: () => true } as unknown as IdentityStore,
        createRouter,
      )

      const conn1 = fakeChannel('conn-1', 'client-1')
      const conn2 = fakeChannel('conn-1', 'client-1')
      const conn3 = fakeChannel('conn-3', 'client-2')
      await controller.accept(conn1)

      const acceptInFlight = controller.accept(conn2)
      await closeStarted
      const acceptQueued = controller.accept(conn3)

      const closePromise = controller.close()
      releaseClosePeerStreams?.()

      await expect(acceptInFlight).rejects.toBeInstanceOf(ConnectionRejectedError)
      await expect(acceptInFlight).rejects.toMatchObject({ code: 'CONNECTION_CLOSED' })
      await expect(acceptQueued).rejects.toBeInstanceOf(ConnectionRejectedError)
      await expect(acceptQueued).rejects.toMatchObject({ code: 'CONNECTION_CLOSED' })
      await closePromise

      expect(conn2.close).toHaveBeenCalledWith('CONNECTION_CLOSED')
      expect(conn3.close).toHaveBeenCalledWith('CONNECTION_CLOSED')
      expect(createRouter).toHaveBeenCalledTimes(1)
      expect(controller.connectionCount()).toBe(0)
      expect(controller.peerDeviceIds()).toEqual([])
    })
  })

})

function fakeChannel(connectionId = 'connection-1', peerDeviceId = 'client-1'): AuthenticatedPeerChannel & { push(message: RemoteMessage): void } {
  let handler: (message: RemoteMessage) => void = () => undefined
  return {
    security: { protocol: 'Noise_IK_25519_ChaChaPoly_SHA256', connectionId, membershipId: 'membership-1' },
    peerDeviceId,
    peerIdentityKey: `key-${peerDeviceId}`,
    send: vi.fn(async () => undefined),
    close: vi.fn(async () => undefined),
    onMessage: vi.fn(next => { handler = next; return () => { handler = () => undefined } }),
    push: message => handler(message),
  }
}
