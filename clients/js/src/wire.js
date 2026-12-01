// The wire, caller's side (src/wire.rs): one request and one reply per connection. The magic line
// `MSH1\n`, three handshake frames, then each message as JSON cut into encrypted chunks. A frame is a 2-byte big-endian
// length and that many bytes; a chunk's first plaintext byte says whether more follow (1) or it is the last (0).
//
// A client never listens and never sends `port`, so daemons list it as a caller: pinned like any peer, never dialled.

import { randomBytes } from 'node:crypto'
import { Initiator, NoiseError, pskFromSharedKey } from './noise.js'

export const MAGIC = Buffer.from('MSH1\n')
const MAX_NOISE = 65535
const TAG = 16
const CHUNK = MAX_NOISE - TAG - 1
const MAX_HANDSHAKE = 512
export const MAX_REQUEST = 64 * 1024
export const MAX_REPLY = 4 * 1024 * 1024
export const CLOCK_SKEW_SECS = 120

export class MeshyError extends Error {
  /**
   * @param {string} message
   * @param {string} [code] the peer's error code (`not_found`, `busy`, `disabled`, `forbidden`, `bad_request`,
   *   `unknown_kind`, `failed`), or a local one: `identity`, `timeout`, `closed`.
   */
  constructor(message, code) {
    super(message)
    this.name = 'MeshyError'
    this.code = code
  }
}

const NAME_RE = /^[A-Za-z0-9._-]{1,64}$/
export const validName = (s) => typeof s === 'string' && NAME_RE.test(s)

/**
 * The shared key as `meshy keygen` writes it: hex, at least 32 bytes. Spaces and line breaks are ignored.
 * Returns the raw bytes, or null when it is not a key.
 */
export function parseSharedKey(raw) {
  if (typeof raw !== 'string') return null
  const s = raw.replace(/\s+/g, '').toLowerCase()
  if (!/^[0-9a-f]+$/.test(s) || s.length % 2 !== 0 || s.length < 64 || s.length > 512) return null
  return Buffer.from(s, 'hex')
}

/** A mesh name made from a host name and a prefix: lower case, `[a-z0-9-]`, at most 64 characters. */
export function nameFromHost(host, prefix = 'meshy') {
  const h = String(host)
    .toLowerCase()
    .replace(/\.local$/, '')
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/^-+|-+$/g, '')
  return `${prefix}-${h || 'client'}`.slice(0, 64)
}

export function frame(data) {
  const l = Buffer.alloc(2)
  l.writeUInt16BE(data.length)
  return Buffer.concat([l, data])
}

/** One message as encrypted chunks, ready to write. */
export function sealMessage(t, data) {
  const chunks = Math.max(1, Math.ceil(data.length / CHUNK))
  const out = []
  for (let i = 0; i < chunks; i++) {
    const part = data.subarray(i * CHUNK, (i + 1) * CHUNK)
    out.push(frame(t.send.encrypt(Buffer.concat([Buffer.from([i + 1 < chunks ? 1 : 0]), part]))))
  }
  return Buffer.concat(out)
}

/** Reads frames from a stream; every read fails once the deadline passes or the stream ends. */
export class FrameReader {
  #buf = Buffer.alloc(0)
  #waiting = null
  #failure = null

  constructor(stream, timeoutMs) {
    const fail = (e) => {
      this.#failure ??= e
      this.#waiting?.()
    }
    stream.on('data', (b) => {
      this.#buf = Buffer.concat([this.#buf, b])
      this.#waiting?.()
    })
    stream.on('error', (e) => fail(new MeshyError(`Connection failed: ${e.message}`, 'closed')))
    stream.on('close', () => fail(new MeshyError('The peer closed the connection.', 'closed')))
    const timer = setTimeout(() => fail(new MeshyError('The peer did not answer in time.', 'timeout')), timeoutMs)
    timer.unref?.()
    stream.once('close', () => clearTimeout(timer))
  }

  /** Exactly `n` bytes. */
  async bytes(n) {
    while (this.#buf.length < n) {
      if (this.#failure) throw this.#failure
      await new Promise((r) => (this.#waiting = r))
      this.#waiting = null
    }
    const out = this.#buf.subarray(0, n)
    this.#buf = this.#buf.subarray(n)
    return out
  }

  async frame(max) {
    const n = (await this.bytes(2)).readUInt16BE()
    if (n > max) throw new MeshyError(`A frame of ${n} bytes is over the limit.`)
    return this.bytes(n)
  }

  /** One whole message of at most `max` bytes. */
  async message(t, max) {
    const parts = []
    let size = 0
    for (;;) {
      const pt = t.recv.decrypt(await this.frame(MAX_NOISE))
      if (!pt.length) throw new MeshyError('Empty chunk.')
      size += pt.length - 1
      if (size > max) throw new MeshyError('The reply is too large.')
      parts.push(pt.subarray(1))
      if (pt[0] === 0) return Buffer.concat(parts)
      if (pt[0] !== 1) throw new MeshyError('Bad chunk.')
    }
  }
}

function checkMsg(m, now) {
  if (m?.v !== 1) throw new MeshyError('The peer speaks another protocol version.')
  if (typeof m.ts !== 'number' || Math.abs(now - m.ts) > CLOCK_SKEW_SECS)
    throw new MeshyError("The peer's clock and this one differ by more than two minutes.")
  if (!validName(m.from) || typeof m.to !== 'string' || typeof m.kind !== 'string') throw new MeshyError('Bad reply.')
}

/**
 * One request over an open connection; the stream is destroyed when this returns or throws.
 * A peer whose key is not `pinned` never sees the request.
 *
 * @param {import('node:stream').Duplex} stream
 * @param {{name: string, sharedKey: Buffer, keyPair: {private: Buffer, public: Buffer}}} me
 * @param {{to: string, kind: string, body?: object, pinned?: string, timeoutMs?: number, now?: () => number}} o
 * @returns {Promise<{from: string, body: object, pubkey: string}>}
 */
export async function request(stream, me, o) {
  const now = () => Math.floor((o.now?.() ?? Date.now()) / 1000)
  try {
    if (!validName(me.name)) throw new MeshyError('Bad mesh name.')
    if (o.to !== '*' && !validName(o.to)) throw new MeshyError('Bad peer name.')
    const reader = new FrameReader(stream, o.timeoutMs ?? 10_000)
    const hs = new Initiator({ psk: pskFromSharedKey(me.sharedKey), static: me.keyPair })
    stream.write(Buffer.concat([MAGIC, frame(hs.first())]))
    let m2
    try {
      m2 = await reader.frame(MAX_HANDSHAKE)
    } catch (e) {
      // A daemon drops a caller with the wrong shared key (or a refused name) without a word.
      if (e.code === 'closed') throw new MeshyError('The peer hung up during the handshake. Is the shared key right?', 'closed')
      throw e
    }
    const { message, transport } = hs.finish(m2)
    const pubkey = transport.remote.toString('hex')
    if (o.pinned && o.pinned !== pubkey)
      throw new MeshyError(
        `${o.to} presented key ${pubkey.slice(0, 16)} but ${o.pinned.slice(0, 16)} is pinned. Not sent.`,
        'identity',
      )
    const req = {
      v: 1,
      id: randomBytes(12).toString('hex'),
      from: me.name,
      to: o.to,
      ts: now(),
      kind: o.kind,
      body: o.body ?? {},
    }
    const raw = Buffer.from(JSON.stringify(req))
    if (raw.length > MAX_REQUEST) throw new MeshyError('The request is too large.')
    stream.write(Buffer.concat([frame(message), sealMessage(transport, raw)]))
    let r
    try {
      r = JSON.parse((await reader.message(transport, MAX_REPLY)).toString('utf8'))
    } catch (e) {
      if (e instanceof MeshyError || e instanceof NoiseError) throw e
      throw new MeshyError('Bad reply.')
    }
    checkMsg(r, now())
    if (r.reply_to !== req.id || r.to !== me.name || (o.to !== '*' && r.from !== o.to))
      throw new MeshyError('The reply does not match the request.')
    const body = r.body && typeof r.body === 'object' ? r.body : {}
    if (r.kind === 'error')
      throw new MeshyError(
        `${r.from}: ${typeof body.error === 'string' ? body.error : 'error'}`,
        typeof body.code === 'string' ? body.code : undefined,
      )
    return { from: r.from, body, pubkey }
  } catch (e) {
    if (e instanceof NoiseError) throw new MeshyError(`Handshake failed: ${e.message}`, 'identity')
    throw e
  } finally {
    stream.destroy()
  }
}

/**
 * Runs an action the way `meshy act` does: started as a background job, then polled with `job` until
 * it is done. Each request opens its own connection through `dial`.
 */
export async function runAction(dial, me, o) {
  const clock = o.now ?? Date.now
  const sleep = o.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)))
  const deadline = clock() + (o.timeoutMs ?? 960_000)
  const base = { to: o.to, pinned: o.pinned, now: o.now }
  const started = await request(await dial(), me, {
    ...base,
    kind: 'act',
    body: { action: o.action, args: o.args ?? [] },
  })
  const job = started.body.job
  if (!validName(job)) throw new MeshyError(`${o.to} did not start a job.`)
  for (;;) {
    if (clock() > deadline) throw new MeshyError(`${o.action} on ${o.to} did not finish in time.`, 'timeout')
    await sleep(o.pollMs ?? 2000)
    const r = await request(await dial(), me, { ...base, kind: 'job', body: { job } })
    if (r.body.state === 'done')
      return {
        exit: typeof r.body.exit === 'number' ? r.body.exit : -1,
        output: typeof r.body.output === 'string' ? r.body.output : '',
      }
  }
}
