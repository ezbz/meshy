// The high-level client: an identity, a pin store, and one `Peer` per daemon address.
//
// A peer's name is learned with a `hello` on first use (or given up front), its key is pinned on first contact
// (trust on first use) and every later request goes only to that key. A daemon pins this client the same way.

import { connect } from 'node:net'
import { openAttention, parsePulses } from './attention.js'
import { MemoryPins } from './pins.js'
import { MeshyError, request, runAction, validName } from './wire.js'

export const DEFAULT_PORT = 7480
/** The longest `text`, `question` or `note` a daemon keeps, in bytes. */
export const TEXT_MAX = 2000
/** The longest `ref` a daemon keeps, in characters. */
export const REF_MAX = 200
/** The export that serves a workspace's attention file, by convention. */
export const ATTENTION_EXPORT = 'attention'

const byteLength = (s) => Buffer.byteLength(s, 'utf8')

function tcpDial(host, port, timeoutMs) {
  return () =>
    new Promise((resolve, reject) => {
      const s = connect({ host, port })
      const t = setTimeout(() => {
        s.destroy()
        reject(new MeshyError(`Could not reach ${host}:${port} in time.`, 'timeout'))
      }, timeoutMs)
      s.once('connect', () => {
        clearTimeout(t)
        s.setNoDelay(true)
        resolve(s)
      })
      s.once('error', (e) => {
        clearTimeout(t)
        reject(new MeshyError(`Could not reach ${host}:${port}: ${e.message}`, 'closed'))
      })
    })
}

function parseAddress(a) {
  const m = /^\[?([^\]]+?)\]?(?::(\d+))?$/.exec(a.trim())
  if (!m) throw new MeshyError(`Bad address ${a}.`)
  return { host: m[1], port: m[2] ? Number(m[2]) : DEFAULT_PORT }
}

export class MeshyClient {
  /**
   * @param {object} o
   * @param {string} o.name this client's name on the mesh (`[A-Za-z0-9._-]{1,64}`)
   * @param {Buffer} o.sharedKey the mesh's shared key, raw bytes (see `parseSharedKey`)
   * @param {{private: Buffer, public: Buffer}} o.keyPair this client's own X25519 identity (see `generateKeyPair`)
   * @param {{get(name: string): any, set(name: string, key: string): any}} [o.pins] default: in memory
   * @param {() => number} [o.now] milliseconds; tests only
   */
  constructor(o) {
    if (!validName(o.name)) throw new MeshyError('Bad mesh name: use 1-64 of A-Z a-z 0-9 . _ -')
    if (!Buffer.isBuffer(o.sharedKey) || o.sharedKey.length < 32) throw new MeshyError('The shared key must be at least 32 bytes.')
    if (o.keyPair?.private?.length !== 32 || o.keyPair?.public?.length !== 32) throw new MeshyError('Bad identity key pair.')
    this.identity = { name: o.name, sharedKey: o.sharedKey, keyPair: o.keyPair }
    this.pins = o.pins ?? new MemoryPins()
    this.now = o.now
  }

  /** This client's public key, hex: what a daemon pins, and what goes under its `[approvals.approvers]`. */
  get publicKey() {
    return this.identity.keyPair.public.toString('hex')
  }

  /**
   * A daemon at an address: `"host:port"`, `{ host, port }`, or `{ dial }` for a stream you open yourself (a tunnel,
   * a proxy). `name` makes the peer refuse any daemon that answers under another name.
   */
  peer(target, opts = {}) {
    let dial
    if (typeof target === 'string') {
      const a = parseAddress(target)
      dial = tcpDial(a.host, a.port, opts.connectTimeoutMs ?? 10_000)
    } else if (typeof target?.dial === 'function') {
      dial = target.dial
    } else if (target?.host) {
      dial = tcpDial(target.host, target.port ?? DEFAULT_PORT, opts.connectTimeoutMs ?? 10_000)
    } else {
      throw new MeshyError('A peer needs an address or a dial function.')
    }
    if (opts.name !== undefined && !validName(opts.name)) throw new MeshyError('Bad peer name.')
    return new Peer(this, dial, opts.name)
  }
}

export class Peer {
  #c
  #dial
  #expected
  #known = null

  constructor(client, dial, expectedName) {
    this.#c = client
    this.#dial = dial
    this.#expected = expectedName
  }

  /** The daemon's name, once known. */
  get name() {
    return this.#expected
  }

  /**
   * Learns who answers at this address and pins its key on first contact. Done on the first request anyway; call it
   * to show the fingerprint to a person. Throws `identity` when the key is not the pinned one.
   */
  async connect() {
    this.#known ??= this.#learn().catch((e) => {
      this.#known = null
      throw e
    })
    return this.#known
  }

  async #learn() {
    const pins = this.#c.pins
    if (this.#expected) {
      const pinned = await pins.get(this.#expected)
      if (pinned) return { name: this.#expected, pubkey: pinned, firstContact: false }
    }
    const hello = await request(await this.#dial(), this.#c.identity, { to: '*', kind: 'hello', now: this.#c.now })
    if (this.#expected && hello.from !== this.#expected)
      throw new MeshyError(`Expected ${this.#expected} but ${hello.from} answered. Nothing was sent.`, 'identity')
    const pinned = await pins.get(hello.from)
    if (pinned && pinned !== hello.pubkey)
      throw new MeshyError(
        `${hello.from} answers with key ${hello.pubkey.slice(0, 16)} but ${pinned.slice(0, 16)} is pinned. Nothing was sent.`,
        'identity',
      )
    if (!pinned) await pins.set(hello.from, hello.pubkey)
    this.#expected = hello.from
    return {
      name: hello.from,
      pubkey: hello.pubkey,
      firstContact: !pinned,
      version: typeof hello.body.version === 'string' ? hello.body.version : undefined,
    }
  }

  /** Any request kind, to the pinned key only. Returns the reply body; throws `MeshyError` with the peer's code. */
  async request(kind, body = {}, { timeoutMs } = {}) {
    const p = await this.connect()
    const r = await request(await this.#dial(), this.#c.identity, {
      to: p.name,
      pinned: p.pubkey,
      kind,
      body,
      timeoutMs,
      now: this.#c.now,
    })
    return r.body
  }

  /** Version, capabilities, what is turned on, export names and pulses. */
  async ping() {
    const b = await this.request('ping')
    const strings = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string') : [])
    return {
      name: typeof b.name === 'string' ? b.name : this.name,
      version: typeof b.version === 'string' ? b.version : '',
      proto: typeof b.proto === 'number' ? b.proto : 0,
      caps: strings(b.caps),
      ask: b.ask === true,
      act: b.act === true,
      worker: b.worker === true,
      exports: strings(b.exports),
      pulses: parsePulses(b.pulses),
    }
  }

  /** Export name -> description. */
  async exports() {
    const b = await this.request('exports')
    return b.exports && typeof b.exports === 'object' ? { ...b.exports } : {}
  }

  /** A named export: `{ data, truncated }`. Callers pass no arguments; the daemon serves only what it lists. */
  async get(name) {
    if (!validName(name)) throw new MeshyError('Bad export name.', 'bad_request')
    const b = await this.request('get', { name })
    return { data: typeof b.data === 'string' ? b.data : '', truncated: b.truncated === true }
  }

  /** A question for the peer's read-only Claude. Can take a couple of minutes. */
  async ask(question, { timeoutMs = 180_000 } = {}) {
    const q = String(question).trim()
    if (!q) throw new MeshyError('Empty question.', 'bad_request')
    if (byteLength(q) > TEXT_MAX) throw new MeshyError(`Keep the question under ${TEXT_MAX} bytes.`, 'bad_request')
    const b = await this.request('ask', { question: q }, { timeoutMs })
    return typeof b.answer === 'string' ? b.answer : ''
  }

  /**
   * A signal: a reference and one line of text, delivered now or not at all (a client never queues).
   * `wantReply` asks the peer's worker to answer; `thread` and `replyTo` place it in a conversation.
   * Returns the message's uid on the peer.
   */
  async sync({ ref = '', text, wantReply = false, thread, replyTo, uid } = {}) {
    const t = String(text ?? '').trim()
    if (!t) throw new MeshyError('Empty text.', 'bad_request')
    if (byteLength(t) > TEXT_MAX) throw new MeshyError(`Keep the text under ${TEXT_MAX} bytes.`, 'bad_request')
    if (String(ref).length > REF_MAX) throw new MeshyError(`Keep the reference under ${REF_MAX} characters.`, 'bad_request')
    const body = { ref: String(ref), text: t }
    if (wantReply) body.want_reply = true
    if (thread) body.thread = String(thread)
    if (replyTo) body.reply_to = String(replyTo)
    if (uid) body.uid = String(uid)
    const b = await this.request('sync', body)
    return typeof b.uid === 'string' ? b.uid : ''
  }

  /** Action name -> description, built-in and configured. */
  async actions() {
    const b = await this.request('act', { action: 'list' })
    return b.actions && typeof b.actions === 'object' ? { ...b.actions } : {}
  }

  /**
   * Runs an allowlisted action as a background job and waits for it: `{ exit, output }`.
   * `act('claude', ['<skill>', 'input'])` runs a skill there, read-only.
   */
  async act(action, args = [], { pollMs, timeoutMs } = {}) {
    const p = await this.connect()
    return runAction(this.#dial, this.#c.identity, {
      to: p.name,
      pinned: p.pubkey,
      action,
      args,
      pollMs,
      timeoutMs,
      now: this.#c.now,
    })
  }

  /**
   * An answer to a deferred call of the peer's worker. The daemon takes it only from a name under its
   * `[approvals.approvers]` with exactly this client's key, with the call's hash, once. Returns the approval's state.
   */
  async approve({ id, hash, decision, note = '' }) {
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(id ?? '') || !/^[0-9a-f]{64}$/.test(hash ?? ''))
      throw new MeshyError('Bad approval id or hash.', 'bad_request')
    if (decision !== 'yes' && decision !== 'no') throw new MeshyError('decision is yes or no.', 'bad_request')
    const n = String(note).trim()
    if (byteLength(n) > TEXT_MAX) throw new MeshyError(`Keep the note under ${TEXT_MAX} bytes.`, 'bad_request')
    const b = await this.request('approve', { id, hash, decision, note: n })
    return typeof b.state === 'string' ? b.state : decision === 'yes' ? 'approved' : 'rejected'
  }

  /**
   * The open lines of the peer's attention export, newest first, and whether it takes approvals. A peer without the
   * export has nothing to show; one whose file does not exist yet has an empty list.
   */
  async attention(exportName = ATTENTION_EXPORT) {
    const ping = await this.ping()
    const approve = ping.caps.includes('approve')
    if (!ping.exports.includes(exportName)) return { items: [], approve, exported: false }
    let data = ''
    try {
      data = (await this.get(exportName)).data
    } catch (e) {
      if (!/no such file/i.test(e.message)) throw e
    }
    return { items: openAttention(data), approve, exported: true }
  }
}
