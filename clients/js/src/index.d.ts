import type { Duplex } from 'node:stream'

export interface KeyPair {
  /** 32 raw bytes. Keep it secret: it is this client's identity. */
  private: Buffer
  /** 32 raw bytes. */
  public: Buffer
}

export interface Identity {
  name: string
  sharedKey: Buffer
  keyPair: KeyPair
}

/** Peer name -> pinned public key (hex). Either method may return a promise. */
export interface PinStore {
  get(name: string): string | undefined | Promise<string | undefined>
  set(name: string, key: string): void | Promise<void>
}

export class MemoryPins implements PinStore {
  constructor(initial?: Record<string, string>)
  get(name: string): string | undefined
  set(name: string, key: string): void
  delete(name: string): void
  all(): Record<string, string>
}

export class FilePins implements PinStore {
  constructor(path: string)
  get(name: string): string | undefined
  set(name: string, key: string): void
  delete(name: string): void
  all(): Record<string, string>
}

export class MeshyError extends Error {
  /** The peer's code (`not_found`, `busy`, `disabled`, `forbidden`, `bad_request`, `unknown_kind`, `failed`) or a local one (`identity`, `timeout`, `closed`). */
  readonly code?: string
  constructor(message: string, code?: string)
}

export const DEFAULT_PORT: 7480
export const TEXT_MAX: 2000
export const REF_MAX: 200
export const ATTENTION_EXPORT: 'attention'

export interface Pulse {
  /** Unix seconds of the last beat. */
  last: number
  /** Seconds between beats; 0: no schedule. */
  every: number
  ok: boolean
  note?: string
}

export interface PingInfo {
  name: string
  version: string
  proto: number
  caps: string[]
  ask: boolean
  act: boolean
  worker: boolean
  exports: string[]
  pulses: Record<string, Pulse>
}

export interface Contact {
  name: string
  /** The key the daemon proved, hex. */
  pubkey: string
  /** The key was pinned just now: compare it once with `meshy identity` on that workspace. */
  firstContact: boolean
  version?: string
}

export interface AttentionItem {
  id: string
  /** Unix seconds. */
  ts: number
  type: string
  text: string
  tier: 'interrupt' | 'digest'
  thread?: string
  approval?: { id: string; hash: string; tool: string; input: unknown; call: string }
}

export interface SyncOptions {
  ref?: string
  text: string
  wantReply?: boolean
  thread?: string
  replyTo?: string
  uid?: string
}

export type PeerTarget = string | { host: string; port?: number } | { dial: () => Promise<Duplex> }

export class MeshyClient {
  constructor(o: { name: string; sharedKey: Buffer; keyPair: KeyPair; pins?: PinStore; now?: () => number })
  readonly identity: Identity
  readonly pins: PinStore
  /** Hex: what daemons pin, and what goes under `[approvals.approvers]`. */
  readonly publicKey: string
  peer(target: PeerTarget, opts?: { name?: string; connectTimeoutMs?: number }): Peer
}

export class Peer {
  /** The daemon's name, once known (or as given). */
  readonly name: string | undefined
  connect(): Promise<Contact>
  request(kind: string, body?: Record<string, unknown>, o?: { timeoutMs?: number }): Promise<Record<string, unknown>>
  ping(): Promise<PingInfo>
  exports(): Promise<Record<string, string>>
  get(name: string): Promise<{ data: string; truncated: boolean }>
  ask(question: string, o?: { timeoutMs?: number }): Promise<string>
  sync(o: SyncOptions): Promise<string>
  actions(): Promise<Record<string, string>>
  act(action: string, args?: string[], o?: { pollMs?: number; timeoutMs?: number }): Promise<{ exit: number; output: string }>
  approve(o: { id: string; hash: string; decision: 'yes' | 'no'; note?: string }): Promise<string>
  attention(exportName?: string): Promise<{ items: AttentionItem[]; approve: boolean; exported: boolean }>
}

export function generateKeyPair(): KeyPair
export function publicFromPrivate(priv: Buffer): Buffer
export function pskFromSharedKey(shared: Buffer): Buffer
export function parseSharedKey(raw: unknown): Buffer | null
export function nameFromHost(host: string, prefix?: string): string
export function validName(s: unknown): boolean

export interface Transport {
  send: { encrypt(b: Buffer): Buffer }
  recv: { decrypt(b: Buffer): Buffer }
  remote: Buffer
}
export class NoiseError extends Error {}
export const PROLOGUE: Buffer
export class Initiator {
  constructor(o: { psk: Buffer; static: KeyPair; ephemeral?: KeyPair })
  first(): Buffer
  finish(m2: Buffer): { message: Buffer; transport: Transport }
}
export class Responder {
  constructor(o: { psk: Buffer; static: KeyPair; ephemeral?: KeyPair })
  reply(m1: Buffer): Buffer
  finish(m3: Buffer): Transport
}

export const MAGIC: Buffer
export const MAX_REQUEST: number
export const MAX_REPLY: number
export function frame(data: Buffer): Buffer
export function sealMessage(t: Transport, data: Buffer): Buffer
export class FrameReader {
  constructor(stream: Duplex, timeoutMs: number)
  bytes(n: number): Promise<Buffer>
  frame(max: number): Promise<Buffer>
  message(t: Transport, max: number): Promise<Buffer>
}
export function request(
  stream: Duplex,
  me: Identity,
  o: { to: string; kind: string; body?: Record<string, unknown>; pinned?: string; timeoutMs?: number; now?: () => number },
): Promise<{ from: string; body: Record<string, unknown>; pubkey: string }>
export function runAction(
  dial: () => Promise<Duplex>,
  me: Identity,
  o: {
    to: string
    action: string
    args?: string[]
    pinned?: string
    pollMs?: number
    timeoutMs?: number
    now?: () => number
    sleep?: (ms: number) => Promise<void>
  },
): Promise<{ exit: number; output: string }>

export function openAttention(data: string): AttentionItem[]
export function callText(tool: string, input: unknown): string
export function parsePulses(v: unknown): Record<string, Pulse>
export function pulseLate(p: Pulse, now: number): boolean
export function pulseProblems(pulses: Record<string, Pulse> | undefined, now: number): string[]
export function plainError(message: string): string
