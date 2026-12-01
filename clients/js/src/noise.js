// Noise_XXpsk0_25519_ChaChaPoly_SHA256, the handshake meshy speaks (src/wire.rs), on Node's own primitives:
//
//   -> psk, e
//   <- e, ee, s, es
//   -> s, se
//
// All three handshake payloads are empty, so the messages are 48, 96 and 64 bytes. A client is always the
// initiator; the responder is here for tests and for the cross-language vectors (../fixtures/noise-vectors.json).

import { createHash, createHmac, createPrivateKey, createPublicKey, diffieHellman, randomBytes } from 'node:crypto'
import { AeadError, aeadOpen, aeadSeal } from './chacha.js'

const NAME = 'Noise_XXpsk0_25519_ChaChaPoly_SHA256'
// The prologue and PSK label are fixed protocol constants: every daemon speaks exactly these bytes.
export const PROLOGUE = Buffer.from('meshy v1')
const PSK_LABEL = 'meshy v1 noise psk'
const TAG = 16
const EMPTY = Buffer.alloc(0)

export class NoiseError extends Error {}

const sha256 = (...parts) => {
  const h = createHash('sha256')
  for (const p of parts) h.update(p)
  return h.digest()
}
const hmac = (key, ...parts) => {
  const h = createHmac('sha256', key)
  for (const p of parts) h.update(p)
  return h.digest()
}

/** Noise's HKDF: two or three 32-byte outputs. */
function hkdf(ck, ikm, n) {
  const temp = hmac(ck, ikm)
  const o1 = hmac(temp, Buffer.from([1]))
  const o2 = hmac(temp, o1, Buffer.from([2]))
  return n === 2 ? [o1, o2] : [o1, o2, hmac(temp, o2, Buffer.from([3]))]
}

/** The PSK is derived from the shared key, so the key itself is never used by two primitives. */
export const pskFromSharedKey = (shared) => hmac(shared, Buffer.from(PSK_LABEL))

// ---------------------------------------------------------------- X25519 (raw 32-byte keys)

const PKCS8 = Buffer.from('302e020100300506032b656e04220420', 'hex')
const SPKI = Buffer.from('302a300506032b656e032100', 'hex')

export function publicFromPrivate(priv) {
  if (priv.length !== 32) throw new NoiseError('A private key must be 32 bytes.')
  const key = createPrivateKey({ key: Buffer.concat([PKCS8, priv]), format: 'der', type: 'pkcs8' })
  return Buffer.from(createPublicKey(key).export({ format: 'der', type: 'spki' }).subarray(SPKI.length))
}

/** A new X25519 key pair: `{ private, public }`, 32 raw bytes each. */
export function generateKeyPair() {
  const priv = randomBytes(32)
  return { private: priv, public: publicFromPrivate(priv) }
}

function dh(priv, pub) {
  const out = diffieHellman({
    privateKey: createPrivateKey({ key: Buffer.concat([PKCS8, priv]), format: 'der', type: 'pkcs8' }),
    publicKey: createPublicKey({ key: Buffer.concat([SPKI, pub]), format: 'der', type: 'spki' }),
  })
  // Node already refuses the all-zero result of a low-order point; checked again so a change there cannot pass.
  if (out.every((b) => b === 0)) throw new NoiseError('Bad public key.')
  return out
}

// ---------------------------------------------------------------- cipher

function nonce(n) {
  const b = Buffer.alloc(12)
  b.writeBigUInt64LE(n, 4)
  return b
}

const seal = (k, n, ad, plain) => aeadSeal(k, nonce(n), ad, plain)

function open(k, n, ad, data) {
  try {
    return aeadOpen(k, nonce(n), ad, data)
  } catch (e) {
    if (e instanceof AeadError) throw new NoiseError(e.message)
    throw e
  }
}

/** One direction of an established session. */
export class CipherState {
  #k
  #n = 0n
  constructor(k) {
    this.#k = k
  }
  encrypt(plain) {
    return seal(this.#k, this.#n++, EMPTY, plain)
  }
  decrypt(data) {
    return open(this.#k, this.#n++, EMPTY, data)
  }
}

// ---------------------------------------------------------------- handshake

class Symmetric {
  #k = null
  #n = 0n
  constructor() {
    const name = Buffer.from(NAME)
    this.h = name.length <= 32 ? Buffer.concat([name, Buffer.alloc(32 - name.length)]) : sha256(name)
    this.ck = this.h
    this.mixHash(PROLOGUE)
  }
  mixHash(data) {
    this.h = sha256(this.h, data)
  }
  mixKey(ikm) {
    const [ck, k] = hkdf(this.ck, ikm, 2)
    this.ck = ck
    this.#k = k
    this.#n = 0n
  }
  mixKeyAndHash(ikm) {
    const [ck, th, k] = hkdf(this.ck, ikm, 3)
    this.ck = ck
    this.mixHash(th)
    this.#k = k
    this.#n = 0n
  }
  encryptAndHash(plain) {
    const out = this.#k ? seal(this.#k, this.#n++, this.h, plain) : plain
    this.mixHash(out)
    return out
  }
  decryptAndHash(data) {
    const out = this.#k ? open(this.#k, this.#n++, this.h, data) : data
    this.mixHash(data)
    return out
  }
  split() {
    const [k1, k2] = hkdf(this.ck, EMPTY, 2)
    return [new CipherState(k1), new CipherState(k2)]
  }
}

function start(o) {
  if (!o.psk || o.psk.length !== 32) throw new NoiseError('The PSK must be 32 bytes.')
  const ss = new Symmetric()
  ss.mixKeyAndHash(o.psk) // psk0: before anything else
  return { ss, e: o.ephemeral ?? generateKeyPair() }
}

/** The caller's side. `first()` is message 1; `finish(message2)` gives message 3 and the session. */
export class Initiator {
  #ss
  #e
  #s
  constructor(o) {
    ;({ ss: this.#ss, e: this.#e } = start(o))
    this.#s = o.static
  }

  first() {
    this.#ss.mixHash(this.#e.public)
    this.#ss.mixKey(this.#e.public) // in a PSK handshake the ephemeral key is mixed into the key too
    return Buffer.concat([this.#e.public, this.#ss.encryptAndHash(EMPTY)])
  }

  finish(m2) {
    if (m2.length !== 32 + 32 + TAG + TAG) throw new NoiseError('Unexpected handshake reply.')
    const ss = this.#ss
    const re = Buffer.from(m2.subarray(0, 32))
    ss.mixHash(re)
    ss.mixKey(re)
    ss.mixKey(dh(this.#e.private, re)) // ee
    const rs = ss.decryptAndHash(m2.subarray(32, 80)) // s
    ss.mixKey(dh(this.#e.private, rs)) // es
    ss.decryptAndHash(m2.subarray(80))
    const s = ss.encryptAndHash(this.#s.public) // s
    ss.mixKey(dh(this.#s.private, re)) // se
    const message = Buffer.concat([s, ss.encryptAndHash(EMPTY)])
    const [send, recv] = ss.split()
    return { message, transport: { send, recv, remote: rs } }
  }
}

/** The daemon's side, for tests and fixtures. */
export class Responder {
  #ss
  #e
  #s
  #re = EMPTY
  constructor(o) {
    ;({ ss: this.#ss, e: this.#e } = start(o))
    this.#s = o.static
  }

  /** Reads message 1 (throws on a wrong PSK) and returns message 2. */
  reply(m1) {
    if (m1.length !== 32 + TAG) throw new NoiseError('Unexpected handshake message.')
    const ss = this.#ss
    this.#re = Buffer.from(m1.subarray(0, 32))
    ss.mixHash(this.#re)
    ss.mixKey(this.#re)
    ss.decryptAndHash(m1.subarray(32))
    ss.mixHash(this.#e.public)
    ss.mixKey(this.#e.public)
    ss.mixKey(dh(this.#e.private, this.#re)) // ee
    const s = ss.encryptAndHash(this.#s.public) // s
    ss.mixKey(dh(this.#s.private, this.#re)) // es
    return Buffer.concat([this.#e.public, s, ss.encryptAndHash(EMPTY)])
  }

  finish(m3) {
    if (m3.length !== 32 + TAG + TAG) throw new NoiseError('Unexpected handshake message.')
    const ss = this.#ss
    const rs = ss.decryptAndHash(m3.subarray(0, 48)) // s
    ss.mixKey(dh(this.#e.private, rs)) // se
    ss.decryptAndHash(m3.subarray(48))
    const [recv, send] = ss.split()
    return { send, recv, remote: rs }
  }
}
