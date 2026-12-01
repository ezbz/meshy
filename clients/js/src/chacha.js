// ChaCha20-Poly1305 (RFC 8439), the AEAD of the handshake and the session.
//
// Node's OpenSSL build has it as `chacha20-poly1305`. Some runtimes do not (Electron's BoringSSL answers "Unknown
// cipher"), so the pure implementation below is used there. It is written from the RFC and tested against its vectors
// and against OpenSSL on random inputs (test/chacha.test.js).

import { createCipheriv, createDecipheriv, getCiphers, timingSafeEqual } from 'node:crypto'

const TAG = 16

export class AeadError extends Error {}

// ---------------------------------------------------------------- ChaCha20 (RFC 8439 2.3)

const rotl = (v, n) => (v << n) | (v >>> (32 - n))

function block(key, counter, nonce, out) {
  const s = new Uint32Array(16)
  s[0] = 0x61707865
  s[1] = 0x3320646e
  s[2] = 0x79622d32
  s[3] = 0x6b206574
  s.set(key, 4)
  s[12] = counter
  s.set(nonce, 13)
  const x = s.slice()
  const qr = (a, b, c, d) => {
    x[a] += x[b]
    x[d] = rotl(x[d] ^ x[a], 16)
    x[c] += x[d]
    x[b] = rotl(x[b] ^ x[c], 12)
    x[a] += x[b]
    x[d] = rotl(x[d] ^ x[a], 8)
    x[c] += x[d]
    x[b] = rotl(x[b] ^ x[c], 7)
  }
  for (let i = 0; i < 10; i++) {
    qr(0, 4, 8, 12)
    qr(1, 5, 9, 13)
    qr(2, 6, 10, 14)
    qr(3, 7, 11, 15)
    qr(0, 5, 10, 15)
    qr(1, 6, 11, 12)
    qr(2, 7, 8, 13)
    qr(3, 4, 9, 14)
  }
  const dv = new DataView(out.buffer, out.byteOffset, 64)
  for (let i = 0; i < 16; i++) dv.setUint32(i * 4, (x[i] + s[i]) >>> 0, true)
}

const words = (b) => {
  const dv = new DataView(b.buffer, b.byteOffset, b.length)
  const w = new Uint32Array(b.length / 4)
  for (let i = 0; i < w.length; i++) w[i] = dv.getUint32(i * 4, true)
  return w
}

/** XORs `data` with the keystream starting at block `counter`. */
export function chacha20(key, nonce, counter, data) {
  if (key.length !== 32 || nonce.length !== 12) throw new AeadError('Bad key or nonce length.')
  const k = words(key)
  const n = words(nonce)
  const out = Buffer.alloc(data.length)
  const ks = new Uint8Array(64)
  for (let off = 0, c = counter; off < data.length; off += 64, c++) {
    block(k, c >>> 0, n, ks)
    const end = Math.min(64, data.length - off)
    for (let i = 0; i < end; i++) out[off + i] = data[off + i] ^ ks[i]
  }
  return out
}

// ---------------------------------------------------------------- Poly1305 (RFC 8439 2.5)

const P = (1n << 130n) - 5n
const CLAMP = 0x0ffffffc0ffffffc0ffffffc0fffffffn

const le = (b) => {
  let v = 0n
  for (let i = b.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[i])
  return v
}

export function poly1305(key, msg) {
  if (key.length !== 32) throw new AeadError('Bad Poly1305 key length.')
  const r = le(key.subarray(0, 16)) & CLAMP
  const s = le(key.subarray(16, 32))
  let acc = 0n
  for (let off = 0; off < msg.length; off += 16) {
    const chunk = msg.subarray(off, Math.min(off + 16, msg.length))
    acc = ((acc + le(chunk) + (1n << BigInt(8 * chunk.length))) * r) % P
  }
  acc = (acc + s) & ((1n << 128n) - 1n)
  const out = Buffer.alloc(16)
  for (let i = 0; i < 16; i++) {
    out[i] = Number(acc & 0xffn)
    acc >>= 8n
  }
  return out
}

// ---------------------------------------------------------------- AEAD (RFC 8439 2.8)

const pad16 = (n) => Buffer.alloc((16 - (n % 16)) % 16)

function tag(key, nonce, ad, ct) {
  const otk = chacha20(key, nonce, 0, Buffer.alloc(32))
  const lens = Buffer.alloc(16)
  lens.writeBigUInt64LE(BigInt(ad.length), 0)
  lens.writeBigUInt64LE(BigInt(ct.length), 8)
  return poly1305(otk, Buffer.concat([ad, pad16(ad.length), ct, pad16(ct.length), lens]))
}

export function jsSeal(key, nonce, ad, plain) {
  const ct = chacha20(key, nonce, 1, plain)
  return Buffer.concat([ct, tag(key, nonce, ad, ct)])
}

export function jsOpen(key, nonce, ad, data) {
  if (data.length < TAG) throw new AeadError('Message too short.')
  const ct = data.subarray(0, data.length - TAG)
  if (!timingSafeEqual(tag(key, nonce, ad, ct), data.subarray(data.length - TAG)))
    throw new AeadError('Message does not verify.')
  return chacha20(key, nonce, 1, ct)
}

// ---------------------------------------------------------------- native, when the runtime has it

export function nativeSeal(key, nonce, ad, plain) {
  const c = createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: TAG })
  c.setAAD(ad, { plaintextLength: plain.length })
  return Buffer.concat([c.update(plain), c.final(), c.getAuthTag()])
}

export function nativeOpen(key, nonce, ad, data) {
  if (data.length < TAG) throw new AeadError('Message too short.')
  const d = createDecipheriv('chacha20-poly1305', key, nonce, { authTagLength: TAG })
  d.setAAD(ad, { plaintextLength: data.length - TAG })
  d.setAuthTag(data.subarray(data.length - TAG))
  try {
    return Buffer.concat([d.update(data.subarray(0, data.length - TAG)), d.final()])
  } catch {
    throw new AeadError('Message does not verify.')
  }
}

export const hasNative = getCiphers().includes('chacha20-poly1305')

let useJs = !hasNative
/** Forces the pure implementation even where OpenSSL has the cipher (tests). */
export function forceJsAead(on) {
  useJs = on || !hasNative
}

export const aeadSeal = (key, nonce, ad, plain) => (useJs ? jsSeal : nativeSeal)(key, nonce, ad, plain)
export const aeadOpen = (key, nonce, ad, data) => (useJs ? jsOpen : nativeOpen)(key, nonce, ad, data)
