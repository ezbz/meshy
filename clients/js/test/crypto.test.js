import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { chacha20, forceJsAead, hasNative, jsOpen, jsSeal, nativeOpen, nativeSeal, poly1305 } from '../src/chacha.js'
import { generateKeyPair, Initiator, publicFromPrivate, pskFromSharedKey, Responder, sealMessage } from '../src/index.js'

const hex = (s) => Buffer.from(s.replace(/\s+/g, ''), 'hex')
const V = JSON.parse(readFileSync(new URL('../../fixtures/noise-vectors.json', import.meta.url), 'utf8'))
const kp = (h) => ({ private: hex(h), public: publicFromPrivate(hex(h)) })

test('X25519 public key of RFC 7748 section 6.1', () => {
  const priv = hex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a')
  assert.equal(publicFromPrivate(priv).toString('hex'), '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a')
})

test('RFC 8439: ChaCha20 block, Poly1305 and the AEAD vector', () => {
  const key = hex('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f')
  const ks = chacha20(key, hex('000000090000004a00000000'), 1, Buffer.alloc(64))
  assert.equal(ks.subarray(0, 16).toString('hex'), '10f1e7e4d13b5915500fdd1fa32071c4')
  const pk = hex('85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b')
  assert.equal(poly1305(pk, Buffer.from('Cryptographic Forum Research Group')).toString('hex'), 'a8061dc1305136c6c22b8baf0c0127a9')
  const aKey = hex('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f')
  const nonce = hex('070000004041424344454647')
  const ad = hex('50515253c0c1c2c3c4c5c6c7')
  const plain = Buffer.from(
    "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
  )
  const sealed = jsSeal(aKey, nonce, ad, plain)
  assert.equal(sealed.subarray(-16).toString('hex'), '1ae10b594f09e26a7e902ecbd0600691')
  assert.equal(sealed.subarray(0, 8).toString('hex'), 'd31a8d34648e60db')
  assert.deepEqual(jsOpen(aKey, nonce, ad, sealed), plain)
  sealed[3] ^= 1
  assert.throws(() => jsOpen(aKey, nonce, ad, sealed))
})

test('the pure AEAD agrees with OpenSSL on every awkward length', { skip: !hasNative }, () => {
  for (const n of [0, 1, 15, 16, 17, 63, 64, 65, 255, 1000]) {
    const k = randomBytes(32)
    const iv = randomBytes(12)
    const ad = randomBytes(n % 40)
    const p = randomBytes(n)
    const a = jsSeal(k, iv, ad, p)
    assert.deepEqual(a, nativeSeal(k, iv, ad, p))
    assert.deepEqual(nativeOpen(k, iv, ad, a), p)
  }
})

for (const js of [false, true]) {
  test(`the shared vectors replay byte for byte (${js ? 'pure' : 'native'} AEAD)`, () => {
    forceJsAead(js)
    try {
      const psk = pskFromSharedKey(hex(V.shared_key))
      assert.equal(psk.toString('hex'), V.psk)
      const i = new Initiator({ psk, static: kp(V.initiator_static), ephemeral: kp(V.initiator_ephemeral) })
      const r = new Responder({ psk, static: kp(V.responder_static), ephemeral: kp(V.responder_ephemeral) })
      assert.equal(i.first().toString('hex'), V.m1)
      assert.equal(r.reply(hex(V.m1)).toString('hex'), V.m2)
      const done = i.finish(hex(V.m2))
      assert.equal(done.message.toString('hex'), V.m3)
      const rt = r.finish(hex(V.m3))
      assert.equal(done.transport.remote.toString('hex'), V.responder_public)
      assert.equal(rt.remote.toString('hex'), V.initiator_public)
      assert.equal(sealMessage(done.transport, Buffer.from(V.request)).toString('hex'), V.request_sealed)
      assert.equal(sealMessage(rt, Buffer.from(V.reply)).toString('hex'), V.reply_sealed)
    } finally {
      forceJsAead(false)
    }
  })
}

test('both sides agree, a replayed chunk fails, a wrong PSK fails', () => {
  const [a, b] = [generateKeyPair(), generateKeyPair()]
  const psk = pskFromSharedKey(randomBytes(32))
  const i = new Initiator({ psk, static: a })
  const r = new Responder({ psk, static: b })
  const m1 = i.first()
  assert.equal(m1.length, 48)
  const m2 = r.reply(m1)
  assert.equal(m2.length, 96)
  const done = i.finish(m2)
  assert.equal(done.message.length, 64)
  const rt = r.finish(done.message)
  assert.deepEqual(rt.recv.decrypt(done.transport.send.encrypt(Buffer.from('one'))), Buffer.from('one'))
  const c = done.transport.send.encrypt(Buffer.from('two'))
  rt.recv.decrypt(c)
  assert.throws(() => rt.recv.decrypt(c))
  const wrong = new Responder({ psk: pskFromSharedKey(randomBytes(32)), static: b })
  assert.throws(() => wrong.reply(new Initiator({ psk, static: a }).first()))
})
