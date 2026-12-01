import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, readFileSync, statSync } from 'node:fs'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import {
  FilePins,
  FrameReader,
  frame,
  generateKeyPair,
  MAGIC,
  MemoryPins,
  MeshyClient,
  nameFromHost,
  openAttention,
  parsePulses,
  parseSharedKey,
  plainError,
  pskFromSharedKey,
  pulseProblems,
  Responder,
  sealMessage,
} from '../src/index.js'

const SHARED = randomBytes(32)
const servers = []
after(() => servers.forEach((s) => s.close()))

/** A minimal daemon: the responder side of the wire, answering with whatever `answer` builds. */
function fakeDaemon(name, answer, { shared = SHARED, keys = generateKeyPair() } = {}) {
  const seen = []
  const server = createServer((s) => {
    void (async () => {
      const reader = new FrameReader(s, 5000)
      try {
        if (!(await reader.bytes(5)).equals(MAGIC)) return s.destroy()
        const hs = new Responder({ psk: pskFromSharedKey(shared), static: keys })
        s.write(frame(hs.reply(await reader.frame(512))))
        const t = hs.finish(await reader.frame(512))
        const req = JSON.parse((await reader.message(t, 65536)).toString())
        seen.push(req)
        const a = answer(req)
        if (!a) return s.destroy()
        const reply = {
          v: 1,
          id: 'r' + req.id.slice(1),
          from: name,
          to: req.from,
          ts: Math.floor(Date.now() / 1000),
          kind: 'reply',
          body: {},
          reply_to: req.id,
          ...a,
        }
        s.end(sealMessage(t, Buffer.from(JSON.stringify(reply))))
      } catch {
        s.destroy() // what the real daemon does with a caller it does not accept
      }
    })()
  })
  servers.push(server)
  return new Promise((resolve) =>
    server.listen(0, '127.0.0.1', () =>
      resolve({ port: server.address().port, pub: keys.public.toString('hex'), keys, seen }),
    ),
  )
}

const client = (o = {}) => new MeshyClient({ name: 'test-client', sharedKey: SHARED, keyPair: generateKeyPair(), ...o })

test('first contact pins the key; later requests go to that key only', async () => {
  const d = await fakeDaemon('api', (req) =>
    req.kind === 'hello'
      ? { body: { ok: true, name: 'api', version: '1.0.0' } }
      : { body: { ok: true, name: 'api', version: '1.0.0', proto: 1, caps: ['approve'], exports: ['git-head'], pulses: { x: { last: 1 } } } },
  )
  const pins = new MemoryPins()
  const p = client({ pins }).peer(`127.0.0.1:${d.port}`)
  const c = await p.connect()
  assert.deepEqual([c.name, c.pubkey, c.firstContact, c.version], ['api', d.pub, true, '1.0.0'])
  assert.equal(pins.get('api'), d.pub)
  const ping = await p.ping()
  assert.equal(ping.version, '1.0.0')
  assert.deepEqual(ping.exports, ['git-head'])
  assert.deepEqual(ping.pulses, { x: { last: 1, every: 0, ok: true } })
  assert.deepEqual(d.seen.map((r) => [r.kind, r.to]), [['hello', '*'], ['ping', 'api']])
  assert.equal(d.seen[0].body.port, undefined, 'a client never sends a port')
})

test('a daemon whose key changed hears nothing past hello', async () => {
  const d = await fakeDaemon('api', () => ({ body: { ok: true } }))
  const pins = new MemoryPins({ api: 'ab'.repeat(32) })
  const p = client({ pins }).peer({ host: '127.0.0.1', port: d.port })
  await assert.rejects(p.ping(), (e) => e.code === 'identity')
  assert.deepEqual(d.seen.map((r) => r.kind), ['hello'])
  // With the name given and a pin, nothing at all is sent to the wrong key.
  const q = client({ pins }).peer(`127.0.0.1:${d.port}`, { name: 'api' })
  await assert.rejects(q.ping(), (e) => e.code === 'identity')
  assert.equal(d.seen.length, 1)
})

test('an expected name refuses a daemon answering under another', async () => {
  const d = await fakeDaemon('web', () => ({ body: { ok: true } }))
  const p = client().peer(`127.0.0.1:${d.port}`, { name: 'api' })
  await assert.rejects(p.ping(), (e) => e.code === 'identity' && /web answered/.test(e.message))
})

test('error replies carry the peer code; a bad shared key is a hang-up', async () => {
  const d = await fakeDaemon('api', (req) =>
    req.kind === 'hello' ? { body: {} } : { kind: 'error', body: { error: 'ask is disabled on this workspace', code: 'disabled' } },
  )
  const p = client().peer(`127.0.0.1:${d.port}`)
  await assert.rejects(p.ask('hi?'), (e) => e.code === 'disabled' && plainError(e.message) === 'ask is disabled on this workspace')
  const q = client({ sharedKey: randomBytes(32) }).peer(`127.0.0.1:${d.port}`)
  await assert.rejects(q.connect(), (e) => e.code === 'closed' && /shared key/.test(e.message))
})

test('replies from another name, to another request, or with a skewed clock are refused', async () => {
  for (const bad of [{ from: 'other' }, { reply_to: 'nope' }, { ts: 1 }, { v: 2 }]) {
    const d = await fakeDaemon('api', (req) => (req.kind === 'hello' ? { body: {} } : bad))
    const p = client().peer(`127.0.0.1:${d.port}`)
    await assert.rejects(p.ping())
  }
})

test('a reply larger than one chunk arrives whole', async () => {
  const big = 'x'.repeat(200_000)
  const d = await fakeDaemon('api', (req) => (req.kind === 'hello' ? { body: {} } : { body: { name: 'big', data: big, truncated: false } }))
  const r = await client().peer(`127.0.0.1:${d.port}`).get('big')
  assert.equal(r.data.length, big.length)
})

test('sync, ask, exports, actions, act and approve send the daemon its shapes', async () => {
  let polls = 0
  const d = await fakeDaemon('api', (req) => {
    switch (req.kind) {
      case 'hello':
        return { body: {} }
      case 'sync':
        return { body: { ok: true, uid: 'u1' } }
      case 'ask':
        return { body: { answer: 'RATE_LIMIT_NEW' } }
      case 'exports':
        return { body: { exports: { 'git-head': 'current commit' } } }
      case 'act':
        return req.body.action === 'list' ? { body: { actions: { status: 'read-only' } } } : { body: { job: 'j1', action: 'status' } }
      case 'job':
        return { body: polls++ ? { state: 'done', exit: 0, output: 'fine' } : { state: 'running', secs: 1 } }
      case 'approve':
        return { body: { ok: true, id: req.body.id, state: 'approved' } }
    }
    return { kind: 'error', body: { error: 'unknown', code: 'unknown_kind' } }
  })
  const p = client().peer(`127.0.0.1:${d.port}`)
  assert.equal(await p.sync({ ref: 'PR-1', text: 'look', wantReply: true, thread: 't-1' }), 'u1')
  assert.equal(await p.ask('which flag?'), 'RATE_LIMIT_NEW')
  assert.deepEqual(await p.exports(), { 'git-head': 'current commit' })
  assert.deepEqual(await p.actions(), { status: 'read-only' })
  assert.deepEqual(await p.act('status', [], { pollMs: 5 }), { exit: 0, output: 'fine' })
  assert.equal(await p.approve({ id: 'ap_1', hash: 'ab'.repeat(32), decision: 'yes' }), 'approved')
  const by = Object.fromEntries(d.seen.map((r) => [r.kind, r.body]))
  assert.deepEqual(by.sync, { ref: 'PR-1', text: 'look', want_reply: true, thread: 't-1' })
  assert.deepEqual(by.act, { action: 'status', args: [] })
  assert.deepEqual(by.job, { job: 'j1' })
  assert.deepEqual(by.approve, { id: 'ap_1', hash: 'ab'.repeat(32), decision: 'yes', note: '' })
  await assert.rejects(p.approve({ id: 'ap 1', hash: 'x', decision: 'yes' }), (e) => e.code === 'bad_request')
  await assert.rejects(p.sync({ text: 'x'.repeat(2001) }), (e) => e.code === 'bad_request')
})

test('attention: no export, no file yet, and open lines', async () => {
  const F = JSON.parse(readFileSync(new URL('../../fixtures/attention.json', import.meta.url), 'utf8'))
  let mode = 'none'
  const d = await fakeDaemon('api', (req) => {
    if (req.kind === 'hello') return { body: {} }
    if (req.kind === 'ping') return { body: { caps: ['approve'], exports: mode === 'none' ? [] : ['attention'] } }
    if (mode === 'missing') return { kind: 'error', body: { error: 'reading x: No such file or directory', code: 'failed' } }
    return { body: { name: 'attention', data: F.data } }
  })
  const p = client().peer(`127.0.0.1:${d.port}`)
  assert.deepEqual(await p.attention(), { items: [], approve: true, exported: false })
  mode = 'missing'
  assert.deepEqual(await p.attention(), { items: [], approve: true, exported: true })
  mode = 'ok'
  const r = await p.attention()
  assert.deepEqual(r.items.map((i) => i.id), F.open.map((i) => i.id))
})

test('the shared attention and pulse fixture', () => {
  const F = JSON.parse(readFileSync(new URL('../../fixtures/attention.json', import.meta.url), 'utf8'))
  const got = openAttention(F.data).map(({ approval, ...rest }) =>
    approval ? { ...rest, approval: { id: approval.id, hash: approval.hash, tool: approval.tool, call: approval.call } } : rest,
  )
  assert.deepEqual(got, F.open)
  const pulses = parsePulses(F.pulses.in)
  assert.deepEqual(Object.keys(pulses).sort(), F.pulses.parsed)
  assert.deepEqual(pulseProblems(pulses, F.pulses.now), F.pulses.problems)
})

test('keys, names and file pins', () => {
  assert.equal(parseSharedKey('ab'.repeat(31)), null)
  assert.equal(parseSharedKey(' AB'.repeat(32) + '\n').length, 32)
  assert.equal(parseSharedKey('zz'.repeat(32)), null)
  assert.equal(nameFromHost('My-MacBook.local', 'desk'), 'desk-my-macbook')
  assert.equal(nameFromHost('', 'desk'), 'desk-client')
  const f = join(mkdtempSync(join(tmpdir(), 'meshy-pins-')), 'sub', 'pins.json')
  const a = new FilePins(f)
  a.set('api', 'cd'.repeat(32))
  assert.equal(statSync(f).mode & 0o777, 0o600)
  assert.equal(new FilePins(f).get('api'), 'cd'.repeat(32))
})
