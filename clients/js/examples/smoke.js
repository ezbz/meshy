// A walk through every request kind against a running daemon, one line per step (`ok <step> ...` or `FAIL <step> ...`).
// tests/e2e-sdks.sh runs it; it doubles as a usage example.
//
// Environment: MESHY_SMOKE_ADDR (host:port), MESHY_SMOKE_KEY (shared key, hex), MESHY_SMOKE_NAME (this client's name),
// MESHY_SMOKE_PRIVATE (this client's private key, hex), MESHY_SMOKE_REF (the sync's ref).
import { MemoryPins, MeshyClient, parseSharedKey, plainError, publicFromPrivate } from '../src/index.js'

const need = (k) => process.env[k] || (console.error(`set ${k}`), process.exit(2))
const priv = Buffer.from(need('MESHY_SMOKE_PRIVATE'), 'hex')
const opts = { name: need('MESHY_SMOKE_NAME'), sharedKey: parseSharedKey(need('MESHY_SMOKE_KEY')), keyPair: { private: priv, public: publicFromPrivate(priv) } }
const addr = need('MESHY_SMOKE_ADDR')
let failed = false
const say = (ok, step, detail) => {
  console.log(`${ok ? 'ok' : 'FAIL'} ${step} ${detail}`)
  if (!ok) failed = true
}
const expectCode = async (step, code, fn) => {
  try {
    await fn()
    say(false, step, 'succeeded')
  } catch (e) {
    say(e.code === code, step, `${e.code} ${plainError(e.message)}`)
  }
}

const peer = new MeshyClient(opts).peer(addr)
try {
  const c = await peer.connect()
  say(c.firstContact, 'connect', `${c.name} ${c.pubkey.slice(0, 16)}`)
  const p = await peer.ping()
  say(p.proto === 1 && !!p.version, 'ping', `${p.version} exports=${[...p.exports].sort().join(',')}`)
  const x = await peer.exports()
  say('small' in x, 'exports', Object.keys(x).sort().join(','))
  const g = await peer.get('small')
  say(g.data.includes('hello from'), 'get', g.data.trim())
  const uid = await peer.sync({ ref: need('MESHY_SMOKE_REF'), text: 'from the js sdk', thread: 'sdk-thread' })
  say(!!uid, 'sync', uid)
  const a = await peer.actions()
  say('hello' in a && 'status' in a, 'actions', String(Object.keys(a).length))
  const r = await peer.act('hello', [], { pollMs: 300, timeoutMs: 30_000 })
  say(r.exit === 0, 'act', `exit=${r.exit} ${r.output.trim()}`)
  await expectCode('ask', 'disabled', () => peer.ask('anything?'))
  await expectCode('approve', 'bad_request', () => peer.approve({ id: 'nosuch', hash: 'ab'.repeat(32), decision: 'yes' }))
  const at = await peer.attention()
  say(at.exported && at.approve, 'attention', `items=${at.items.length}`)
  // A pin store that holds another key for this name: nothing past hello may go out.
  const wrong = new MeshyClient({ ...opts, pins: new MemoryPins({ [c.name]: '00'.repeat(32) }) })
  await expectCode('pinning', 'identity', () => wrong.peer(addr).ping())
} catch (e) {
  say(false, 'error', `${e.code} ${e.message}`)
}
process.exit(failed ? 1 : 0)
