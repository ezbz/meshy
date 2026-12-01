# meshy-client (JavaScript)

A meshy client for Node.js 18+ and Electron's main process. No dependencies: Noise, X25519, SHA-256 and HMAC come
from `node:crypto`. ChaCha20-Poly1305 uses OpenSSL when the runtime has it and a pure implementation otherwise
(Electron's BoringSSL does not offer it).

See [the overview](../README.md) for identity, pins and approvals.

It is not published to npm. Install it from a clone of this repository (`npm install /path/to/meshy/clients/js`),
or copy `clients/js/src` into your app.

## Use

```js
import { MeshyClient, FilePins, generateKeyPair, parseSharedKey, nameFromHost } from 'meshy-client'
import { hostname } from 'node:os'

const keyPair = generateKeyPair() // once per install; store keyPair.private as a secret
const client = new MeshyClient({
  name: nameFromHost(hostname(), 'desk'),
  sharedKey: parseSharedKey(process.env.MESHY_KEY), // hex, as `meshy keygen` printed it
  keyPair,
  pins: new FilePins('/path/to/app-data/meshy-pins.json'),
})

const api = client.peer('10.0.0.12:7480')
const { name, firstContact, pubkey } = await api.connect()
if (firstContact) console.log(`pinned ${name} ${pubkey.slice(0, 16)}; compare with \`meshy identity\` there`)

await api.sync({ ref: 'PR #412', text: 'the auth contract changed; re-read openapi.yaml' })
console.log(await api.ask('Which env var turns on the new rate limiter?'))
console.log((await api.get('git-head')).data)
const { exit, output } = await api.act('status')

const { items, approve } = await api.attention()
for (const i of items) if (i.approval && approve) console.log(i.text, i.approval.call)
// await api.approve({ id: i.approval.id, hash: i.approval.hash, decision: 'yes' })
```

A peer behind a tunnel or proxy: pass `{ dial: () => Promise<Duplex> }` instead of an address; it is called once
per request (each request is its own connection). `client.peer(addr, { name: 'api' })` refuses a daemon answering
under another name, and when `api` is already pinned it sends nothing until the key matches.

Errors are `MeshyError` with a `code` (see the overview); `plainError(e.message)` strips the name prefixes for
display. Long calls take a timeout: `ask(q, { timeoutMs })`, `act(a, args, { pollMs, timeoutMs })`.

Pin stores: `MemoryPins`, `FilePins` (a JSON file, mode 600), or any object with `get(name)` and `set(name, key)`
(either may return a promise). Attention helpers: `openAttention`, `parsePulses`, `pulseLate`, `pulseProblems`,
`callText`. Lower level: `request(stream, identity, opts)` and `runAction(dial, identity, opts)`.

## Test

```sh
npm test                                   # node --test: RFC vectors, shared fixtures, a fake daemon
node examples/smoke.js                     # every kind against a daemon; see the file for its environment
```
