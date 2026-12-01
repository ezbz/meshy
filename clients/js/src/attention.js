// A workspace's attention file, as its `attention` export serves it: JSON lines written by the daemon (and by any
// other tool that appends to the same file). Each line has `id, ts, type, of, text`, and may carry `workspace, tier,
// key, thread, deliver_after`. An approval is `type: mesh-approval` with `approval` (its id), `hash`, `tool` and
// `input`. A `type: resolved` line with `of: <id>` closes an earlier line (answered, expired, fixed).

const str = (v) => (typeof v === 'string' ? v : '')
const APPROVAL_ID = /^[A-Za-z0-9_-]{1,64}$/
const HASH = /^[0-9a-f]{64}$/

/** The open lines, newest first: every line no later `resolved` line closes, without `silent` ones. */
export function openAttention(data) {
  const lines = []
  for (const raw of String(data).split('\n')) {
    if (!raw.trim()) continue
    try {
      const v = JSON.parse(raw)
      if (v && typeof v === 'object' && !Array.isArray(v)) lines.push(v)
    } catch {
      /* a torn or foreign line: skip it */
    }
  }
  const closed = new Set(lines.filter((l) => l.type === 'resolved').map((l) => str(l.of)))
  const out = []
  for (const l of lines) {
    const id = str(l.id)
    const type = str(l.type)
    if (!id || type === 'resolved' || closed.has(id)) continue
    const tier = l.tier === 'digest' || l.tier === 'silent' ? l.tier : 'interrupt'
    if (tier === 'silent') continue
    const item = { id, ts: typeof l.ts === 'number' ? l.ts : 0, type, text: str(l.text), tier }
    if (str(l.thread)) item.thread = str(l.thread)
    if (type === 'mesh-approval') {
      const a = { id: str(l.approval), hash: str(l.hash), tool: str(l.tool), input: l.input }
      // An approval line without its id or hash can't be answered: it is shown as a plain line.
      if (APPROVAL_ID.test(a.id) && HASH.test(a.hash)) item.approval = { ...a, call: callText(a.tool, a.input) }
    }
    out.push(item)
  }
  return out.sort((a, b) => b.ts - a.ts)
}

const sortKeys = (v) =>
  Array.isArray(v)
    ? v.map(sortKeys)
    : v && typeof v === 'object'
      ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sortKeys(v[k])]))
      : v

/** The deferred call in one line: a Bash command as it is, anything else as JSON (keys sorted). */
export function callText(tool, input) {
  if (tool === 'Bash' && input && typeof input === 'object' && typeof input.command === 'string') return input.command
  try {
    return JSON.stringify(sortKeys(input)) ?? ''
  } catch {
    return ''
  }
}

/** A pulse is late with no beat within `every` plus half of it (at least 60 s), as the daemon's watcher decides. */
export const pulseLate = (p, now) => p.every > 0 && now > p.last + p.every + Math.max(Math.floor(p.every / 2), 60)

/** `pulses` from a ping reply; anything malformed is left out. */
export function parsePulses(v) {
  const out = {}
  if (!v || typeof v !== 'object') return out
  for (const [name, p] of Object.entries(v)) {
    if (!p || typeof p !== 'object' || typeof p.last !== 'number') continue
    out[name] = {
      last: p.last,
      every: typeof p.every === 'number' ? p.every : 0,
      ok: p.ok !== false,
      ...(typeof p.note === 'string' && p.note ? { note: p.note } : {}),
    }
  }
  return out
}

/** Pulses that need a look, as "name: why", sorted by name. */
export function pulseProblems(pulses, now) {
  return Object.keys(pulses ?? {})
    .sort()
    .flatMap((n) => {
      const p = pulses[n]
      if (!p.ok) return [`${n}: failed${p.note ? ` (${p.note})` : ''}`]
      return pulseLate(p, now) ? [`${n}: late`] : []
    })
}

/** A peer's error as a person should read it: without the `name: name: ` prefixes (the client's, then the daemon's). */
export const plainError = (message) => String(message).replace(/^(?:[A-Za-z0-9._-]+: )+/, '')
