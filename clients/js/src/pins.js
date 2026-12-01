// Where a client keeps the keys it pinned: peer name -> public key (hex). Pins are not secrets, but losing them
// re-opens trust on first use, so keep them somewhere that lasts. Any object with `get(name)` and `set(name, key)`
// works (either may return a promise); these two cover the common cases.

import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'

/** Pins that live as long as the process. */
export class MemoryPins {
  #m
  constructor(initial = {}) {
    this.#m = new Map(Object.entries(initial))
  }
  get(name) {
    return this.#m.get(name)
  }
  set(name, key) {
    this.#m.set(name, key)
  }
  delete(name) {
    this.#m.delete(name)
  }
  all() {
    return Object.fromEntries(this.#m)
  }
}

/** Pins in a JSON file (mode 600), written atomically on every change. */
export class FilePins {
  #path
  #m = null
  constructor(path) {
    this.#path = path
  }
  #load() {
    if (this.#m) return this.#m
    let v = {}
    try {
      if (existsSync(this.#path)) v = JSON.parse(readFileSync(this.#path, 'utf8'))
    } catch {
      v = {}
    }
    this.#m = new Map(Object.entries(v && typeof v === 'object' ? v : {}).filter(([, k]) => typeof k === 'string'))
    return this.#m
  }
  #save() {
    mkdirSync(dirname(this.#path), { recursive: true })
    const tmp = `${this.#path}.tmp`
    writeFileSync(tmp, JSON.stringify(Object.fromEntries(this.#m), null, 2), { mode: 0o600 })
    chmodSync(tmp, 0o600)
    renameSync(tmp, this.#path)
  }
  get(name) {
    return this.#load().get(name)
  }
  set(name, key) {
    this.#load().set(name, key)
    this.#save()
  }
  delete(name) {
    if (this.#load().delete(name)) this.#save()
  }
  all() {
    return Object.fromEntries(this.#load())
  }
}
