# meshy-client (Android / Kotlin)

A meshy client for Android (API 21+) and any JVM 11+. It is a plain Kotlin/JVM library with no dependencies, not an
Android library: X25519 and ChaCha20-Poly1305 are implemented in Kotlin (the platform has them only on recent API
levels), SHA-256 and HMAC come from `java.security`, and JSON is built in. The tests check the primitives against
the RFC vectors and the JDK's own implementations.

See [the overview](../README.md) for identity, pins and approvals.

## Add it

Copy or include this folder as a module of your build and depend on it:

```kotlin
// settings.gradle.kts
include(":meshy-client")
project(":meshy-client").projectDir = file("path/to/clients/android")

// app/build.gradle.kts
dependencies { implementation(project(":meshy-client")) }
```

Or build the jar (`gradle jar`, in `build/libs/`) and add it as a file dependency.

## Use

Every call blocks: run it off the main thread.

```kotlin
import meshy.client.*

val identity = MeshyIdentity(
    name = MeshyWire.nameFromHost(Build.MODEL, "phone"),
    sharedKey = MeshyWire.parseSharedKey(storedKeyHex)!!,         // hex, as `meshy keygen` printed it
    keyPair = MeshyNoise.KeyPair.fromPrivate(storedPrivateKey),    // made once with MeshyNoise.KeyPair.generate()
)
val client = MeshyClient(identity, PrefsPins(context))
val api = client.peer("10.0.0.12")                                 // port 7480 by default

lifecycleScope.launch {
    val answer = withContext(Dispatchers.IO) {
        val c = api.connect()
        if (c.firstContact) Log.i("mesh", "pinned ${c.name} ${c.pubkey.take(16)}")
        api.sync(ref = "PR #412", text = "the auth contract changed; re-read openapi.yaml")
        api.ask("Which env var turns on the new rate limiter?")
    }
}
```

`get(name)`, `exports()`, `ping()`, `actions()`, `act(action, args)`, `approve(id, hash, approve, note)`,
`attention()` and `request(kind, body)` work the same way. `client.peer(host, port, name)` with a `name` refuses a
daemon answering under another name. Long calls (`ask`, `act`, `connect`) take a `MeshyWire.Cancel`; calling
`cancel()` from another thread (for example in `invokeOnCancellation`) closes the socket and the call throws
`MeshyException` with code `cancelled`.

Errors are `MeshyException` with a `code` (see the overview); `MeshyAttention.plain(message)` strips the name
prefixes for display.

### Secrets and pins on Android

Keep the shared key and the private key encrypted with a key from the Android Keystore (an AES-GCM key with
`setUserAuthenticationRequired` as you see fit), and store the ciphertext in your app's private storage. Pins are
not secret; `SharedPreferences` is fine:

```kotlin
class PrefsPins(context: Context) : PinStore {
    private val prefs = context.getSharedPreferences("meshy-pins", Context.MODE_PRIVATE)
    override fun pin(name: String): String? = prefs.getString(name, null)
    override fun setPin(name: String, key: String) { prefs.edit().putString(name, key).apply() }
}
```

`MemoryPins` and `FilePins` (a JSON file, owner-only) are included.

## Test

```sh
gradle test                                # RFC and JDK cross-checks, shared fixtures, a fake daemon, cancellation
gradle smoke                               # every kind against a daemon; see src/test/kotlin/meshy/client/Smoke.kt
```
