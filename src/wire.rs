//! The wire: Noise sessions, one request and one reply per connection.
//!
//! The initiator sends the magic line `MSH1\n`; after it every message is a frame: a 2-byte big-endian length,
//! then that many bytes. The handshake is `Noise_XXpsk0_25519_ChaChaPoly_SHA256` (three frames). The PSK is derived
//! from the shared key, so a sender without it fails on the first frame, before the responder does any public-key
//! work or says anything. Each workspace has its own static X25519 key; each side learns the other's in the
//! handshake (the caller pins it to the peer's name). Then one request and one reply, each a JSON `Msg` cut into
//! encrypted chunks (first plaintext byte of a chunk: 1 = more follow, 0 = last). Replays are impossible (fresh
//! ephemeral keys per connection), traffic is encrypted, and old sessions stay secret if a key leaks later.
//!
//! Every read runs against a deadline for the whole operation, not per read, so a peer sending one byte at a time
//! cannot hold a connection open.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::Instant;

type HmacSha256 = Hmac<Sha256>;

pub const MAGIC: &[u8; 5] = b"MSH1\n";
const NOISE: &str = "Noise_XXpsk0_25519_ChaChaPoly_SHA256";
// The prologue binds the handshake to this protocol; the PSK label separates the PSK from the shared key. Both are part
// of the wire: every implementation (the client SDKs in clients/ too) uses exactly these bytes.
const PROLOGUE: &[u8] = b"meshy v1";
const PSK_LABEL: &[u8] = b"meshy v1 noise psk";
const MAX_NOISE: usize = 65535;
const TAG: usize = 16;
/// Handshake frames are 48, 96 and 64 bytes; anything much bigger is not ours.
const MAX_HANDSHAKE: usize = 512;
/// A request (sync, ask, get, act, job, ...) is small: texts are capped at 2000 bytes, act args at 8 of them.
pub const MAX_REQUEST: usize = 64 * 1024;
/// A reply carries at most 1 MiB of data, plus JSON escaping.
pub const MAX_REPLY: usize = 4 * 1024 * 1024;
pub const CLOCK_SKEW_SECS: u64 = 120;
/// The error text of a peer that hung up (a daemon drops a caller it does not admit without a word).
pub const CLOSED: &str = "connection closed";

// ---------------------------------------------------------------- keys

/// The PSK (derived from the shared key) and this workspace's own static keypair.
pub struct Keys {
    psk: [u8; 32],
    private: Vec<u8>,
    pub public: Vec<u8>,
}

impl Keys {
    pub fn new(shared: Vec<u8>, private: Vec<u8>, public: Vec<u8>) -> Result<Keys, String> {
        if private.len() != 32 || public.len() != 32 {
            return Err("identity keys must be 32 bytes each".into());
        }
        // A separate key for Noise, so the shared key is never used directly by two different primitives.
        let mut mac = HmacSha256::new_from_slice(&shared).expect("hmac key");
        mac.update(PSK_LABEL);
        let psk: [u8; 32] = mac.finalize().into_bytes().into();
        Ok(Keys { psk, private, public })
    }
}

/// A new static keypair (private, public).
pub fn generate_identity() -> Result<(Vec<u8>, Vec<u8>), String> {
    let kp = snow::Builder::new(params()?).generate_keypair().map_err(|e| format!("noise: {e}"))?;
    Ok((kp.private, kp.public))
}

fn params() -> Result<snow::params::NoiseParams, String> {
    NOISE.parse().map_err(|e| format!("noise params: {e:?}"))
}

fn builder(keys: &Keys) -> Result<snow::Builder<'_>, String> {
    snow::Builder::new(params()?)
        .local_private_key(&keys.private)
        .and_then(|b| b.psk(0, &keys.psk))
        .and_then(|b| b.prologue(PROLOGUE)) // binds the handshake to this protocol: keys can't be replayed into another
        .map_err(|e| format!("noise: {e}"))
}

// ---------------------------------------------------------------- the message

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Msg {
    pub v: u32,
    pub id: String,
    pub from: String,
    pub to: String,
    pub ts: u64,
    pub kind: String,
    #[serde(default)]
    pub body: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
}

/// Version, clock window and names. The Noise session has already authenticated the bytes.
pub fn check(m: &Msg, v: u32) -> Result<(), String> {
    if m.v != v {
        return Err(format!("unsupported version {}", m.v));
    }
    if crate::now().abs_diff(m.ts) > CLOCK_SKEW_SECS {
        return Err("timestamp out of window".into());
    }
    if !crate::valid_name(&m.from) || !(m.to == "*" || crate::valid_name(&m.to)) || !crate::valid_name(&m.id) {
        return Err("bad names".into());
    }
    Ok(())
}

pub fn decode(b: &[u8], v: u32) -> Result<Msg, String> {
    let m: Msg = serde_json::from_slice(b).map_err(|_| "bad message")?;
    check(&m, v)?;
    Ok(m)
}

// ---------------------------------------------------------------- reads against a deadline

fn read_some(s: &TcpStream, buf: &mut [u8], deadline: Instant) -> Result<usize, String> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err("timed out".into());
    }
    s.set_read_timeout(Some(left)).map_err(|e| e.to_string())?;
    match (&*s).read(buf) {
        Ok(n) => Ok(n),
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => Err("timed out".into()),
        Err(e) if matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe) => {
            Err(CLOSED.into())
        }
        Err(e) => Err(format!("read: {e}")),
    }
}

pub fn read_exact(s: &TcpStream, buf: &mut [u8], deadline: Instant) -> Result<(), String> {
    let mut pos = 0;
    while pos < buf.len() {
        let n = read_some(s, &mut buf[pos..], deadline)?;
        if n == 0 {
            return Err(CLOSED.into());
        }
        pos += n;
    }
    Ok(())
}

fn frame(data: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(2 + data.len());
    b.extend_from_slice(&(data.len() as u16).to_be_bytes());
    b.extend_from_slice(data);
    b
}

fn read_frame(s: &TcpStream, max: usize, deadline: Instant) -> Result<Vec<u8>, String> {
    let mut l = [0u8; 2];
    read_exact(s, &mut l, deadline)?;
    let n = u16::from_be_bytes(l) as usize;
    if n > max {
        return Err(format!("frame of {n} bytes over the {max} limit"));
    }
    let mut v = vec![0u8; n];
    read_exact(s, &mut v, deadline)?;
    Ok(v)
}

fn send_all(s: &TcpStream, b: &[u8]) -> Result<(), String> {
    (&*s).write_all(b).map_err(|e| match e.kind() {
        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe => CLOSED.to_string(),
        _ => format!("send: {e}"),
    })
}

// ---------------------------------------------------------------- the handshake and the session

/// An established session: the transport state and the peer's static public key.
pub struct Session {
    t: snow::TransportState,
    pub remote: Vec<u8>,
}

/// Initiator side: magic line and the three handshake frames. A peer that hangs up before answering has refused
/// us (a wrong shared key, or a name or key it does not admit): that is said plainly.
pub fn client_handshake(s: &TcpStream, keys: &Keys, deadline: Instant) -> Result<Session, String> {
    let refused = |e: String| if e == CLOSED { "the peer hung up during the handshake (wrong shared key, or it refuses this name or key)".to_string() } else { e };
    let mut hs = builder(keys)?.build_initiator().map_err(|e| format!("noise: {e}"))?;
    let (mut buf, mut pl) = ([0u8; MAX_HANDSHAKE], [0u8; MAX_HANDSHAKE]);
    let n = hs.write_message(&[], &mut buf).map_err(|e| format!("handshake: {e}"))?;
    let mut first = MAGIC.to_vec();
    first.extend_from_slice(&frame(&buf[..n]));
    send_all(s, &first).map_err(refused)?;
    let m2 = read_frame(s, MAX_HANDSHAKE, deadline).map_err(refused)?;
    hs.read_message(&m2, &mut pl).map_err(|_| "handshake: the peer's reply does not verify".to_string())?;
    let n = hs.write_message(&[], &mut buf).map_err(|e| format!("handshake: {e}"))?;
    send_all(s, &frame(&buf[..n]))?;
    let remote = hs.get_remote_static().map(<[u8]>::to_vec).ok_or("handshake: no remote key")?;
    let t = hs.into_transport_mode().map_err(|e| format!("handshake: {e}"))?;
    Ok(Session { t, remote })
}

/// Responder side, after the magic line has been read. A wrong PSK fails on the first frame, silently.
pub fn server_handshake(s: &TcpStream, keys: &Keys, deadline: Instant) -> Result<Session, String> {
    let mut hs = builder(keys)?.build_responder().map_err(|e| format!("noise: {e}"))?;
    let (mut buf, mut pl) = ([0u8; MAX_HANDSHAKE], [0u8; MAX_HANDSHAKE]);
    let m1 = read_frame(s, MAX_HANDSHAKE, deadline)?;
    hs.read_message(&m1, &mut pl).map_err(|_| "handshake: wrong key (not a mesh peer)".to_string())?;
    let n = hs.write_message(&[], &mut buf).map_err(|e| format!("handshake: {e}"))?;
    send_all(s, &frame(&buf[..n]))?;
    let m3 = read_frame(s, MAX_HANDSHAKE, deadline)?;
    hs.read_message(&m3, &mut pl).map_err(|_| "handshake: final message does not verify".to_string())?;
    let remote = hs.get_remote_static().map(<[u8]>::to_vec).ok_or("handshake: no remote key")?;
    let t = hs.into_transport_mode().map_err(|e| format!("handshake: {e}"))?;
    Ok(Session { t, remote })
}

impl Session {
    /// One message, in as many encrypted chunks as it needs, in one write.
    pub fn send(&mut self, s: &TcpStream, data: &[u8]) -> Result<(), String> {
        const CHUNK: usize = MAX_NOISE - TAG - 1;
        let chunks = data.len().div_ceil(CHUNK).max(1);
        let mut out = Vec::with_capacity(data.len() + chunks * (2 + TAG + 1));
        let (mut buf, mut pt) = (vec![0u8; MAX_NOISE], Vec::with_capacity(CHUNK + 1));
        for i in 0..chunks {
            pt.clear();
            pt.push(if i + 1 < chunks { 1 } else { 0 });
            pt.extend_from_slice(&data[i * CHUNK..((i + 1) * CHUNK).min(data.len())]);
            let n = self.t.write_message(&pt, &mut buf).map_err(|e| format!("encrypt: {e}"))?;
            out.extend_from_slice(&frame(&buf[..n]));
        }
        send_all(s, &out)
    }

    /// One message of at most `max` bytes. Noise's per-message nonces catch reordered, dropped or replayed chunks.
    pub fn recv(&mut self, s: &TcpStream, max: usize, deadline: Instant) -> Result<Vec<u8>, String> {
        let (mut out, mut pt) = (Vec::new(), vec![0u8; MAX_NOISE]);
        loop {
            let f = read_frame(s, MAX_NOISE, deadline)?;
            let n = self.t.read_message(&f, &mut pt).map_err(|_| "decrypt failed".to_string())?;
            if n == 0 {
                return Err("empty chunk".into());
            }
            out.extend_from_slice(&pt[1..n]);
            if out.len() > max {
                return Err(format!("message over the {max} byte limit"));
            }
            match pt[0] {
                0 => return Ok(out),
                1 => continue,
                _ => return Err("bad chunk flag".into()),
            }
        }
    }
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    fn keys(shared: &[u8]) -> Keys {
        let (p, q) = generate_identity().unwrap();
        Keys::new(shared.to_vec(), p, q).unwrap()
    }

    fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (s, _) = l.accept().unwrap();
        (c, s)
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    #[test]
    fn handshake_learns_static_keys_and_carries_big_messages() {
        let (ck, sk) = (keys(&[7; 32]), keys(&[7; 32]));
        let (cpub, spub) = (ck.public.clone(), sk.public.clone());
        let (c, s) = pair();
        let srv = thread::spawn(move || {
            let mut magic = [0u8; 5];
            read_exact(&s, &mut magic, soon()).unwrap();
            assert_eq!(&magic, MAGIC);
            let mut ss = server_handshake(&s, &sk, soon()).unwrap();
            let req = ss.recv(&s, MAX_REQUEST, soon()).unwrap();
            assert_eq!(req, b"hello");
            ss.send(&s, &vec![b'x'; 300_000]).unwrap(); // several chunks
            ss.remote
        });
        let mut cs = client_handshake(&c, &ck, soon()).unwrap();
        assert_eq!(cs.remote, spub);
        cs.send(&c, b"hello").unwrap();
        let r = cs.recv(&c, MAX_REPLY, soon()).unwrap();
        assert_eq!(r.len(), 300_000);
        assert_eq!(srv.join().unwrap(), cpub);
    }

    #[test]
    fn empty_message_round_trips() {
        let (ck, sk) = (keys(&[1; 32]), keys(&[1; 32]));
        let (c, s) = pair();
        let srv = thread::spawn(move || {
            let mut magic = [0u8; 5];
            read_exact(&s, &mut magic, soon()).unwrap();
            let mut ss = server_handshake(&s, &sk, soon()).unwrap();
            ss.recv(&s, MAX_REQUEST, soon()).unwrap()
        });
        let mut cs = client_handshake(&c, &ck, soon()).unwrap();
        cs.send(&c, b"").unwrap();
        assert!(srv.join().unwrap().is_empty());
    }

    #[test]
    fn wrong_shared_key_fails_on_the_first_frame_and_the_client_sees_a_hangup() {
        let (ck, sk) = (keys(&[1; 32]), keys(&[2; 32]));
        let (c, s) = pair();
        let srv = thread::spawn(move || {
            let mut magic = [0u8; 5];
            read_exact(&s, &mut magic, soon()).unwrap();
            let r = server_handshake(&s, &sk, soon()).err().unwrap();
            drop(s);
            r
        });
        let r = client_handshake(&c, &ck, soon());
        assert!(srv.join().unwrap().contains("wrong key"));
        assert!(r.err().unwrap().contains("hung up during the handshake"));
    }

    #[test]
    fn oversized_request_is_refused() {
        let (ck, sk) = (keys(&[3; 32]), keys(&[3; 32]));
        let (c, s) = pair();
        let srv = thread::spawn(move || {
            let mut magic = [0u8; 5];
            read_exact(&s, &mut magic, soon()).unwrap();
            let mut ss = server_handshake(&s, &sk, soon()).unwrap();
            ss.recv(&s, MAX_REQUEST, soon())
        });
        let mut cs = client_handshake(&c, &ck, soon()).unwrap();
        let _ = cs.send(&c, &vec![0u8; MAX_REQUEST + 70_000]);
        assert!(srv.join().unwrap().unwrap_err().contains("limit"));
    }

    #[test]
    fn a_dribbling_peer_hits_the_total_deadline() {
        let (c, s) = pair();
        let t = thread::spawn(move || {
            for _ in 0..20 {
                if (&c).write_all(b"M").is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
        });
        let t0 = Instant::now();
        let mut buf = [0u8; 64];
        let r = read_exact(&s, &mut buf, Instant::now() + Duration::from_millis(500));
        assert_eq!(r.unwrap_err(), "timed out");
        assert!(t0.elapsed() < Duration::from_millis(900));
        drop(s);
        t.join().unwrap();
    }

    /// The client SDKs (clients/) share these vectors; snow must produce the same bytes from the same keys.
    #[test]
    fn client_sdk_vectors_match_snow() {
        let v: Value = serde_json::from_str(include_str!("../clients/fixtures/noise-vectors.json")).unwrap();
        let h = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
        let ki = Keys::new(h("shared_key"), h("initiator_static"), h("initiator_public")).unwrap();
        let kr = Keys::new(h("shared_key"), h("responder_static"), h("responder_public")).unwrap();
        assert_eq!(ki.psk.to_vec(), h("psk"));
        let (ie, re) = (h("initiator_ephemeral"), h("responder_ephemeral"));
        let mut i = builder(&ki).unwrap().fixed_ephemeral_key_for_testing_only(&ie).build_initiator().unwrap();
        let mut r = builder(&kr).unwrap().fixed_ephemeral_key_for_testing_only(&re).build_responder().unwrap();
        let (mut a, mut b) = (vec![0u8; 1024], vec![0u8; 1024]);
        for (step, from_i) in [("m1", true), ("m2", false), ("m3", true)] {
            let n = if from_i { i.write_message(&[], &mut a).unwrap() } else { r.write_message(&[], &mut a).unwrap() };
            assert_eq!(a[..n].to_vec(), h(step), "{step}");
            if from_i { r.read_message(&a[..n], &mut b).unwrap() } else { i.read_message(&a[..n], &mut b).unwrap() };
        }
        let (mut it, mut rt) = (i.into_transport_mode().unwrap(), r.into_transport_mode().unwrap());
        for (msg, sealed, t) in [("request", "request_sealed", &mut it), ("reply", "reply_sealed", &mut rt)] {
            let mut pt = vec![0u8];
            pt.extend_from_slice(v[msg].as_str().unwrap().as_bytes());
            let n = t.write_message(&pt, &mut a).unwrap();
            assert_eq!(frame(&a[..n]), h(sealed), "{msg}");
        }
    }
}
