//! SSH-style public-key authentication — an alternative to the CPace password handshake.
//!
//! Runs on the same unkeyed stream and in the same `Cpace` oneof as CPace, so the responder picks
//! the method from the first frame (`key_step1` vs `step1`). Neither method downgrades the other:
//! each is fully mutually authenticated and yields its own directional keys.
//!
//! ```text
//! V -> H  KeyAuthStep1 { viewer_pk, epk_v, nonce_v }
//! H -> V  KeyAuthStep2 { host_pk, epk_h, nonce_h, sig_h = Sign_host(CTX_HOST ‖ T) }
//! V -> H  KeyAuthStep3 { sig_v = Sign_viewer(CTX_VIEWER ‖ T) }
//! H -> V  KeyAuthStep4 { ok }
//! T = viewer_pk ‖ epk_v ‖ nonce_v ‖ host_pk ‖ epk_h ‖ nonce_h
//! ```
//!
//! The host accepts only a `viewer_pk` listed in its `authorized_keys`; the viewer accepts only a
//! `host_pk` it has pinned for that address (trust-on-first-use, like SSH `known_hosts`). Session
//! keys come from the ephemeral X25519 exchange (forward secrecy), hashed together with `T`.

use crate::{
    config::Config,
    cpace::{recv_cpace, send_cpace, HandshakeError, MAX_CPACE_PACKET, MAX_SESSION_PACKET},
    message_proto::{
        cpace::Union as CpaceUnion, Cpace, KeyAuthStep1, KeyAuthStep2, KeyAuthStep3, KeyAuthStep4,
    },
    tcp::FramedStream,
};
use bytes::Bytes;
use pake::DirectionalKeys;
use sodiumoxide::crypto::{generichash, kx, sign};
use std::path::{Path, PathBuf};

const CTX_HOST: &[u8] = b"rustdesk-keyauth-v1 host";
const CTX_VIEWER: &[u8] = b"rustdesk-keyauth-v1 viewer";
const CTX_KEYS: &[u8] = b"rustdesk-keyauth-v1 keys";
const STEP_TIMEOUT_MS: u64 = 18_000;
pub const VIEWER_KEY_FILE: &str = "id_ed25519";
pub const HOST_KEY_FILE: &str = "host_ed25519";
pub const AUTHORIZED_KEYS_FILE: &str = "authorized_keys";
pub const KNOWN_HOSTS_FILE: &str = "known_hosts";

type HResult<T> = Result<T, HandshakeError>;

// ── key files ────────────────────────────────────────────────────────────────

pub fn config_file(name: &str) -> PathBuf {
    Config::path(name)
}

fn load_secret(path: &Path) -> Option<sign::SecretKey> {
    let raw = std::fs::read_to_string(path).ok()?;
    let seed = base64_decode(raw.trim())?;
    let seed = sign::Seed::from_slice(&seed)?;
    Some(sign::keypair_from_seed(&seed).1)
}

/// Load the Ed25519 key at `path`, or create one (0600) when `create` is set.
pub fn load_or_create_key(path: &Path, create: bool) -> std::io::Result<Option<sign::SecretKey>> {
    if let Some(sk) = load_secret(path) {
        return Ok(Some(sk));
    }
    if path.exists() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unreadable key file {}", path.display()),
        ));
    }
    if !create {
        return Ok(None);
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let seed = sign::gen_keypair().1.0;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    use std::io::Write;
    let mut f = opts.open(path)?;
    f.write_all(base64_encode(&seed[..32]).as_bytes())?;
    f.write_all(b"\n")?;
    Ok(load_secret(path))
}

pub fn public_of(sk: &sign::SecretKey) -> sign::PublicKey {
    sk.public_key()
}

// ── OpenSSH-compatible public key lines ("ssh-ed25519 <base64> [comment]") ───

const SSH_ED25519: &[u8] = b"ssh-ed25519";

pub fn format_public_key(pk: &sign::PublicKey, comment: &str) -> String {
    let mut blob = Vec::with_capacity(51);
    blob.extend_from_slice(&(SSH_ED25519.len() as u32).to_be_bytes());
    blob.extend_from_slice(SSH_ED25519);
    blob.extend_from_slice(&32u32.to_be_bytes());
    blob.extend_from_slice(&pk.0);
    let line = format!("ssh-ed25519 {}", base64_encode(&blob));
    if comment.is_empty() {
        line
    } else {
        format!("{line} {comment}")
    }
}

pub fn parse_public_key(line: &str) -> Option<sign::PublicKey> {
    let mut parts = line.split_whitespace();
    if parts.next()? != "ssh-ed25519" {
        return None;
    }
    let blob = base64_decode(parts.next()?)?;
    let n = SSH_ED25519.len();
    if blob.len() != 4 + n + 4 + 32
        || blob[..4] != (n as u32).to_be_bytes()
        || &blob[4..4 + n] != SSH_ED25519
        || blob[4 + n..8 + n] != 32u32.to_be_bytes()
    {
        return None;
    }
    sign::PublicKey::from_slice(&blob[8 + n..])
}

/// Every valid key in an authorized_keys file; blank, `#` and unparsable lines are skipped.
pub fn read_authorized_keys(path: &Path) -> Vec<sign::PublicKey> {
    std::fs::read_to_string(path)
        .map(|s| {
            s.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .filter_map(parse_public_key)
                .collect()
        })
        .unwrap_or_default()
}

/// Outcome of checking a host key against `known_hosts`.
#[derive(Debug, PartialEq, Eq)]
pub enum HostCheck {
    Known,
    New,
    Mismatch,
}

pub fn check_known_host(path: &Path, host: &str, pk: &sign::PublicKey) -> HostCheck {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    for line in text.lines() {
        let line = line.trim();
        let Some((name, key)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        if name == host {
            return match parse_public_key(key.trim()) {
                Some(k) if k == *pk => HostCheck::Known,
                _ => HostCheck::Mismatch,
            };
        }
    }
    HostCheck::New
}

pub fn add_known_host(path: &Path, host: &str, pk: &sign::PublicKey) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    writeln!(f, "{host} {}", format_public_key(pk, ""))
}

fn base64_encode(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(s).ok()
}

// ── handshake ────────────────────────────────────────────────────────────────

fn exact<const N: usize>(b: &[u8]) -> HResult<[u8; N]> {
    std::convert::TryInto::try_into(b).map_err(|_| HandshakeError::Protocol)
}

fn random32() -> [u8; 32] {
    let mut n = [0u8; 32];
    sodiumoxide::randombytes::randombytes_into(&mut n);
    n
}

fn transcript(s1: &KeyAuthStep1, host_pk: &[u8], epk_h: &[u8], nonce_h: &[u8]) -> Vec<u8> {
    [
        &s1.viewer_pk[..],
        &s1.epk[..],
        &s1.nonce[..],
        host_pk,
        epk_h,
        nonce_h,
    ]
    .concat()
}

fn signed(ctx: &[u8], t: &[u8]) -> Vec<u8> {
    [ctx, t].concat()
}

/// Hash each kx key with the transcript so the keys are bound to both identities.
fn derive_keys(rx: &kx::SessionKey, tx: &kx::SessionKey, t: &[u8]) -> HResult<DirectionalKeys> {
    let h = |k: &kx::SessionKey| -> HResult<[u8; 32]> {
        let mut st = generichash::State::new(Some(32), Some(&k.0))
            .map_err(|_| HandshakeError::Pake)?;
        st.update(CTX_KEYS).map_err(|_| HandshakeError::Pake)?;
        st.update(t).map_err(|_| HandshakeError::Pake)?;
        exact::<32>(st.finalize().map_err(|_| HandshakeError::Pake)?.as_ref())
    };
    let keys = DirectionalKeys {
        send: h(tx)?,
        recv: h(rx)?,
    };
    if keys.send == keys.recv {
        return Err(HandshakeError::Pake);
    }
    Ok(keys)
}

fn wrap(u: CpaceUnion) -> Cpace {
    Cpace {
        union: Some(u),
        ..Default::default()
    }
}

/// Host side. `step1` is the already-received first frame; `authorized` the viewer keys allowed in.
/// Returns the keys plus the authenticated viewer key.
pub async fn run_responder(
    stream: &mut FramedStream,
    step1: KeyAuthStep1,
    host_sk: &sign::SecretKey,
    authorized: &[sign::PublicKey],
) -> HResult<(DirectionalKeys, sign::PublicKey)> {
    let viewer_pk = sign::PublicKey::from_slice(&step1.viewer_pk).ok_or(HandshakeError::Protocol)?;
    let epk_v = kx::PublicKey::from_slice(&step1.epk).ok_or(HandshakeError::Protocol)?;
    if step1.nonce.len() != 32 {
        return Err(HandshakeError::Protocol);
    }
    if !authorized.iter().any(|k| *k == viewer_pk) {
        return Err(HandshakeError::KeyRejected);
    }
    let host_pk = host_sk.public_key();
    let (epk_h, esk_h) = kx::gen_keypair();
    let nonce_h = random32();
    let t = transcript(&step1, &host_pk.0, &epk_h.0, &nonce_h);
    let sig_h = sign::sign_detached(&signed(CTX_HOST, &t), host_sk);
    send_cpace(
        stream,
        wrap(CpaceUnion::KeyStep2(KeyAuthStep2 {
            host_pk: Bytes::copy_from_slice(&host_pk.0),
            epk: Bytes::copy_from_slice(&epk_h.0),
            nonce: Bytes::copy_from_slice(&nonce_h),
            sig: Bytes::copy_from_slice(&sig_h.to_bytes()),
            ..Default::default()
        })),
    )
    .await?;
    let step3 = match recv_cpace(stream, STEP_TIMEOUT_MS).await?.union {
        Some(CpaceUnion::KeyStep3(s)) => s,
        _ => return Err(HandshakeError::Protocol),
    };
    let sig_v = sign::Signature::from_bytes(&step3.sig).map_err(|_| HandshakeError::Protocol)?;
    if !sign::verify_detached(&sig_v, &signed(CTX_VIEWER, &t), &viewer_pk) {
        return Err(HandshakeError::KeyRejected);
    }
    let (rx, tx) = kx::server_session_keys(&epk_h, &esk_h, &epk_v).map_err(|_| HandshakeError::Pake)?;
    let keys = derive_keys(&rx, &tx, &t)?;
    send_cpace(
        stream,
        wrap(CpaceUnion::KeyStep4(KeyAuthStep4 {
            ok: true,
            ..Default::default()
        })),
    )
    .await?;
    stream.set_max_packet_length(MAX_SESSION_PACKET);
    Ok((keys, viewer_pk))
}

/// Viewer side. `verify_host` decides whether to trust the presented host key (known_hosts check).
pub async fn run_initiator(
    stream: &mut FramedStream,
    viewer_sk: &sign::SecretKey,
    verify_host: impl FnOnce(&sign::PublicKey) -> bool,
) -> HResult<DirectionalKeys> {
    stream.set_max_packet_length(MAX_CPACE_PACKET);
    let viewer_pk = viewer_sk.public_key();
    let (epk_v, esk_v) = kx::gen_keypair();
    let step1 = KeyAuthStep1 {
        viewer_pk: Bytes::copy_from_slice(&viewer_pk.0),
        epk: Bytes::copy_from_slice(&epk_v.0),
        nonce: Bytes::copy_from_slice(&random32()),
        ..Default::default()
    };
    send_cpace(stream, wrap(CpaceUnion::KeyStep1(step1.clone()))).await?;
    let step2 = match recv_cpace(stream, STEP_TIMEOUT_MS).await {
        Ok(m) => match m.union {
            Some(CpaceUnion::KeyStep2(s)) => s,
            _ => return Err(HandshakeError::Protocol),
        },
        // The host closes the stream when it does not authorize this key.
        Err(HandshakeError::Io) => return Err(HandshakeError::KeyRejected),
        Err(e) => return Err(e),
    };
    let host_pk = sign::PublicKey::from_slice(&step2.host_pk).ok_or(HandshakeError::Protocol)?;
    let epk_h = kx::PublicKey::from_slice(&step2.epk).ok_or(HandshakeError::Protocol)?;
    if step2.nonce.len() != 32 {
        return Err(HandshakeError::Protocol);
    }
    let t = transcript(&step1, &step2.host_pk, &step2.epk, &step2.nonce);
    let sig_h = sign::Signature::from_bytes(&step2.sig).map_err(|_| HandshakeError::Protocol)?;
    if !sign::verify_detached(&sig_h, &signed(CTX_HOST, &t), &host_pk) {
        return Err(HandshakeError::HostKey);
    }
    if !verify_host(&host_pk) {
        return Err(HandshakeError::HostKey);
    }
    let sig_v = sign::sign_detached(&signed(CTX_VIEWER, &t), viewer_sk);
    send_cpace(
        stream,
        wrap(CpaceUnion::KeyStep3(KeyAuthStep3 {
            sig: Bytes::copy_from_slice(&sig_v.to_bytes()),
            ..Default::default()
        })),
    )
    .await?;
    match recv_cpace(stream, STEP_TIMEOUT_MS).await {
        Ok(m) => match m.union {
            Some(CpaceUnion::KeyStep4(s)) if s.ok => {}
            _ => return Err(HandshakeError::Protocol),
        },
        Err(HandshakeError::Io) => return Err(HandshakeError::KeyRejected),
        Err(e) => return Err(e),
    }
    let (rx, tx) = kx::client_session_keys(&epk_v, &esk_v, &epk_h).map_err(|_| HandshakeError::Pake)?;
    let keys = derive_keys(&rx, &tx, &t)?;
    stream.set_max_packet_length(MAX_SESSION_PACKET);
    Ok(keys)
}
