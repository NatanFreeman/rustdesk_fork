use hbb_common::cpace::{run_responder_any, DirectionalCipher, HandshakeError, PeerAuth};
use hbb_common::keyauth::{self, HostCheck};
use hbb_common::sodiumoxide::crypto::sign;
use hbb_common::tcp::FramedStream;
use tokio::net::{TcpListener, TcpStream};

async fn loopback_pair() -> (FramedStream, FramedStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
    (
        FramedStream::from(client.unwrap(), addr),
        FramedStream::from(accepted.unwrap().0, addr),
    )
}

#[tokio::test]
async fn authorized_key_keys_the_stream() {
    let (vpk, vsk) = sign::gen_keypair();
    let (hpk, hsk) = sign::gen_keypair();
    let (mut si, mut sr) = loopback_pair().await;
    let authorized = [vpk];
    let (ri, rr) = tokio::join!(
        keyauth::run_initiator(&mut si, &vsk, |pk| *pk == hpk),
        run_responder_any(&mut sr, "", Some((&hsk, &authorized[..])))
    );
    let ki = ri.expect("viewer keys");
    let (kr, auth) = rr.expect("host keys");
    assert!(matches!(auth, PeerAuth::Key(pk) if pk == vpk));
    assert_eq!(ki.send, kr.recv);
    assert_eq!(ki.recv, kr.send);
    let mut ci = DirectionalCipher::new(&ki);
    let mut cr = DirectionalCipher::new(&kr);
    assert_eq!(cr.open(&ci.seal(b"hi")).unwrap(), b"hi");
}

#[tokio::test]
async fn unauthorized_key_is_rejected() {
    let (_, vsk) = sign::gen_keypair();
    let (other, _) = sign::gen_keypair();
    let (_, hsk) = sign::gen_keypair();
    let (mut si, mut sr) = loopback_pair().await;
    let authorized = [other];
    let (ri, rr) = tokio::join!(
        keyauth::run_initiator(&mut si, &vsk, |_| true),
        async {
            let r = run_responder_any(&mut sr, "", Some((&hsk, &authorized[..]))).await;
            drop(sr);
            r
        }
    );
    assert_eq!(rr.err(), Some(HandshakeError::KeyRejected));
    assert!(HandshakeError::KeyRejected.is_password_guess());
    assert_eq!(ri.err(), Some(HandshakeError::KeyRejected));
}

#[tokio::test]
async fn wrong_host_key_is_refused_by_viewer() {
    let (vpk, vsk) = sign::gen_keypair();
    let (_, hsk) = sign::gen_keypair();
    let (pinned, _) = sign::gen_keypair();
    let (mut si, mut sr) = loopback_pair().await;
    let authorized = [vpk];
    let (ri, _) = tokio::join!(
        async {
            let r = keyauth::run_initiator(&mut si, &vsk, |pk| *pk == pinned).await;
            drop(si);
            r
        },
        run_responder_any(&mut sr, "", Some((&hsk, &authorized[..])))
    );
    assert_eq!(ri.err(), Some(HandshakeError::HostKey));
}

#[tokio::test]
async fn password_still_works_through_dispatcher() {
    let (mut si, mut sr) = loopback_pair().await;
    let (_, hsk) = sign::gen_keypair();
    let (vpk, _) = sign::gen_keypair();
    let authorized = [vpk];
    let (ri, rr) = tokio::join!(
        hbb_common::cpace::run_initiator(&mut si, "pw"),
        run_responder_any(&mut sr, "pw", Some((&hsk, &authorized[..])))
    );
    let (kr, auth) = rr.unwrap();
    assert!(matches!(auth, PeerAuth::Password));
    assert_eq!(ri.unwrap().send, kr.recv);
}

#[tokio::test]
async fn key_auth_disabled_rejects_key_step() {
    let (_, vsk) = sign::gen_keypair();
    let (mut si, mut sr) = loopback_pair().await;
    let (_, rr) = tokio::join!(
        async {
            let _ = keyauth::run_initiator(&mut si, &vsk, |_| true).await;
        },
        async {
            let r = run_responder_any(&mut sr, "pw", None).await;
            drop(sr);
            r
        }
    );
    assert_eq!(rr.err(), Some(HandshakeError::KeyRejected));
}

#[test]
fn openssh_line_round_trip_and_known_hosts() {
    let (pk, _) = sign::gen_keypair();
    let line = keyauth::format_public_key(&pk, "me@box");
    assert!(line.starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"));
    assert_eq!(keyauth::parse_public_key(&line), Some(pk));
    assert_eq!(keyauth::parse_public_key("ssh-rsa AAAA x"), None);

    let dir = std::env::temp_dir().join(format!("keyauth-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let kh = dir.join("known_hosts");
    let (other, _) = sign::gen_keypair();
    assert_eq!(keyauth::check_known_host(&kh, "1.2.3.4", &pk), HostCheck::New);
    keyauth::add_known_host(&kh, "1.2.3.4", &pk).unwrap();
    assert_eq!(keyauth::check_known_host(&kh, "1.2.3.4", &pk), HostCheck::Known);
    assert_eq!(keyauth::check_known_host(&kh, "1.2.3.4", &other), HostCheck::Mismatch);

    let ak = dir.join("authorized_keys");
    std::fs::write(&ak, format!("# c\n\n{line}\ngarbage\n")).unwrap();
    assert_eq!(keyauth::read_authorized_keys(&ak), vec![pk]);

    let key_path = dir.join("id_ed25519");
    let sk = keyauth::load_or_create_key(&key_path, true).unwrap().unwrap();
    let again = keyauth::load_or_create_key(&key_path, false).unwrap().unwrap();
    assert_eq!(sk.public_key(), again.public_key());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn old_password_only_host_rejects_key_so_viewer_can_fall_back() {
    let (_, vsk) = sign::gen_keypair();
    let (mut si, mut sr) = loopback_pair().await;
    let (ri, rr) = tokio::join!(
        keyauth::run_initiator(&mut si, &vsk, |_| true),
        async {
            let r = hbb_common::cpace::run_responder(&mut sr, "pw").await;
            drop(sr);
            r
        }
    );
    assert_eq!(rr.err(), Some(HandshakeError::Protocol));
    assert!(!HandshakeError::Protocol.is_password_guess());
    assert_eq!(ri.err(), Some(HandshakeError::KeyRejected));
}
