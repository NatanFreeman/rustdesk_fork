//! Live check against the real Cloudflare edge (ignored by default: needs network).
#[tokio::test]
#[ignore]
async fn tunnel_reaches_ssh_banner() {
    let mut fs = hbb_common::wstunnel::connect("hp-ssh.natansessays.com:443", 15000).await.unwrap();
    fs.set_raw();
    let got = fs.next_timeout(10000).await.unwrap().unwrap();
    let s = String::from_utf8_lossy(&got);
    println!("got: {s:?}");
    assert!(s.starts_with("SSH-2.0-"));
}
