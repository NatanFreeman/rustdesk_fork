//! Connects to a host with key auth and reports whether the stream was keyed.
//! usage: key_probe <addr> <viewer_key_file> <known_hosts_file>
use hbb_common::keyauth::{self, HostCheck};
use hbb_common::tcp::FramedStream;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (addr, key, kh) = (a[1].clone(), a[2].clone(), a[3].clone());
    let sk = keyauth::load_or_create_key(std::path::Path::new(&key), false)
        .ok()
        .flatten()
        .expect("viewer key");
    let rt = hbb_common::tokio::runtime::Runtime::new().expect("rt");
    rt.block_on(async {
        let mut s = FramedStream::new(&addr, None, 5000).await.expect("connect");
        let khp = std::path::PathBuf::from(&kh);
        let mut new = None;
        let r = keyauth::run_initiator(&mut s, &sk, |pk| match keyauth::check_known_host(&khp, &addr, pk) {
            HostCheck::Known => true,
            HostCheck::New => {
                new = Some(*pk);
                true
            }
            HostCheck::Mismatch => false,
        })
        .await;
        match r {
            Ok(_) => {
                if let Some(pk) = new {
                    keyauth::add_known_host(&khp, &addr, &pk).ok();
                }
                println!("KEY_AUTH_OK");
            }
            Err(e) => println!("KEY_AUTH_FAIL {e:?}"),
        }
    });
}
