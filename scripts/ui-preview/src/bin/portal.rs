#![allow(dead_code)]
use std::{
    future::Future,
    marker::PhantomData,
    task::{Context, Poll, Waker},
};

extern crate self as embassy_net;
extern crate self as embassy_time;
extern crate self as esp_println;
extern crate self as tailtec_core;

#[path = "../../../../core/src/setup_http.rs"]
pub mod setup_http;

#[macro_export]
macro_rules! println {
    ($($tt:tt)*) => { std::println!($($tt)*) };
}

#[derive(Clone, Copy)]
pub struct Stack<'a>(PhantomData<&'a ()>);
pub type Duration = std::time::Duration;
pub struct Timer;
impl Timer {
    pub async fn after_millis(_: u64) {}
}
pub async fn with_timeout<F: Future>(_: Duration, future: F) -> Result<F::Output, ()> {
    Ok(future.await)
}

pub mod tcp {
    use super::Stack;
    use std::marker::PhantomData;
    pub struct TcpSocket<'a>(pub Vec<u8>, PhantomData<&'a mut [u8]>);
    impl<'a> TcpSocket<'a> {
        pub fn new(_: Stack<'a>, _: &'a mut [u8], _: &'a mut [u8]) -> Self {
            Self(Vec::new(), PhantomData)
        }
        pub async fn accept(&mut self, _: u16) -> Result<(), ()> {
            Err(())
        }
        pub async fn read(&mut self, _: &mut [u8]) -> Result<usize, ()> {
            Err(())
        }
        pub async fn write(&mut self, bytes: &[u8]) -> Result<usize, ()> {
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        pub fn close(&mut self) {}
        pub async fn flush(&mut self) -> Result<(), ()> {
            Ok(())
        }
    }
}

mod storage {
    use std::marker::PhantomData;
    pub struct Profile {
        ssid: String,
        password: String,
    }
    impl Profile {
        pub fn new(ssid: &str, password: &str) -> Option<Self> {
            Some(Self {
                ssid: ssid.into(),
                password: password.into(),
            })
        }
        pub fn ssid(&self) -> &str {
            &self.ssid
        }
    }
    #[derive(Default)]
    pub struct Profiles(pub Vec<Profile>);
    impl Profiles {
        pub fn is_empty(&self) -> bool {
            self.0.is_empty()
        }
        pub fn iter(&self) -> impl Iterator<Item = &Profile> {
            self.0.iter()
        }
        pub fn has_room_for(&self, ssid: &str) -> bool {
            self.0.len() < 32 || self.0.iter().any(|profile| profile.ssid() == ssid)
        }
    }
    pub struct Storage<'a>(PhantomData<&'a ()>);
    impl Storage<'_> {
        pub fn delete(&mut self, _: &str) -> Result<Profiles, ()> {
            Err(())
        }
        pub fn load(&mut self) -> Result<Profiles, ()> {
            Err(())
        }
    }
}

mod production {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../firmware/src/portal.rs"
    ));

    pub(crate) async fn fixture(names: &[&str], previous_failed: bool) -> Vec<u8> {
        let profiles = Profiles(
            names
                .iter()
                .map(|name| Profile::new(name, "SYNTHETIC-NOT-RENDERED").unwrap())
                .collect(),
        );
        let mut rx = [0; 1];
        let mut tx = [0; 1];
        let mut socket = TcpSocket::new(crate::Stack(std::marker::PhantomData), &mut rx, &mut tx);
        let notice = if previous_failed { RETRY } else { "" };
        write_profiles(&mut socket, "200 OK", notice, &profiles)
            .await
            .unwrap();
        socket.0
    }
}

fn main() -> std::io::Result<()> {
    let output = std::env::args_os().nth(1).expect("output directory");
    let output = std::path::Path::new(&output);
    std::fs::create_dir_all(output)?;
    let full = (1..=29)
        .map(|index| format!("Fixture network {index:02}"))
        .collect::<Vec<_>>();
    let mut names = vec![
        "&<> \"fixture\" ' network",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "Сеть العربية Wi-Fi",
    ];
    names.extend(full.iter().map(String::as_str));
    assert_eq!(names.len(), 32);
    for (name, profiles, retry) in [
        ("saved", &names[..4], false),
        ("full", &names[..], false),
        ("empty", &names[..0], true),
    ] {
        let mut future = std::pin::pin!(production::fixture(profiles, retry));
        let Poll::Ready(bytes) = future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("in-memory fixture unexpectedly awaited I/O");
        };
        std::fs::write(output.join(format!("portal-{name}.http")), bytes)?;
    }
    Ok(())
}
