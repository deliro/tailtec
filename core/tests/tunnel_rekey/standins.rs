pub mod identity {
    pub struct DeviceIdentity;
}

pub mod control {
    pub mod direct {
        pub use crate::direct::clock;
    }

    pub mod map {
        pub use crate::map::LiveMap;
    }
}

pub mod direct {
    use core::{
        net::SocketAddrV4,
        sync::atomic::{AtomicU8, Ordering},
    };

    use embassy_time::Instant;
    use tailtec_core::{
        virtual_ip::TunnelPort,
        wireguard::{EntropyError, EntropySource, Now, Peer},
    };

    use crate::{map::LiveMap, tunnel};

    pub mod standby {
        include!("../../../firmware/src/control/direct/standby.rs");
    }

    mod standby_proof {
        include!("../../../firmware/src/control/direct/standby_proof.rs");
    }

    mod stun {
        include!("../../../firmware/src/control/direct/stun.rs");
    }

    // The fixture exercises discovery but does not admit WireGuard handshakes.
    struct HandshakeRate;

    impl HandshakeRate {
        const fn new() -> Self {
            Self
        }

        #[expect(
            clippy::unused_self,
            clippy::needless_pass_by_ref_mut,
            reason = "The fixture matches the firmware interface and never opens a handshake."
        )]
        const fn allow(&mut self, _: core::net::Ipv4Addr) -> Option<bool> {
            None
        }
    }

    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "Both included firmware modules use the same endpoint predicate signature."
    )]
    const fn valid_endpoint(endpoint: &SocketAddrV4) -> bool {
        endpoint.port() != 0
    }

    pub struct HardwareEntropy;

    impl EntropySource for HardwareEntropy {
        fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
            static COUNTER: AtomicU8 = AtomicU8::new(1);
            for byte in bytes {
                *byte = COUNTER.fetch_add(1, Ordering::Relaxed);
            }
            Ok(())
        }
    }

    pub fn clock(base: u64, anchor: Instant) -> Now {
        let elapsed = anchor.elapsed();
        let micros = elapsed.as_micros();
        Now::new(
            micros.saturating_mul(1000),
            base.saturating_add(elapsed.as_secs()),
            u32::try_from((micros % 1_000_000).saturating_mul(1000)).unwrap(),
        )
    }

    pub async fn serve(
        _: crate::tunnel::Config<'_>,
        _: &mut TunnelPort<'_>,
    ) -> Result<(), &'static str> {
        core::future::pending().await
    }
}

pub mod derp {
    pub async fn serve(
        _: crate::tunnel::Config<'_>,
        _: &mut tailtec_core::virtual_ip::TunnelPort<'_>,
    ) -> Result<(), &'static str> {
        core::future::pending().await
    }
}

pub mod noise {
    pub async fn publish_local_network(
        _: embassy_net::Stack<'_>,
        _: &crate::identity::DeviceIdentity,
        _: &crate::map::LiveMap,
        _: (u64, embassy_time::Instant),
        _: tailtec_core::map_poll::LocalNetworkInfo,
    ) -> Result<(), &'static str> {
        core::future::pending().await
    }
}
