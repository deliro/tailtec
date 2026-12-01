#![allow(dead_code)]
use heapless::String;

#[path = "../../../firmware/src/dashboard.rs"]
mod dashboard;

struct Credentials {
    ssid: String<20>,
    password: String<8>,
}
enum Status {
    Boot,
    Idle,
    Connecting,
    Connected,
    Recovering,
    Setup(Credentials, bool),
    Testing,
}
struct DisplayState {
    status: Status,
    last_error: Option<&'static str>,
}

mod display {
    use super::{
        Credentials, DisplayState, Status,
        dashboard::{History, Page},
    };
    use std::{io::Write, path::Path};

    enum Tailscale {
        Offline,
        Online,
        Direct,
        Derp,
    }

    enum WifiSignal {
        VeryWeak,
        Weak,
        Fair,
        Strong,
    }

    struct Network {
        wifi_ready: bool,
        wifi_signal: Option<WifiSignal>,
        tailscale: Tailscale,
        socks: u8,
        socks_capacity: u8,
    }

    struct Metrics {
        temperature: Option<i32>,
        cpu_percent: Option<u32>,
    }

    mod frame;

    pub(super) fn preview(directory: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(directory)?;
        let mut history = History::new(0, (0, 0));
        let mut totals = (0, 0);
        for i in 1..=30_u32 {
            let rx = 55_000 + u32::abs_diff(10, i) * 15_000;
            let tx = if i == 30 {
                1_237_500
            } else {
                35_000 + u32::abs_diff(14, i) * 15_000
            };
            totals.0 += rx;
            totals.1 += tx;
            history.sample(1_000 * u64::from(i), totals);
        }
        let mut network = Network {
            wifi_ready: true,
            wifi_signal: Some(WifiSignal::Strong),
            tailscale: Tailscale::Direct,
            socks: 32,
            socks_capacity: 32,
        };
        let metrics = Metrics {
            temperature: Some(-40),
            cpu_percent: Some(100),
        };
        let mut state = DisplayState {
            status: Status::Connected,
            last_error: Some("Network connection timed out"),
        };
        let mut frame = frame::Frame::new();
        frame.render(&state, Page::Status, &network, &history, &metrics);
        save(&directory.join("status-32-of-32.pgm"), &frame)?;
        network.socks = 1;
        network.socks_capacity = 2;
        frame.render(
            &state,
            Page::Status,
            &network,
            &history,
            &Metrics {
                temperature: Some(49),
                cpu_percent: Some(23),
            },
        );
        save(&directory.join("status-1-of-2.pgm"), &frame)?;
        frame.render(&state, Page::Errors, &network, &history, &metrics);
        save(&directory.join("errors.pgm"), &frame)?;
        state.status = Status::Testing;
        frame.render(&state, Page::Status, &network, &history, &metrics);
        save(&directory.join("testing.pgm"), &frame)?;
        state.status = Status::Setup(
            Credentials {
                ssid: "Tailtec-DEMO".try_into().unwrap(),
                password: "12345678".try_into().unwrap(),
            },
            true,
        );
        frame.render(&state, Page::Status, &network, &history, &metrics);
        save(&directory.join("setup.pgm"), &frame)
    }

    fn save(path: &Path, frame: &frame::Frame) -> std::io::Result<()> {
        let mut out = std::fs::File::create(path)?;
        out.write_all(b"P5\n128 64\n255\n")?;
        for y in 0..64_usize {
            for x in 0..128_usize {
                let on = frame.0[y / 8][x] & (1 << (y % 8)) != 0;
                out.write_all(&[if on { 255 } else { 0 }])?;
            }
        }
        Ok(())
    }

    #[cfg(test)]
    #[test]
    fn maximum_proxy_count_preserves_both_metric_columns() {
        let history = History::new(0, (0, 0));
        let state = DisplayState {
            status: Status::Connected,
            last_error: None,
        };
        let metrics = Metrics {
            temperature: Some(-40),
            cpu_percent: Some(100),
        };
        let mut network = Network {
            wifi_ready: true,
            wifi_signal: Some(WifiSignal::Strong),
            tailscale: Tailscale::Direct,
            socks: 1,
            socks_capacity: 2,
        };
        let mut small = frame::Frame::new();
        small.render(&state, Page::Status, &network, &history, &metrics);
        network.socks = 32;
        network.socks_capacity = 32;
        let mut full = frame::Frame::new();
        full.render(&state, Page::Status, &network, &history, &metrics);
        assert_ne!(&small.0[0][47..72], &full.0[0][47..72]);
        for (short, long) in small.0.iter().zip(full.0.iter()).take(2) {
            assert_eq!(&short[72..], &long[72..]);
        }
    }

    #[cfg(test)]
    #[test]
    fn setup_pin_displays_two_groups_of_four() {
        let history = History::new(0, (0, 0));
        let state = DisplayState {
            status: Status::Setup(
                Credentials {
                    ssid: "Tailtec-DEMO".try_into().unwrap(),
                    password: "12345678".try_into().unwrap(),
                },
                false,
            ),
            last_error: None,
        };
        let network = Network {
            wifi_ready: false,
            wifi_signal: None,
            tailscale: Tailscale::Offline,
            socks: 0,
            socks_capacity: 9,
        };
        let metrics = Metrics {
            temperature: None,
            cpu_percent: None,
        };
        let mut frame = frame::Frame::new();
        frame.render(&state, Page::Status, &network, &history, &metrics);
        let pin_columns: Vec<_> = (32..86)
            .map(|x| frame.0[3][x] & 0xf0 != 0 || frame.0[4][x] & 0x3f != 0)
            .collect();
        assert!(
            pin_columns[..24]
                .chunks(6)
                .all(|digit| digit.contains(&true))
        );
        assert!(pin_columns[24..30].iter().all(|&lit| !lit));
        assert!(
            pin_columns[30..]
                .chunks(6)
                .all(|digit| digit.contains(&true))
        );
    }
}

fn main() -> std::io::Result<()> {
    let path = std::env::args_os().nth(1).expect("output directory");
    display::preview(std::path::Path::new(&path))
}
