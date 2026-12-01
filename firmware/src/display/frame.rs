mod icons;

use core::{convert::Infallible, fmt::Write};

use embedded_graphics::{
    mono_font::{MonoTextStyle, ascii::FONT_6X10, iso_8859_1::FONT_5X8},
    pixelcolor::BinaryColor,
    prelude::*,
    primitives::{Line, PrimitiveStyle},
    text::{Baseline, Text},
};
use heapless::String;

use super::{Metrics, Network, Tailscale, WifiSignal};
use crate::{
    DisplayState, Status,
    dashboard::{History, Page},
};

pub(super) const WIDTH: usize = 128;
const HEIGHT: usize = 64;
pub(super) const PAGE_HEIGHT: usize = 8;
pub(super) const PAGES: usize = HEIGHT / PAGE_HEIGHT;
const TEXT_COLUMNS: usize = 21;
const GRAPH_HEIGHT: u64 = 35;

pub(super) fn coordinate(value: usize) -> u8 {
    u8::try_from(value).unwrap_or(u8::MAX)
}

pub(super) struct Frame(pub(super) [[u8; WIDTH]; PAGES]);

impl Frame {
    pub(super) const fn new() -> Self {
        Self([[0; WIDTH]; PAGES])
    }

    pub(super) fn render(
        &mut self,
        state: &DisplayState,
        page: Page,
        network: &Network,
        history: &History,
        metrics: &Metrics,
    ) {
        self.0.fill([0; WIDTH]);
        if page == Page::Errors {
            self.errors(state.last_error);
            return;
        }
        let wifi = match &state.status {
            Status::Boot => icons::DOT,
            Status::Connecting => icons::ELLIPSIS,
            Status::Connected if network.wifi_ready => icons::CHECK,
            Status::Idle | Status::Connected => icons::CROSS,
            Status::Recovering => icons::RECONNECT,
            Status::Testing => {
                self.status_icon(2, 0, &icons::WIFI, icons::QUESTION);
                self.text(18, 0, "Testing Wi-Fi");
                self.text(2, 16, "Setup Wi-Fi paused");
                return;
            }
            Status::Setup(credentials, previous_failed) => {
                self.text(2, 0, "Wi-Fi setup");
                self.line(Point::new(2, 12), Point::new(125, 12));
                self.text(2, 16, "SSID");
                self.text(32, 16, credentials.ssid.as_str());
                self.text(2, 28, "PIN");
                if let Some((first, last)) = credentials.password.as_str().split_at_checked(4) {
                    self.text(32, 28, first);
                    self.text(62, 28, last);
                }
                self.text(2, 40, "http://192.168.4.1");
                if *previous_failed {
                    self.status_icon(2, 52, &icons::WIFI, icons::EXCLAMATION);
                    self.text(18, 52, "Check Wi-Fi form");
                }
                return;
            }
        };
        if matches!(state.status, Status::Connected)
            && network.wifi_ready
            && let Some(level) = &network.wifi_signal
        {
            let first_row = match level {
                WifiSignal::VeryWeak => 9,
                WifiSignal::Weak => 6,
                WifiSignal::Fair => 4,
                WifiSignal::Strong => 1,
            };
            if let Some(rows) = icons::WIFI.get(first_row..) {
                self.bitmap(2, i32::from(coordinate(first_row)), 7, rows);
            }
            self.bitmap(9, 3, 5, &wifi);
        } else {
            self.status_icon(2, 0, &icons::WIFI, wifi);
        }
        let tailscale = match network.tailscale {
            Tailscale::Offline => icons::CROSS,
            Tailscale::Online => icons::CHECK,
            Tailscale::Direct => icons::DIRECT,
            Tailscale::Derp => icons::RELAY,
        };
        self.status_icon(20, 0, &icons::TAILSCALE, tailscale);
        let mut socks = String::<TEXT_COLUMNS>::new();
        let _ = write!(socks, "{}/{}", network.socks, network.socks_capacity);
        self.icon(38, 1, &icons::PROXY);
        self.metric_text(47, &socks);
        self.metrics(metrics);
        self.line(Point::new(2, 13), Point::new(125, 13));
        let (rx, tx) = history.latest();
        self.icon(2, 17, &icons::DOWN);
        self.text(12, 16, &rate_label(rx));
        self.icon(66, 17, &icons::UP);
        self.text(76, 16, &rate_label(tx));
        let peak = history
            .samples()
            .map(|(rx, tx)| rx.max(tx))
            .max()
            .unwrap_or(0);
        for (column, (rx, tx)) in (0_i32..).zip(history.samples()) {
            let x = column.saturating_mul(2).saturating_add(2);
            self.bar(x, rx, peak);
            self.bar(x.saturating_add(64), tx, peak);
        }
        self.line(Point::new(2, 63), Point::new(61, 63));
        self.line(Point::new(66, 63), Point::new(125, 63));
    }

    fn metrics(&mut self, metrics: &Metrics) {
        let mut label = String::<8>::new();
        if let Some(degrees) = metrics.temperature {
            let _ = write!(label, "{degrees}°");
        } else {
            let _ = label.push_str("--");
        }
        self.icon(72, 1, &icons::THERMOMETER);
        self.metric_text(80, &label);

        label.clear();
        if let Some(percent) = metrics.cpu_percent {
            let _ = write!(label, "{percent}%");
        } else {
            let _ = label.push_str("--");
        }
        self.icon(100, 1, &icons::CPU);
        self.metric_text(108, &label);
    }

    fn metric_text(&mut self, x: i32, label: &str) {
        let style = MonoTextStyle::new(&FONT_5X8, BinaryColor::On);
        let _ = Text::with_baseline(label, Point::new(x, 1), style, Baseline::Top).draw(self);
    }

    fn errors(&mut self, error: Option<&str>) {
        let Some(error) = error else {
            self.icon(2, 1, &icons::OK);
            return;
        };
        self.icon(2, 1, &icons::WARNING);
        let mut line = String::<TEXT_COLUMNS>::new();
        let mut y = 12_i32;
        for word in error.split_ascii_whitespace() {
            if line.len().saturating_add(word.len()).saturating_add(1) > TEXT_COLUMNS
                && !line.is_empty()
            {
                self.text(2, y, &line);
                line.clear();
                y = y.saturating_add(10);
            }
            if !line.is_empty() {
                let _ = line.push(' ');
            }
            for ch in word.chars() {
                if line.push(ch).is_err() {
                    self.text(2, y, &line);
                    line.clear();
                    y = y.saturating_add(10);
                    let _ = line.push(ch);
                }
            }
        }
        self.text(2, y, &line);
    }

    fn text(&mut self, x: i32, y: i32, text: &str) {
        let style = MonoTextStyle::new(&FONT_6X10, BinaryColor::On);
        let _ = Text::with_baseline(text, Point::new(x, y), style, Baseline::Top).draw(self);
    }

    fn status_icon(&mut self, x: i32, y: i32, symbol: &[u8; 10], badge: [u8; 5]) {
        self.bitmap(x, y, 7, symbol);
        self.bitmap(x.saturating_add(7), y.saturating_add(3), 5, &badge);
    }

    fn icon(&mut self, x: i32, y: i32, rows: &[u8; 8]) {
        self.bitmap(x, y, 8, rows);
    }

    fn bitmap(&mut self, x: i32, y: i32, width: u32, rows: &[u8]) {
        let pixels = (y..).zip(rows).flat_map(|(y, &row)| {
            (x..).zip((0..width).rev()).filter_map(move |(x, bit)| {
                (row & 1_u8.rotate_left(bit) != 0)
                    .then_some(Pixel(Point::new(x, y), BinaryColor::On))
            })
        });
        let _ = self.draw_iter(pixels);
    }

    fn line(&mut self, from: Point, to: Point) {
        let _ = Line::new(from, to)
            .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
            .draw(self);
    }

    fn bar(&mut self, x: i32, rate: u32, peak: u32) {
        if rate != 0 {
            let height = u64::from(rate)
                .saturating_mul(GRAPH_HEIGHT)
                .checked_div(u64::from(peak))
                .and_then(|height| i32::try_from(height).ok())
                .unwrap_or(0)
                .max(1);
            self.line(
                Point::new(x, 62),
                Point::new(x, 63_i32.saturating_sub(height)),
            );
        }
    }
}

impl OriginDimensions for Frame {
    fn size(&self) -> Size {
        Size::new(u32::from(coordinate(WIDTH)), u32::from(coordinate(HEIGHT)))
    }
}

impl DrawTarget for Frame {
    type Color = BinaryColor;
    type Error = Infallible;

    fn draw_iter<I>(&mut self, pixels: I) -> Result<(), Self::Error>
    where
        I: IntoIterator<Item = Pixel<Self::Color>>,
    {
        for Pixel(point, color) in pixels {
            let (Ok(x), Ok(y)) = (usize::try_from(point.x), usize::try_from(point.y)) else {
                continue;
            };
            if let Some(column) = self
                .0
                .get_mut(y / PAGE_HEIGHT)
                .and_then(|page| page.get_mut(x))
            {
                let bit = 1_u8.rotate_left(u32::from(coordinate(y % PAGE_HEIGHT)));
                match color {
                    BinaryColor::On => *column |= bit,
                    BinaryColor::Off => *column &= !bit,
                }
            }
        }
        Ok(())
    }
}

fn rate_label(bits_per_second: u32) -> String<7> {
    let mut label = String::new();
    match bits_per_second {
        1_000_000_000.. => write!(label, "{}Gb/s", bits_per_second / 1_000_000_000),
        10_000_000.. => write!(label, "{}Mb/s", bits_per_second / 1_000_000),
        1_000_000.. => write!(
            label,
            "{}.{}Mb/s",
            bits_per_second / 1_000_000,
            bits_per_second / 100_000 % 10
        ),
        1_000.. => write!(label, "{}kb/s", bits_per_second / 1_000),
        _ => write!(label, "{bits_per_second}b/s"),
    }
    .ok();
    label
}
