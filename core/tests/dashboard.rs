#![allow(
    clippy::disallowed_macros,
    reason = "Host regression assertions may panic."
)]

#[path = "../../firmware/src/dashboard.rs"]
mod dashboard;

use dashboard::{HISTORY_LEN, History, Page, Screen};

#[test]
fn waking_shows_status_and_a_short_press_while_awake_switches_page() {
    let mut screen = Screen::new(0, false);
    assert!(screen.visible_page(59_999) == Some(Page::Status));
    assert!(screen.visible_page(60_000).is_none());
    assert!(!screen.poll(61_000, true));
    assert!(!screen.poll(61_020, true));
    assert!(screen.visible_page(61_020) == Some(Page::Status));
    assert!(!screen.poll(61_040, false));
    assert!(!screen.poll(61_060, false));
    assert!(screen.visible_page(61_060) == Some(Page::Status));
    assert!(!screen.poll(70_000, true));
    assert!(!screen.poll(70_020, true));
    assert!(!screen.poll(70_040, false));
    assert!(!screen.poll(70_060, false));
    assert!(screen.visible_page(129_999) == Some(Page::Errors));
    assert!(screen.visible_page(130_000).is_none());
}

#[test]
fn long_hold_opens_setup_once_and_does_not_switch_on_release() {
    let mut screen = Screen::new(0, true);
    assert!(!screen.poll(2_000, true));
    assert!(!screen.poll(4_000, false));
    assert!(!screen.poll(4_020, false));
    assert!(!screen.poll(4_030, true));
    assert!(!screen.poll(4_040, false));
    assert!(!screen.poll(4_060, false));
    assert!(screen.visible_page(4_060) == Some(Page::Status));
    assert!(!screen.poll(4_100, true));
    assert!(!screen.poll(4_120, true));
    assert!(!screen.poll(6_099, true));
    assert!(screen.poll(6_100, true));
    assert!(!screen.poll(6_120, true));
    assert!(!screen.poll(6_140, false));
    assert!(!screen.poll(6_160, false));
    assert!(screen.visible_page(6_160) == Some(Page::Status));
}

#[test]
fn setup_credentials_can_be_woken_after_the_display_sleeps() {
    let mut screen = Screen::new(0, false);
    screen.show_setup(15_000);
    assert!(screen.visible_page(74_999) == Some(Page::Status));
    assert!(screen.visible_page(75_000).is_none());
    assert!(!screen.poll(80_000, true));
    assert!(!screen.poll(80_020, true));
    assert!(!screen.poll(80_100, false));
    assert!(!screen.poll(80_120, false));
    assert!(screen.visible_page(80_120) == Some(Page::Status));
}

#[test]
fn sampling_normalizes_elapsed_time_and_counter_rollover() {
    let mut history = History::new(0, (u32::MAX - 499, 50));
    assert!(!history.due(999));
    assert!(history.due(1_000));
    assert!(history.sample(1_250, (750, 2_550)));
    assert_eq!(history.latest(), (8_000, 16_000));
    assert!(!history.due(1_999));
    assert!(history.due(2_000));
    assert!(history.sample(2_000, (1_500, 4_050)));
    assert_eq!(history.latest(), (8_000, 16_000));
}

#[test]
fn history_wraps_while_screen_is_asleep_and_stops_changing_at_idle() {
    let screen = Screen::new(0, false);
    let mut history = History::new(0, (0, 0));
    for second in 1_u32..=32 {
        assert!(history.sample(u64::from(second) * 1_000, (second * second, 0)));
    }
    assert!(screen.visible_page(62_000).is_none());
    assert_eq!(history.samples().count(), HISTORY_LEN);
    assert_eq!(history.samples().next(), Some((40, 0)));
    assert_eq!(history.samples().last(), Some((504, 0)));
    for second in 33_u64..63 {
        assert!(history.sample(second * 1_000, (1_024, 0)));
    }
    assert_eq!(history.samples().last(), Some((0, 0)));
    assert!(!history.sample(63_000, (1_024, 0)));
}
