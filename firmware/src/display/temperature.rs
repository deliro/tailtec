use esp_hal::{
    delay::Delay,
    efuse::{TEMP_CALIB, block_version, read_field_le},
    peripherals::{RTC_CNTL, SENS},
    time::{Duration, Instant},
};

const SAR_ADC: u8 = 0x69;
const HOST: u8 = 1;
const TSENS_DAC_REGISTER: u8 = 6;
const DEFAULT_DAC: u8 = 15;

pub(super) fn read_celsius() -> Option<i32> {
    let (raw, offset) = critical_section::with(|_| sample())?;
    let calibration = if block_version().0 == 1 {
        let raw = read_field_le::<u16>(TEMP_CALIB);
        let magnitude = i32::from(raw & 0xff);
        if raw & 0x100 == 0 {
            magnitude
        } else {
            magnitude.saturating_neg()
        }
    } else {
        0
    };
    // ESP-IDF conversion and eFuse correction in units of 1/10,000 °C.
    let degrees = i32::from(raw)
        .saturating_mul(4386)
        .saturating_sub(offset.saturating_mul(278_800))
        .saturating_sub(205_200)
        .saturating_sub(calibration.saturating_mul(1000))
        .saturating_add(5000)
        .div_euclid(10_000);
    (-40..=125).contains(&degrees).then_some(degrees)
}

#[expect(unsafe_code, reason = "ESP32-S3 TSENS is missing from esp-hal 1.2.2")]
fn sample() -> Option<(u8, i32)> {
    unsafe extern "C" {
        fn esp_rom_regi2c_read_mask(block: u8, host: u8, register: u8, msb: u8, lsb: u8) -> u8;
        fn esp_rom_regi2c_write_mask(
            block: u8,
            host: u8,
            register: u8,
            msb: u8,
            lsb: u8,
            value: u8,
        );
    }
    let sens = SENS::regs();
    let control = sens.sar_tsens_ctrl();
    let before = control.read();
    if before.sar_tsens_dump_out().bit_is_set() {
        return None;
    }
    let power = sens.sar_tsens_ctrl2();
    let power_before = power.read().sar_tsens_xpd_force().bits();
    let gate = sens.sar_peri_clk_gate_conf();
    let gate_before = gate.read().tsens_clk_en().bit();
    let clock = RTC_CNTL::regs().clk_conf();
    let clock_before = clock.read().dig_clk8m_en().bit();
    clock.modify(|_, w| w.dig_clk8m_en().set_bit());
    gate.modify(|_, w| w.tsens_clk_en().set_bit());

    // SAFETY: The ROM functions access the documented four-bit TSENS DAC
    // field. The caller holds a critical section across the read and restore.
    let dac = unsafe { esp_rom_regi2c_read_mask(SAR_ADC, HOST, TSENS_DAC_REGISTER, 3, 0) };
    let offset = match dac {
        10 => Some(2),
        11 => Some(1),
        DEFAULT_DAC => Some(0),
        7 => Some(-1),
        5 => Some(-2),
        _ => None,
    };
    if offset.is_none() {
        // SAFETY: DEFAULT_DAC is the documented -10 to 80 °C setting.
        unsafe {
            esp_rom_regi2c_write_mask(SAR_ADC, HOST, TSENS_DAC_REGISTER, 3, 0, DEFAULT_DAC);
        }
    }
    control.modify(|_, w| w.sar_tsens_power_up_force().set_bit());
    // SAFETY: One is the documented software power setting for TSENS.
    power.modify(|_, w| unsafe { w.sar_tsens_xpd_force().bits(1) });
    control.modify(|_, w| w.sar_tsens_power_up().set_bit());
    if !clock_before
        || !gate_before
        || before.sar_tsens_power_up().bit_is_clear()
        || offset.is_none()
    {
        Delay::new().delay_micros(300);
    }

    control.modify(|_, w| w.sar_tsens_dump_out().set_bit());
    let started = Instant::now();
    let ready = loop {
        if control.read().sar_tsens_ready().bit_is_set() {
            break true;
        }
        if started.elapsed() >= Duration::from_micros(200) {
            break false;
        }
    };
    control.modify(|_, w| w.sar_tsens_dump_out().clear_bit());
    let raw = ready.then(|| control.read().sar_tsens_out().bits());
    control.modify(|_, w| {
        w.sar_tsens_power_up()
            .bit(before.sar_tsens_power_up().bit())
            .sar_tsens_power_up_force()
            .bit(before.sar_tsens_power_up_force().bit())
    });
    // SAFETY: Restore the field value read from this same register.
    power.modify(|_, w| unsafe { w.sar_tsens_xpd_force().bits(power_before) });
    if offset.is_none() {
        // SAFETY: Restore the four-bit value returned by the masked ROM read.
        unsafe { esp_rom_regi2c_write_mask(SAR_ADC, HOST, TSENS_DAC_REGISTER, 3, 0, dac) };
    }
    gate.modify(|_, w| w.tsens_clk_en().bit(gate_before));
    clock.modify(|_, w| w.dig_clk8m_en().bit(clock_before));
    raw.map(|raw| (raw, offset.unwrap_or_default()))
}
