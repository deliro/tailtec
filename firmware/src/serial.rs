use esp_hal::Async;

#[cfg(not(feature = "headless-xiao"))]
pub type Serial<'a> = Option<esp_hal::uart::UartRx<'a, Async>>;

#[cfg(feature = "headless-xiao")]
pub type Serial<'a> = Option<UsbRx<'a>>;

#[cfg(feature = "headless-xiao")]
use core::convert::Infallible;
#[cfg(feature = "headless-xiao")]
use embedded_io_async::{Read, ReadExactError};
#[cfg(feature = "headless-xiao")]
use esp_hal::{
    peripherals::USB_DEVICE,
    usb::usb_serial_jtag::{UsbSerialJtag, UsbSerialJtagRx},
};

#[cfg(feature = "headless-xiao")]
pub struct UsbRx<'a> {
    port: UsbSerialJtagRx<'a, Async>,
    admin: crate::admin::UsbInput,
}

#[cfg(feature = "headless-xiao")]
impl<'a> UsbRx<'a> {
    pub fn new(device: USB_DEVICE<'a>) -> Self {
        let (rx, _) = UsbSerialJtag::new(device).into_async().split();
        Self {
            port: rx,
            admin: crate::admin::UsbInput::default(),
        }
    }

    #[allow(
        clippy::unnecessary_wraps,
        reason = "The shared command parser also uses fallible UART reads."
    )]
    pub fn read_buffered(&mut self, data: &mut [u8]) -> Result<usize, Infallible> {
        Ok(if data.is_empty() {
            0
        } else {
            self.port.drain_rx_fifo(data)
        })
    }

    pub async fn command_byte(&mut self) -> u8 {
        loop {
            let mut input = [0];
            let bytes = if let Some(deadline) = self.admin.deadline() {
                if embassy_time::Instant::now() >= deadline {
                    self.admin.expire();
                    continue;
                }
                let Ok(bytes) =
                    embassy_time::with_deadline(deadline, self.port.read(&mut input)).await
                else {
                    self.admin.expire();
                    continue;
                };
                bytes
            } else {
                self.port.read(&mut input).await
            };
            match bytes {
                Ok(1) => {
                    let [byte] = input;
                    if let Some(legacy) = self.admin.byte(byte)
                        && cfg!(feature = "xiao-legacy-diagnostics")
                    {
                        return legacy;
                    }
                }
                Ok(_) => (),
            }
            // A host sending continuously must leave time for the proxy.
            embassy_futures::yield_now().await;
        }
    }

    pub async fn read_exact_async(
        &mut self,
        data: &mut [u8],
    ) -> Result<(), ReadExactError<Infallible>> {
        self.port.read_exact(data).await
    }
}

#[cfg(all(feature = "headless-xiao", not(feature = "xiao-legacy-diagnostics")))]
#[embassy_executor::task]
pub async fn run_admin(mut rx: UsbRx<'static>) {
    let _ = rx.command_byte().await;
}
