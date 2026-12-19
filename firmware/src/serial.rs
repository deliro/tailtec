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
pub struct UsbRx<'a>(UsbSerialJtagRx<'a, Async>);

#[cfg(feature = "headless-xiao")]
impl<'a> UsbRx<'a> {
    pub fn new(device: USB_DEVICE<'a>) -> Self {
        let (rx, _) = UsbSerialJtag::new(device).into_async().split();
        Self(rx)
    }

    #[allow(
        clippy::unnecessary_wraps,
        reason = "The shared command parser also uses fallible UART reads."
    )]
    pub fn read_buffered(&mut self, data: &mut [u8]) -> Result<usize, Infallible> {
        Ok(if data.is_empty() {
            0
        } else {
            self.0.drain_rx_fifo(data)
        })
    }

    pub async fn read_async(&mut self, data: &mut [u8]) -> Result<usize, Infallible> {
        self.0.read(data).await
    }

    pub async fn read_exact_async(
        &mut self,
        data: &mut [u8],
    ) -> Result<(), ReadExactError<Infallible>> {
        self.0.read_exact(data).await
    }
}
