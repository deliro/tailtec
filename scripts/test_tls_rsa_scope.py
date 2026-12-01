"""Host regression tests for the station queue guard and TLS error classification."""

from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
RADIO = ROOT / "vendor/esp-radio/src/wifi/mod.rs"
CONTROL = ROOT / "firmware/src/control.rs"

RADIO_STUBS = """
use std::collections::VecDeque;
use std::sync::Mutex;
use std::task::Waker;

struct NonReentrantMutex<T>(Mutex<T>);
impl<T> NonReentrantMutex<T> {
    const fn new(value: T) -> Self { Self(Mutex::new(value)) }
    fn with<U>(&self, operation: impl FnOnce(&mut T) -> U) -> U {
        operation(&mut self.0.lock().expect("fixture queue lock"))
    }
}

struct NoopRawMutex;
impl NoopRawMutex {
    const fn new() -> Self { Self }
}

struct GenericAtomicWaker<T>(T);
impl<T> GenericAtomicWaker<T> {
    const fn new(value: T) -> Self { Self(value) }
    fn wake(&self) {}
    fn register(&self, _: &Waker) {}
}

#[derive(Debug, PartialEq, Eq)]
struct PacketBuffer(u8);

#[derive(Debug)]
enum WifiError { OutOfMemory }
"""

RADIO_CASES = """
#[test]
fn queue_restores_capacity_after_rsa_error_and_success() {
    DATA_QUEUE_RX_STA.with(|queue| {
        queue.change_capacity(24).unwrap();
        for packet in 1..=5 { queue.push_back(PacketBuffer(packet)).unwrap(); }
    });
    DATA_QUEUE_RX_AP.with(|queue| queue.change_capacity(24).unwrap());

    let verify = || -> Result<(), &'static str> {
        let _limit = try_limit_station_rx_queue(3).unwrap();
        assert!(try_limit_station_rx_queue(10).is_none());
        DATA_QUEUE_RX_STA.with(|queue| {
            assert_eq!(queue.len(), 5);
            assert_eq!(queue.push_back(PacketBuffer(6)), Err(PacketBuffer(6)));
            for packet in 1..=3 {
                assert_eq!(queue.pop_front(), Some(PacketBuffer(packet)));
            }
            assert_eq!(queue.push_back(PacketBuffer(7)), Ok(()));
            assert_eq!(queue.push_back(PacketBuffer(8)), Err(PacketBuffer(8)));
        });
        DATA_QUEUE_RX_AP.with(|queue| {
            for packet in 1..=5 { queue.push_back(PacketBuffer(packet)).unwrap(); }
        });
        Err("signature failed")
    };
    assert_eq!(verify(), Err("signature failed"));
    DATA_QUEUE_RX_STA.with(|queue| queue.push_back(PacketBuffer(9)).unwrap());
    let limit = try_limit_station_rx_queue(3).unwrap();
    drop(limit);
    DATA_QUEUE_RX_STA.with(|queue| queue.push_back(PacketBuffer(10)).unwrap());
}
"""

CLASSIFICATION_STUBS = """
enum TlsError { OutOfMemory, InvalidCertificate, InvalidSignature, InternalError }
struct ServerVerifier(bool);
impl ServerVerifier {
    fn rsa_memory_rejected(&self) -> bool { self.0 }
}
struct Provider { verifier: ServerVerifier }
"""

CLASSIFICATION_CASES = """
#[test]
fn only_verifier_guard_oom_is_eligible_for_retry() {
    assert!(matches!(classify(TlsError::OutOfMemory, true), TlsHandshakeFailure::RsaMemory));
    for (error, marked) in [
        (TlsError::OutOfMemory, false),
        (TlsError::InvalidCertificate, true),
        (TlsError::InvalidSignature, true),
        (TlsError::InternalError, true),
    ] {
        assert!(matches!(classify(error, marked), TlsHandshakeFailure::Other("TLS")));
    }
}
"""


class RsaScopeTests(unittest.TestCase):
    def test_firmware_and_driver_source(self):
        radio = RADIO.read_text()
        start = radio.index("struct PacketQueue {")
        end = radio.index("/// Common errors.", start)
        actual_radio = radio[start:end]

        control = CONTROL.read_text()
        start = control.index("enum TlsHandshakeFailure {")
        end = control.index("async fn open_tls(", start)
        actual_error = control[start:end]
        start = control.index("            if matches!(error, TlsError::OutOfMemory)", end)
        end = control.index("\n        })?;", start)
        actual_classifier = control[start:end]

        # Compile the shipping source slices with host substitutes for the HAL
        # mutex, packet handle, and TLS provider. Their implementations need Xtensa.
        fixture = (
            RADIO_STUBS + actual_radio + RADIO_CASES
            + CLASSIFICATION_STUBS + actual_error
            + "fn classify(error: TlsError, marked: bool) -> TlsHandshakeFailure {\n"
            + "    let provider = Provider { verifier: ServerVerifier(marked) };\n"
            + actual_classifier + "\n}\n" + CLASSIFICATION_CASES
        )
        with tempfile.TemporaryDirectory(prefix="tailtec-rsa-scope-") as work:
            source = Path(work) / "fixture.rs"
            binary = Path(work) / "fixture"
            source.write_text(fixture)
            subprocess.run(
                ["rustc", "+stable", "--edition=2024", "--test", "-Adead_code", str(source), "-o", str(binary)],
                check=True,
            )
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
