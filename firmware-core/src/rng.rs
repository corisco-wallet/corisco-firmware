//! Hardware TRNG entropy for key material. ESP-IDF only guarantees `esp_fill_random` is truly
//! random while Bluetooth, Wi-Fi or the chip's own noise source is on. crypto-core never draws its
//! own randomness for the seed, callers supply it.

use esp_idf_svc::sys;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// 128 bits of hardware-TRNG entropy -- a 12-word mnemonic's worth. Call it before the ADC or
/// Bluetooth is set up.
pub fn device_entropy_128() -> [u8; 16] {
    let mut buf = [0u8; 16];
    buf.copy_from_slice(&noise_source_entropy()[..16]);
    buf
}

/// 256 bits of hardware-TRNG entropy -- a 24-word mnemonic's worth. Call it before the ADC or
/// Bluetooth is set up.
pub fn device_entropy_256() -> [u8; 32] {
    *noise_source_entropy()
}

/// A random 16-byte salt (for `seed_lock`'s KDF salt).
pub fn random_salt_16() -> [u8; 16] {
    let mut buf = [0u8; 16];
    fill(&mut buf);
    buf
}

/// A random 12-byte AES-GCM nonce (for `seed_lock`'s ciphertext nonce).
pub fn random_nonce_12() -> [u8; 12] {
    let mut buf = [0u8; 12];
    fill(&mut buf);
    buf
}

/// The noise source takes over the ADC, so ESP-IDF forbids it once the ADC or Bluetooth is in use.
fn noise_source_entropy() -> Zeroizing<[u8; 32]> {
    use sys::periph_module_t_PERIPH_SARADC_MODULE as SARADC;

    // The bootloader leaves the ADC in reset, and up to ESP-IDF v5.5.7 `bootloader_random_enable`
    // doesn't release it, so no noise would reach the RNG (espressif/esp-idf@b5a19f2).
    unsafe {
        sys::periph_module_enable(SARADC);
        sys::bootloader_random_enable();
    }
    // Only about three ADC samples land between two 32-bit reads, each worth as little as a third of
    // a bit, so hash 4 KiB of reads (about 25 ms) instead of trusting single ones.
    let mut hasher = Sha256::new();
    let mut chunk = Zeroizing::new([0u8; 256]);
    for _ in 0..16 {
        fill(&mut *chunk);
        hasher.update(&*chunk);
    }
    unsafe {
        sys::bootloader_random_disable();
        sys::periph_module_disable(SARADC);
    }
    Zeroizing::new(hasher.finalize().into())
}

/// Enough on its own for salts and nonces: they only have to differ, not stay secret.
fn fill(buf: &mut [u8]) {
    unsafe {
        sys::esp_fill_random(buf.as_mut_ptr().cast(), buf.len());
    }
}
