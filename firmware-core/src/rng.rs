//! Hardware TRNG entropy for key material. ESP-IDF only guarantees `esp_fill_random` is truly
//! random while Bluetooth, Wi-Fi or the chip's own noise source is on. crypto-core never draws its
//! own randomness for the seed, callers supply it.

/// 128 bits of hardware-TRNG entropy -- a 12-word mnemonic's worth. Call it before the ADC or
/// Bluetooth is set up.
pub fn device_entropy_128() -> [u8; 16] {
    let mut buf = [0u8; 16];
    fill_with_noise_source(&mut buf);
    buf
}

/// 256 bits of hardware-TRNG entropy -- a 24-word mnemonic's worth. Call it before the ADC or
/// Bluetooth is set up.
pub fn device_entropy_256() -> [u8; 32] {
    let mut buf = [0u8; 32];
    fill_with_noise_source(&mut buf);
    buf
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
fn fill_with_noise_source(buf: &mut [u8]) {
    use esp_idf_svc::sys::{self, periph_module_t_PERIPH_SARADC_MODULE as SARADC};

    // The bootloader leaves the ADC in reset, and up to ESP-IDF v5.5.7 `bootloader_random_enable`
    // doesn't release it, so no noise would reach the RNG (espressif/esp-idf@b5a19f2).
    unsafe {
        sys::periph_module_enable(SARADC);
        sys::bootloader_random_enable();
    }
    // `esp_fill_random` only waits between reads, so drop the first ones while the noise mixes in.
    fill(&mut [0u8; 32]);
    fill(buf);
    unsafe {
        sys::bootloader_random_disable();
        sys::periph_module_disable(SARADC);
    }
}

/// Enough on its own for salts and nonces: they only have to differ, not stay secret.
fn fill(buf: &mut [u8]) {
    unsafe {
        esp_idf_svc::sys::esp_fill_random(buf.as_mut_ptr().cast(), buf.len());
    }
}
