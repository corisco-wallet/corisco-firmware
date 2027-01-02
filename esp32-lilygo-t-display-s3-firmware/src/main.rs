//! LilyGo T-Display-S3 firmware: unlocks the seed through the on-screen flow, then serves BLE
//! signing requests gated by on-device confirmation.

mod battery;
mod display;
mod power;
mod touch;
mod ui;
mod worker;

use firmware_core::{ble, platform, storage};

// `AppWindow`, generated from src/ui/app.slint by build.rs.
slint::include_modules!();

use esp_idf_svc::hal::peripherals::Peripherals;
use esp_idf_svc::log::EspLogger;
use log::info;
use std::sync::atomic::AtomicBool;
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

/// Sized for `boot-selftest`: ~2.4x the measured peak (~20KB) of key derivation + FROST self-test,
/// and fits the ~76KB largest internal block left at this point (128KB never did).
const BOOT_WORKER_STACK: usize = 48 * 1024;

/// Reported to the app over BLE; never reuse a model id for different hardware.
const MODEL_ID: u16 = 1;
const MODEL_NAME: &str = "Corisco T-Display-S3";

/// A tap meant for the previous screen must not answer a prompt or warning that just replaced it.
const PROMPT_TAP_GUARD: Duration = Duration::from_millis(500);

/// "9,999,999,999": anything longer needs the smaller text to fit the screen.
const LONGEST_LARGE_AMOUNT: usize = 13;

const HOME_SCREEN: i32 = 3;
const PAIRING_SCREEN: i32 = 7;

fn main() -> anyhow::Result<()> {
    esp_idf_svc::sys::link_patches();
    EspLogger::initialize_default();

    let peripherals = Peripherals::take()?;
    let nvs = esp_idf_svc::nvs::EspDefaultNvsPartition::take()?;

    let mut power_button = power::PowerButton::new(peripherals.pins.gpio14)?;
    power::on_boot(&power_button);

    info!("esp32-lilygo-t-display-s3-firmware: boot ok, bringing up the display...");

    let display = match display::Display::new() {
        Ok(disp) => Some(disp),
        Err(e) => {
            log::error!("display: init failed: {e:?}");
            None
        }
    };
    let mut touch = match touch::Touch::new(
        peripherals.i2c0,
        peripherals.pins.gpio18,
        peripherals.pins.gpio17,
        peripherals.pins.gpio16,
        peripherals.pins.gpio21,
    ) {
        Ok(t) => Some(t),
        Err(e) => {
            log::error!("touch: init failed: {e:?}");
            None
        }
    };

    let mut window = None;
    let mut app_ui = None;
    let mut storage_handle: Option<std::rc::Rc<storage::Storage>> = None;
    let onboarded_roots = if let (Some(display), Some(touch)) = (display.as_ref(), touch.as_mut()) {
        let w = platform::EspPlatform::init(display::WIDTH, display::HEIGHT);
        let storage = std::rc::Rc::new(storage::Storage::init(nvs.clone()).expect("NVS storage should initialize"));
        let already_provisioned = storage.is_provisioned().unwrap_or(false);
        info!("ui: starting {} flow", if already_provisioned { "unlock" } else { "onboarding" });
        let result = match ui::run_onboarding_or_unlock(
            &w,
            display,
            touch,
            &mut power_button,
            storage.clone(),
            already_provisioned,
        ) {
            Ok((ui, seed)) => {
                let roots = ui::run_with_spinner(&ui, &w, display, &mut power_button, BOOT_WORKER_STACK, move || {
                    let roots = corisco_crypto_core::SparkKeyRoots::from_seed(&seed, 0)
                        .expect("key derivation should not fail for this seed");
                    #[cfg(feature = "boot-selftest")]
                    {
                        firmware_core::selftest::bench_sha512_single_block();
                        firmware_core::selftest::frost_self_test(&roots)
                            .expect("FROST self-test should produce a valid signature");
                    }
                    roots
                });
                app_ui = Some(ui);
                Some(roots)
            }
            Err(e) => {
                log::error!("ui: onboarding/unlock flow failed: {e:?}");
                None
            }
        };
        window = Some(w);
        storage_handle = Some(storage);
        result
    } else {
        None
    };

    // Never sign without a real onboarded seed: halt rather than fall back to any key.
    let Some(roots) = onboarded_roots else {
        log::error!("no onboarded seed available (display/touch unavailable, or the onboarding/unlock flow failed) -- halting rather than signing with a fake key");
        halt(&mut power_button);
    };
    let identity_pubkey = roots.identity.public_key_compressed();
    info!("identity pubkey: {}", hex::encode(identity_pubkey));

    // Only after onboarding: creating a wallet uses the ADC as a noise source (see `firmware_core::rng`).
    let mut battery = battery::Battery::new(peripherals.adc1, peripherals.pins.gpio4)
        .inspect_err(|e| log::error!("battery: ADC init failed, hiding indicator: {e:?}"))
        .ok();

    info!(
        "heap before BLE spawn: free={} largest_free_block={}",
        unsafe { esp_idf_svc::sys::esp_get_free_heap_size() },
        unsafe { esp_idf_svc::sys::heap_caps_get_largest_free_block(esp_idf_svc::sys::MALLOC_CAP_INTERNAL,) }
    );
    let (passkey_tx, passkey_rx) = mpsc::channel();
    let (confirm_tx, confirm_rx) = mpsc::channel::<ble::Confirmation>();
    let (work_tx, work_rx) = mpsc::channel::<ble::DeferredRequest>();
    let (status_tx, status_rx) = mpsc::channel::<ble::BleStatus>();
    let (pairing_done_tx, pairing_done_rx) = mpsc::channel::<()>();
    // Shared with the BLE thread so the Options toggle applies to the next `Sign`, no reboot.
    // An unset value already reads as `true`; a read error falls back to prompting so it can't
    // silently override a user who turned blind signing off.
    let blind_signing =
        Arc::new(AtomicBool::new(storage_handle.as_ref().and_then(|s| s.get_blind_signing().ok()).unwrap_or(false)));
    // 16KB: the default stack crashes BT controller init (a misleading spinlock assertion), and a
    // bigger one eats into the ~90-100KB a live BLE connection needs from tight internal RAM.
    {
        let blind_signing = blind_signing.clone();
        std::thread::Builder::new()
            .stack_size(16384)
            .spawn(move || {
                let device_info = ble::DeviceInfo::new(MODEL_ID, MODEL_NAME, env!("CARGO_PKG_VERSION"));
                if let Err(e) = ble::run(
                    roots,
                    passkey_tx,
                    confirm_tx,
                    work_tx,
                    status_tx,
                    blind_signing,
                    pairing_done_tx,
                    device_info,
                ) {
                    log::error!("ble: run failed: {e:?}");
                }
            })
            .expect("failed to spawn BLE thread");
    }

    match (window, app_ui, display.as_ref(), touch.as_mut(), storage_handle) {
        (Some(window), Some(ui), Some(display), Some(touch), Some(storage)) => {
            let pending = std::rc::Rc::new(PendingPrompt::new(None));
            {
                let pending = pending.clone();
                let ui_weak = ui.as_weak();
                ui.on_prompt_accept_pressed(move || {
                    let Some(ui) = ui_weak.upgrade() else { return };
                    answer_prompt(&ui, &pending, true);
                });
            }
            {
                let pending = pending.clone();
                let ui_weak = ui.as_weak();
                ui.on_prompt_decline_pressed(move || {
                    let Some(ui) = ui_weak.upgrade() else { return };
                    answer_prompt(&ui, &pending, false);
                });
            }

            show_identity(&ui, &identity_pubkey);
            ui.set_model_name(MODEL_NAME.into());
            let options = ui::Options::install(&ui, storage, identity_pubkey, blind_signing);

            ui.set_battery_visible(battery.is_some());
            update_battery(&ui, battery.as_mut());
            // Only now is the loop about to poll touch; until here the Loading screen was up.
            ui.set_screen(3);
            let mut last_position = None;
            loop {
                update_battery(&ui, battery.as_mut());

                platform::dispatch_touch(&window, touch, &mut last_position);
                slint::platform::update_timers_and_animations();
                platform::render_frame(&window, display);

                if let Some(prompt) = pending.borrow_mut().as_mut() {
                    prompt.note_rendered(&ui);
                }

                // After the render, so the Working screen is drawn before slow crypto or a reboot.
                options.poll(&ui, &window, display, &mut power_button);

                if power_button.long_pressed() {
                    // Answer a pending confirmation so the app isn't left waiting.
                    if let Some(prompt) = pending.take() {
                        prompt.confirmation.dismiss();
                    }
                    power::power_off(&ui, &window, display, &power_button);
                }

                close_expired_prompt(&ui, &pending);

                if let Ok(ble::PasskeyDisplay { passkey }) = passkey_rx.try_recv() {
                    options.abort();
                    ui.set_pairing_passkey(format!("{passkey:06}").into());
                    ui.set_screen(PAIRING_SCREEN);
                }

                if let Ok(status) = status_rx.try_recv() {
                    ui.set_ble_connected(matches!(status, ble::BleStatus::Connected));
                }

                // Only from the pairing screen, so a late signal can't steal another screen.
                if pairing_done_rx.try_recv().is_ok() && ui.get_screen() == PAIRING_SCREEN {
                    ui.set_screen(pending.borrow().as_ref().map_or(HOME_SCREEN, Prompt::screen));
                }

                if let Ok(confirmation) = confirm_rx.try_recv() {
                    if confirmation.is_live() {
                        options.abort();
                        show_prompt(&ui, &pending, confirmation);
                    }
                }

                // Blocks the render loop briefly (worst case ~0.5s for a FROST commit).
                if let Ok(req) = work_rx.try_recv() {
                    ble::run_deferred(req);
                }

                esp_idf_svc::hal::delay::FreeRtos::delay_ms(20);
            }
        }
        _ => halt(&mut power_button),
    }
}

struct Prompt {
    confirmation: ble::Confirmation,
    received: Instant,
    /// Set once the prompt has actually been drawn: deferred work can delay that by ~0.5s.
    visible_since: Option<Instant>,
}

impl Prompt {
    fn screen(&self) -> i32 {
        match self.confirmation {
            ble::Confirmation::Sign(_) => 4,
            ble::Confirmation::Login(_) => 14,
            ble::Confirmation::Payment(_) => 21,
            ble::Confirmation::UncheckedClaim(_) => 22,
        }
    }

    fn note_rendered(&mut self, ui: &AppWindow) {
        if ui.get_screen() == self.screen() {
            self.visible_since.get_or_insert_with(Instant::now);
        }
    }

    fn accepts_taps(&self) -> bool {
        self.visible_since.is_some_and(|t| t.elapsed() >= PROMPT_TAP_GUARD)
    }

    fn timed_out(&self) -> bool {
        self.confirmation.timeout().is_some_and(|timeout| self.received.elapsed() >= timeout)
    }
}

type PendingPrompt = std::cell::RefCell<Option<Prompt>>;

fn show_prompt(ui: &AppWindow, pending: &PendingPrompt, confirmation: ble::Confirmation) {
    match &confirmation {
        ble::Confirmation::Sign(req) => {
            ui.set_sign_leaf_id_short(short_id(&req.leaf_id).into());
            ui.set_sign_fingerprint(fingerprint(&req.message).into());
            // Empty means "not supplied"; the UI falls back to leaf id and fingerprint.
            ui.set_sign_amount_sats(req.amount_sats.map(|a| a.to_string()).unwrap_or_default().into());
            ui.set_sign_destination(req.destination.clone().unwrap_or_default().into());
        }
        ble::Confirmation::Payment(req) => {
            let amount = group_thousands(req.payment.sats);
            ui.set_payment_amount_long(amount.len() > LONGEST_LARGE_AMOUNT);
            ui.set_payment_amount(amount.into());
            ui.set_payment_max_fee(group_thousands(req.payment.max_fee_sats).into());
            let swap = req.payment.max_swap_sats;
            ui.set_payment_max_swap(if swap > 0 { group_thousands(swap) } else { String::new() }.into());
            ui.set_payment_note(displayable(&req.payment.description).into());
            ui.set_payment_code(group_by_four(&req.payment.payment_code).into());
        }
        ble::Confirmation::Login(_) | ble::Confirmation::UncheckedClaim(_) => {}
    }
    let prompt = Prompt { confirmation, received: Instant::now(), visible_since: None };
    ui.set_screen(prompt.screen());
    if let Some(replaced) = pending.replace(Some(prompt)) {
        replaced.confirmation.dismiss();
    }
}

fn answer_prompt(ui: &AppWindow, pending: &PendingPrompt, accept: bool) {
    if pending.borrow().as_ref().is_some_and(|prompt| !prompt.accepts_taps()) {
        return;
    }
    if let Some(prompt) = pending.take() {
        prompt.confirmation.complete(accept);
    }
    // Always Home, never the interrupted screen: a double tap on "Allow" would land on
    // "Erase and reset" if the prompt had interrupted the factory reset.
    ui.set_screen(HOME_SCREEN);
}

fn close_expired_prompt(ui: &AppWindow, pending: &PendingPrompt) {
    let expired = pending.borrow().as_ref().is_some_and(|prompt| !prompt.confirmation.is_live() || prompt.timed_out());
    if !expired {
        return;
    }
    let Some(prompt) = pending.take() else { return };
    if ui.get_screen() == prompt.screen() {
        ui.set_screen(HOME_SCREEN);
    }
    if prompt.confirmation.is_live() {
        prompt.confirmation.dismiss();
    }
}

fn show_identity(ui: &AppWindow, pubkey: &[u8; 33]) {
    let hex = hex::encode(pubkey);
    ui.set_identity_pubkey_short(format!("{}...{}", &hex[..8], &hex[hex.len() - 8..]).into());
    ui.set_identity_pubkey(group_by_four(&hex).into());
}

fn group_by_four(ascii: &str) -> String {
    let groups: Vec<&str> = ascii.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap_or_default()).collect();
    groups.join(" ")
}

fn group_thousands(number: u64) -> String {
    let digits = number.to_string();
    let mut grouped = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index) % 3 == 0 {
            grouped.push(',');
        }
        grouped.push(digit);
    }
    grouped
}

/// The payee's text, cut to one line and to letters the embedded font has.
fn displayable(text: &str) -> String {
    const MAX_LENGTH: usize = 40;
    text.chars().take(MAX_LENGTH).map(|c| if c == ' ' || c.is_ascii_graphic() { c } else { '?' }).collect()
}

fn update_battery(ui: &AppWindow, battery: Option<&mut battery::Battery>) {
    if let Some(status) = battery.and_then(|b| b.poll()) {
        ui.set_battery_percent(status.percent.into());
        ui.set_battery_charging(status.charging);
    }
}

/// Idles without a usable UI; the power button still turns the device off.
fn halt(power_button: &mut power::PowerButton) -> ! {
    loop {
        if power_button.long_pressed() {
            power::deep_sleep(power_button);
        }
        esp_idf_svc::hal::delay::FreeRtos::delay_ms(20);
    }
}

/// Shortens a leaf UUID to fit the confirm screen.
fn short_id(s: &str) -> String {
    if s.len() <= 13 {
        s.to_string()
    } else {
        format!("{}…{}", &s[..6], &s[s.len() - 4..])
    }
}

/// Short hex fingerprint of the signed message, shown when the app sends no amount/destination.
fn fingerprint(message: &[u8]) -> String {
    let h = hex::encode(message);
    if h.len() <= 17 {
        h
    } else {
        format!("{}…{}", &h[..8], &h[h.len() - 8..])
    }
}
