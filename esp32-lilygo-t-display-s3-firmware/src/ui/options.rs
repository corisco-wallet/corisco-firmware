//! Options menu actions after unlock: signing mode, backup verification, PIN change and factory reset.
//!
//! Like onboarding, callbacks only record a `Stage::Pending*`; `poll` runs it after the next render
//! so the Working screen is drawn before slow crypto (or a reboot) starts.

use super::word_entry::WordEntry;
use super::{record_wrong_pin, run_with_spinner, WrongPin, CRYPTO_WORKER_STACK, PIN_LENGTH, WIPED_REASON};
use crate::display::Display;
use crate::power::PowerButton;
use crate::AppWindow;
use corisco_crypto_core::seed_lock::{self, EncryptedSeed, SeedLockError};
use corisco_crypto_core::{mnemonic_gen, SparkKeyRoots};
use esp_idf_svc::hal::delay::FreeRtos;
use firmware_core::storage::Storage;
use firmware_core::{platform, rng};
use slint::platform::software_renderer::MinimalSoftwareWindow;
use slint::ComponentHandle;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;
use zeroize::Zeroizing;

const PIN_SCREEN: i32 = 2;
const WIPED_SCREEN: i32 = 5;
const WORKING_SCREEN: i32 = 6;
const WORD_COUNT_SCREEN: i32 = 8;
const BLIND_SIGNING_WARNING_SCREEN: i32 = 12;
const SIGNING_SCREEN: i32 = 15;
const WALLET_SCREEN: i32 = 16;
const DEVICE_SCREEN: i32 = 18;
const NOTICE_SCREEN: i32 = 20;

const WIPED_NOTICE_MS: u32 = 5000;
/// ~1.6x the measured peak (~12.8KB): BIP32 derivation plus the identity key's scalar multiplication.
const VERIFY_WORKER_STACK: usize = 20 * 1024;

type Seed = Zeroizing<[u8; 64]>;

enum Stage {
    Idle,
    VerifyWordCount,
    VerifyWords(WordEntry),
    CurrentPin,
    NewPin { seed: Seed },
    ConfirmNewPin { seed: Seed, first_pin: Zeroizing<String> },
    PendingVerify { words: Zeroizing<Vec<String>> },
    PendingCheckPin { pin: Zeroizing<String> },
    PendingStorePin { seed: Seed, pin: Zeroizing<String> },
    PendingFactoryReset,
}

impl Stage {
    fn is_pending(&self) -> bool {
        matches!(
            self,
            Stage::PendingVerify { .. }
                | Stage::PendingCheckPin { .. }
                | Stage::PendingStorePin { .. }
                | Stage::PendingFactoryReset
        )
    }
}

struct State {
    stage: Stage,
    pin_buf: Zeroizing<String>,
}

pub struct Options {
    state: RefCell<State>,
    storage: Rc<Storage>,
    identity_pubkey: [u8; 33],
    blind_signing: Arc<AtomicBool>,
    /// The full-width "Turn on" that opens the warning sits over its Confirm button.
    warning_visible_since: Cell<Option<Instant>>,
}

impl Options {
    /// Takes over the PIN pad and word entry callbacks from the onboarding flow.
    pub fn install(
        ui: &AppWindow,
        storage: Rc<Storage>,
        identity_pubkey: [u8; 33],
        blind_signing: Arc<AtomicBool>,
    ) -> Rc<Self> {
        ui.set_blind_signing(blind_signing.load(Ordering::Relaxed));
        let options = Rc::new(Self {
            state: RefCell::new(State { stage: Stage::Idle, pin_buf: Zeroizing::new(String::new()) }),
            storage,
            identity_pubkey,
            blind_signing,
            warning_visible_since: Cell::new(None),
        });
        options.register_callbacks(ui);
        options
    }

    /// Drops any flow in progress, e.g. when a BLE prompt takes over the screen.
    pub fn abort(&self) {
        let mut state = self.state.borrow_mut();
        state.stage = Stage::Idle;
        state.pin_buf.clear();
    }

    /// Runs pending work; call after a frame is rendered.
    pub fn poll(
        &self,
        ui: &AppWindow,
        window: &MinimalSoftwareWindow,
        display: &Display,
        power_button: &mut PowerButton,
    ) {
        self.note_rendered(ui);
        let stage = {
            let mut state = self.state.borrow_mut();
            if !state.stage.is_pending() {
                return;
            }
            std::mem::replace(&mut state.stage, Stage::Idle)
        };
        let next = match stage {
            Stage::PendingFactoryReset => self.wipe_and_restart(),
            Stage::PendingVerify { words } => self.verify_backup(ui, window, display, power_button, &words),
            Stage::PendingCheckPin { pin } => self.check_current_pin(ui, window, display, power_button, pin),
            Stage::PendingStorePin { seed, pin } => self.store_new_pin(ui, window, display, power_button, seed, pin),
            other => other,
        };
        self.state.borrow_mut().stage = next;
    }

    fn note_rendered(&self, ui: &AppWindow) {
        let since = self.warning_visible_since.get();
        let visible = ui.get_screen() == BLIND_SIGNING_WARNING_SCREEN;
        self.warning_visible_since.set(visible.then(|| since.unwrap_or_else(Instant::now)));
    }

    fn warning_accepts_taps(&self) -> bool {
        self.warning_visible_since.get().is_some_and(|t| t.elapsed() >= crate::PROMPT_TAP_GUARD)
    }

    /// Reboots rather than resetting in-process: the BLE thread already holds the keys in RAM.
    /// Bonds are kept; a bonded phone still can't sign without on-device confirmation.
    fn wipe_and_restart(&self) -> Stage {
        if let Err(e) = self.storage.wipe() {
            log::error!("options: storage.wipe failed during factory reset: {e:?}");
        }
        esp_idf_hal::reset::restart();
    }

    fn verify_backup(
        &self,
        ui: &AppWindow,
        window: &MinimalSoftwareWindow,
        display: &Display,
        power_button: &mut PowerButton,
        words: &[String],
    ) -> Stage {
        let mnemonic = match mnemonic_gen::parse_mnemonic(words) {
            Ok(mnemonic) => mnemonic,
            Err(e) => {
                log::warn!("options: backup phrase failed validation: {e}");
                show_notice(
                    ui,
                    false,
                    "Invalid phrase",
                    "The words don't form a valid recovery phrase. Check your backup and try again.",
                    WALLET_SCREEN,
                );
                return Stage::Idle;
            }
        };
        // Compares identity keys rather than seeds, so the seed doesn't have to stay in RAM after unlock.
        let derived = run_with_spinner(ui, window, display, power_button, VERIFY_WORKER_STACK, move || {
            let seed = Zeroizing::new(corisco_crypto_core::mnemonic_to_seed(&mnemonic, ""));
            SparkKeyRoots::from_seed(seed.as_slice(), 0).ok().map(|roots| roots.identity.public_key_compressed())
        });
        if derived == Some(self.identity_pubkey) {
            show_notice(
                ui,
                true,
                "Backup matches",
                "This recovery phrase restores the wallet on this device.",
                WALLET_SCREEN,
            );
        } else {
            show_notice(ui, false, "No match", "This recovery phrase belongs to a different wallet.", WALLET_SCREEN);
        }
        Stage::Idle
    }

    fn check_current_pin(
        &self,
        ui: &AppWindow,
        window: &MinimalSoftwareWindow,
        display: &Display,
        power_button: &mut PowerButton,
        pin: Zeroizing<String>,
    ) -> Stage {
        let enc = match self.storage.load() {
            Ok(Some(enc)) => enc,
            other => {
                log::error!("options: no readable seed blob for PIN change: {:?}", other.err());
                show_notice(ui, false, "Storage error", "The PIN was not changed.", DEVICE_SCREEN);
                return Stage::Idle;
            }
        };
        let decrypted =
            run_with_spinner(ui, window, display, power_button, CRYPTO_WORKER_STACK, move || decrypt(&enc, &pin));
        match decrypted {
            Ok(seed) => {
                let _ = self.storage.reset_failures();
                show_pin_pad(ui, "New PIN", "");
                Stage::NewPin { seed }
            }
            Err(_) => match record_wrong_pin(ui, &self.storage) {
                WrongPin::Retry => {
                    show_pin_pad(ui, "Current PIN", &ui.get_pin_error());
                    Stage::CurrentPin
                }
                WrongPin::Wiped => show_wiped_and_restart(ui, window, display),
            },
        }
    }

    fn store_new_pin(
        &self,
        ui: &AppWindow,
        window: &MinimalSoftwareWindow,
        display: &Display,
        power_button: &mut PowerButton,
        seed: Seed,
        pin: Zeroizing<String>,
    ) -> Stage {
        let (salt, nonce) = (rng::random_salt_16(), rng::random_nonce_12());
        let enc = run_with_spinner(ui, window, display, power_button, CRYPTO_WORKER_STACK, move || {
            seed_lock::encrypt_seed_with_randomness(&seed, &pin, salt, nonce)
        });
        match self.storage.store(&enc) {
            Ok(()) => show_notice(
                ui,
                true,
                "PIN changed",
                "Use the new PIN the next time you unlock this device.",
                DEVICE_SCREEN,
            ),
            Err(e) => {
                log::error!("options: storage.store failed: {e:?}");
                show_notice(ui, false, "Storage error", "The PIN was not changed.", DEVICE_SCREEN);
            }
        }
        Stage::Idle
    }

    fn submit_pin(&self, ui: &AppWindow, state: &mut State) {
        let pin = Zeroizing::new(std::mem::take(&mut *state.pin_buf));
        state.stage = match std::mem::replace(&mut state.stage, Stage::Idle) {
            Stage::CurrentPin => {
                show_working(ui, "Checking PIN");
                Stage::PendingCheckPin { pin }
            }
            Stage::NewPin { seed } => {
                show_pin_pad(ui, "Confirm new PIN", "");
                Stage::ConfirmNewPin { seed, first_pin: pin }
            }
            Stage::ConfirmNewPin { seed, first_pin } if *first_pin == *pin => {
                show_working(ui, "Encrypting");
                Stage::PendingStorePin { seed, pin }
            }
            Stage::ConfirmNewPin { seed, .. } => {
                show_pin_pad(ui, "New PIN", "PINs didn't match, try again");
                Stage::NewPin { seed }
            }
            other => other,
        };
    }

    fn register_callbacks(self: &Rc<Self>, ui: &AppWindow) {
        {
            let (this, ui_weak) = (self.clone(), ui.as_weak());
            ui.on_blind_signing_confirm_pressed(move || {
                let Some(ui) = ui_weak.upgrade() else { return };
                if !this.warning_accepts_taps() {
                    return;
                }
                // The value the warning screen described, not whatever the atomic holds now.
                let enabled = !ui.get_blind_signing();
                this.blind_signing.store(enabled, Ordering::Relaxed);
                if let Err(e) = this.storage.set_blind_signing(enabled) {
                    log::error!("options: storage.set_blind_signing failed: {e:?}");
                }
                ui.set_blind_signing(enabled);
                ui.set_screen(SIGNING_SCREEN);
            });
        }
        {
            let (this, ui_weak) = (self.clone(), ui.as_weak());
            ui.on_factory_reset_confirm_pressed(move || {
                let Some(ui) = ui_weak.upgrade() else { return };
                this.state.borrow_mut().stage = Stage::PendingFactoryReset;
                show_working(&ui, "Wiping");
            });
        }
        {
            let (this, ui_weak) = (self.clone(), ui.as_weak());
            ui.on_verify_backup_pressed(move || {
                let Some(ui) = ui_weak.upgrade() else { return };
                this.state.borrow_mut().stage = Stage::VerifyWordCount;
                ui.set_word_count_title("Verify backup".into());
                ui.set_word_count_question("How many words is your recovery phrase?".into());
                ui.set_word_entry_error("".into());
                ui.set_screen(WORD_COUNT_SCREEN);
            });
        }
        {
            let (this, ui_weak) = (self.clone(), ui.as_weak());
            ui.on_word_count_pressed(move |count| {
                let Some(ui) = ui_weak.upgrade() else { return };
                let mut state = this.state.borrow_mut();
                if let Stage::VerifyWordCount = state.stage {
                    let entry = WordEntry::new(count.max(0) as usize);
                    entry.sync(&ui);
                    state.stage = Stage::VerifyWords(entry);
                }
            });
        }
        {
            let (this, ui_weak) = (self.clone(), ui.as_weak());
            ui.on_word_count_back_pressed(move || {
                let Some(ui) = ui_weak.upgrade() else { return };
                this.abort();
                ui.set_screen(WALLET_SCREEN);
            });
        }
        {
            let (this, ui_weak) = (self.clone(), ui.as_weak());
            ui.on_letter_pressed(move |idx| {
                let Some(ui) = ui_weak.upgrade() else { return };
                if let Stage::VerifyWords(entry) = &mut this.state.borrow_mut().stage {
                    entry.push_letter(idx);
                    entry.sync(&ui);
                }
            });
        }
        {
            let (this, ui_weak) = (self.clone(), ui.as_weak());
            ui.on_suggestion_pressed(move |idx| {
                let Some(ui) = ui_weak.upgrade() else { return };
                let mut state = this.state.borrow_mut();
                let Stage::VerifyWords(entry) = &mut state.stage else { return };
                if !entry.pick_suggestion(idx) {
                    entry.sync(&ui);
                    return;
                }
                if let Stage::VerifyWords(entry) = std::mem::replace(&mut state.stage, Stage::Idle) {
                    state.stage = Stage::PendingVerify { words: entry.into_words() };
                    show_working(&ui, "Checking backup");
                }
            });
        }
        {
            let (this, ui_weak) = (self.clone(), ui.as_weak());
            ui.on_word_entry_backspace_pressed(move || {
                let Some(ui) = ui_weak.upgrade() else { return };
                let mut state = this.state.borrow_mut();
                let Stage::VerifyWords(entry) = &mut state.stage else { return };
                if entry.backspace() {
                    entry.sync(&ui);
                } else {
                    state.stage = Stage::VerifyWordCount;
                    ui.set_screen(WORD_COUNT_SCREEN);
                }
            });
        }
        {
            let (this, ui_weak) = (self.clone(), ui.as_weak());
            ui.on_change_pin_pressed(move || {
                let Some(ui) = ui_weak.upgrade() else { return };
                let mut state = this.state.borrow_mut();
                state.stage = Stage::CurrentPin;
                state.pin_buf.clear();
                show_pin_pad(&ui, "Current PIN", "");
            });
        }
        {
            let (this, ui_weak) = (self.clone(), ui.as_weak());
            ui.on_pin_digit_pressed(move |digit| {
                let Some(ui) = ui_weak.upgrade() else { return };
                let mut state = this.state.borrow_mut();
                if !matches!(state.stage, Stage::CurrentPin | Stage::NewPin { .. } | Stage::ConfirmNewPin { .. }) {
                    return;
                }
                if state.pin_buf.len() < PIN_LENGTH {
                    state.pin_buf.push_str(&digit.to_string());
                }
                ui.set_pin_entered_count(state.pin_buf.len() as i32);
                if state.pin_buf.len() == PIN_LENGTH {
                    this.submit_pin(&ui, &mut state);
                }
            });
        }
        {
            let (this, ui_weak) = (self.clone(), ui.as_weak());
            ui.on_pin_backspace_pressed(move || {
                let Some(ui) = ui_weak.upgrade() else { return };
                let mut state = this.state.borrow_mut();
                state.pin_buf.pop();
                ui.set_pin_entered_count(state.pin_buf.len() as i32);
            });
        }
        {
            let (this, ui_weak) = (self.clone(), ui.as_weak());
            ui.on_pin_cancel_pressed(move || {
                let Some(ui) = ui_weak.upgrade() else { return };
                this.abort();
                ui.set_screen(DEVICE_SCREEN);
            });
        }
    }
}

fn decrypt(enc: &EncryptedSeed, pin: &str) -> Result<Seed, SeedLockError> {
    seed_lock::decrypt_seed(enc, pin).map(Zeroizing::new)
}

/// Reboots after the notice so the keys the BLE thread holds in RAM go with the wiped seed.
fn show_wiped_and_restart(ui: &AppWindow, window: &MinimalSoftwareWindow, display: &Display) -> ! {
    ui.set_wiped_reason(WIPED_REASON.into());
    ui.set_screen(WIPED_SCREEN);
    slint::platform::update_timers_and_animations();
    platform::render_frame(window, display);
    FreeRtos::delay_ms(WIPED_NOTICE_MS);
    esp_idf_hal::reset::restart();
}

fn show_working(ui: &AppWindow, label: &str) {
    ui.set_working_label(label.into());
    ui.set_screen(WORKING_SCREEN);
}

fn show_pin_pad(ui: &AppWindow, title: &str, error: &str) {
    ui.set_pin_title(title.into());
    ui.set_pin_error(error.into());
    ui.set_pin_entered_count(0);
    ui.set_pin_cancelable(true);
    ui.set_screen(PIN_SCREEN);
}

fn show_notice(ui: &AppWindow, success: bool, title: &str, message: &str, return_screen: i32) {
    ui.set_notice_success(success);
    ui.set_notice_title(title.into());
    ui.set_notice_message(message.into());
    ui.set_notice_return_screen(return_screen);
    ui.set_screen(NOTICE_SCREEN);
}
