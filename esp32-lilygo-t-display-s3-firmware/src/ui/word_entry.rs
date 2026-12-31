//! Word-by-word recovery phrase entry (screen 9), shared by wallet recovery and backup verification.

use crate::AppWindow;
use corisco_crypto_core::mnemonic_gen;
use slint::{ModelRc, SharedString, VecModel};
use zeroize::Zeroizing;

const WORD_ENTRY_SCREEN: i32 = 9;
/// Longest BIP39 English word; `prefix` is allocated at this size so it never reallocates and leaves a copy behind.
const MAX_WORD_LEN: usize = 8;

/// `words` are complete wordlist entries; `prefix` is the word in progress.
pub struct WordEntry {
    words: Zeroizing<Vec<String>>,
    total: usize,
    prefix: Zeroizing<String>,
}

impl WordEntry {
    pub fn new(total: usize) -> Self {
        Self {
            words: Zeroizing::new(Vec::with_capacity(total)),
            total,
            prefix: Zeroizing::new(String::with_capacity(MAX_WORD_LEN)),
        }
    }

    pub fn push_letter(&mut self, idx: i32) {
        if (0..26).contains(&idx) && self.prefix.len() < MAX_WORD_LEN {
            self.prefix.push((b'a' + idx as u8) as char);
        }
    }

    /// Deletes a letter, or reopens the previous word; `false` when there was nothing to delete.
    pub fn backspace(&mut self) -> bool {
        if self.prefix.pop().is_some() {
            return true;
        }
        match self.words.pop() {
            Some(last) => {
                self.prefix.push_str(&Zeroizing::new(last));
                true
            }
            None => false,
        }
    }

    /// Appends the tapped suggestion; returns `true` once every word is in.
    pub fn pick_suggestion(&mut self, idx: i32) -> bool {
        if let Some(word) = top_suggestions(&self.prefix).get(idx.max(0) as usize) {
            self.words.push((*word).to_string());
            self.prefix.clear();
        }
        self.words.len() >= self.total
    }

    pub fn into_words(self) -> Zeroizing<Vec<String>> {
        self.words
    }

    pub fn sync(&self, ui: &AppWindow) {
        ui.set_word_entry_progress(format!("Word {} of {}", self.words.len() + 1, self.total).into());
        ui.set_word_entry_prefix(self.prefix.as_str().into());
        ui.set_word_entry_at_start(self.words.is_empty() && self.prefix.is_empty());
        ui.set_word_suggestions(suggestions_model(&top_suggestions(&self.prefix)));
        ui.set_letter_enabled(letter_enabled_model(&self.prefix));
        ui.set_screen(WORD_ENTRY_SCREEN);
    }
}

/// Lazy: collecting all 2048 words for an empty prefix is a 16KB allocation, more than a live BLE
/// connection leaves in one block.
fn candidates_for(prefix: &str) -> impl Iterator<Item = &'static str> + '_ {
    mnemonic_gen::wordlist().iter().copied().filter(move |w| w.starts_with(prefix))
}

/// Shared by `sync` and `pick_suggestion` so a tapped index resolves to the word that was shown.
fn top_suggestions(prefix: &str) -> Vec<&'static str> {
    candidates_for(prefix).take(3).collect()
}

fn suggestions_model(words: &[&str]) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from(words.iter().map(|w| SharedString::from(*w)).collect::<Vec<_>>()))
}

/// Per letter a-z: whether some candidate continues the prefix with it.
fn letter_enabled_model(prefix: &str) -> ModelRc<bool> {
    let mut flags = [false; 26];
    for word in candidates_for(prefix) {
        if let Some(&byte) = word.as_bytes().get(prefix.len()) {
            if byte.is_ascii_lowercase() {
                flags[(byte - b'a') as usize] = true;
            }
        }
    }
    ModelRc::new(VecModel::from(flags.to_vec()))
}
