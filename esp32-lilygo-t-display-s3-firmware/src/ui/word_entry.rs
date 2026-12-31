//! Word-by-word recovery phrase entry (screen 9), shared by wallet recovery and backup verification.

use crate::AppWindow;
use corisco_crypto_core::mnemonic_gen;
use slint::{ModelRc, SharedString, VecModel};

const WORD_ENTRY_SCREEN: i32 = 9;

/// `words` are complete wordlist entries; `prefix` is the word in progress.
pub struct WordEntry {
    words: Vec<String>,
    total: usize,
    prefix: String,
}

impl WordEntry {
    pub fn new(total: usize) -> Self {
        Self { words: Vec::new(), total, prefix: String::new() }
    }

    pub fn push_letter(&mut self, idx: i32) {
        if (0..26).contains(&idx) {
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
                self.prefix = last;
                true
            }
            None => false,
        }
    }

    /// Appends the tapped suggestion; returns `true` once every word is in.
    pub fn pick_suggestion(&mut self, idx: i32) -> bool {
        let candidates = candidates_for(&self.prefix);
        if let Some(word) = top_suggestions(&candidates).get(idx.max(0) as usize) {
            self.words.push((*word).to_string());
            self.prefix.clear();
        }
        self.words.len() >= self.total
    }

    pub fn into_words(self) -> Vec<String> {
        self.words
    }

    pub fn sync(&self, ui: &AppWindow) {
        ui.set_word_entry_progress(format!("Word {} of {}", self.words.len() + 1, self.total).into());
        ui.set_word_entry_prefix(self.prefix.as_str().into());
        ui.set_word_entry_at_start(self.words.is_empty() && self.prefix.is_empty());
        let candidates = candidates_for(&self.prefix);
        ui.set_word_suggestions(suggestions_model(&top_suggestions(&candidates)));
        ui.set_letter_enabled(letter_enabled_model(&candidates, self.prefix.len()));
        ui.set_screen(WORD_ENTRY_SCREEN);
    }
}

fn candidates_for(prefix: &str) -> Vec<&'static str> {
    mnemonic_gen::wordlist().iter().copied().filter(|w| w.starts_with(prefix)).collect()
}

/// Shared by `sync` and `pick_suggestion` so a tapped index resolves to the word that was shown.
fn top_suggestions(candidates: &[&'static str]) -> Vec<&'static str> {
    candidates.iter().take(3).copied().collect()
}

fn suggestions_model(words: &[&str]) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from(words.iter().map(|w| SharedString::from(*w)).collect::<Vec<_>>()))
}

/// Per letter a-z: whether some candidate continues the prefix with it.
fn letter_enabled_model(candidates: &[&str], prefix_len: usize) -> ModelRc<bool> {
    let mut flags = [false; 26];
    for word in candidates {
        if let Some(&byte) = word.as_bytes().get(prefix_len) {
            if byte.is_ascii_lowercase() {
                flags[(byte - b'a') as usize] = true;
            }
        }
    }
    ModelRc::new(VecModel::from(flags.to_vec()))
}
