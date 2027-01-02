use sha2::{Digest, Sha256};

use crate::taproot::tagged_hash;

/// Lengths from here on need a longer encoding; no transaction this wallet signs comes close.
const MAX_LENGTH: usize = 0xfd;

/// The output an input spends. A lie here changes the hash, which makes the signature worthless.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrevOut {
    pub sats: u64,
    pub script: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Output {
    pub sats: u64,
    pub script: Vec<u8>,
}

struct Input {
    outpoint: [u8; 36],
    sequence: [u8; 4],
}

/// An unsigned transaction.
pub struct Transaction {
    version: [u8; 4],
    inputs: Vec<Input>,
    pub(crate) outputs: Vec<Output>,
    lock_time: [u8; 4],
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        if count > self.0.len() {
            return None;
        }
        let (taken, rest) = self.0.split_at(count);
        self.0 = rest;
        Some(taken)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn length(&mut self) -> Option<usize> {
        let [length] = self.array()?;
        Some(length as usize).filter(|length| *length < MAX_LENGTH)
    }
}

impl Transaction {
    /// Reads the encoding without witness data, the one a transaction id is made from.
    pub fn parse(raw: &[u8]) -> Option<Self> {
        let mut reader = Reader(raw);
        let version = reader.array()?;
        let inputs = (0..reader.length()?)
            .map(|_| {
                let outpoint = reader.array()?;
                let has_script = reader.length()? != 0;
                let sequence = reader.array()?;
                (!has_script).then_some(Input { outpoint, sequence })
            })
            .collect::<Option<Vec<_>>>()?;
        let outputs = (0..reader.length()?)
            .map(|_| {
                let sats = u64::from_le_bytes(reader.array()?);
                let length = reader.length()?;
                Some(Output { sats, script: reader.take(length)?.to_vec() })
            })
            .collect::<Option<Vec<_>>>()?;
        let lock_time = reader.array()?;
        let complete = reader.0.is_empty() && !inputs.is_empty() && !outputs.is_empty();
        complete.then_some(Self { version, inputs, outputs, lock_time })
    }

    /// The BIP341 hash a key signs to spend the first input. `None` unless there is one usable
    /// `PrevOut` per input.
    pub fn sighash(&self, prevouts: &[PrevOut]) -> Option<[u8; 32]> {
        if prevouts.len() != self.inputs.len() || prevouts.iter().any(|prevout| prevout.script.len() >= MAX_LENGTH) {
            return None;
        }
        let mut outpoints = Sha256::new();
        let mut amounts = Sha256::new();
        let mut scripts = Sha256::new();
        let mut sequences = Sha256::new();
        for (input, prevout) in self.inputs.iter().zip(prevouts) {
            outpoints.update(input.outpoint);
            amounts.update(prevout.sats.to_le_bytes());
            scripts.update([prevout.script.len() as u8]);
            scripts.update(&prevout.script);
            sequences.update(input.sequence);
        }
        let mut outputs = Sha256::new();
        for output in &self.outputs {
            outputs.update(output.sats.to_le_bytes());
            outputs.update([output.script.len() as u8]);
            outputs.update(&output.script);
        }

        const EPOCH_AND_DEFAULT_HASH_TYPE: [u8; 2] = [0, 0];
        const KEY_PATH_SPEND: [u8; 1] = [0];
        const FIRST_INPUT: [u8; 4] = [0; 4];
        Some(tagged_hash(
            "TapSighash",
            &[
                &EPOCH_AND_DEFAULT_HASH_TYPE,
                &self.version,
                &self.lock_time,
                &outpoints.finalize(),
                &amounts.finalize(),
                &scripts.finalize(),
                &sequences.finalize(),
                &outputs.finalize(),
                &KEY_PATH_SPEND,
                &FIRST_INPUT,
            ],
        ))
    }
}
