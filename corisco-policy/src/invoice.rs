use crate::provider::Network;

const ALPHABET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const CHECKSUM_LENGTH: usize = 6;
const SIGNATURE_LENGTH: usize = 104;
const TIMESTAMP_LENGTH: usize = 7;
const PAYMENT_HASH_LENGTH: usize = 52;
const PAYMENT_HASH_TAG: u8 = 1;
const DESCRIPTION_TAG: u8 = 13;
const MILLISATS_PER_SAT: u64 = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvoiceError {
    Format,
    Network,
    Checksum,
    Amount,
    PaymentHash,
}

/// What the device needs from a BOLT11 invoice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invoice {
    pub network: Network,
    pub payment_hash: [u8; 32],
    /// Rounded up; `None` if the payer chooses the amount.
    pub sats: Option<u64>,
    /// Written by the payee, so it proves nothing.
    pub description: String,
}

impl Invoice {
    pub fn parse(text: &str) -> Result<Self, InvoiceError> {
        let text = text.to_ascii_lowercase();
        let (prefix, data) = text.rsplit_once('1').ok_or(InvoiceError::Format)?;
        let words = data
            .bytes()
            .map(|letter| ALPHABET.iter().position(|a| *a == letter).map(|value| value as u8))
            .collect::<Option<Vec<u8>>>()
            .ok_or(InvoiceError::Format)?;
        if words.len() < TIMESTAMP_LENGTH + SIGNATURE_LENGTH + CHECKSUM_LENGTH {
            return Err(InvoiceError::Format);
        }
        if bech32_checksum(prefix.as_bytes(), &words) != 1 {
            return Err(InvoiceError::Checksum);
        }
        let (network, amount) = split_prefix(prefix).ok_or(InvoiceError::Network)?;
        let sats = if amount.is_empty() { None } else { Some(parse_amount(amount).ok_or(InvoiceError::Amount)?) };

        let fields = &words[TIMESTAMP_LENGTH..words.len() - SIGNATURE_LENGTH - CHECKSUM_LENGTH];
        let (payment_hash, description) = read_fields(fields)?;
        Ok(Self { network, payment_hash, sats, description })
    }
}

fn split_prefix(prefix: &str) -> Option<(Network, &str)> {
    if let Some(amount) = prefix.strip_prefix("lnbcrt") {
        return Some((Network::Regtest, amount));
    }
    prefix.strip_prefix("lnbc").map(|amount| (Network::Mainnet, amount))
}

fn parse_amount(amount: &str) -> Option<u64> {
    let (digits, unit) = match amount.find(|c: char| !c.is_ascii_digit()) {
        Some(end) => amount.split_at(end),
        None => (amount, ""),
    };
    let number: u64 = digits.parse().ok()?;
    let millisats = match unit {
        "" => number.checked_mul(100_000_000_000)?,
        "m" => number.checked_mul(100_000_000)?,
        "u" => number.checked_mul(100_000)?,
        "n" => number.checked_mul(100)?,
        "p" if number % 10 == 0 => number / 10,
        _ => return None,
    };
    Some(millisats.div_ceil(MILLISATS_PER_SAT)).filter(|sats| *sats > 0)
}

fn read_fields(mut fields: &[u8]) -> Result<([u8; 32], String), InvoiceError> {
    let mut payment_hash = None;
    let mut description = None;
    while !fields.is_empty() {
        let [tag, high, low, rest @ ..] = fields else { return Err(InvoiceError::Format) };
        let length = *high as usize * 32 + *low as usize;
        if length > rest.len() {
            return Err(InvoiceError::Format);
        }
        let (value, next) = rest.split_at(length);
        fields = next;
        match *tag {
            PAYMENT_HASH_TAG if length == PAYMENT_HASH_LENGTH => {
                let hash = to_bytes(value)[..32].try_into().map_err(|_| InvoiceError::PaymentHash)?;
                // Two hashes could make the device and the provider pay different invoices.
                if payment_hash.replace(hash).is_some() {
                    return Err(InvoiceError::PaymentHash);
                }
            }
            DESCRIPTION_TAG if description.is_none() => description = String::from_utf8(to_bytes(value)).ok(),
            _ => {}
        }
    }
    Ok((payment_hash.ok_or(InvoiceError::PaymentHash)?, description.unwrap_or_default()))
}

/// The start of a payment hash as an invoice writes it. 60 bits, too many to find another payment
/// that matches before the invoice expires.
pub(crate) fn payment_code(payment_hash: &[u8; 32]) -> String {
    const LETTERS: u32 = 12;
    let [a, b, c, d, e, f, g, h, ..] = *payment_hash;
    let start = u64::from_be_bytes([a, b, c, d, e, f, g, h]);
    (1..=LETTERS).map(|n| ALPHABET[(start >> (u64::BITS - 5 * n) & 31) as usize] as char).collect()
}

/// Repacks 5-bit words into bytes, dropping the padding bits.
fn to_bytes(words: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(words.len() * 5 / 8);
    let (mut buffer, mut bits) = (0u32, 0);
    for word in words {
        buffer = (buffer << 5 | *word as u32) & 0xffff;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push((buffer >> bits) as u8);
        }
    }
    bytes
}

/// 1 for a valid bech32 string.
fn bech32_checksum(prefix: &[u8], words: &[u8]) -> u32 {
    const GENERATOR: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let high = prefix.iter().map(|c| c >> 5);
    let low = prefix.iter().map(|c| c & 31);
    high.chain([0]).chain(low).chain(words.iter().copied()).fold(1, |checksum, value| {
        let top = checksum >> 25;
        let shifted = (checksum & 0x1ff_ffff) << 5 ^ value as u32;
        GENERATOR.iter().enumerate().filter(|(bit, _)| top >> bit & 1 == 1).fold(shifted, |sum, (_, g)| sum ^ g)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// From the BOLT11 specification's examples.
    const ANY_AMOUNT: &str = "lnbc1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpl2pkx2ctnv5sxxmmwwd5kgetjypeh2ursdae8g6twvus8g6rfwvs8qun0dfjkxaq9qrsgq357wnc5r2ueh7ck6q93dj32dlqnls087fxdwk8qakdyafkq3yap9us6v52vjjsrvywa6rt52cm9r9zqt8r2t7mlcwspyetp5h2tztugp9lfyql";
    const COFFEE: &str = "lnbc2500u1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpu9qrsgquk0rl77nj30yxdy8j9vdx85fkpmdla2087ne0xh8nhedh8w27kyke0lp53ut353s06fv3qfegext0eh0ymjpf39tuven09sam30g4vgpfna3rh";
    const HASH: &str = "0001020304050607080900010203040506070809000102030405060708090102";

    #[test]
    fn reads_the_specification_examples() {
        let coffee = Invoice::parse(COFFEE).unwrap();
        assert_eq!(coffee.network, Network::Mainnet);
        assert_eq!(coffee.sats, Some(250_000));
        assert_eq!(coffee.description, "1 cup coffee");
        assert_eq!(hex::encode(coffee.payment_hash), HASH);

        let any = Invoice::parse(ANY_AMOUNT).unwrap();
        assert_eq!(any.sats, None);
        assert_eq!(any.description, "Please consider supporting this project");
    }

    #[test]
    fn reads_an_uppercase_invoice() {
        assert_eq!(Invoice::parse(&COFFEE.to_uppercase()), Invoice::parse(COFFEE));
    }

    #[test]
    fn any_changed_letter_is_refused() {
        for position in 0..COFFEE.len() {
            let mut letters = COFFEE.as_bytes().to_vec();
            letters[position] = if letters[position] == b'q' { b'p' } else { b'q' };
            assert!(Invoice::parse(std::str::from_utf8(&letters).unwrap()).is_err(), "letter {position}");
        }
    }

    #[test]
    fn cut_off_or_foreign_text_is_refused() {
        for end in 0..COFFEE.len() {
            assert!(Invoice::parse(&COFFEE[..end]).is_err());
        }
        assert!(Invoice::parse("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").is_err());
        assert!(Invoice::parse("lnbc1é").is_err());
    }

    fn with_valid_checksum(words: &[u8]) -> String {
        const PREFIX: &str = "lnbc";
        let checksum = bech32_checksum(PREFIX.as_bytes(), &[words, &[0; CHECKSUM_LENGTH]].concat()) ^ 1;
        let checksum = (1..=CHECKSUM_LENGTH).map(|n| (checksum >> (5 * (CHECKSUM_LENGTH - n)) & 31) as u8);
        let letters = words.iter().copied().chain(checksum).map(|word| ALPHABET[word as usize] as char);
        format!("{PREFIX}1{}", letters.collect::<String>())
    }

    fn with_fields(fields: &[u8]) -> Result<Invoice, InvoiceError> {
        Invoice::parse(&with_valid_checksum(&[&[0; TIMESTAMP_LENGTH], fields, &[0; SIGNATURE_LENGTH]].concat()))
    }

    #[test]
    fn two_payment_hashes_are_refused() {
        let hash = [&[PAYMENT_HASH_TAG, 1, 20][..], &[3; PAYMENT_HASH_LENGTH]].concat();
        assert!(with_fields(&hash).is_ok());
        assert_eq!(with_fields(&hash.repeat(2)), Err(InvoiceError::PaymentHash));
        assert_eq!(with_fields(&[]), Err(InvoiceError::PaymentHash));
    }

    #[test]
    fn broken_fields_are_refused() {
        assert_eq!(with_fields(&[PAYMENT_HASH_TAG, 1, 20, 3]), Err(InvoiceError::Format));
        assert_eq!(with_fields(&[PAYMENT_HASH_TAG]), Err(InvoiceError::Format));
        assert_eq!(Invoice::parse(&with_valid_checksum(&[0; 20])), Err(InvoiceError::Format));
    }

    #[test]
    fn amounts_round_up_to_whole_sats() {
        for (text, sats) in [("1", 100_000_000), ("20m", 2_000_000), ("2500u", 250_000), ("10n", 1), ("11n", 2)] {
            assert_eq!(parse_amount(text), Some(sats), "{text}");
        }
        assert_eq!(parse_amount("9678785340p"), Some(967_879));
        for text in ["0u", "u", "15p", "1x", "99999999999999999999", "999999999999m"] {
            assert_eq!(parse_amount(text), None, "{text}");
        }
    }

    #[test]
    fn networks_are_told_apart() {
        assert_eq!(split_prefix("lnbcrt10u"), Some((Network::Regtest, "10u")));
        assert_eq!(split_prefix("lnbc10u"), Some((Network::Mainnet, "10u")));
        assert_eq!(split_prefix("lntbs10u"), None);
    }
}
