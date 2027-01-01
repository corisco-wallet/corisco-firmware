/// Spark service provider identity keys from the Spark SDK's wallet config. Rotation needs a firmware update.
const MAINNET_KEY: [u8; 33] = [
    0x02, 0x3e, 0x33, 0xe2, 0x92, 0x03, 0x26, 0xf6, 0x4e, 0xa3, 0x10, 0x58, 0xd4, 0x47, 0x77, 0x44, 0x2d, 0x97, 0xd7,
    0xd5, 0xcb, 0xfc, 0xf5, 0x4e, 0x30, 0x60, 0xbc, 0x16, 0x95, 0xe5, 0x26, 0x1c, 0x93,
];
const REGTEST_KEY: [u8; 33] = [
    0x02, 0x2b, 0xf2, 0x83, 0x54, 0x4b, 0x16, 0xc0, 0x62, 0x2d, 0xae, 0xcb, 0x79, 0x42, 0x20, 0x07, 0xd1, 0x67, 0xec,
    0xa6, 0xce, 0x9f, 0x0c, 0x98, 0xc0, 0xc4, 0x98, 0x33, 0xb1, 0xf7, 0x17, 0x0b, 0xfe,
];

pub(crate) const PROVIDER_KEYS: [[u8; 33]; 2] = [MAINNET_KEY, REGTEST_KEY];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    Mainnet,
    Regtest,
}

impl Network {
    pub(crate) fn provider_key(self) -> [u8; 33] {
        match self {
            Self::Mainnet => MAINNET_KEY,
            Self::Regtest => REGTEST_KEY,
        }
    }
}

pub fn is_provider_key(public_key: &[u8]) -> bool {
    PROVIDER_KEYS.iter().any(|key| key == public_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_match_the_sdk_config() {
        assert_eq!(hex::encode(MAINNET_KEY), "023e33e2920326f64ea31058d44777442d97d7d5cbfcf54e3060bc1695e5261c93");
        assert_eq!(hex::encode(REGTEST_KEY), "022bf283544b16c0622daecb79422007d167eca6ce9f0c98c0c49833b1f7170bfe");
    }

    #[test]
    fn accepts_both_pinned_keys_only() {
        for key in PROVIDER_KEYS {
            assert!(is_provider_key(&key));
        }
        let mut other = MAINNET_KEY;
        other[32] ^= 1;
        assert!(!is_provider_key(&other));
        assert!(!is_provider_key(&[]));
        assert!(!is_provider_key(&MAINNET_KEY[..32]));
    }
}
