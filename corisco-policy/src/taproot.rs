use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::point::{AffineCoordinates, DecompressPoint};
use k256::elliptic_curve::subtle::Choice;
use k256::{AffinePoint, ProjectivePoint, Scalar, U256};
use sha2::{Digest, Sha256};

pub(crate) type Script = [u8; 34];

/// Blocks before the sender can take back an unclaimed Lightning payment (`LIGHTNING_HTLC_SEQUENCE` in the SDK), as a script push.
const HTLC_TIMEOUT_PUSH: [u8; 3] = [0x02, 0x70, 0x08];
/// The BIP341 point nobody has a key for, so the output can only be spent through its scripts.
const UNSPENDABLE_KEY: [u8; 32] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e, 0x07, 0x8a, 0x5a,
    0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
];

const OP_1: u8 = 0x51;
const OP_DROP: u8 = 0x75;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_SHA256: u8 = 0xa8;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKSEQUENCEVERIFY: u8 = 0xb2;
const PUSH_32: u8 = 0x20;
const TAPSCRIPT_VERSION: u8 = 0xc0;

pub(crate) fn tagged_hash(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let tag = Sha256::digest(tag);
    let mut hasher = Sha256::new().chain_update(tag).chain_update(tag);
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// Output script paying a compressed public key. `None` if it isn't a valid point.
pub(crate) fn pay_to_key(public_key: &[u8; 33]) -> Option<Script> {
    output_script(&x_only(public_key), &[])
}

/// Output script of a Spark Lightning payment: the provider takes it with the invoice's preimage,
/// or `sender` gets it back after the timeout.
pub(crate) fn lightning_htlc(payment_hash: &[u8; 32], provider: &[u8; 33], sender: &[u8; 33]) -> Option<Script> {
    let claim =
        [&[OP_SHA256, PUSH_32][..], payment_hash, &[OP_EQUALVERIFY, PUSH_32], &x_only(provider), &[OP_CHECKSIG]]
            .concat();
    let refund =
        [&HTLC_TIMEOUT_PUSH[..], &[OP_CHECKSEQUENCEVERIFY, OP_DROP, PUSH_32], &x_only(sender), &[OP_CHECKSIG]].concat();
    let mut leaves =
        [claim, refund].map(|script| tagged_hash("TapLeaf", &[&[TAPSCRIPT_VERSION, script.len() as u8], &script]));
    leaves.sort_unstable();
    output_script(&UNSPENDABLE_KEY, &tagged_hash("TapBranch", &[&leaves[0], &leaves[1]]))
}

fn x_only(public_key: &[u8; 33]) -> [u8; 32] {
    let mut x = [0; 32];
    x.copy_from_slice(&public_key[1..]);
    x
}

fn output_script(internal_key: &[u8; 32], script_root: &[u8]) -> Option<Script> {
    let point = Option::<AffinePoint>::from(AffinePoint::decompress(&(*internal_key).into(), Choice::from(0)))?;
    let tweak = tagged_hash("TapTweak", &[internal_key, script_root]);
    let tweak = <Scalar as Reduce<U256>>::reduce_bytes(&tweak.into());
    let output_key = (ProjectivePoint::from(point) + ProjectivePoint::GENERATOR * tweak).to_affine();
    let mut script = [0; 34];
    script[..2].copy_from_slice(&[OP_1, PUSH_32]);
    script[2..].copy_from_slice(&output_key.x());
    Some(script)
}
