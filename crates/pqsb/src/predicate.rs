//! The distance predicate (the paper's section 5.2) and its ECDSA form.
//!
//! `κ = 2⁻¹ mod q` is public, `R = κG`, and `r = x(R)` has 21 bytes. A committed opening is the signature
//! `Σ = (r, s)`. For a pair of digests `(z0, z1)` put `d = (z0 − z1) / κ`. The opening passes with sign `e` when
//! `t = d + e·s`, folded to `u = min(t, q − t)`, makes the short signature `T = (r, u)` exactly as long as the position
//! asks. The keys `A = aG` and `B = bG`, with `a = (e·s·κ − z1) / r` and `b = (−e·s·κ − z0) / r`, then make the four
//! checks hold: `(Σ, A)` and `(T, B)` at `z1`, `(Σ, B)` and `(T, A)` at `z0`. The keys are nobody's: anyone can
//! compute them from an opening and the digests.

use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::point::AffineCoordinates;
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::{FieldBytes, ProjectivePoint, Scalar};

use zeroize::Zeroizing;

use crate::bytes::{Number, der_integer_length, der_signature};

pub(crate) const SHORT_SIGNATURE_OVERHEAD: usize = 28;

pub(crate) struct Constants {
    pub half: Scalar,
    pub r_bytes: Number,
    r_inverse: Scalar,
}

impl Constants {
    pub fn new() -> Option<Self> {
        let half = Option::<Scalar>::from(Scalar::from(2u64).invert())?;
        let r_bytes: Number = (ProjectivePoint::GENERATOR * half).to_affine().x().into();
        let r_inverse = Option::<Scalar>::from(to_scalar(&r_bytes).invert())?;
        Some(Self { half, r_bytes, r_inverse })
    }
}

pub(crate) fn to_scalar(bytes: &Number) -> Scalar {
    <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(*bytes))
}

pub(crate) fn to_number(scalar: &Scalar) -> Number {
    scalar.to_bytes().into()
}

pub(crate) fn opening(constants: &Constants, s: &Scalar) -> Vec<u8> {
    der_signature(&constants.r_bytes, &Zeroizing::new(to_number(s)))
}

pub(crate) fn challenge(z0: &Scalar, z1: &Scalar) -> Scalar {
    let difference = *z0 - *z1;
    difference + difference
}

fn fold(d: &Scalar, signed: &Scalar) -> Number {
    let t = *d + *signed;
    to_number(&t).min(to_number(&-t))
}

pub(crate) fn passes(d: &Scalar, signed: &Scalar, length: usize) -> bool {
    let u = Zeroizing::new(fold(d, signed));
    *u != [0u8; 32] && SHORT_SIGNATURE_OVERHEAD + der_integer_length(&u) == length
}

pub(crate) fn short_signature(constants: &Constants, d: &Scalar, signed: &Scalar, length: usize) -> Option<Vec<u8>> {
    let u = Zeroizing::new(fold(d, signed));
    if *u == [0u8; 32] {
        return None;
    }
    let signature = der_signature(&constants.r_bytes, &u);
    (signature.len() == length).then_some(signature)
}

/// Returns `None` if either key scalar is zero (point at infinity, rejected by `OP_CHECKSIG`).
pub(crate) fn key_scalars(
    constants: &Constants,
    z0: &Scalar,
    z1: &Scalar,
    signed: &Scalar,
) -> Option<(Scalar, Scalar)> {
    let c = *signed * constants.half;
    let a = (c - *z1) * constants.r_inverse;
    let b = (-c - *z0) * constants.r_inverse;
    (!bool::from(a.is_zero()) && !bool::from(b.is_zero())).then_some((a, b))
}

pub(crate) fn keys(constants: &Constants, z0: &Scalar, z1: &Scalar, signed: &Scalar) -> Option<([u8; 33], [u8; 33])> {
    let (a, b) = key_scalars(constants, z0, z1, signed)?;
    Some((compress(&a)?, compress(&b)?))
}

fn compress(private: &Scalar) -> Option<[u8; 33]> {
    (ProjectivePoint::GENERATOR * *private).to_affine().to_sec1_point(true).as_bytes().try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const R: [u8; 21] = [
        0x3b, 0x78, 0xce, 0x56, 0x3f, 0x89, 0xa0, 0xed, 0x94, 0x14, 0xf5, 0xaa, 0x28, 0xad, 0x0d, 0x96, 0xd6, 0x79,
        0x5f, 0x9c, 0x63,
    ];

    #[test]
    fn the_first_number_is_the_one_on_chain() -> Result<(), &'static str> {
        let constants = Constants::new().ok_or("no constants")?;
        assert_eq!(constants.r_bytes[..11], [0; 11]);
        assert_eq!(constants.r_bytes[11..], R);
        Ok(())
    }

    #[test]
    fn a_short_signature_has_its_length_or_is_refused() -> Result<(), &'static str> {
        let constants = Constants::new().ok_or("no constants")?;
        let (d, signed) = (Scalar::from(2u64), Scalar::from(3u64));
        assert_eq!(short_signature(&constants, &d, &signed, 29).map(|t| t.len()), Some(29));
        assert_eq!(short_signature(&constants, &d, &signed, 30), None);
        assert!(short_signature(&constants, &-d, &-signed, 29).is_some());
        assert!(passes(&d, &signed, 29) && !passes(&d, &signed, 30));
        Ok(())
    }

    #[test]
    fn a_second_number_of_zero_is_no_signature() -> Result<(), &'static str> {
        let constants = Constants::new().ok_or("no constants")?;
        let d = Scalar::from(3u64);
        for length in 0..80 {
            assert_eq!(short_signature(&constants, &d, &-d, length), None);
            assert!(!passes(&d, &-d, length));
        }
        Ok(())
    }

    #[test]
    fn passing_is_having_a_short_signature() -> Result<(), &'static str> {
        let constants = Constants::new().ok_or("no constants")?;
        let d = Scalar::from(11u64);
        for bytes in 1..=31usize {
            let edge = crate::bytes::power_of_two(8 * bytes - 1);
            for t in
                [to_scalar(&edge), to_scalar(&edge) - Scalar::ONE, -to_scalar(&edge), Scalar::ONE - to_scalar(&edge)]
            {
                let signed = t - d;
                for length in SHORT_SIGNATURE_OVERHEAD..=SHORT_SIGNATURE_OVERHEAD + 33 {
                    let signature = short_signature(&constants, &d, &signed, length);
                    assert_eq!(passes(&d, &signed, length), signature.is_some());
                    assert!(signature.is_none_or(|s| s.len() == length));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn the_keys_make_the_four_checks_hold() -> Result<(), Box<dyn std::error::Error>> {
        use k256::ecdsa::signature::hazmat::PrehashVerifier;
        use k256::ecdsa::{Signature, VerifyingKey};

        let constants = Constants::new().ok_or("no constants")?;
        let (z0, z1) = (to_scalar(&[0x5a; 32]), to_scalar(&[0xc3; 32]));
        let s = to_scalar(&[0x17; 32]);
        let d = challenge(&z0, &z1);
        let (a, b) = keys(&constants, &z0, &z1, &s).ok_or("no keys")?;
        let (a, b) = (VerifyingKey::from_sec1_bytes(&a)?, VerifyingKey::from_sec1_bytes(&b)?);
        let signature = |second: &Number| Signature::from_scalars(constants.r_bytes, *second);
        let opening = signature(&to_number(&s))?;
        let short = signature(&fold(&d, &s))?;
        a.verify_prehash(&to_number(&z1), &opening)?;
        b.verify_prehash(&to_number(&z1), &short)?;
        b.verify_prehash(&to_number(&z0), &opening)?;
        a.verify_prehash(&to_number(&z0), &short)?;
        Ok(())
    }
}
