pub(crate) type Number = [u8; 32];

pub(crate) const ORDER: Number = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc,
    0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

pub(crate) fn number(n: u64) -> Number {
    let mut out = [0u8; 32];
    for (to, from) in out.iter_mut().rev().zip(n.to_le_bytes()) {
        *to = from;
    }
    out
}

pub(crate) fn power_of_two(bits: usize) -> Number {
    let mut out = [0u8; 32];
    if let Some(byte) = out.iter_mut().rev().nth(bits / 8) {
        *byte = 1 << (bits % 8);
    }
    out
}

pub(crate) fn add(a: &Number, b: &Number) -> Option<Number> {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for ((to, x), y) in out.iter_mut().rev().zip(a.iter().rev()).zip(b.iter().rev()) {
        let sum = u16::from(*x) + u16::from(*y) + carry;
        *to = sum.to_le_bytes()[0];
        carry = sum >> 8;
    }
    (carry == 0).then_some(out)
}

pub(crate) fn subtract(a: &Number, b: &Number) -> Option<Number> {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for ((to, x), y) in out.iter_mut().rev().zip(a.iter().rev()).zip(b.iter().rev()) {
        let difference = i16::from(*x) - i16::from(*y) - borrow;
        *to = difference.rem_euclid(256).to_le_bytes()[0];
        borrow = i16::from(difference < 0);
    }
    (borrow == 0).then_some(out)
}

pub(crate) fn multiply(a: &Number, n: u32) -> Option<Number> {
    let mut out = [0u8; 32];
    let mut carry = 0u64;
    for (to, x) in out.iter_mut().rev().zip(a.iter().rev()) {
        let product = u64::from(*x) * u64::from(n) + carry;
        *to = product.to_le_bytes()[0];
        carry = product >> 8;
    }
    (carry == 0).then_some(out)
}

pub(crate) fn divide(a: &Number, n: u32) -> Option<Number> {
    if n == 0 {
        return None;
    }
    let mut out = [0u8; 32];
    let mut remainder = 0u64;
    for (to, x) in out.iter_mut().zip(a) {
        let current = (remainder << 8) | u64::from(*x);
        *to = (current / u64::from(n)).to_le_bytes()[0];
        remainder = current % u64::from(n);
    }
    Some(out)
}

pub(crate) fn halve(a: &Number) -> Number {
    let mut out = [0u8; 32];
    let mut carried = 0u8;
    for (to, x) in out.iter_mut().zip(a) {
        *to = (x >> 1) | (carried << 7);
        carried = x & 1;
    }
    out
}

pub(crate) fn bit_length(a: &Number) -> usize {
    a.iter().position(|byte| *byte != 0).map_or(0, |at| {
        let leading = a.get(at).map_or(0, |byte| byte.leading_zeros() as usize);
        (32 - at) * 8 - leading
    })
}

pub(crate) fn keep_low_bits(a: &Number, bits: usize) -> Number {
    let mut out = *a;
    for (place, byte) in out.iter_mut().rev().enumerate() {
        let low = place * 8;
        if low >= bits {
            *byte = 0;
        } else if bits - low < 8 {
            *byte &= (1u8 << (bits - low)) - 1;
        }
    }
    out
}

pub(crate) fn der_integer(n: &Number) -> Vec<u8> {
    let significant = n.iter().position(|byte| *byte != 0).and_then(|at| n.get(at..)).unwrap_or(&[0]);
    match significant.first() {
        Some(first) if first & 0x80 != 0 => [&[0][..], significant].concat(),
        _ => significant.to_vec(),
    }
}

pub(crate) fn der_integer_length(n: &Number) -> usize {
    let zeros = n.iter().take_while(|byte| **byte == 0).count();
    match n.get(zeros) {
        Some(first) => n.len() - zeros + usize::from(first & 0x80 != 0),
        None => 1,
    }
}

pub(crate) fn der_signature(r: &Number, s: &Number) -> Vec<u8> {
    let (r, s) = (der_integer(r), zeroize::Zeroizing::new(der_integer(s)));
    let mut out = Vec::with_capacity(r.len() + s.len() + 7);
    out.push(0x30);
    out.push(u8::try_from(r.len() + s.len() + 4).unwrap_or(u8::MAX));
    out.push(0x02);
    out.push(u8::try_from(r.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(&r);
    out.push(0x02);
    out.push(u8::try_from(s.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(&s);
    out.push(0x01);
    out
}

pub(crate) fn script_number(n: usize) -> Vec<u8> {
    let mut out: Vec<u8> = n.to_le_bytes().to_vec();
    while out.last() == Some(&0) {
        out.pop();
    }
    if out.last().is_some_and(|last| last & 0x80 != 0) {
        out.push(0);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sums_are_exact() {
        let (seven, three) = (number(7), number(3));
        assert_eq!(add(&seven, &three), Some(number(10)));
        assert_eq!(subtract(&seven, &three), Some(number(4)));
        assert_eq!(subtract(&three, &seven), None);
        assert_eq!(multiply(&number(1 << 40), 1_000), Some(number(1_000 << 40)));
        assert_eq!(divide(&number(1_000_003), 79), Some(number(1_000_003 / 79)));
        assert_eq!(divide(&seven, 0), None);
        assert_eq!(halve(&seven), three);
        assert_eq!(add(&[0xff; 32], &number(1)), None);
        assert_eq!(multiply(&[0xff; 32], 2), None);
        assert_eq!(subtract(&power_of_two(64), &number(1)), Some(number(u64::MAX)));
    }

    #[test]
    fn bits_are_counted_and_cut() {
        assert_eq!(bit_length(&number(0)), 0);
        assert_eq!(bit_length(&number(1)), 1);
        assert_eq!(bit_length(&number(0x1ff)), 9);
        assert_eq!(bit_length(&power_of_two(255)), 256);
        assert_eq!(keep_low_bits(&[0xff; 32], 9), number(0x1ff));
        assert_eq!(keep_low_bits(&number(0xabcd), 8), number(0xcd));
        assert_eq!(keep_low_bits(&number(0xabcd), 0), number(0));
    }

    #[test]
    fn der_and_script_numbers_are_minimal() {
        assert_eq!(der_integer(&number(0)), [0]);
        assert_eq!(der_integer(&number(0x7f)), [0x7f]);
        assert_eq!(der_integer(&number(0x80)), [0, 0x80]);
        assert_eq!(der_integer(&number(0x1234)), [0x12, 0x34]);
        for n in [number(0), number(0x7f), number(0x80), number(0x1234), number(0xffff), [0x7f; 32], [0xff; 32]] {
            assert_eq!(der_integer_length(&n), der_integer(&n).len());
        }
        assert_eq!(der_signature(&number(1), &number(0x80)), [0x30, 7, 2, 1, 1, 2, 2, 0, 0x80, 1]);
        assert_eq!(script_number(0), Vec::<u8>::new());
        assert_eq!(script_number(10), [10]);
        assert_eq!(script_number(127), [127]);
        assert_eq!(script_number(128), [128, 0]);
        assert_eq!(script_number(300), [0x2c, 0x01]);
    }
}
