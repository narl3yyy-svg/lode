//! Proof that the constant-time checker works: a function that branches on
//! a secret and looks it up in a table. `scripts/ctgrind.sh` runs this under
//! Valgrind and fails unless both leaks are reported.
#![cfg(lode_ctgrind)]

use lode::crypto::ct;

static TABLE: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = (i as u8).wrapping_mul(7);
        i += 1;
    }
    t
};

#[inline(never)]
fn leaky(secret: &[u8]) -> u8 {
    // A table lookup indexed by a secret byte.
    let mut x = TABLE[std::hint::black_box(secret[0]) as usize];
    // A branch on a secret byte. The call keeps the compiler from turning it
    // into a conditional move, which would be constant time.
    if std::hint::black_box(secret[1]) > 100 {
        x = flip(x);
    }
    x
}

#[inline(never)]
fn flip(x: u8) -> u8 {
    std::hint::black_box(x ^ 1)
}

#[test]
fn leaks_are_reported() {
    assert!(ct::checker_active(), "run with scripts/ctgrind.sh");
    let s = vec![3u8, 200];
    ct::secret(&s);
    let x = ct::public(leaky(&s));
    assert_eq!(x, 21 ^ 1);
}
