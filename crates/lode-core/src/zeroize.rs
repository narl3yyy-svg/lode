//! Wiping secrets from memory when they are no longer needed.
//!
//! [`Zeroizing`] wraps a password, key or buffer and overwrites it with zeros
//! when dropped. The writes are volatile, so the compiler cannot remove them
//! as "dead stores".

use std::ops::{Deref, DerefMut};
use std::sync::atomic::{compiler_fence, Ordering};

/// Overwrite a value with zeros in place.
pub trait Zeroize {
    fn zeroize(&mut self);
}

fn wipe(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: `b` is a valid, aligned, exclusive reference.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

impl Zeroize for [u8] {
    fn zeroize(&mut self) {
        wipe(self);
    }
}

impl<const N: usize> Zeroize for [u8; N] {
    fn zeroize(&mut self) {
        wipe(self);
    }
}

impl Zeroize for Vec<u8> {
    /// Wipes the whole allocation (including spare capacity) and empties it.
    fn zeroize(&mut self) {
        let cap = self.capacity();
        // SAFETY: every byte up to the capacity is allocated; u8 has no
        // invalid bit patterns, and the length is reset to 0 right after.
        unsafe {
            self.set_len(cap);
        }
        wipe(self);
        self.clear();
    }
}

impl Zeroize for String {
    fn zeroize(&mut self) {
        // SAFETY: an empty (all bytes removed) string is valid UTF-8.
        unsafe { self.as_mut_vec() }.zeroize();
    }
}

/// A value that is wiped with zeros when dropped.
#[derive(Default)]
pub struct Zeroizing<T: Zeroize + ?Sized>(T);

impl<T: Zeroize> Zeroizing<T> {
    pub fn new(value: T) -> Self {
        Self(value)
    }
}

impl<T: Zeroize> From<T> for Zeroizing<T> {
    fn from(value: T) -> Self {
        Self(value)
    }
}

impl<T: Zeroize + Clone> Clone for Zeroizing<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T: Zeroize + ?Sized> Deref for Zeroizing<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Zeroize + ?Sized> DerefMut for Zeroizing<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T: Zeroize + ?Sized> Drop for Zeroizing<T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<T: Zeroize + ?Sized> std::fmt::Debug for Zeroizing<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Zeroizing(..)")
    }
}

impl<T: Zeroize + PartialEq> PartialEq for Zeroizing<T> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipes() {
        let mut a = [7u8; 8];
        a.zeroize();
        assert_eq!(a, [0; 8]);
        let mut v = Vec::with_capacity(16);
        v.extend_from_slice(b"secret");
        v.zeroize();
        assert!(v.is_empty() && v.capacity() >= 16);
        let mut s = String::from("hunter2");
        s.zeroize();
        assert!(s.is_empty());
        let z = Zeroizing::new(b"abc".to_vec());
        assert_eq!(&**z, b"abc");
        assert_eq!(format!("{z:?}"), "Zeroizing(..)");
    }
}
