//! Differential: Lode's AES (128/192/256) in CTR, CBC and GCM against
//! RustCrypto's `aes`, `ctr`, `cbc` and `aes-gcm`.
#![no_main]
use aes_gcm::aead::{AeadInPlace, KeyInit};
use cipher::{BlockDecryptMut, KeyIvInit, StreamCipher};
use libfuzzer_sys::fuzz_target;
use lode::crypto::aes::Aes;

fn check<C>(key: &[u8], iv: &[u8; 16], msg: &[u8])
where
    C: cipher::BlockCipher + cipher::BlockEncrypt + cipher::BlockDecrypt + cipher::KeyInit + cipher::BlockSizeUser<BlockSize = cipher::consts::U16>,
{
    let aes = Aes::new(key);
    // One block, both directions.
    let mut block: [u8; 16] = *iv;
    aes.encrypt_block(&mut block);
    let mut theirs = (*iv).into();
    C::new_from_slice(key).unwrap().encrypt_block(&mut theirs);
    assert_eq!(block[..], theirs[..]);
    aes.decrypt_block(&mut block);
    assert_eq!(&block, iv);

    // CTR with a 128-bit big-endian counter.
    let mut mine = msg.to_vec();
    aes.ctr(iv, &mut mine);
    let mut theirs = msg.to_vec();
    ctr::Ctr128BE::<C>::new_from_slices(key, iv).unwrap().apply_keystream(&mut theirs);
    assert_eq!(mine, theirs);

    // CBC decryption of whole blocks.
    let whole = &msg[..msg.len() / 16 * 16];
    let mut mine = whole.to_vec();
    assert!(aes.cbc_decrypt(iv, &mut mine));
    let mut theirs = whole.to_vec();
    cbc::Decryptor::<C>::new_from_slices(key, iv).unwrap().decrypt_padded_mut::<cipher::block_padding::NoPadding>(&mut theirs).unwrap();
    assert_eq!(mine, theirs);

}

/// GCM: their seal, our open (and a forgery is refused).
fn check_gcm<G: KeyInit + AeadInPlace<NonceSize = cipher::consts::U12, TagSize = cipher::consts::U16>>(
    key: &[u8],
    iv: &[u8; 12],
    aad: &[u8],
    msg: &[u8],
) {
    let aes = Aes::new(key);
    let mut ct = msg.to_vec();
    let tag = G::new_from_slice(key).unwrap().encrypt_in_place_detached(iv.into(), aad, &mut ct).unwrap();
    let tag: [u8; 16] = tag.as_slice().try_into().unwrap();
    let mut opened = ct.clone();
    assert!(aes.gcm_open(iv, aad, &mut opened, &tag));
    assert_eq!(opened, msg);
    let mut bad = tag;
    bad[msg.len() % 16] ^= 0x80;
    let mut c = ct.clone();
    assert!(!aes.gcm_open(iv, aad, &mut c, &bad));
    assert_eq!(c, ct);
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 32 + 16 + 12 + 1 {
        return;
    }
    let iv: [u8; 16] = data[32..48].try_into().unwrap();
    let gcm_iv: [u8; 12] = data[48..60].try_into().unwrap();
    let rest = &data[61..];
    let split = (data[60] as usize).min(rest.len());
    let (aad, msg) = rest.split_at(split);
    check::<aes::Aes128>(&data[..16], &iv, msg);
    check::<aes::Aes192>(&data[..24], &iv, msg);
    check::<aes::Aes256>(&data[..32], &iv, msg);
    check_gcm::<aes_gcm::Aes128Gcm>(&data[..16], &gcm_iv, aad, msg);
    check_gcm::<aes_gcm::AesGcm<aes::Aes192, cipher::consts::U12>>(&data[..24], &gcm_iv, aad, msg);
    check_gcm::<aes_gcm::Aes256Gcm>(&data[..32], &gcm_iv, aad, msg);
});
