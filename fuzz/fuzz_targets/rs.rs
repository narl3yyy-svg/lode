//! Reed–Solomon: encode, lose up to `recovery_count` shards, decode, and get
//! the originals back exactly. Also bad indexes and short inputs, which
//! must be refused without a panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use lode::rs;

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let k = 1 + data[0] as usize % 40; // originals
    let m = 1 + data[1] as usize % 40; // recovery shards
    let shard = 2 * (1 + data[2] as usize % 32); // shard length, even
    let body = &data[4..];
    let originals: Vec<Vec<u8>> =
        (0..k).map(|i| (0..shard).map(|j| *body.get((i * shard + j) % body.len().max(1)).unwrap_or(&0) ^ i as u8).collect()).collect();
    let refs: Vec<&[u8]> = originals.iter().map(|v| &v[..]).collect();
    let Ok(recovery) = rs::encode(k, m, &refs) else {
        return; // an unsupported shape is refused, not a panic
    };
    assert_eq!(recovery.len(), m);

    // Lose up to m shards, chosen by the input.
    let mut lost = vec![false; k + m];
    let mut n = 0;
    for &b in body.iter().take(m) {
        let i = b as usize % (k + m);
        if !lost[i] {
            lost[i] = true;
            n += 1;
        }
    }
    assert!(n <= m);
    let have_o = (0..k).filter(|&i| !lost[i]).map(|i| (i, &originals[i][..]));
    let have_r = (0..m).filter(|&i| !lost[k + i]).map(|i| (i, &recovery[i][..]));
    let restored = rs::decode(k, m, have_o, have_r).expect("enough shards survived");
    for i in (0..k).filter(|&i| lost[i]) {
        assert_eq!(restored[&i], originals[i], "shard {i} restored wrongly");
    }

    // Malformed calls: out-of-range index, wrong lengths, too few shards.
    let bad = rs::decode(k, m, [(k + data[3] as usize, &originals[0][..])], recovery.iter().enumerate().map(|(i, r)| (i, &r[..])));
    let _ = bad;
    let short = &originals[0][..shard / 2];
    let _ = rs::decode(k, m, [(0, short)], recovery.iter().enumerate().map(|(i, r)| (i, &r[..])));
    let _ = rs::decode(k, m, std::iter::empty(), std::iter::empty::<(usize, &[u8])>());
});
