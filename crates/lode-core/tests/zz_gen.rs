#[test]
#[ignore]
fn gen() {
    let lens = [
        0usize, 1, 2, 3, 4, 5, 6, 7, 8, 63, 64, 65, 127, 128, 129, 1023, 1024, 1025, 2048, 2049, 3072, 3073, 4096,
        4097, 5120, 5121, 6144, 6145, 7168, 7169, 8192, 8193, 16384, 31744, 102400,
    ];
    let key = b"whats the Elvish word for friend";
    let ctx = "BLAKE3 2019-12-27 16:29:52 test vectors context";
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let mut s = String::from("//! Expected outputs for the official BLAKE3 test-vector inputs (bytes\n//! `i % 251`), produced by the BLAKE3 team's reference crate.\n\npub const OFFICIAL: &[(usize, &str, &str, &str)] = &[\n");
    for n in lens {
        let d: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
        s += &format!(
            "    (\n        {n},\n        \"{}\",\n        \"{}\",\n        \"{}\",\n    ),\n",
            hex(blake3::hash(&d).as_bytes()),
            hex(blake3::keyed_hash(key, &d).as_bytes()),
            hex(&blake3::derive_key(ctx, &d))
        );
    }
    s += "];\n";
    std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/src/blake3/vectors.rs"), s).unwrap();
}
