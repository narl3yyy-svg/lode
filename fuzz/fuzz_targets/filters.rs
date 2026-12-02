//! The x86, ARM64 and delta filters: decoding arbitrary bytes never panics,
//! and decode(encode(x)) == x for every filter and stride.
#![no_main]
use libfuzzer_sys::fuzz_target;
use lode::codec::Filter;

fuzz_target!(|data: &[u8]| {
    let Some((&p, body)) = data.split_first() else { return };
    let delta = Filter::Delta(1 + p % 16);
    for f in [Filter::None, Filter::X86, Filter::Arm64, delta] {
        let mut buf = body.to_vec();
        f.decode(&mut buf);
        assert_eq!(buf.len(), body.len());
        let mut buf = body.to_vec();
        f.encode(&mut buf);
        f.decode(&mut buf);
        assert_eq!(buf, body, "{f:?} round trip");
        // Filter ids survive a round trip too.
        let (id, param) = f.id();
        assert_eq!(Filter::from_id(id, param), Some(f));
    }
});
