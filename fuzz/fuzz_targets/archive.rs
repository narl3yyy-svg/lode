//! Whole-archive reading: open, list, verify and salvage arbitrary files.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let dir = lode::tmp::tempdir().unwrap();
    let path = dir.path().join("f.lode");
    std::fs::write(&path, data).unwrap();
    if let Ok(a) = lode::reader::Archive::open(&path, &[]) {
        if let Ok(view) = a.view(None) {
            for e in view.iter().take(32) {
                let _ = a.copy_contents(e, &mut std::io::sink());
            }
        }
        let _ = lode::verify::verify(&a, None);
    }
    let _ = lode::recovery::check(&std::fs::File::open(&path).unwrap(), false);
    let _ = lode::verify::salvage(&path, &[]);
});
