//! Compare codecs on a file: `cargo run --release --example codecbench FILE`
use std::time::Instant;

fn main() {
    let path = std::env::args().nth(1).expect("file");
    let data = std::fs::read(&path).unwrap();
    println!("{}: {} bytes", path, data.len());
    for level in [3, 12, 19, 22] {
        let t = Instant::now();
        let c = lode::zstd::compress(&data, &lode::zstd::Params::level(level));
        println!("zstd-{level:<2}  {:>10}  {:.2}s", c.len(), t.elapsed().as_secs_f64());
    }
    let tb = lode::codec::legacy::lcm::table_bits_for(data.len());
    let t = Instant::now();
    let c = lode::codec::legacy::lcm::compress(&data, tb);
    let ct = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let d = lode::codec::legacy::lcm::decompress(&c, data.len(), tb).unwrap();
    assert_eq!(d, data);
    println!(
        "lcm      {:>10}  {:.2}s  (decode {:.2}s, {:.2} MB/s)",
        c.len(),
        ct,
        t.elapsed().as_secs_f64(),
        data.len() as f64 / ct / 1e6
    );
}
