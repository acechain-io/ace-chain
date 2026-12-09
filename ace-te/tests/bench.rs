//! Timing for design appendix A. Ignored by default; run with
//! `cargo test -p ace-te --release --test bench -- --ignored --nocapture`.

mod common;

use ace_te::*;
use common::*;
use std::time::Instant;

#[test]
#[ignore]
fn timing_for_appendix_a() {
    println!("n, t, encrypt (n encaps) us, decrypt_share us, check_valid (n re-encaps) us, us per re-encap");
    for n in [3usize, 4, 21, 64] {
        let f = Fixture::new(n);
        let payload = [0x55u8; 400];
        let iters = (2000 / n).max(20) as u32;

        let start = Instant::now();
        let mut env = None;
        for i in 0..iters {
            env = Some(f.encrypt(&[i as u8; 32], &payload));
        }
        let enc = start.elapsed() / iters;
        let env = env.unwrap();

        let dk = f.dk_at(1);
        let start = Instant::now();
        for _ in 0..iters * 4 {
            std::hint::black_box(decrypt_share(&f.committee, 1, dk, &env).unwrap());
        }
        let dec = start.elapsed() / (iters * 4);

        let k = [(iters - 1) as u8; 32];
        let start = Instant::now();
        for _ in 0..iters {
            std::hint::black_box(check_valid(&f.committee, &env, &k, any_payload).unwrap());
        }
        let val = start.elapsed() / iters;

        println!(
            "{n}, {}, {:.1}, {:.1}, {:.1}, {:.1}",
            f.committee.t(),
            enc.as_secs_f64() * 1e6,
            dec.as_secs_f64() * 1e6,
            val.as_secs_f64() * 1e6,
            val.as_secs_f64() * 1e6 / n as f64
        );
    }
}
