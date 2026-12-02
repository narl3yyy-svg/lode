//! Codecs Lode no longer writes but every release reads, so archives from
//! earlier releases stay readable forever (FORMAT.md keeps them specified).
//!
//! - [`lcm`]: LCM context mixing (codec 2), written by Lode 0.1–0.5 in their
//!   "smallest" mode. Only its decoder is part of the library; the encoder
//!   exists for tests and fuzzing (the `lcm-encoder` feature).

pub mod lcm;
