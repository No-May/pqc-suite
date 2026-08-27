//! Cryptographic inventory scanners.
//!
//! One detector so far: [`PythonDetector`], static analysis of Python sources
//! through Tree-sitter. It implements
//! [`pqc_core::detector::CryptoDetector`] and is the shape the Go, JavaScript
//! and Rust detectors will follow.
//!
//! # What the detector will not do
//!
//! No regular expression touches the source. Detection walks the syntax tree
//! and matches call sites against an explicit table of library APIs; a call the
//! table does not cover produces nothing, never a guess.
//!
//! Two consequences worth stating, because both are gaps rather than oversights:
//!
//! - `algorithms.AES` is absent from the table. The key length is a runtime
//!   argument, and AES-128 and AES-256 fall on opposite sides of the Grover
//!   margin. A static detector cannot choose between them.
//! - Asymmetric key generation does not state whether the key signs or
//!   transports. Those entries carry a caveat that reaches the report, rather
//!   than a silent choice.
//!
//! Configuration files are out of scope here. TLS suites and key sizes written
//! in a configuration format need a parser for that format, not a pattern
//! applied to text.

mod api_map;
mod python;
mod walk;

pub use python::PythonDetector;
