//! Lightning Guard core library (pre-alpha).
//!
//! Modules:
//! - [`sha256`]: dependency-free SHA-256 hashing
//! - [`rules`]: our own byte-pattern rule format and matcher
//! - [`scanner`]: directory walker, hash blocklist and rule scanning
//! - [`quarantine`]: move detected files to a safe folder and restore them

pub mod quarantine;
pub mod rules;
pub mod scanner;
pub mod sha256;
