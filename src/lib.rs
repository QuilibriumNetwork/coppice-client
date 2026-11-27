//! Reusable Coppice integration for mobile and desktop hosts.
//!
//! Application payloads remain opaque. There are no Quorum accounts, schemas or HTTP APIs.
//! Use `Driver::send_once` with a durable application sequence; retry the same sequence and
//! bytes after any ambiguous result. A seed-restored user identity authorizes fresh device
//! enrollment; it must never restore a sending snapshot or owner log.
#![deny(missing_docs)]

pub use coppice::*;
pub mod account;
pub mod audience;
pub mod enrollment;
pub mod identity;
pub mod mobile;
pub mod records;
