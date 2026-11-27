//! Protected Coppice accounts, owners and endpoints for browser and Electron workers.
//!
//! This crate compiles the native SDK's C ABI (`coppice-mobile`), the pinned engine and SQLite
//! to `wasm32-unknown-unknown`. JavaScript sends it the request language of the macOS desktop
//! host. Storage, network and the clock are synchronous imports from a dedicated worker; the
//! key provider is a sealed table under a data key that the worker unwraps with a
//! non-extractable WebCrypto master key. See `browser/README.md` and `docs/browser-sdk.md`.
pub mod dispatch;
pub mod vault;

#[cfg(target_arch = "wasm32")]
mod exports;
#[cfg(target_arch = "wasm32")]
mod host;
#[cfg(target_arch = "wasm32")]
mod vfs;
