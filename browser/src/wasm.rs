use coppice_client::identity::MAX_STATEMENT_BYTES;
use std::{
    alloc::{GlobalAlloc, Layout},
    cell::UnsafeCell,
    ffi::c_void,
    ptr,
};

const MAX_APPLICATION: usize = 64;
const PUBLIC_KEY_BYTES: usize = 897;
const CAPACITY: usize = MAX_APPLICATION + 32 + PUBLIC_KEY_BYTES + 2 * MAX_STATEMENT_BYTES;

// The linked C primitives and Rust use a single allocator in the module's linear memory.
struct Allocator;
extern "C" {
    fn aligned_alloc(alignment: usize, size: usize) -> *mut c_void;
    fn free(pointer: *mut c_void);
}
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let alignment = layout.align().max(std::mem::size_of::<usize>());
        let Some(size) = layout.size().max(1).checked_next_multiple_of(alignment) else {
            return ptr::null_mut();
        };
        aligned_alloc(alignment, size).cast()
    }

    unsafe fn dealloc(&self, pointer: *mut u8, _: Layout) {
        free(pointer.cast())
    }
}
#[global_allocator]
static ALLOCATOR: Allocator = Allocator;

// Public signature verification has no need for entropy. Any unexpected request fails closed.
getrandom::register_custom_getrandom!(no_entropy);
fn no_entropy(_: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}

// There is one synchronous caller per instance, and neither shared memory nor
// host callbacks into JavaScript are enabled while a verification runs.
struct Buffer(UnsafeCell<[u8; CAPACITY]>);
unsafe impl Sync for Buffer {}
static IO: Buffer = Buffer(UnsafeCell::new([0; CAPACITY]));

#[no_mangle]
pub extern "C" fn coppice_verifier_buffer() -> *mut u8 {
    IO.0.get().cast()
}

/// Inputs are the pinned parent and child group IDs, application digest, padded
/// signature, and the two complete public authority anchors, in that order.
#[no_mangle]
pub extern "C" fn coppice_verify_child_group(parent_len: usize, child_len: usize) -> u32 {
    const SIGNATURE_END: usize = 3 * 32 + 666;
    if !(PUBLIC_KEY_BYTES..=MAX_STATEMENT_BYTES).contains(&parent_len)
        || !(PUBLIC_KEY_BYTES..=MAX_STATEMENT_BYTES).contains(&child_len)
    {
        return 1;
    }
    let buffer = unsafe { &*IO.0.get() };
    let child_start = SIGNATURE_END + parent_len;
    let scope = coppice_client::ChildGroupScope {
        parent: buffer[..32].try_into().expect("fixed parent group"),
        child: buffer[32..64].try_into().expect("fixed child group"),
        context: buffer[64..96].try_into().expect("fixed application digest"),
        child_authority: &buffer[child_start..child_start + child_len],
    };
    u32::from(
        scope
            .verify(
                &buffer[SIGNATURE_END..child_start],
                &buffer[96..SIGNATURE_END],
            )
            .is_err(),
    )
}

/// Inputs are the independently pinned group and scope, the document digest,
/// the padded signature, and the complete owner authority, in that order.
#[no_mangle]
pub extern "C" fn coppice_verify_group_document(owner_len: usize, revision: u64) -> u32 {
    const COMMITMENT_END: usize = 3 * 32;
    const SIGNATURE_END: usize = COMMITMENT_END + 666;
    if !(PUBLIC_KEY_BYTES..=MAX_STATEMENT_BYTES).contains(&owner_len) {
        return 1;
    }
    let buffer = unsafe { &*IO.0.get() };
    let document = coppice_client::GroupDocument {
        group: buffer[..32].try_into().expect("fixed group identifier"),
        scope: buffer[32..64].try_into().expect("fixed document scope"),
        digest: buffer[64..COMMITMENT_END]
            .try_into()
            .expect("fixed document digest"),
        revision,
    };
    u32::from(
        document
            .verify(
                &buffer[SIGNATURE_END..SIGNATURE_END + owner_len],
                &buffer[COMMITMENT_END..SIGNATURE_END],
            )
            .is_err(),
    )
}

#[no_mangle]
pub extern "C" fn coppice_verify_statement(
    app_len: usize,
    current_len: usize,
    prior_len: usize,
) -> u32 {
    if !(1..=MAX_APPLICATION).contains(&app_len)
        || !(1..=MAX_STATEMENT_BYTES).contains(&current_len)
        || prior_len > MAX_STATEMENT_BYTES
    {
        return 1;
    }
    let buffer = unsafe { &mut *IO.0.get() };
    let key = app_len + 32;
    let current = key + PUBLIC_KEY_BYTES;
    let prior = current + current_len;
    let Ok(app) = std::str::from_utf8(&buffer[..app_len]) else {
        return 1;
    };
    let deployment = buffer[app_len..key]
        .try_into()
        .expect("fixed deployment length");
    let result = super::verify_statement(
        app,
        deployment,
        &buffer[key..current],
        &buffer[current..prior],
        (prior_len != 0).then(|| &buffer[prior..prior + prior_len]),
    );
    match result {
        Ok((account, digest, revision)) => {
            buffer[..32].copy_from_slice(&account);
            buffer[32..64].copy_from_slice(&digest);
            buffer[64..72].copy_from_slice(&revision.to_le_bytes());
            0
        }
        Err(_) => 1,
    }
}
