//! Offline binding-test service only. Never linked into production client artifacts.
use coppice_client::*;
use serde_json::json;
use std::sync::{Mutex, OnceLock};
struct FixturePolicy;
impl ApprovalPolicy for FixturePolicy {
    fn authorize(&mut self, _: Approval<'_>) -> Result<()> {
        Ok(())
    }
}
struct Fixture {
    owner: OwnerGovernance<MemoryStore, FixturePolicy>,
    delivery: MemoryDelivery,
    config: GroupConfig,
}
static FIXTURE: OnceLock<Mutex<Fixture>> = OnceLock::new();
fn fixture() -> &'static Mutex<Fixture> {
    FIXTURE.get_or_init(|| {
        let owner = OwnerGovernance::create(
            MemoryStore::default(),
            &mut MemoryKeyStore::default(),
            "offline-fixture",
            FixturePolicy,
        )
        .unwrap();
        let config = GroupConfig::new(owner.public_key(), Limits::default()).unwrap();
        let delivery = MemoryDelivery::default();
        delivery.register_group(config.delivery_config()).unwrap();
        Mutex::new(Fixture {
            owner,
            delivery,
            config,
        })
    })
}
unsafe fn output(bytes: &[u8], out: *mut u8, capacity: usize, length: *mut usize) -> i32 {
    if out.is_null() || length.is_null() || bytes.len() > capacity {
        return -1;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
        length.write(bytes.len());
    }
    1
}
/// Return private fixture setup to a local test process only.
/// # Safety
/// Output pointers must be writable for their declared lengths.
#[no_mangle]
pub unsafe extern "C" fn coppice_fixture_setup(
    out: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    std::panic::catch_unwind(||{
        let f=fixture().lock().unwrap();
        let bytes=serde_json::to_vec(&json!({"bootstrap":hex::encode(f.config.to_secret_bytes().unwrap().as_slice()),"owner_contact":hex::encode(f.owner.contact().to_public_bytes()),"owner_route":hex::encode(f.owner.contact().route()),"server":"08".repeat(32)})).unwrap();
        unsafe{output(&bytes,out,capacity,length)}
    }).unwrap_or(-1)
}
/// Register only service bootstrap material for a native-owned test group.
/// # Safety
/// Input must be readable for its stated length.
#[no_mangle]
pub unsafe extern "C" fn coppice_fixture_register(bytes: *const u8, length: usize) -> i32 {
    std::panic::catch_unwind(|| {
        if bytes.is_null() || length > 64 * 1024 {
            return -1;
        }
        let bytes = unsafe { std::slice::from_raw_parts(bytes, length) };
        match DeliveryConfig::from_service_bytes(bytes)
            .and_then(|c| fixture().lock().unwrap().delivery.register_group(c))
        {
            Ok(()) => 1,
            Err(_) => -1,
        }
    })
    .unwrap_or(-1)
}
/// Execute an opaque RPC against volatile fixture services, without sockets.
/// # Safety
/// Input/output pointers must be valid for their declared lengths.
#[no_mangle]
pub unsafe extern "C" fn coppice_fixture_exchange(
    kind: u32,
    route: *const u8,
    request: *const u8,
    size: usize,
    out: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    std::panic::catch_unwind(|| {
        if route.is_null() || request.is_null() || size > 8 * 1024 * 1024 {
            return -1;
        }
        let route = unsafe { std::slice::from_raw_parts(route, 32) };
        let request = unsafe { std::slice::from_raw_parts(request, size) };
        let mut f = fixture().lock().unwrap();
        let result = match kind {
            0 if route == [8; 32] => f.delivery.handle(request),
            1 if route == f.owner.contact().route() => f.owner.handle(request),
            // A native test can feed the very same stored ciphertext to an
            // excluded endpoint. Fetch with the group's actual service capability.
            3 => DeliveryConfig::from_service_bytes(request).and_then(|config| {
                let mut objects = f.delivery.fetch(&Fetch {
                    selector: route.try_into().map_err(|_| Error::Malformed)?,
                    authorization: config.control_capability,
                    kind: FetchKind::Object,
                })?;
                match objects.len() {
                    1 => Ok(objects.pop().unwrap()),
                    _ => Err(Error::State),
                }
            }),
            // Map a batched owner poll token to its actual signed relay registration.
            4 if request == [0] => {
                Ok(OwnerHostLease::token_digest(route.try_into().unwrap()).to_vec())
            }
            _ => return -1,
        };
        match result {
            Ok(bytes) => unsafe { output(&bytes, out, capacity, length) },
            Err(_) => -1,
        }
    })
    .unwrap_or(-1)
}
