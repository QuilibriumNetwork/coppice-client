//! The only SQLite VFS in the module: named files live in the host's private storage.
//!
//! The host refuses a second concurrent open of the same name, so each database and journal
//! has exactly one connection and SQLite's file locks are not needed between connections.
//! Every `xSync` reaches the host's durable flush. Anonymous temporary files stay in memory.
//! The memory VFS that sqlite-wasm-rs installs by default is unregistered, so no database can
//! silently fall back to volatile storage.
use crate::host::{files, stat};
use rusqlite::ffi::vfs::{
    register_vfs, AccessMode, LockLevel, MemChunksFile, OpenAccess, OpenRequest, OpenedFile,
    OpenOptions, SQLiteIoMethods, SQLiteVfs, SyncOptions, VfsError, VfsErrorCode, VfsFile,
    VfsResult, VfsStore,
};
use std::cell::RefCell;

const CREATE: u32 = 1;
const EXCLUSIVE: u32 = 2;
const READ_ONLY: u32 = 4;

fn fail(code: VfsErrorCode, message: &'static str) -> VfsError {
    VfsError::new(code, message.into())
}

pub enum HostFile {
    Named { id: i32, read_only: bool },
    Memory(MemChunksFile),
}

impl HostFile {
    fn writable(&self) -> VfsResult<i32> {
        match self {
            Self::Named {
                read_only: true, ..
            } => Err(fail(VfsErrorCode::ReadOnly, "file is read-only")),
            Self::Named { id, .. } => Ok(*id),
            Self::Memory(_) => Err(fail(VfsErrorCode::Misuse, "memory file")),
        }
    }
}

impl VfsFile for HostFile {
    fn read(&mut self, buf: &mut [u8], offset: u64) -> VfsResult<usize> {
        match self {
            Self::Named { id, .. } => files::read(*id, buf, offset)
                .ok_or_else(|| fail(VfsErrorCode::IoRead, "host read failed")),
            Self::Memory(file) => file.read(buf, offset),
        }
    }

    fn write(&mut self, buf: &[u8], offset: u64) -> VfsResult<()> {
        if let Self::Memory(file) = self {
            return file.write(buf, offset);
        }
        let id = self.writable()?;
        if files::write(id, buf, offset) {
            Ok(())
        } else {
            Err(fail(VfsErrorCode::IoWrite, "host write failed"))
        }
    }

    fn truncate(&mut self, size: u64) -> VfsResult<()> {
        if let Self::Memory(file) = self {
            return file.truncate(size);
        }
        let id = self.writable()?;
        if files::truncate(id, size) {
            Ok(())
        } else {
            Err(fail(VfsErrorCode::IoTruncate, "host truncate failed"))
        }
    }

    fn sync(&mut self, options: SyncOptions) -> VfsResult<()> {
        match self {
            Self::Named { id, .. } if files::sync(*id) => Ok(()),
            Self::Named { .. } => Err(fail(VfsErrorCode::IoSync, "host flush failed")),
            Self::Memory(file) => file.sync(options),
        }
    }

    fn size(&self) -> VfsResult<u64> {
        match self {
            Self::Named { id, .. } => {
                files::size(*id).ok_or_else(|| fail(VfsErrorCode::IoStat, "host size failed"))
            }
            Self::Memory(file) => file.size(),
        }
    }

    fn lock(&mut self, _level: LockLevel) -> VfsResult<()> {
        Ok(())
    }

    fn unlock(&mut self, _level: LockLevel) -> VfsResult<()> {
        Ok(())
    }

    fn check_reserved_lock(&self) -> VfsResult<bool> {
        Ok(false)
    }
}

#[derive(Default)]
pub struct AppData {
    error: RefCell<Option<VfsError>>,
}

pub struct Store;

impl VfsStore for Store {
    type File = HostFile;
    type AppData = AppData;

    fn record_error(data: &AppData, error: VfsError) {
        data.error.replace(Some(error));
    }

    fn last_error(data: &AppData) -> Option<VfsError> {
        data.error.borrow().clone()
    }

    fn open_file(_: &AppData, request: OpenRequest<'_>) -> VfsResult<OpenedFile<HostFile>> {
        let options = request.options;
        let Some(name) = request.filename else {
            return Ok(OpenedFile {
                file: HostFile::Memory(MemChunksFile::default()),
                access: OpenAccess::ReadWrite,
            });
        };
        if options.delete_on_close() {
            return Err(fail(VfsErrorCode::CantOpen, "named temporary files are unsupported"));
        }
        let read_only = options.access() == OpenAccess::ReadOnly;
        let mut flags = 0;
        if options.create() {
            flags |= CREATE;
        }
        if options.exclusive() {
            flags |= EXCLUSIVE;
        }
        if read_only {
            flags |= READ_ONLY;
        }
        match files::open(name.path().as_bytes(), flags) {
            id if id > 0 => Ok(OpenedFile {
                file: HostFile::Named { id, read_only },
                access: options.access(),
            }),
            0 => Err(fail(VfsErrorCode::CantOpen, "file not found")),
            -2 => Err(fail(VfsErrorCode::CantOpen, "file is already open")),
            _ => Err(fail(VfsErrorCode::CantOpen, "host open failed")),
        }
    }

    fn close_file(
        _: &AppData,
        _name: Option<&str>,
        file: HostFile,
        _options: OpenOptions,
    ) -> VfsResult<()> {
        match file {
            HostFile::Named { id, .. } if files::close(id) => Ok(()),
            HostFile::Named { .. } => Err(fail(VfsErrorCode::IoClose, "host close failed")),
            HostFile::Memory(_) => Ok(()),
        }
    }

    fn access(_: &AppData, name: &str, _mode: AccessMode) -> VfsResult<bool> {
        match stat(name.as_bytes()).0 {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(fail(VfsErrorCode::IoAccess, "host status failed")),
        }
    }

    fn full_pathname(_: &AppData, name: &str) -> VfsResult<String> {
        if !name.starts_with('/') || name.split('/').any(|part| part == "." || part == "..") {
            return Err(fail(VfsErrorCode::CantOpen, "absolute private path required"));
        }
        Ok(name.into())
    }

    fn delete_file(_: &AppData, name: &str, _sync_dir: bool) -> VfsResult<()> {
        if files::delete(name.as_bytes()) {
            Ok(())
        } else {
            Err(fail(VfsErrorCode::IoDelete, "host delete failed"))
        }
    }
}

pub struct IoMethods;
impl SQLiteIoMethods for IoMethods {
    type Store = Store;
}

pub struct Vfs;
impl SQLiteVfs<IoMethods> for Vfs {
    type Os = rusqlite::ffi::WasmOsCallback;

    fn os(_: &AppData) -> &Self::Os {
        &rusqlite::ffi::WasmOsCallback
    }
}

/// Register this VFS as SQLite's default and remove the volatile memory VFS.
pub fn install() -> Result<(), &'static str> {
    // SAFETY: called once at start on the only thread, before any connection exists.
    unsafe {
        if rusqlite::ffi::sqlite3_initialize() != rusqlite::ffi::SQLITE_OK {
            return Err("sqlite");
        }
        let registration = register_vfs::<IoMethods, Vfs>("coppice-private", AppData::default(), true)
            .map_err(|_| "vfs")?;
        // The registration lives for the module instance.
        let _ = registration.into_raw();
        let memory = rusqlite::ffi::sqlite3_vfs_find(c"memvfs".as_ptr());
        if !memory.is_null() && rusqlite::ffi::sqlite3_vfs_unregister(memory) != rusqlite::ffi::SQLITE_OK {
            return Err("vfs");
        }
        let default = rusqlite::ffi::sqlite3_vfs_find(std::ptr::null());
        if default.is_null()
            || std::ffi::CStr::from_ptr((*default).zName).to_bytes() != b"coppice-private"
        {
            return Err("vfs");
        }
    }
    Ok(())
}
