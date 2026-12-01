//! Read-only FUSE filesystem exposing the projected payload.
//!
//! The mount is established once per helper and starts empty; each accepted request adds
//! one nonce-scoped subtree. Every file is served straight from the pinned source
//! descriptor, so the mounted content never touches the filesystem again and never
//! modifies the installed payload.
//!
//! All mutations are refused with `EROFS` (`ro` + `nodev` + `nosuid` + `default_permissions`
//! are also requested at mount time). Files are reported as `0444` and directories as
//! `0555`; Wine maps a POSIX `0444` regular file to a `READONLY|ARCHIVE` Windows file with
//! no reparse point, which is what the validated launch needs.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime};

use fuser::{
    Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo,
    OpenAccMode, OpenFlags, ReplyAttr, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry,
    ReplyOpen, ReplyStatfs, ReplyWrite, Request,
};

use crate::pin::PinnedFile;
use crate::sys;
use crate::tree::{Catalog, FileNode, NodeKind, ViewNodes, ROOT_INO};

/// Attribute/entry cache lifetime. One second keeps `stat` cheap while still letting the
/// kernel revalidate: open always consults the catalog, so deactivated nodes cannot be
/// opened even from a cached dentry.
const TTL: Duration = Duration::from_secs(1);

enum Handle {
    File(Arc<FileNode>),
    Dir(DirHandle),
}

struct DirHandle {
    ino: u64,
    mtime: SystemTime,
    entries: Vec<(std::ffi::OsString, u64, NodeKind)>,
}

struct Inner {
    catalog: RwLock<Catalog>,
    handles: Mutex<HashMap<u64, Handle>>,
    next_fh: AtomicU64,
    uid: u32,
    gid: u32,
    mount_time: SystemTime,
}

/// Shareable handle to the mounted projection filesystem.
#[derive(Clone)]
pub(crate) struct ProjectionFs {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for ProjectionFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProjectionFs").finish_non_exhaustive()
    }
}

impl ProjectionFs {
    /// Create the (empty) filesystem.
    pub(crate) fn new() -> Self {
        let now = SystemTime::now();
        // SAFETY: `geteuid`/`getegid` are always safe.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        Self {
            inner: Arc::new(Inner {
                catalog: RwLock::new(Catalog::new(now)),
                handles: Mutex::new(HashMap::new()),
                next_fh: AtomicU64::new(1),
                uid,
                gid,
                mount_time: now,
            }),
        }
    }

    /// Populate one view subtree.
    ///
    /// Returns `None` when the nonce is already reserved by a live view; the existing
    /// binding is left exactly as it is.
    pub(crate) fn add_view(
        &self,
        nonce: &str,
        assets: &[(String, Arc<PinnedFile>)],
    ) -> Option<ViewNodes> {
        let mut catalog = self.inner.catalog.write().expect("catalog lock");
        catalog.add_view(nonce, assets, SystemTime::now())
    }

    /// Remove a view subtree, deactivating all of its nodes.
    pub(crate) fn remove_view(&self, view: &ViewNodes) {
        let mut catalog = self.inner.catalog.write().expect("catalog lock");
        catalog.remove_view(view);
    }

    fn attr_of(&self, ino: u64, kind: NodeKind, size: u64, mtime: SystemTime) -> FileAttr {
        let file = kind == NodeKind::File;
        FileAttr {
            ino: INodeNo(ino),
            size: if file { size } else { 0 },
            blocks: size.div_ceil(512),
            atime: mtime,
            mtime,
            ctime: mtime,
            crtime: mtime,
            kind: if file {
                FileType::RegularFile
            } else {
                FileType::Directory
            },
            perm: if file { 0o444 } else { 0o555 },
            nlink: if file { 1 } else { 2 },
            uid: self.inner.uid,
            gid: self.inner.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }

    fn root_attr(&self) -> FileAttr {
        self.attr_of(ROOT_INO, NodeKind::Dir, 0, self.inner.mount_time)
    }
}

impl Filesystem for ProjectionFs {
    fn init(
        &mut self,
        _req: &Request,
        _config: &mut fuser::KernelConfig,
    ) -> std::io::Result<()> {
        Ok(())
    }

    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let catalog = self.inner.catalog.read().expect("catalog lock");
        match catalog.lookup(parent.0, name) {
            Some((ino, NodeKind::Dir)) => {
                let mtime = catalog.dir_mtime(ino).unwrap_or(self.inner.mount_time);
                reply.entry(
                    &TTL,
                    &self.attr_of(ino, NodeKind::Dir, 0, mtime),
                    Generation(0),
                );
            }
            Some((ino, NodeKind::File)) => match catalog.file(ino) {
                Some(node) => reply.entry(
                    &TTL,
                    &self.attr_of(ino, NodeKind::File, node.size, node.mtime),
                    Generation(0),
                ),
                None => reply.error(Errno::ENOENT),
            },
            None => reply.error(Errno::ENOENT),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, fh: Option<FileHandle>, reply: ReplyAttr) {
        if let Some(fh) = fh {
            let handles = self.inner.handles.lock().expect("handle lock");
            match handles.get(&fh.0) {
                Some(Handle::File(node)) => {
                    let attr = self.attr_of(node.ino, NodeKind::File, node.size, node.mtime);
                    drop(handles);
                    return reply.attr(&TTL, &attr);
                }
                Some(Handle::Dir(dir)) => {
                    let attr = self.attr_of(dir.ino, NodeKind::Dir, 0, dir.mtime);
                    drop(handles);
                    return reply.attr(&TTL, &attr);
                }
                None => {}
            }
        }

        if ino.0 == ROOT_INO {
            return reply.attr(&TTL, &self.root_attr());
        }
        let catalog = self.inner.catalog.read().expect("catalog lock");
        match catalog.kind(ino.0) {
            Some(NodeKind::Dir) => {
                let mtime = catalog.dir_mtime(ino.0).unwrap_or(self.inner.mount_time);
                reply.attr(&TTL, &self.attr_of(ino.0, NodeKind::Dir, 0, mtime));
            }
            Some(NodeKind::File) => match catalog.file(ino.0) {
                Some(node) => {
                    let attr = self.attr_of(ino.0, NodeKind::File, node.size, node.mtime);
                    reply.attr(&TTL, &attr);
                }
                None => reply.error(Errno::ENOENT),
            },
            None => reply.error(Errno::ENOENT),
        }
    }

    fn setattr(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _mode: Option<u32>,
        _uid: Option<u32>,
        _gid: Option<u32>,
        _size: Option<u64>,
        _atime: Option<fuser::TimeOrNow>,
        _mtime: Option<fuser::TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<FileHandle>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<fuser::BsdFileFlags>,
        reply: ReplyAttr,
    ) {
        reply.error(Errno::EROFS);
    }

    fn readlink(&self, _req: &Request, _ino: INodeNo, reply: ReplyData) {
        reply.error(Errno::EINVAL);
    }

    fn mknod(
        &self,
        _req: &Request,
        _parent: INodeNo,
        _name: &OsStr,
        _mode: u32,
        _umask: u32,
        _rdev: u32,
        reply: ReplyEntry,
    ) {
        reply.error(Errno::EROFS);
    }

    fn mkdir(
        &self,
        _req: &Request,
        _parent: INodeNo,
        _name: &OsStr,
        _mode: u32,
        _umask: u32,
        reply: ReplyEntry,
    ) {
        reply.error(Errno::EROFS);
    }

    fn unlink(&self, _req: &Request, _parent: INodeNo, _name: &OsStr, reply: ReplyEmpty) {
        reply.error(Errno::EROFS);
    }

    fn rmdir(&self, _req: &Request, _parent: INodeNo, _name: &OsStr, reply: ReplyEmpty) {
        reply.error(Errno::EROFS);
    }

    fn symlink(
        &self,
        _req: &Request,
        _parent: INodeNo,
        _link_name: &OsStr,
        _target: &std::path::Path,
        reply: ReplyEntry,
    ) {
        reply.error(Errno::EROFS);
    }

    fn rename(
        &self,
        _req: &Request,
        _parent: INodeNo,
        _name: &OsStr,
        _newparent: INodeNo,
        _newname: &OsStr,
        _flags: fuser::RenameFlags,
        reply: ReplyEmpty,
    ) {
        reply.error(Errno::EROFS);
    }

    fn link(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _newparent: INodeNo,
        _newname: &OsStr,
        reply: ReplyEntry,
    ) {
        reply.error(Errno::EROFS);
    }

    fn open(&self, _req: &Request, ino: INodeNo, flags: OpenFlags, reply: ReplyOpen) {
        let writable = flags.acc_mode() != OpenAccMode::O_RDONLY
            || flags.0 & (libc::O_TRUNC | libc::O_APPEND) != 0;
        if writable {
            return reply.error(Errno::EROFS);
        }
        let catalog = self.inner.catalog.read().expect("catalog lock");
        let Some(node) = catalog.file(ino.0) else {
            return reply.error(Errno::ENOENT);
        };
        drop(catalog);
        let fh = self.inner.next_fh.fetch_add(1, Ordering::Relaxed);
        self.inner
            .handles
            .lock()
            .expect("handle lock")
            .insert(fh, Handle::File(node));
        reply.opened(FileHandle(fh), FopenFlags::empty());
    }

    fn read(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        reply: ReplyData,
    ) {
        let handle = {
            let handles = self.inner.handles.lock().expect("handle lock");
            match handles.get(&fh.0) {
                Some(Handle::File(node)) => Some(node.clone()),
                _ => None,
            }
        };
        let Some(node) = handle else {
            return reply.error(Errno::EBADF);
        };
        let mut buf = vec![0u8; size as usize];
        match sys::pread_full(node.file(), &mut buf, offset) {
            Ok(read) => reply.data(&buf[..read]),
            Err(err) => reply.error(Errno::from_i32(err.raw_os_error().unwrap_or(libc::EIO))),
        }
    }

    fn write(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _offset: u64,
        _data: &[u8],
        _write_flags: fuser::WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        reply: ReplyWrite,
    ) {
        reply.error(Errno::EROFS);
    }

    fn flush(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _lock_owner: fuser::LockOwner,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    fn release(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        self.inner
            .handles
            .lock()
            .expect("handle lock")
            .remove(&fh.0);
        reply.ok();
    }

    fn fsync(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    fn opendir(&self, _req: &Request, ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        let catalog = self.inner.catalog.read().expect("catalog lock");
        let Some(children) = catalog.children(ino.0) else {
            return reply.error(Errno::ENOENT);
        };
        let parent = catalog.dir_parent(ino.0).unwrap_or(ROOT_INO);
        let mtime = catalog.dir_mtime(ino.0).unwrap_or(self.inner.mount_time);
        drop(catalog);

        let mut entries = Vec::with_capacity(children.len() + 2);
        entries.push((std::ffi::OsString::from("."), ino.0, NodeKind::Dir));
        entries.push((std::ffi::OsString::from(".."), parent, NodeKind::Dir));
        entries.extend(children);

        let fh = self.inner.next_fh.fetch_add(1, Ordering::Relaxed);
        self.inner
            .handles
            .lock()
            .expect("handle lock")
            .insert(fh, Handle::Dir(DirHandle { ino: ino.0, mtime, entries }));
        reply.opened(FileHandle(fh), FopenFlags::empty());
    }

    fn readdir(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let handles = self.inner.handles.lock().expect("handle lock");
        let Some(Handle::Dir(dir)) = handles.get(&fh.0) else {
            return reply.error(Errno::EBADF);
        };
        let mut index = offset as usize;
        while index < dir.entries.len() {
            let (name, ino, kind) = &dir.entries[index];
            let kind = match kind {
                NodeKind::Dir => FileType::Directory,
                NodeKind::File => FileType::RegularFile,
            };
            if reply.add(INodeNo(*ino), (index + 1) as u64, kind, name) {
                break;
            }
            index += 1;
        }
        reply.ok();
    }

    fn releasedir(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        reply: ReplyEmpty,
    ) {
        self.inner
            .handles
            .lock()
            .expect("handle lock")
            .remove(&fh.0);
        reply.ok();
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        let (files, bytes) = self.inner.catalog.read().expect("catalog lock").totals();
        let block_size = 4096u64;
        let blocks = bytes.div_ceil(block_size);
        reply.statfs(
            blocks.max(1),
            0,
            0,
            files.max(1),
            files.max(1),
            block_size as u32,
            255,
            0,
        );
    }

    fn setxattr(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _name: &OsStr,
        _value: &[u8],
        _flags: i32,
        _position: u32,
        reply: ReplyEmpty,
    ) {
        reply.error(Errno::EROFS);
    }

    fn removexattr(&self, _req: &Request, _ino: INodeNo, _name: &OsStr, reply: ReplyEmpty) {
        reply.error(Errno::EROFS);
    }

    fn access(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _mask: fuser::AccessFlags,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    fn create(
        &self,
        _req: &Request,
        _parent: INodeNo,
        _name: &OsStr,
        _mode: u32,
        _umask: u32,
        _flags: i32,
        reply: fuser::ReplyCreate,
    ) {
        reply.error(Errno::EROFS);
    }

    fn fallocate(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _offset: u64,
        _length: u64,
        _mode: i32,
        reply: ReplyEmpty,
    ) {
        reply.error(Errno::EROFS);
    }

    fn copy_file_range(
        &self,
        _req: &Request,
        _ino_in: INodeNo,
        _fh_in: FileHandle,
        _offset_in: u64,
        _ino_out: INodeNo,
        _fh_out: FileHandle,
        _offset_out: u64,
        _len: u64,
        _flags: fuser::CopyFileRangeFlags,
        reply: ReplyWrite,
    ) {
        reply.error(Errno::EROFS);
    }
}
