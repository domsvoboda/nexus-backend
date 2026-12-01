//! In-memory description of the read-only FUSE view.
//!
//! The mounted filesystem starts empty and is ready before any request arrives. Each
//! accepted projection request adds one subtree `.dlc-assets/<nonce>/<dst...>` whose
//! regular files read from the pinned source descriptors. Removing that subtree is the
//! "deactivate the FUSE nodes" step: lookups and opens stop succeeding immediately, while
//! handles that are already open keep their `Arc` to the pinned descriptor and can still
//! read, exactly like the previous projection cleanup that left open descriptors usable.
//!
//! Inode numbers are never reused, so a directory entry the kernel cached under an old
//! number can never resolve to a different file.

use std::collections::{BTreeMap, HashMap};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::sync::Arc;
use std::time::SystemTime;

use crate::pin::PinnedFile;

/// Name of the read-only FUSE mount inside the workspace.
pub const ASSETS_MOUNT_NAME: &str = ".dlc-assets";

/// Prefix of a published writable view directory.
pub const VIEW_PREFIX: &str = "XodusDlcMount-";

/// Inode number of the FUSE root directory.
pub(crate) const ROOT_INO: u64 = 1;

/// Kind of a catalog node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NodeKind {
    /// Directory.
    Dir,
    /// Regular file.
    File,
}

/// A directory node.
#[derive(Debug)]
pub(crate) struct DirNode {
    /// Parent inode (`ROOT_INO` for directories directly under the root).
    pub(crate) parent: u64,
    /// Directory timestamp.
    pub(crate) mtime: SystemTime,
}

/// A regular-file node backed by a pinned source descriptor.
#[derive(Debug)]
pub(crate) struct FileNode {
    /// Inode number of this node.
    pub(crate) ino: u64,
    /// Size verified at pin time.
    pub(crate) size: u64,
    /// Timestamp reported to the kernel.
    pub(crate) mtime: SystemTime,
    /// Pinned payload descriptor; reads are served from here.
    pub(crate) pinned: Arc<PinnedFile>,
}

impl FileNode {
    /// Raw descriptor used for `pread`.
    pub(crate) fn file(&self) -> &File {
        &self.pinned.file
    }
}

/// Handle to one published view inside the catalog.
#[derive(Debug, Clone)]
pub(crate) struct ViewNodes {
    /// Nonce that names the subtree and the view directory.
    pub(crate) nonce: String,
    /// Inode of the `<nonce>` directory.
    pub(crate) root_ino: u64,
}

/// Directory/name hierarchy of the mounted filesystem.
#[derive(Debug, Default)]
pub(crate) struct Catalog {
    next_ino: u64,
    dirs: HashMap<u64, DirNode>,
    files: HashMap<u64, Arc<FileNode>>,
    children: HashMap<u64, BTreeMap<OsString, u64>>,
}

impl Catalog {
    /// Create an empty catalog with only the root directory.
    pub(crate) fn new(now: SystemTime) -> Self {
        let mut dirs = HashMap::new();
        let mut children = HashMap::new();
        dirs.insert(
            ROOT_INO,
            DirNode {
                parent: ROOT_INO,
                mtime: now,
            },
        );
        children.insert(ROOT_INO, BTreeMap::new());
        Self {
            next_ino: ROOT_INO + 1,
            dirs,
            files: HashMap::new(),
            children,
        }
    }

    fn alloc_ino(&mut self) -> u64 {
        let ino = self.next_ino;
        self.next_ino = self.next_ino.saturating_add(1);
        ino
    }

    /// Add the subtree of one view.
    ///
    /// The destination tree is inserted under a fresh `<nonce>` directory. A nonce that is
    /// already reserved by a live view is rejected: the checked insertion and the
    /// reservation happen under the same catalog lock, so a replayed or concurrent request
    /// can never replace an accepted binding or transiently point it at other contents.
    pub(crate) fn add_view(
        &mut self,
        nonce: &str,
        assets: &[(String, Arc<PinnedFile>)],
        now: SystemTime,
    ) -> Option<ViewNodes> {
        let root_children = self.children.get(&ROOT_INO)?;
        if root_children.contains_key(OsStr::new(nonce)) {
            return None;
        }
        let nonce_ino = self.alloc_ino();
        self.dirs.insert(
            nonce_ino,
            DirNode {
                parent: ROOT_INO,
                mtime: now,
            },
        );
        self.children.insert(nonce_ino, BTreeMap::new());
        self.children
            .entry(ROOT_INO)
            .or_default()
            .insert(OsString::from(nonce), nonce_ino);

        for (dst, pinned) in assets {
            let mut current = nonce_ino;
            let mut parts = dst.split('/').peekable();
            while let Some(part) = parts.next() {
                let name = OsString::from(part);
                if parts.peek().is_some() {
                    // Intermediate directory: reuse when present, create otherwise.
                    let existing = self
                        .children
                        .get(&current)
                        .and_then(|map| map.get(&name))
                        .copied();
                    current = match existing {
                        Some(ino) => ino,
                        None => {
                            let ino = self.alloc_ino();
                            self.dirs.insert(
                                ino,
                                DirNode {
                                    parent: current,
                                    mtime: now,
                                },
                            );
                            self.children.insert(ino, BTreeMap::new());
                            self.children
                                .get_mut(&current)
                                .expect("parent directory exists")
                                .insert(name, ino);
                            ino
                        }
                    };
                } else {
                    let ino = self.alloc_ino();
                    self.files.insert(
                        ino,
                        Arc::new(FileNode {
                            ino,
                            size: pinned.size,
                            mtime: pinned.mtime,
                            pinned: pinned.clone(),
                        }),
                    );
                    self.children
                        .get_mut(&current)
                        .expect("parent directory exists")
                        .insert(name, ino);
                }
            }
        }

        Some(ViewNodes {
            nonce: nonce.to_string(),
            root_ino: nonce_ino,
        })
    }

    /// Remove a view subtree, deactivating every node in it.
    pub(crate) fn remove_view(&mut self, view: &ViewNodes) {
        if let Some(map) = self.children.get_mut(&ROOT_INO) {
            if map.get(OsStr::new(&view.nonce)) == Some(&view.root_ino) {
                map.remove(OsStr::new(&view.nonce));
            }
        }
        self.remove_subtree(view.root_ino);
    }

    fn remove_subtree(&mut self, ino: u64) {
        if let Some(children) = self.children.remove(&ino) {
            for (_, child) in children {
                self.remove_subtree(child);
            }
        }
        self.dirs.remove(&ino);
        self.files.remove(&ino);
    }

    /// Look up one name in one directory.
    pub(crate) fn lookup(&self, parent: u64, name: &OsStr) -> Option<(u64, NodeKind)> {
        let ino = *self.children.get(&parent)?.get(name)?;
        let kind = self.kind(ino)?;
        Some((ino, kind))
    }

    /// Node kind of an inode.
    pub(crate) fn kind(&self, ino: u64) -> Option<NodeKind> {
        if self.dirs.contains_key(&ino) {
            Some(NodeKind::Dir)
        } else if self.files.contains_key(&ino) {
            Some(NodeKind::File)
        } else {
            None
        }
    }

    /// Snapshot of a directory's entries, used by `readdir`.
    pub(crate) fn children(&self, dir: u64) -> Option<Vec<(OsString, u64, NodeKind)>> {
        let map = self.children.get(&dir)?;
        let mut out = Vec::with_capacity(map.len());
        for (name, ino) in map {
            if let Some(kind) = self.kind(*ino) {
                out.push((name.clone(), *ino, kind));
            }
        }
        Some(out)
    }

    /// Parent inode of a directory.
    pub(crate) fn dir_parent(&self, dir: u64) -> Option<u64> {
        self.dirs.get(&dir).map(|node| node.parent)
    }

    /// Directory timestamp.
    pub(crate) fn dir_mtime(&self, dir: u64) -> Option<SystemTime> {
        self.dirs.get(&dir).map(|node| node.mtime)
    }

    /// File node of an inode.
    pub(crate) fn file(&self, ino: u64) -> Option<Arc<FileNode>> {
        self.files.get(&ino).cloned()
    }

    /// `(file count, total bytes)` of all live files, used for `statfs`.
    pub(crate) fn totals(&self) -> (u64, u64) {
        let count = self.files.len() as u64;
        let bytes = self.files.values().map(|node| node.size).sum();
        (count, bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn pinned(payload: &[u8]) -> (Arc<PinnedFile>, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!(
            "nxdlc-tree-{}-{}-{}.bin",
            std::process::id(),
            payload.len(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(payload).unwrap();
        drop(file);
        let file = std::fs::File::open(&path).unwrap();
        let pinned = PinnedFile::for_test(file, payload.len() as u64, SystemTime::UNIX_EPOCH);
        (Arc::new(pinned), path)
    }

    fn now() -> SystemTime {
        SystemTime::UNIX_EPOCH
    }

    #[test]
    fn add_lookup_and_remove_a_view() {
        let (a, _pa) = pinned(b"aaa");
        let (b, _pb) = pinned(b"bbbb");
        let mut catalog = Catalog::new(now());
        let assets = vec![("dir/a.pak".to_string(), a), ("b.pak".to_string(), b)];
        let view = catalog
            .add_view("0123456789abcdef0123456789abcdef", &assets, now())
            .expect("fresh nonce");

        let (dir_ino, kind) = catalog
            .lookup(ROOT_INO, OsStr::new("0123456789abcdef0123456789abcdef"))
            .expect("nonce dir");
        assert_eq!(kind, NodeKind::Dir);
        assert_eq!(dir_ino, view.root_ino);
        let (nested, kind) = catalog.lookup(dir_ino, OsStr::new("dir")).unwrap();
        assert_eq!(kind, NodeKind::Dir);
        let (file_ino, kind) = catalog.lookup(nested, OsStr::new("a.pak")).unwrap();
        assert_eq!(kind, NodeKind::File);
        assert_eq!(catalog.file(file_ino).unwrap().size, 3);

        let snapshot = catalog.children(dir_ino).unwrap();
        assert_eq!(snapshot.len(), 2);

        catalog.remove_view(&view);
        assert!(catalog.lookup(ROOT_INO, OsStr::new("0123456789abcdef0123456789abcdef")).is_none());
        assert!(catalog.file(file_ino).is_none());
        assert_eq!(catalog.totals(), (0, 0));
    }

    #[test]
    fn inode_numbers_are_never_reused() {
        let (a, _pa) = pinned(b"a");
        let mut catalog = Catalog::new(now());
        let first = catalog
            .add_view(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                &[("a.pak".to_string(), a.clone())],
                now(),
            )
            .expect("fresh nonce");
        let (first_ino, _) = catalog.lookup(first.root_ino, OsStr::new("a.pak")).unwrap();
        catalog.remove_view(&first);
        let second = catalog
            .add_view(
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                &[("a.pak".to_string(), a)],
                now(),
            )
            .expect("fresh nonce");
        let (second_ino, _) = catalog.lookup(second.root_ino, OsStr::new("a.pak")).unwrap();
        assert!(second_ino > first_ino);
    }

    #[test]
    fn rejects_a_replayed_nonce_without_touching_the_live_view() {
        let (a, _pa) = pinned(b"aaa");
        let (b, _pb) = pinned(b"bbbb");
        let mut catalog = Catalog::new(now());
        let nonce = "dddddddddddddddddddddddddddddddd";
        let first = catalog
            .add_view(nonce, &[("a.pak".to_string(), a)], now())
            .expect("fresh nonce");
        let (first_file, _) = catalog.lookup(first.root_ino, OsStr::new("a.pak")).unwrap();

        assert!(
            catalog
                .add_view(nonce, &[("a.pak".to_string(), b)], now())
                .is_none(),
            "a nonce already reserved by a live view must be refused"
        );
        assert_eq!(
            catalog.lookup(ROOT_INO, OsStr::new(nonce)).unwrap().0,
            first.root_ino
        );
        assert_eq!(
            catalog.lookup(first.root_ino, OsStr::new("a.pak")).unwrap().0,
            first_file,
            "the live binding must not change"
        );
        assert_eq!(catalog.file(first_file).unwrap().size, 3);
    }

    #[test]
    fn views_do_not_interfere() {
        let (a, _pa) = pinned(b"a");
        let (b, _pb) = pinned(b"bb");
        let mut catalog = Catalog::new(now());
        let one = catalog
            .add_view(
                "11111111111111111111111111111111",
                &[("same.pak".to_string(), a)],
                now(),
            )
            .expect("fresh nonce");
        let two = catalog
            .add_view(
                "22222222222222222222222222222222",
                &[("same.pak".to_string(), b)],
                now(),
            )
            .expect("fresh nonce");
        assert_ne!(one.root_ino, two.root_ino);
        catalog.remove_view(&one);
        let (ino, _) = catalog.lookup(two.root_ino, OsStr::new("same.pak")).unwrap();
        assert_eq!(catalog.file(ino).unwrap().size, 2);
    }
}
