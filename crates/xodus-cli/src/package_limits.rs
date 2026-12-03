//! Shared bounds for Store delivery, archive snapshots and prepared payloads.
//! Large PC games exceed 16 GiB; all readers still stream and enforce disk space.
pub(crate) const MAX_ARCHIVE: u64 = 256 * 1024 * 1024 * 1024;
pub(crate) const MAX_CONTENT: u64 = 512 * 1024 * 1024 * 1024;

// Large Store games can have more than 65,536 container records and installed
// files. Keep parsing and inventory bounded by the same policy.
pub(crate) const MAX_FILES: usize = 131_072;
