//! Bounded full-content verification shared by application, framework and resource inventories.
use super::{InstalledFile, Result, hash_file, safe_path};
use std::{
    fs,
    path::Path,
    sync::atomic::{AtomicUsize, Ordering},
    thread,
};

const MAX_WORKERS: usize = 4;

pub(super) fn validate_files(root: &Path, files: &[InstalledFile], changed: &str) -> Result<()> {
    // Preserve inventory order to retain disk locality and avoid page-cache churn.
    let workers = thread::available_parallelism()
        .map_or(1, usize::from)
        .min(MAX_WORKERS);
    validate_parallel(files, workers, |item| {
        let path = fs::canonicalize(root.join(safe_path(&item.path)?))?;
        if !path.starts_with(root)
            || !path.is_file()
            || fs::metadata(&path)?.len() != item.size
            || hash_file(&path)? != item.sha256
        {
            return Err(changed.into());
        }
        Ok(())
    })
}

fn validate_parallel<T: Sync>(
    items: &[T],
    workers: usize,
    validate: impl Fn(&T) -> Result<()> + Sync,
) -> Result<()> {
    let workers = workers.max(1).min(items.len());
    if workers <= 1 {
        for item in items {
            validate(item)?;
        }
        return Ok(());
    }
    let next = AtomicUsize::new(0);
    thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let next = &next;
            let validate = &validate;
            handles.push(
                thread::Builder::new()
                    .name("bundle-verify".into())
                    .spawn_scoped(scope, move || {
                        while let Some(item) = items.get(next.fetch_add(1, Ordering::Relaxed)) {
                            if let Err(error) = validate(item) {
                                return Err(error.to_string());
                            }
                        }
                        Ok::<_, String>(())
                    })?,
            );
        }
        // Join every worker before returning, including when another worker fails.
        let mut failure = None;
        for handle in handles {
            let result = handle
                .join()
                .unwrap_or_else(|_| Err("installed validation worker failed".into()));
            if let Err(error) = result {
                failure.get_or_insert(error);
            }
        }
        match failure {
            Some(error) => Err(error.into()),
            None => Ok(()),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::sync::Barrier;

    #[test]
    fn workers_verify_each_item_once_and_join_before_returning() {
        let barrier = Barrier::new(4);
        let seen: Vec<_> = (0..16).map(|_| AtomicUsize::new(0)).collect();
        validate_parallel(&seen, 4, |count| {
            barrier.wait();
            count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .unwrap();
        assert!(seen.iter().all(|count| count.load(Ordering::SeqCst) == 1));
    }

    #[test]
    fn worker_errors_are_propagated_after_other_workers_finish() {
        let finished = AtomicUsize::new(0);
        let barrier = Barrier::new(4);
        let result = validate_parallel(&[0, 1, 2, 3], 4, |item| {
            barrier.wait();
            finished.fetch_add(1, Ordering::SeqCst);
            if *item == 2 {
                Err("changed payload".into())
            } else {
                Ok(())
            }
        });
        assert_eq!(result.unwrap_err().to_string(), "changed payload");
        assert_eq!(finished.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn full_inventory_verification_rejects_corruption_missing_files_and_escapes() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("app");
        fs::create_dir(&root).unwrap();
        let files: Vec<_> = (0..16)
            .map(|index| {
                let name = format!("payload-{index}");
                fs::write(root.join(&name), b"valid payload").unwrap();
                InstalledFile {
                    path: name,
                    size: 13,
                    sha256: format!("{:x}", Sha256::digest(b"valid payload")),
                }
            })
            .collect();
        validate_files(&root, &files, "changed payload").unwrap();
        // Same-size corruption in a later entry must still be hashed and rejected.
        fs::write(root.join("payload-15"), b"wrong payload").unwrap();
        assert!(validate_files(&root, &files, "changed payload").is_err());
        fs::write(root.join("payload-15"), b"valid payload").unwrap();
        fs::remove_file(root.join("payload-15")).unwrap();
        assert!(validate_files(&root, &files, "changed payload").is_err());
        fs::write(temp.path().join("outside"), b"valid payload").unwrap();
        std::os::unix::fs::symlink(temp.path().join("outside"), root.join("payload-15")).unwrap();
        assert!(validate_files(&root, &files, "changed payload").is_err());
    }

    #[test]
    fn sequential_fallback_keeps_validation_and_errors() {
        assert!(
            validate_parallel(&[1, 2, 3], 1, |item| if *item == 3 {
                Err("changed".into())
            } else {
                Ok(())
            })
            .is_err()
        );
        validate_parallel::<u8>(&[], 4, |_| panic!("empty inventory")).unwrap();
    }
}
