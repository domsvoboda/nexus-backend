//! Interpret supported local containers before converging on the prepared layout.
use super::*;

pub(super) enum PackageArchive {
    Bundle(bundle_archive::BundleArchive),
    Application { file: File, expanded: u64 },
}

impl PackageArchive {
    pub(super) fn open(
        snapshot: &tempfile::NamedTempFile,
        hash: &str,
        work: &Path,
        embedded_resources_only: bool,
        store: Option<&crate::store_delivery::Binding>,
        control: &Cancellation,
        accept_appx: bool,
    ) -> Result<Self> {
        let mut archive = ZipArchive::new(snapshot.reopen()?)?;
        // Interpret archive contents, never the caller's filename extension.
        let standalone = accept_appx
            && archive.file_names().any(|name| {
                archive_path(name).is_ok_and(|path| path == Path::new("AppxManifest.xml"))
            });
        if standalone {
            let expanded = validate_archive(&mut archive, control)?;
            if archive.file_names().any(|name| {
                archive_path(name)
                    .is_ok_and(|path| path == Path::new("AppxMetadata/AppxBundleManifest.xml"))
            }) {
                return Err("ambiguous application and bundle archive".into());
            }
            validate_standalone_manifest(&read_entry(
                &mut archive,
                "AppxManifest.xml",
                MAX_MANIFEST,
            )?)?;
            if embedded_resources_only {
                return Err(
                    "standalone APPX does not accept resource fallback options".into(),
                );
            }
            if let Some(binding) = store {
                let manifest = xml_elements(&read_entry(&mut archive, "AppxManifest.xml", MAX_MANIFEST)?, "Package")?;
                let ids: Vec<_> = manifest.iter().filter(|(path, _)| path == "Package/Identity").collect();
                if ids.len() != 1 { return Err("ambiguous application identity".into()); }
                let id = &ids[0].1;
                let parts: Vec<_> = binding.provenance.package_full_name.split('_').collect();
                if parts.len() != 5 || !parts[3].is_empty()
                    || id.get("ResourceId").is_some_and(|value| !value.is_empty())
                    || required(id, "Name")? != binding.name
                    || required(id, "Version")? != binding.version
                    || required(id, "ProcessorArchitecture")? != parts[2]
                    || crate::store_delivery::publisher_id(required(id, "Publisher")?) != binding.publisher_id
                    || hash != binding.provenance.sha256 {
                    return Err("package-identity-mismatch".into());
                }
            }
            Ok(Self::Application {
                file: snapshot.reopen()?,
                expanded,
            })
        } else {
            Ok(Self::Bundle(bundle_archive::BundleArchive::open(
                snapshot,
                hash,
                work,
                embedded_resources_only,
                store,
                control,
            )?))
        }
    }

    pub(super) fn format(&self) -> PackageFormat {
        match self {
            Self::Bundle(_) => PackageFormat::AppxBundle,
            Self::Application { .. } => PackageFormat::Appx,
        }
    }

    pub(super) fn application_size(&self) -> u64 {
        match self {
            Self::Bundle(bundle) => bundle.application_size,
            Self::Application { expanded, .. } => *expanded,
        }
    }

    pub(super) fn application(&self) -> Result<ZipArchive<File>> {
        match self {
            Self::Bundle(bundle) => bundle.application(),
            Self::Application { file, .. } => Ok(ZipArchive::new(file.try_clone()?)?),
        }
    }

    pub(super) fn validate_application(&self, id: &BTreeMap<String, String>) -> Result<()> {
        match self {
            Self::Bundle(bundle) => bundle.validate_application(id),
            Self::Application { .. } => {
                if !["x64", "neutral"].iter().any(|arch| {
                    id.get("ProcessorArchitecture")
                        .is_some_and(|value| value.eq_ignore_ascii_case(arch))
                }) {
                    return Err("standalone APPX requires x64 or neutral architecture".into());
                }
                Ok(())
            }
        }
    }

    pub(super) fn verify(
        &self,
        snapshot: &Path,
        parent: &Path,
        work: &Path,
        tool: Option<&str>,
        control: &Cancellation,
    ) -> Result<()> {
        match self {
            Self::Bundle(bundle) => bundle.verify(snapshot, parent, work, tool, control),
            Self::Application { expanded, .. } => {
                require_space(parent, *expanded)?;
                let output = work.join("output");
                let status = control.verify(
                    Command::new(verifier_path(tool))
                        .args(["unpack", "-p"])
                        .arg(snapshot)
                        .arg("-d")
                        .arg(&output),
                )?;
                if !status.success() {
                    return Err("Microsoft makemsix rejected application verification".into());
                }
                if output.exists() {
                    fs::remove_dir_all(output)?;
                }
                Ok(())
            }
        }
    }

    pub(super) fn prepare_resources(
        &mut self,
        stage: &Path,
        work: &Path,
        state: &mut Installed,
        app: &mut ZipArchive<File>,
        control: &Cancellation,
    ) -> Result<()> {
        match self {
            Self::Bundle(bundle) => bundle.prepare_resources(stage, work, state, app, control),
            Self::Application { .. } => Ok(()),
        }
    }
}

pub(super) fn validate_standalone_manifest(bytes: &[u8]) -> Result<()> {
    let manifest = xml_elements(bytes, "Package")?;
    if framework_property(bytes)? || package_property(bytes, "ResourcePackage")? {
        return Err(
            "standalone input must be an application APPX, not a framework or resource package"
                .into(),
        );
    }
    if manifest.iter().any(|(path, _)| {
        path.starts_with("Package/Dependencies/")
            && !matches!(
                path.as_str(),
                "Package/Dependencies/PackageDependency"
                    | "Package/Dependencies/TargetDeviceFamily"
            )
    }) {
        return Err(
            "standalone APPX external resource or package requirements are unsupported".into(),
        );
    }
    Ok(())
}
