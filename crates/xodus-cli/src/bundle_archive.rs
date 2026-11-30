//! APPXBUNDLE container interpretation and its verification/resource evidence.
//! Prepared layouts, dependency closure, inventories and publication live in the parent.
use super::*;

type Elements = Vec<(String, BTreeMap<String, String>)>;

pub(super) struct BundleArchive {
    outer: ZipArchive<File>,
    bundle: Elements,
    bundle_bytes: Vec<u8>,
    payload: tempfile::NamedTempFile,
    name: String,
    publisher: String,
    version: String,
    architecture: String,
    outer_size: u64,
    expanded: u64,
    pub(super) application_size: u64,
}

impl BundleArchive {
    pub(super) fn open(
        snapshot: &tempfile::NamedTempFile,
        hash: &str,
        work: &Path,
        embedded_resources_only: bool,
        store: Option<&crate::store_delivery::Binding>,
        control: &Cancellation,
    ) -> Result<Self> {
        let mut outer = ZipArchive::new(snapshot.reopen()?)?;
        let outer_size = validate_archive(&mut outer, control)?;
        let bundle_bytes = read_entry(
            &mut outer,
            "AppxMetadata/AppxBundleManifest.xml",
            MAX_MANIFEST,
        )?;
        let bundle = xml_elements(&bundle_bytes, "Bundle")?;
        let ids: Vec<_> = bundle
            .iter()
            .filter(|(n, _)| n == "Bundle/Identity")
            .collect();
        if ids.len() != 1 {
            return Err("ambiguous bundle identity".into());
        }
        let identity = &ids[0].1;
        let name = required(identity, "Name")?;
        let publisher = required(identity, "Publisher")?;
        validate_version(required(identity, "Version")?)?;
        if let Some(binding) = store {
            if binding.provenance.package_full_name.split('_').nth(3) != Some("~")
                || name != binding.name
                || required(identity, "Version")? != binding.version
                || crate::store_delivery::publisher_id(publisher) != binding.publisher_id
            {
                return Err("package-identity-mismatch".into());
            }
            if hash != binding.provenance.sha256 {
                return Err("delivery-digest-mismatch".into());
            }
        }
        let packages: Vec<_> = bundle
            .iter()
            .filter(|(n, a)| {
                n == "Bundle/Packages/Package"
                    && a.get("Type")
                        .is_some_and(|v| v.eq_ignore_ascii_case("application"))
                    && a.get("Architecture").is_some_and(|v| {
                        v.eq_ignore_ascii_case("x64") || v.eq_ignore_ascii_case("neutral")
                    })
            })
            .collect();
        if packages.len() != 1 {
            return Err("bundle must select exactly one x64 or neutral application".into());
        }
        if bundle.iter().any(|(n, a)| {
            n == "Bundle/Packages/Package"
                && !a.get("Type").is_some_and(|v| {
                    v.eq_ignore_ascii_case("application")
                        || ((embedded_resources_only || store.is_some())
                            && v.eq_ignore_ascii_case("resource"))
                })
        }) {
            return Err(if store.is_some() {
                "Store installation does not yet support separate resource packages"
            } else {
                "resource packages are unsupported without --embedded-resources-only"
            }
            .into());
        }
        // The verifier unpacks all application members. Preflight every one and
        // limit their combined expanded size before allowing it to run.
        let mut expanded = 0u64;
        for (_, package) in bundle
            .iter()
            .filter(|(n, _)| n == "Bundle/Packages/Package")
        {
            let filename = required(package, "FileName")?;
            safe_path(filename)?;
            let contents = copy_member(&mut outer, filename, work, control)?;
            let mut archive = ZipArchive::new(contents.reopen()?)?;
            expanded = expanded
                .checked_add(validate_archive(&mut archive, control)?)
                .ok_or("package size overflow")?;
            if expanded > MAX_CONTENT {
                return Err("bundle packages exceed expanded size limit".into());
            }
        }
        let selected = &packages[0].1;
        let member = required(selected, "FileName")?;
        safe_path(member)?;
        let payload = copy_member(&mut outer, member, work, control)?;
        let mut app = ZipArchive::new(payload.reopen()?)?;
        let app_size = validate_archive(&mut app, control)?;
        let name = name.to_string();
        let publisher = publisher.to_string();
        let version = required(selected, "Version")?.to_string();
        let architecture = required(selected, "Architecture")?.to_string();
        Ok(Self {
            outer,
            bundle,
            bundle_bytes,
            payload,
            name,
            publisher,
            version,
            architecture,
            outer_size,
            expanded,
            application_size: app_size,
        })
    }

    pub(super) fn application(&self) -> Result<ZipArchive<File>> {
        Ok(ZipArchive::new(self.payload.reopen()?)?)
    }

    pub(super) fn validate_application(&self, id: &BTreeMap<String, String>) -> Result<()> {
        validate_version(&self.version)?;
        if required(id, "Name")? != self.name
            || required(id, "Publisher")? != self.publisher
            || required(id, "Version")? != self.version
        {
            return Err("bundle and application identities differ".into());
        }
        if !required(id, "ProcessorArchitecture")?.eq_ignore_ascii_case(&self.architecture) {
            return Err("application architecture mismatch".into());
        }
        Ok(())
    }

    pub(super) fn verify(
        &self,
        snapshot: &Path,
        parent: &Path,
        work: &Path,
        tool: Option<&str>,
        control: &Cancellation,
    ) -> Result<()> {
        // unbundle may retain inner archives as well as all extracted layouts.
        require_space(
            parent,
            self.outer_size
                .checked_add(self.expanded)
                .ok_or("disk size overflow")?,
        )?;
        let output = work.join("output");
        let status = control
            .verify(
                Command::new(verifier_path(tool))
                    .arg("unbundle")
                    .arg("-p")
                    .arg(snapshot)
                    .arg("-d")
                    .arg(&output)
                    .arg("-extract-all"),
            )
            .map_err(|e| format!("could not start Microsoft makemsix verifier: {e}"))?;
        if !status.success() {
            return Err("Microsoft makemsix rejected bundle verification".into());
        }
        if output.exists() {
            fs::remove_dir_all(output)?;
        }
        Ok(())
    }

    pub(super) fn prepare_resources(
        &mut self,
        stage: &Path,
        work: &Path,
        state: &mut Installed,
        app: &mut ZipArchive<File>,
        control: &Cancellation,
    ) -> Result<()> {
        state.resources =
            resources::prepare(&self.bundle, &mut self.outer, stage, work, state, control)?;
        if !state.resources.is_empty() {
            if app
                .file_names()
                .any(|n| archive_path(n).is_ok_and(|p| p == Path::new("resources.pri")))
            {
                resources::validate_application_pri(app)?;
            }
            state.schema = 4;
            fs::write(stage.join("resource-bundle.xml"), &self.bundle_bytes)?;
            state.resource_bundle_sha256 =
                Some(format!("{:x}", Sha256::digest(&self.bundle_bytes)));
        }
        Ok(())
    }
}
