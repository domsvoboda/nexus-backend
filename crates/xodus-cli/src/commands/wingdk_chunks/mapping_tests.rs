use super::*;

fn project_aliases(
    ini: &str,
    xml: &str,
    project: &str,
    group: impl Fn(&str) -> Option<(u32, u64)>,
) -> io::Result<BTreeMap<u32, Vec<Member>>> {
    let members = ["0", "36", "95", "36optional", "11", "20"]
        .into_iter()
        .flat_map(|num| {
            ["pak", "ucas", "utoc"]
                .into_iter()
                .map(move |ext| format!("sample/content/paks/pakchunk{num}-wingdk.{ext}"))
        })
        .collect::<Vec<_>>();
    super::project_aliases(ini, xml, project, members.iter().map(String::as_str), group)
}

const INI: &str = r#"[/Script/WinGDKPlatformEditor.WinGDKTargetSettings]
+IntelligentInstallChunk=(ChunkId=0,ChunkType=Initial,Tag="")
+IntelligentInstallChunk=(ChunkId=11,ChunkType=Language,Tag="fr-CA")
+CustomChunkMapping=(Pattern="Sample\Content\Paks\pakchunk36-WinGDK.*", ChunkId=0)
+CustomChunkMapping=(Pattern="Sample\Content\Paks\pakchunk*optional-WinGDK.*", ChunkId=1)
+CustomChunkMapping=(Pattern="Sample\Content\Paks\pakchunk111-WinGDK.*", ChunkId=0)
"#;

fn files(numbers: &[&str]) -> String {
    numbers.iter().flat_map(|num| ["pak", "ucas", "utoc"].into_iter().map(move |ext|
        format!(r#"<FileGroup DestinationPath="\Sample\Content\Paks" Include="pakchunk{num}-WinGDK.{ext}"/>"#)
    )).collect()
}

fn layout() -> String {
    format!(
        r#"<Package>
        <Chunk Id="2" Marker="Launch">{}</Chunk>
        <Chunk Id="3">{}</Chunk>
        <Chunk Id="13" Languages="fr-CA">{}</Chunk>
        <Chunk Id="22">{}</Chunk>
        </Package>"#,
        files(&["0", "36", "95"]),
        files(&["36optional"]),
        files(&["11"]),
        files(&["20"])
    )
}

fn package_region(path: &str) -> Option<(u32, u64)> {
    let leaf = path.strip_prefix("sample/content/paks/")?;
    let archive = archive(leaf)?;
    let region = match (archive.number, archive.optional) {
        (0 | 36 | 95, false) => Some(2),
        (36, true) => Some(3),
        (11, false) => Some(13),
        (20, false) => Some(22),
        _ => None,
    }?;
    Some((region, 100 + u64::from(archive.extent)))
}

#[test]
fn uses_only_bound_authored_members_and_preserves_direct_selectors() {
    let result = project_aliases(INI, &layout(), "Sample", package_region).unwrap();
    assert_eq!(result.keys().copied().collect::<Vec<_>>(), vec![38]);
    assert_eq!(
        result[&38]
            .iter()
            .map(|m| (m.group, m.ordinal, m.path.as_str(), m.length))
            .collect::<Vec<_>>(),
        vec![
            (2, 3, "sample/content/paks/pakchunk36-wingdk.pak", 101),
            (2, 4, "sample/content/paks/pakchunk36-wingdk.ucas", 102),
            (2, 5, "sample/content/paks/pakchunk36-wingdk.utoc", 104),
            (
                3,
                0,
                "sample/content/paks/pakchunk36optional-wingdk.pak",
                101
            ),
            (
                3,
                1,
                "sample/content/paks/pakchunk36optional-wingdk.ucas",
                102
            ),
            (
                3,
                2,
                "sample/content/paks/pakchunk36optional-wingdk.utoc",
                104
            )
        ]
    );
    // Neither unmatched declared filenames, missing bundles, unknown IDs, nor
    // the already-declared numeric chunk are new aliases.
    for id in [2, 13, 22, 97, 113, 314159] {
        assert!(!result.contains_key(&id));
    }
}

#[test]
fn no_projection_across_unrelated_or_opted_out_provider_modes() {
    let xml = layout();
    for ini in [
        INI.replace(PROVIDER, "[Other]"),
        format!("{INI}\nbAllowChunkInstallationByChunkId=False\n"),
    ] {
        assert!(
            project_aliases(&ini, &xml, "Sample", package_region)
                .unwrap()
                .is_empty()
        );
    }
    assert!(
        project_aliases(
            INI,
            &xml.replace("fr-CA", "de-DE"),
            "Sample",
            package_region
        )
        .unwrap()
        .is_empty()
    );
    assert!(
        project_aliases(
            INI,
            &xml.replace("Marker=\"Launch\"", ""),
            "Sample",
            package_region
        )
        .unwrap()
        .is_empty()
    );
}

#[test]
fn incomplete_bundle_or_missing_package_declaration_cannot_create_an_alias() {
    let xml = layout();
    let group = files(&["36optional"]);
    let missing = xml.replace(&group, &group[..group.rfind("<FileGroup").unwrap()]);
    assert!(
        project_aliases(INI, &missing, "Sample", package_region)
            .unwrap()
            .is_empty()
    );
    assert!(
        project_aliases(INI, &xml.replace(&group, ""), "Sample", package_region)
            .unwrap()
            .is_empty()
    );
    let omitted = |path: &str| {
        if path.ends_with("pakchunk36-wingdk.utoc") {
            None
        } else {
            package_region(path)
        }
    };
    assert!(project_aliases(INI, &xml, "Sample", omitted).is_err());
    let wrong = |path: &str| {
        if path.ends_with("pakchunk36-wingdk.utoc") {
            Some((3, 104))
        } else {
            package_region(path)
        }
    };
    assert!(project_aliases(INI, &xml, "Sample", wrong).is_err());
}

#[test]
fn invalid_rules_or_conflicting_layouts_fail_closed() {
    let xml = layout();
    let conflict = format!(
        "{INI}{}\n",
        r#"+CustomChunkMapping=(Pattern="Sample\Content\Paks\pakchunk36-WinGDK.*", ChunkId=1)"#
    );
    let reset = format!("{INI}!CustomChunkMapping=ClearArray\n");
    for ini in [
        conflict,
        reset,
        INI.replace("Sample\\Content", "Sample\\..\\Content"),
    ] {
        assert!(project_aliases(&ini, &xml, "Sample", package_region).is_err());
    }
    let forged = format!(r#"<Aliases xmlns="{NAMESPACE}"/>"#);
    for bad in [
        xml.replace("</Package>", &format!("{forged}</Package>")),
        xml.replace("Id=\"22\"", "Id=\"2\""),
    ] {
        assert!(project_aliases(INI, &bad, "Sample", package_region).is_err());
    }
}
