//! Resolve numeric lookups for publisher-merged legacy WinGDK IoStore bundles.
//! An alias refers back to existing layout members, never to an invented file.

use std::collections::{BTreeMap, BTreeSet};
use std::io;

const PROVIDER: &str = "[/Script/WinGDKPlatformEditor.WinGDKTargetSettings]";
pub(super) const NAMESPACE: &str = "urn:nexus:wingdk-chunk-aliases:1";
const MAX_REGION: u32 = 0x3fffffff;
const MAX_ALIASES: usize = 256;
const MAX_RULES: usize = 256;
const MAX_XML: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Member {
    pub group: u32,
    pub ordinal: usize,
    pub path: String,
    pub length: u64,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid legacy WinGDK chunk mapping",
    )
}

fn numeric(input: &str) -> io::Result<u32> {
    if input.is_empty() || input.len() > 10 || !input.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    input.parse::<u32>().map_err(|_| invalid())
}

// The legacy WinGDK numeric selector provider reserves slots 0 and 1. This
// translation does not apply to generic UE pak names or other XPackage callers.
fn provider_id(id: u32) -> io::Result<u32> {
    id.checked_add(2)
        .filter(|n| *n <= MAX_REGION)
        .ok_or_else(invalid)
}

fn paks_prefix(project: &str) -> String {
    format!("{}/content/paks/", project.to_ascii_lowercase())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Archive {
    number: u32,
    optional: bool,
    extent: u8,
}

fn extent(extension: &str) -> Option<u8> {
    match extension {
        "pak" => Some(1),
        "ucas" => Some(2),
        "utoc" => Some(4),
        _ => None,
    }
}

fn archive(leaf: &str) -> Option<Archive> {
    let (stem, extension) = leaf.split_once('.')?;
    let n = stem.strip_prefix("pakchunk")?.strip_suffix("-wingdk")?;
    let (n, optional) = n.strip_suffix("optional").map_or((n, false), |n| (n, true));
    let number = numeric(n).ok()?;
    // Alternate decimal spellings may represent distinct archive families.
    if n.len() > 1 && n.starts_with('0') {
        return None;
    }
    Some(Archive {
        number,
        optional,
        extent: extent(extension)?,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Rule {
    number: Option<u32>, // The only accepted number wildcard is *optional.
    optional: bool,
    extent_mask: u8,
    group: u32,
}

impl Rule {
    fn matches(self, bundle: Archive) -> bool {
        self.optional == bundle.optional
            && self.number.is_none_or(|n| n == bundle.number)
            && self.extent_mask & bundle.extent != 0
    }
}

#[derive(Default)]
struct Config {
    initial: Option<u32>,
    languages: BTreeMap<u32, String>,
    rules: BTreeSet<Rule>,
    numeric_disabled: bool,
}

fn fields(value: &str) -> io::Result<BTreeMap<&str, &str>> {
    let inside = value
        .trim()
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or_else(invalid)?;
    let mut result = BTreeMap::new();
    for pair in inside.split(',') {
        let (key, value) = pair.trim().split_once('=').ok_or_else(invalid)?;
        if result.insert(key.trim(), value.trim()).is_some() {
            return Err(invalid());
        }
    }
    Ok(result)
}

fn quoted<'a>(fields: &BTreeMap<&str, &'a str>, key: &str) -> io::Result<&'a str> {
    fields
        .get(key)
        .and_then(|s| s.strip_prefix('"')?.strip_suffix('"'))
        .ok_or_else(invalid)
}

fn config(text: &str, prefix: &str) -> io::Result<Config> {
    let mut result = Config::default();
    let mut active = false;
    let mut seen_provider = false;
    let mut seen_numeric_flag = false;
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            active = line.eq_ignore_ascii_case(PROVIDER);
            if active && std::mem::replace(&mut seen_provider, true) {
                return Err(invalid());
            }
            continue;
        }
        if !active || line.starts_with(';') || line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        match key.to_ascii_lowercase().as_str() {
            "ballowchunkinstallationbychunkid" => {
                if std::mem::replace(&mut seen_numeric_flag, true) {
                    return Err(invalid());
                }
                match value.trim().to_ascii_lowercase().as_str() {
                    "false" | "0" => result.numeric_disabled = true,
                    "true" | "1" => (),
                    _ => return Err(invalid()),
                }
            }
            "+intelligentinstallchunk" => {
                let f = fields(value)?;
                let id = provider_id(numeric(f.get("ChunkId").ok_or_else(invalid)?)?)?;
                let tag = quoted(&f, "Tag")?;
                match f.get("ChunkType").copied() {
                    Some("Initial")
                        if f.len() == 3
                            && tag.is_empty()
                            && result.initial.replace(id).is_none() =>
                    {
                        ()
                    }
                    Some("Language")
                        if f.len() == 3
                            && !tag.is_empty()
                            && tag.len() <= 35
                            && tag.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                            && result.languages.len() < MAX_RULES
                            && result
                                .languages
                                .insert(id, tag.to_ascii_lowercase())
                                .is_none() =>
                    {
                        ()
                    }
                    _ => return Err(invalid()),
                }
            }
            "+customchunkmapping" => {
                let f = fields(value)?;
                if f.len() != 2 || result.rules.len() >= MAX_RULES {
                    return Err(invalid());
                }
                let group = provider_id(numeric(f.get("ChunkId").ok_or_else(invalid)?)?)?;
                let pattern = quoted(&f, "Pattern")?
                    .replace('\\', "/")
                    .to_ascii_lowercase();
                let leaf = pattern.strip_prefix(prefix).ok_or_else(invalid)?;
                let (stem, extension) = leaf.split_once('.').ok_or_else(invalid)?;
                let part = stem
                    .strip_prefix("pakchunk")
                    .and_then(|s| s.strip_suffix("-wingdk"))
                    .ok_or_else(invalid)?;
                let (part, optional) = part
                    .strip_suffix("optional")
                    .map_or((part, false), |s| (s, true));
                let number = if part == "*" && optional {
                    None
                } else {
                    Some(numeric(part)?)
                };
                let extent_mask = if extension == "*" {
                    7
                } else {
                    extent(extension).ok_or_else(invalid)?
                };
                result.rules.insert(Rule {
                    number,
                    optional,
                    extent_mask,
                    group,
                });
            }
            lower
                if lower.trim_start_matches(['+', '-', '!', '.']) == "customchunkmapping"
                    || lower.trim_start_matches(['+', '-', '!', '.'])
                        == "intelligentinstallchunk"
                    || lower.trim_start_matches(['+', '-', '!', '.'])
                        == "ballowchunkinstallationbychunkid" =>
            {
                return Err(invalid());
            }
            _ => (),
        }
    }
    Ok(result)
}

/// `package_group` verifies a destination against the original container's
/// file table and its enclosing physical region, not just against local XML.
pub(super) fn project_aliases<'a>(
    ini: &str,
    xml: &str,
    project: &str,
    package_members: impl IntoIterator<Item = &'a str>,
    package_group: impl Fn(&str) -> Option<(u32, u64)>,
) -> io::Result<BTreeMap<u32, Vec<Member>>> {
    let empty = BTreeMap::new();
    let prefix = paks_prefix(project);
    let settings = config(ini, &prefix)?;
    let Some(initial) = settings.initial.filter(|_| {
        !settings.numeric_disabled && !settings.rules.is_empty() && !settings.languages.is_empty()
    }) else {
        return Ok(empty);
    };
    if xml.len() > MAX_XML {
        return Err(invalid());
    }
    let doc = roxmltree::Document::parse(xml).map_err(|_| invalid())?;
    let root = doc.root_element();
    if root.tag_name().name() != "Package"
        || root.tag_name().namespace().is_some()
        || root
            .children()
            .any(|n| n.is_element() && n.tag_name().namespace() == Some(NAMESPACE))
    {
        return Err(invalid());
    }
    let mut existing = BTreeSet::new();
    let mut group_nodes = BTreeMap::new();
    let mut indexed = BTreeMap::new();
    for chunk in root
        .children()
        .filter(|n| n.has_tag_name("Chunk") && n.tag_name().namespace().is_none())
    {
        let id = chunk.attribute("Id").ok_or_else(invalid)?;
        if id == "Registration" {
            continue;
        }
        let group = numeric(id)?;
        if !existing.insert(group) {
            return Err(invalid());
        }
        group_nodes.insert(group, chunk);
        for (ordinal, file) in chunk.children().filter(|n| n.is_element()).enumerate() {
            if !file.has_tag_name("FileGroup") || file.tag_name().namespace().is_some() {
                return Err(invalid());
            }
            let Some(dest) = file.attribute("DestinationPath") else {
                continue;
            };
            let dest = dest
                .trim_start_matches(['\\', '/'])
                .replace('\\', "/")
                .to_ascii_lowercase();
            if format!("{dest}/") != prefix {
                continue;
            }
            let name = file.attribute("Include").ok_or_else(invalid)?;
            let leaf = name.to_ascii_lowercase();
            let Some(bundle) = archive(&leaf) else {
                if leaf.contains(['*', '?']) || leaf.starts_with("pakchunk") {
                    return Err(invalid());
                }
                continue;
            };
            if file.attribute("Exclude").is_some()
                || file.children().next().is_some()
                || indexed
                    .insert(bundle, (group, ordinal, format!("{prefix}{leaf}")))
                    .is_some()
            {
                return Err(invalid());
            }
        }
    }
    if group_nodes
        .get(&initial)
        .and_then(|c| c.attribute("Marker"))
        != Some("Launch")
        || settings.languages.iter().any(|(id, lang)| {
            !group_nodes
                .get(id)
                .and_then(|c| c.attribute("Languages"))
                .is_some_and(|s| s.eq_ignore_ascii_case(lang))
        })
    {
        return Ok(empty);
    }

    let mut families = BTreeMap::<(u32, bool), (u8, u8, Vec<Member>)>::new();
    for (bundle, (physical, ordinal, path)) in indexed {
        let id = provider_id(bundle.number)?;
        if existing.contains(&id) {
            continue;
        }
        let family = families.entry((id, bundle.optional)).or_default();
        family.0 |= bundle.extent;
        let mut authored = settings
            .rules
            .iter()
            .filter(|r| r.matches(bundle))
            .map(|r| r.group);
        let Some(group) = authored.next() else {
            continue;
        };
        let Some((verified_group, length)) = package_group(&path) else {
            return Err(invalid());
        };
        if authored.any(|g| g != group)
            || group != physical
            || verified_group != group
            || length == 0
        {
            return Err(invalid());
        }
        family.1 |= bundle.extent;
        family.2.push(Member {
            group,
            ordinal,
            path,
            length,
        });
    }
    let mut ambiguous = BTreeSet::new();
    let mut aliases = BTreeMap::<u32, Vec<Member>>::new();
    for ((id, _optional), (declared, proven, members)) in families {
        if declared != 7 || proven != 7 {
            ambiguous.insert(id);
        } else {
            aliases.entry(id).or_default().extend(members);
        }
    }
    aliases.retain(|id, _| !ambiguous.contains(id));
    if aliases.len() > MAX_ALIASES {
        return Err(invalid());
    }
    // The extracted XML is a secondary index. A stale copy may omit even an
    // entire optional family. For each projected ID, require every archive
    // member present in the original container, not just the visible rows.
    for path in package_members {
        let Some(bundle) = path.strip_prefix(&prefix).and_then(archive) else {
            continue;
        };
        let id = provider_id(bundle.number)?;
        if aliases
            .get(&id)
            .is_some_and(|members| !members.iter().any(|member| member.path == path))
        {
            aliases.remove(&id);
        }
    }
    Ok(aliases)
}

#[cfg(test)]
#[path = "mapping_tests.rs"]
mod tests;
