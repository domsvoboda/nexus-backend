//! Support gate for the bounded PRI v2 reader in the companion Wine.
//! Package signature/block-map validation remains the SDK's responsibility.
use super::*;
use std::collections::BTreeSet;

const INVALID: &str = "unsupported resource index arrangement";
#[derive(Clone, Copy)]
struct View<'a>(&'a [u8]);
impl<'a> View<'a> {
    fn bytes(self, offset: usize, size: usize) -> Result<&'a [u8]> {
        let end = offset.checked_add(size).ok_or(INVALID)?;
        self.0.get(offset..end).ok_or_else(|| INVALID.into())
    }
    fn word(self, offset: usize) -> Result<usize> {
        Ok(u16::from_le_bytes(self.bytes(offset, 2)?.try_into()?) as usize)
    }
    fn dword(self, offset: usize) -> Result<usize> {
        Ok(u32::from_le_bytes(self.bytes(offset, 4)?.try_into()?) as usize)
    }
    fn section(self, index: usize) -> Result<View<'a>> {
        if index >= self.word(24)? {
            return Err(INVALID.into());
        }
        let entry = self.dword(16)? + index * 32;
        let offset = self.dword(20)? + self.dword(entry + 24)?;
        let size = self.dword(entry + 28)?;
        if size < 40 {
            return Err(INVALID.into());
        }
        self.bytes(offset, size)?;
        Ok(View(self.bytes(offset + 32, size - 40)?))
    }
    fn string(self, offset: usize, characters: usize) -> Result<String> {
        let mut value = Vec::new();
        for i in 0..characters.min(32768) {
            let character = self.word(offset + i * 2)? as u16;
            if character == 0 {
                return Ok(String::from_utf16(&value)?);
            }
            value.push(character);
        }
        Err(INVALID.into())
    }
}

fn validate_schema(schema: View<'_>) -> Result<()> {
    if schema.word(0)? != 1 {
        return Err(INVALID.into());
    }
    let extended = schema.bytes(8, 15)? == b"[def_hnamesx]  ";
    let scopes = schema.dword(36)?;
    let items = schema.dword(40)?;
    let count = scopes.checked_add(items).ok_or(INVALID)?;
    if count > 65535 {
        return Err(INVALID.into());
    }
    let header = 46 + (schema.word(2)? + schema.word(4)?) * 2;
    if schema.dword(header + 4)? != count {
        return Err(INVALID.into());
    }
    let unicode_count = schema.dword(header + 16)?;
    let ascii_count = if extended {
        schema.dword(header + 24)?
    } else {
        0
    };
    let nodes = header + if extended { 28 } else { 24 };
    let strings = nodes + count * 12 + scopes * 8 + items * 2;
    let ascii = strings + unicode_count * 2;
    schema.bytes(nodes, count * 12 + scopes * 8 + items * 2)?;
    schema.bytes(strings, unicode_count * 2 + ascii_count)?;
    let mut item_ids = HashSet::new();
    for i in 0..count {
        let node = nodes + i * 12;
        let flags = schema.bytes(node + 7, 1)?[0];
        if flags & 0x10 == 0
            && schema.word(node + 2)? != 0
            && (!item_ids.insert(schema.word(node + 10)?) || schema.word(node + 10)? >= items)
        {
            return Err(INVALID.into());
        }
        let mut current = i;
        let mut length = 0;
        let mut ended = false;
        for _ in 0..64 {
            let node = nodes + current * 12;
            if schema.word(node + 2)? == 0 {
                ended = true;
                break;
            }
            let flags = schema.bytes(node + 7, 1)?[0];
            let offset = schema.word(node + 8)? | (((flags & 15) as usize) << 16);
            let segment = if flags & 0x20 != 0 {
                let remaining = ascii_count.checked_sub(offset).ok_or(INVALID)?;
                schema
                    .bytes(ascii + offset, remaining)?
                    .iter()
                    .position(|b| *b == 0)
                    .ok_or(INVALID)?
            } else {
                let remaining = unicode_count.checked_sub(offset).ok_or(INVALID)?;
                schema
                    .string(strings + offset * 2, remaining)?
                    .encode_utf16()
                    .count()
            };
            length += segment + 1;
            if length >= 32768 {
                return Err(INVALID.into());
            }
            current = schema.word(node)?;
            if current >= count {
                return Err(INVALID.into());
            }
        }
        if !ended {
            return Err(INVALID.into());
        }
    }
    Ok(())
}

fn validate_decisions(decisions: View<'_>) -> Result<usize> {
    let distinct = decisions.word(0)?;
    let qualifiers = decisions.word(2)?;
    let sets = decisions.word(4)?;
    let count = decisions.word(6)?;
    let indices = decisions.word(8)?;
    let characters = decisions.word(10)?;
    let set_table = 12 + count * 4;
    let qualifier_table = set_table + sets * 4;
    let distinct_table = qualifier_table + qualifiers * 8;
    let index_table = distinct_table + distinct * 12;
    let strings = index_table + indices * 2;
    decisions.bytes(12, strings - 12 + characters * 2)?;
    for (table, entries, limit) in [(12, count, sets), (set_table, sets, qualifiers)] {
        for i in 0..entries {
            let first = decisions.word(table + i * 4)?;
            let size = decisions.word(table + i * 4 + 2)?;
            if first + size > indices {
                return Err(INVALID.into());
            }
            for j in first..first + size {
                if decisions.word(index_table + j * 2)? >= limit {
                    return Err(INVALID.into());
                }
            }
        }
    }
    for i in 0..qualifiers {
        if decisions.word(qualifier_table + i * 8)? >= distinct {
            return Err(INVALID.into());
        }
    }
    let mut used_distinct = HashSet::new();
    for i in 0..sets {
        let first = decisions.word(set_table + i * 4)?;
        let size = decisions.word(set_table + i * 4 + 2)?;
        for j in first..first + size {
            let qualifier = decisions.word(index_table + j * 2)?;
            used_distinct.insert(decisions.word(qualifier_table + qualifier * 8)?);
        }
    }
    for i in 0..distinct {
        let kind = decisions.word(distinct_table + i * 12 + 2)?;
        let offset = decisions.dword(distinct_table + i * 12 + 8)?;
        let value = decisions.string(
            strings + offset * 2,
            characters.checked_sub(offset).ok_or(INVALID)?,
        )?;
        let supported = match kind {
            0 if value.is_empty() && !used_distinct.contains(&i) => true,
            0 => {
                !value.is_empty()
                    && value.len() <= 85
                    && value.split('-').all(|part| {
                        !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric())
                    })
            }
            1 => value.eq_ignore_ascii_case("standard"),
            2 => value
                .parse::<u16>()
                .is_ok_and(|scale| (50..=1000).contains(&scale)),
            4 => value
                .parse::<u16>()
                .is_ok_and(|size| (1..=1024).contains(&size)),
            5 => value.eq_ignore_ascii_case("LTR"),
            7 => ["UNPLATED", "LIGHTUNPLATED"].iter().any(|form| value.eq_ignore_ascii_case(form)),
            8 => ["DX9", "DX10", "DX11"]
                .iter()
                .any(|level| value.eq_ignore_ascii_case(level)),
            10 => value.eq_ignore_ascii_case("Desktop"),
            _ => false,
        };
        if !supported {
            return Err("unsupported resource index qualifier".into());
        }
    }
    Ok(count)
}

pub(super) fn validate(bytes: &[u8]) -> Result<BTreeSet<String>> {
    let file = View(bytes);
    if file.bytes(0, 8)? != b"mrm_pri2" {
        return Err(INVALID.into());
    }
    let mut maps = 0;
    let mut file_paths = BTreeSet::new();
    for i in 0..file.word(24)? {
        let section = file.section(i)?;
        let entry = file.dword(16)? + i * 32;
        if file.bytes(entry, 15)? != b"[mrm_res_map2_]" {
            continue;
        }
        maps += 1;
        if section.word(6)? != 0 {
            return Err(INVALID.into());
        }
        validate_schema(file.section(section.word(4)?)?)?;
        let decisions = file.section(section.word(8)?)?;
        let decision_count = validate_decisions(decisions)?;
        let types = section.word(10)?;
        let directories = section.word(12)?;
        let groups = section.word(14)?;
        let items = section.dword(16)?;
        let candidates = section.dword(20)?;
        let types_start = 32 + section.word(0)?;
        let directories_start = types_start + types * 8;
        let groups_start = directories_start + directories * 4;
        let items_start = groups_start + groups * 4;
        let candidates_start = items_start + items * 4 + section.dword(28)?;
        section.bytes(types_start, candidates_start - types_start + candidates * 8)?;
        for j in 0..directories {
            let group = section.word(directories_start + j * 4 + 2)?;
            let (count, start) = if group < groups {
                (
                    section.word(groups_start + group * 4)?,
                    section.word(groups_start + group * 4 + 2)?,
                )
            } else {
                (1, group - groups)
            };
            if start + count > items {
                return Err(INVALID.into());
            }
        }
        let mut populated = false;
        for j in 0..items {
            let decision = section.word(items_start + j * 4)?;
            let candidate = section.word(items_start + j * 4 + 2)?;
            if decision >= decision_count {
                return Err(INVALID.into());
            }
            let count = decisions.word(12 + decision * 4 + 2)?;
            // Sparse maps use the canonical empty decision/offset pair for
            // absent values. The runtime returns not-found for these slots.
            if count == 0 && decision == 0 && candidate == 0 {
                continue;
            }
            if count == 0 || candidate + count > candidates {
                return Err(INVALID.into());
            }
            populated = true;
        }
        if !populated {
            return Err(INVALID.into());
        }
        for j in 0..candidates {
            let candidate = candidates_start + j * 8;
            let header = section.bytes(candidate, 8)?;
            let type_index = header[1] as usize;
            if header[0] != 1 || type_index >= types || section.word(candidate + 2)? != 0 {
                return Err(INVALID.into());
            }
            let data = file.section(section.word(candidate + 6)?)?;
            let index = section.word(candidate + 4)?;
            let strings = data.word(4)?;
            let blobs = data.word(6)?;
            let payload = 12 + strings * 4 + blobs * 8;
            let (offset, size) = if index < strings {
                (data.word(12 + index * 4)?, data.word(14 + index * 4)?)
            } else {
                let index = index - strings;
                if index >= blobs {
                    return Err(INVALID.into());
                }
                (
                    data.dword(12 + strings * 4 + index * 8)?,
                    data.dword(16 + strings * 4 + index * 8)?,
                )
            };
            let value = data.bytes(payload + offset, size)?;
            match section.dword(types_start + type_index * 8 + 4)? {
                0 if size % 2 != 0 => return Err(INVALID.into()),
                4 => {
                    std::str::from_utf8(value)?;
                }
                2 => {}
                5 => {
                    let value = value.strip_suffix(&[0]).ok_or(INVALID)?;
                    let value = std::str::from_utf8(value)?;
                    if value.encode_utf16().count() > 32767
                        || value.chars().any(char::is_control)
                        || value.contains("..")
                        || value.contains('~')
                    {
                        return Err("unsafe resource file path".into());
                    }
                    // PRI indexes may retain paths for unshipped build/debug
                    // metadata. A selected missing file fails in the runtime;
                    // it is not permission to create or fetch another payload.
                    let path = safe_path(value)?;
                    if path
                        .components()
                        .any(|part| part.as_os_str().to_string_lossy().ends_with(['.', ' ']))
                    {
                        return Err("ambiguous DOS resource path".into());
                    }
                    file_paths.insert(path.to_string_lossy().to_lowercase());
                    if file_paths.len() > MAX_FILES {
                        return Err("resource file reference limit exceeded".into());
                    }
                }
                0 | 3 => {}
                _ => return Err(INVALID.into()),
            }
        }
    }
    if maps == 0 {
        return Err(INVALID.into());
    }
    Ok(file_paths)
}
