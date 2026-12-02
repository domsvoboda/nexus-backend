//! Restricted, default-namespace-only OPC XMLDSig profile used by Xbox Store.
//! Both interpreted manifest references and canonical bytes come from one DOM.
//! This is not a general XMLDSig verifier. Inherited namespace/attribute axes,
//! DTDs, comments and processing instructions are outside this profile.
use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use roxmltree::{Document, Node, ParsingOptions};

const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const OPC: &str = "http://schemas.openxmlformats.org/package/2006/digital-signature";
const C14N: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const RSA: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const SHA: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const OBJECT: &str = "http://www.w3.org/2000/09/xmldsig#Object";
const MAX_INPUT: usize = 64 * 1024;
const MAX_OUTPUT: usize = 4 * MAX_INPUT;
const MAX_PARTS: usize = 512;

type Element<'a, 'i> = Node<'a, 'i>;
type Result<T> = std::result::Result<T, XmlError>;

#[derive(Debug, thiserror::Error)]
#[error("unsupported or malformed OPC XML signature")]
pub(super) struct XmlError;

pub(super) struct Signature {
    pub(super) signed_info: Vec<u8>,
    pub(super) object: Vec<u8>,
    pub(super) object_digest: [u8; 32],
    pub(super) certificate: Vec<u8>,
    pub(super) signature: Vec<u8>,
    pub(super) parts: BTreeMap<String, [u8; 32]>,
}

pub(super) fn parse_xml(xml: &[u8]) -> Result<Signature> {
    if xml.len() > MAX_INPUT {
        return Err(XmlError);
    }
    let input = std::str::from_utf8(xml).map_err(|_| XmlError)?;
    // Refuse DTD, CDATA, comments and PI rather than giving them a second
    // interpretation. The only optional declaration is the observed XML 1.0/UTF-8 form.
    let body = input
        .strip_prefix(r#"<?xml version="1.0" encoding="utf-8"?>"#)
        .unwrap_or(input);
    if body.contains("<!") || body.contains("<?") || body.contains("xmlns:") {
        return Err(XmlError);
    }
    let doc = Document::parse_with_options(
        body,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 4096,
            entity_resolver: None,
        },
    )
    .map_err(|_| XmlError)?;
    let root = doc.root_element();
    for node in root.descendants().filter(Node::is_element) {
        if node.ancestors().take(17).count() > 16 {
            return Err(XmlError);
        }
        let local = node.tag_name().name();
        let raw = body
            .get(node.range())
            .and_then(|r| r.strip_prefix('<'))
            .ok_or(XmlError)?;
        let qname = raw
            .split(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
            .next()
            .ok_or(XmlError)?;
        if qname != local
            || !matches!(node.tag_name().namespace(), Some(DS | OPC))
            || node
                .namespaces()
                .any(|ns| ns.name().is_some_and(|p| p != "xml"))
            || node.attributes().any(|attr| attr.namespace().is_some())
        {
            return Err(XmlError);
        }
    }
    let children = structure(root, DS, "Signature", &[])?;
    let [info, value, key_info, object, optional @ ..] = children.as_slice() else {
        return Err(XmlError);
    };
    match optional {
        [] => (),
        [timestamp] => check_timestamp(*timestamp)?,
        _ => return Err(XmlError),
    }
    let [method, sign_method, reference]: [_; 3] = structure(*info, DS, "SignedInfo", &[])?
        .try_into()
        .map_err(|_| XmlError)?;
    algorithm(method, "CanonicalizationMethod", C14N)?;
    algorithm(sign_method, "SignatureMethod", RSA)?;
    let [transforms, digest_method, digest]: [_; 3] = structure(
        reference,
        DS,
        "Reference",
        &[("URI", "#idPackageObject"), ("Type", OBJECT)],
    )?
    .try_into()
    .map_err(|_| XmlError)?;
    let [transform]: [_; 1] = structure(transforms, DS, "Transforms", &[])?
        .try_into()
        .map_err(|_| XmlError)?;
    algorithm(transform, "Transform", C14N)?;
    algorithm(digest_method, "DigestMethod", SHA)?;
    let object_digest = decoded(digest, "DigestValue", 32)?
        .try_into()
        .map_err(|_| XmlError)?;
    let signature = decoded(*value, "SignatureValue", 1024)?;
    let [data]: [_; 1] = structure(*key_info, DS, "KeyInfo", &[])?
        .try_into()
        .map_err(|_| XmlError)?;
    let [cert]: [_; 1] = structure(data, DS, "X509Data", &[])?
        .try_into()
        .map_err(|_| XmlError)?;
    let certificate = decoded(cert, "X509Certificate", 8192)?;

    let object_children = structure(*object, DS, "Object", &[("Id", "idPackageObject")])?;
    let [manifest, props @ ..] = object_children.as_slice() else {
        return Err(XmlError);
    };
    match props {
        [] => (),
        [properties] => check_properties(*properties)?,
        _ => return Err(XmlError),
    }
    let refs = structure(*manifest, DS, "Manifest", &[])?;
    if !(1..=MAX_PARTS).contains(&refs.len()) {
        return Err(XmlError);
    }
    let mut parts = BTreeMap::new();
    for entry in refs {
        let uri = entry.attribute("URI").ok_or(XmlError)?;
        let [method, digest]: [_; 2] = structure(entry, DS, "Reference", &[("URI", uri)])?
            .try_into()
            .map_err(|_| XmlError)?;
        algorithm(method, "DigestMethod", SHA)?;
        let digest = decoded(digest, "DigestValue", 32)?
            .try_into()
            .map_err(|_| XmlError)?;
        if parts.insert(part_name(uri)?.to_owned(), digest).is_some() {
            return Err(XmlError);
        }
    }
    Ok(Signature {
        signed_info: canonical(*info)?,
        object: canonical(*object)?,
        object_digest,
        certificate,
        signature,
        parts,
    })
}

fn matches(node: Element<'_, '_>, ns: &str, name: &str, attrs: &[(&str, &str)]) -> Result<()> {
    let tag = node.tag_name();
    if tag.namespace() != Some(ns)
        || tag.name() != name
        || node.attributes().len() != attrs.len()
        || attrs
            .iter()
            .any(|(key, value)| node.attribute(*key) != Some(*value))
    {
        return Err(XmlError);
    }
    Ok(())
}

fn structure<'a, 'i>(
    node: Element<'a, 'i>,
    ns: &str,
    name: &str,
    attrs: &[(&str, &str)],
) -> Result<Vec<Element<'a, 'i>>> {
    matches(node, ns, name, attrs)?;
    node.children()
        .filter_map(|child| {
            if child.is_element() {
                Some(Ok(child))
            } else if child.is_text() && child.text().is_some_and(|t| t.bytes().all(xml_space)) {
                None
            } else {
                Some(Err(XmlError))
            }
        })
        .collect()
}

fn algorithm(node: Element<'_, '_>, name: &str, value: &str) -> Result<()> {
    matches(node, DS, name, &[("Algorithm", value)])?;
    if node.has_children() {
        return Err(XmlError);
    }
    Ok(())
}

fn text<'a>(node: Element<'a, '_>, ns: &str, name: &str) -> Result<&'a str> {
    matches(node, ns, name, &[])?;
    let mut children = node.children();
    let child = children.next().filter(Node::is_text).ok_or(XmlError)?;
    if children.next().is_some() {
        return Err(XmlError);
    }
    child.text().ok_or(XmlError)
}

fn decoded(node: Element<'_, '_>, name: &str, maximum: usize) -> Result<Vec<u8>> {
    let value = text(node, DS, name)?;
    if value.is_empty() || value.len() > maximum.div_ceil(3) * 4 {
        return Err(XmlError);
    }
    let result = STANDARD.decode(value).map_err(|_| XmlError)?;
    if result.len() > maximum {
        return Err(XmlError);
    }
    Ok(result)
}

fn check_properties(node: Element<'_, '_>) -> Result<()> {
    let [prop]: [_; 1] = structure(node, DS, "SignatureProperties", &[])?
        .try_into()
        .map_err(|_| XmlError)?;
    let [time]: [_; 1] = structure(
        prop,
        DS,
        "SignatureProperty",
        &[("Id", "idSignatureTime"), ("Target", "")],
    )?
    .try_into()
    .map_err(|_| XmlError)?;
    let [format, value]: [_; 2] = structure(time, OPC, "SignatureTime", &[])?
        .try_into()
        .map_err(|_| XmlError)?;
    text(format, OPC, "Format")?;
    text(value, OPC, "Value")?;
    Ok(())
}

fn check_timestamp(node: Element<'_, '_>) -> Result<()> {
    // Disconnected unsigned data: check shape but never use it for trust/time.
    let [time]: [_; 1] = structure(node, DS, "Object", &[])?
        .try_into()
        .map_err(|_| XmlError)?;
    let [note, encoded]: [_; 2] =
        structure(time, OPC, "TimeStamp", &[("Id", "idSignatureTimestamp")])?
            .try_into()
            .map_err(|_| XmlError)?;
    text(note, OPC, "Comment")?;
    text(encoded, OPC, "EncodedTime")?;
    Ok(())
}

fn part_name(uri: &str) -> Result<&str> {
    let (path, mime) = uri
        .strip_prefix('/')
        .and_then(|s| s.split_once("?ContentType="))
        .ok_or(XmlError)?;
    let (major, minor) = mime.split_once('/').ok_or(XmlError)?;
    let safe = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+');
    if path.len() > 512
        || mime.len() > 128
        || major.is_empty()
        || minor.is_empty()
        || !major.bytes().chain(minor.bytes()).all(safe)
        || path
            .split('/')
            .any(|p| p.is_empty() || matches!(p, "." | "..") || !p.bytes().all(safe))
    {
        return Err(XmlError);
    }
    Ok(path)
}

fn canonical(root: Element<'_, '_>) -> Result<Vec<u8>> {
    fn render(node: Element<'_, '_>, parent: &str, out: &mut Vec<u8>) -> Result<()> {
        let tag = node.tag_name();
        let name = tag.name().as_bytes();
        let ns = tag.namespace().ok_or(XmlError)?;
        out.push(b'<');
        out.extend_from_slice(name);
        if ns != parent {
            out.extend_from_slice(b" xmlns=\"");
            escape(ns, true, out);
            out.push(b'\"');
        }
        let mut attrs: Vec<_> = node.attributes().collect();
        attrs.sort_unstable_by_key(|attr| attr.name());
        for attr in attrs {
            out.push(b' ');
            out.extend_from_slice(attr.name().as_bytes());
            out.extend_from_slice(b"=\"");
            escape(attr.value(), true, out);
            out.push(b'\"');
        }
        out.push(b'>');
        for child in node.children() {
            if child.is_element() {
                render(child, ns, out)?;
            } else if child.is_text() {
                escape(child.text().ok_or(XmlError)?, false, out);
            } else {
                return Err(XmlError);
            }
            if out.len() > MAX_OUTPUT {
                return Err(XmlError);
            }
        }
        out.extend_from_slice(b"</");
        out.extend_from_slice(name);
        out.push(b'>');
        if out.len() > MAX_OUTPUT {
            return Err(XmlError);
        }
        Ok(())
    }
    let mut out = Vec::new();
    render(root, "", &mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests;

fn xml_space(b: u8) -> bool {
    matches!(b, b' ' | b'\n' | b'\r' | b'\t')
}

fn escape(text: &str, attr: bool, out: &mut Vec<u8>) {
    for b in text.bytes() {
        match b {
            b'&' => out.extend_from_slice(b"&amp;"),
            b'<' => out.extend_from_slice(b"&lt;"),
            b'\r' => out.extend_from_slice(b"&#xD;"),
            b'>' if !attr => out.extend_from_slice(b"&gt;"),
            b'\"' if attr => out.extend_from_slice(b"&quot;"),
            b'\t' if attr => out.extend_from_slice(b"&#x9;"),
            b'\n' if attr => out.extend_from_slice(b"&#xA;"),
            _ => out.push(b),
        }
    }
}
