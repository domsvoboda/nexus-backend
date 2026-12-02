use super::*;

fn signature() -> String {
    let zeros = STANDARD.encode([0; 32]);
    format!(
        r##"<Signature xmlns="{DS}"><SignedInfo><CanonicalizationMethod Algorithm="{C14N}"/><SignatureMethod Algorithm="{RSA}"/><Reference URI="#idPackageObject" Type="{OBJECT}"><Transforms><Transform Algorithm="{C14N}"/></Transforms><DigestMethod Algorithm="{SHA}"/><DigestValue>{zeros}</DigestValue></Reference></SignedInfo><SignatureValue>AA==</SignatureValue><KeyInfo><X509Data><X509Certificate>AA==</X509Certificate></X509Data></KeyInfo><Object Id="idPackageObject"><Manifest><Reference URI="/_rels/.rels?ContentType=text/xml"><DigestMethod Algorithm="{SHA}"/><DigestValue>{zeros}</DigestValue></Reference></Manifest><SignatureProperties><SignatureProperty Target="" Id="idSignatureTime"><SignatureTime xmlns="{OPC}"><Format>A&amp;B</Format><Value>1&#xD;2</Value></SignatureTime></SignatureProperty></SignatureProperties></Object><Object><TimeStamp xmlns="{OPC}" Id="idSignatureTimestamp"><Comment>test</Comment><EncodedTime>not used</EncodedTime></TimeStamp></Object></Signature>"##
    )
}

#[test]
fn canonically_renders_both_signed_subtrees_and_declared_digest() {
    let parsed = parse_xml(signature().as_bytes()).unwrap();
    let info = std::str::from_utf8(&parsed.signed_info).unwrap();
    let object = std::str::from_utf8(&parsed.object).unwrap();
    assert!(info.starts_with(&format!(r#"<SignedInfo xmlns="{DS}">"#)));
    assert!(info.contains(&format!(
        r##"<Reference Type="{OBJECT}" URI="#idPackageObject">"##
    )));
    assert!(info.contains(&format!(r#"<Transform Algorithm="{C14N}"></Transform>"#)));
    assert!(object.starts_with(&format!(r#"<Object xmlns="{DS}" Id="idPackageObject">"#)));
    assert!(object.contains(&format!(
        r#"<SignatureTime xmlns="{OPC}"><Format>A&amp;B</Format><Value>1&#xD;2</Value>"#
    )));
    assert!(!object.contains("EncodedTime"));
    assert_eq!(parsed.object_digest, [0; 32]);
    assert_eq!(
        parsed.parts,
        BTreeMap::from([("_rels/.rels".to_owned(), [0; 32])])
    );
}

#[test]
fn rejects_xml_profiles_with_ambiguous_or_untrusted_structure() {
    let good = signature();
    let bad = [
        good.replace("<Signature ", "<Signature xmlns:unused=\"urn:unexpected\" "),
        good.replace("<SignedInfo>", "<SignedInfo xml:lang=\"en\">"),
        good.replace("<SignedInfo>", "<Wrapper><SignedInfo>")
            .replace("</SignedInfo>", "</SignedInfo></Wrapper>"),
        good.replace(
            "<Object><TimeStamp",
            "<Object Id=\"idPackageObject\"><TimeStamp",
        ),
        good.replace("#idPackageObject", "https://example.invalid/signed.xml"),
        good.replacen(C14N, "http://www.w3.org/2001/10/xml-exc-c14n#", 1),
        good.replace("A&amp;B", "A&external;B"),
        good.replace("<Manifest>", "<Manifest><!-- comment -->"),
        good.replace("<Manifest>", "<Manifest><![CDATA[ ]]>"),
        format!("<!DOCTYPE Signature>{good}"),
    ];
    for input in bad {
        assert!(parse_xml(input.as_bytes()).is_err());
    }
}

#[test]
fn refuses_duplicate_and_nonliteral_package_paths() {
    let good = signature();
    for uri in [
        "//x?ContentType=text/xml",
        "/%78?ContentType=text/xml",
        "/a/../x?ContentType=text/xml",
        "/a\\x?ContentType=text/xml",
        "/x?ContentType=text/xml#extra",
    ] {
        assert!(
            parse_xml(
                good.replace("/_rels/.rels?ContentType=text/xml", uri)
                    .as_bytes()
            )
            .is_err()
        );
    }
    let (_, after_open) = good.split_once("<Manifest>").unwrap();
    let (reference, _) = after_open.split_once("</Manifest>").unwrap();
    let duplicate = good.replace("</Manifest>", &format!("{reference}</Manifest>"));
    assert!(parse_xml(duplicate.as_bytes()).is_err());
}
