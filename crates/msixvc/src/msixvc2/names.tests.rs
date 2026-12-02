use super::*;

fn integer(n: u32) -> Value {
    Value::Integer(n.into())
}

fn entry(label: u32, v: Value) -> (Value, Value) {
    (integer(label), v)
}

fn encode_table(id: u32, records: Vec<Value>) -> Vec<u8> {
    let mut bytes = Vec::new();
    let table = Value::Tag(
        CHUNK_TAG,
        Box::new(Value::Map(vec![
            entry(24, integer(id)),
            entry(28, Value::Array(records)),
        ])),
    );
    ciborium::ser::into_writer(&table, &mut bytes).unwrap();
    bytes
}

#[test]
fn name_records_bind_to_signed_chunk_order_and_exact_count() {
    let file = |s: &str| Value::Map(vec![entry(25, Value::Text(s.to_owned()))]);
    let bytes = encode_table(1000, vec![file("Game\\config.xml"), file("Emu.exe")]);
    assert_eq!(
        table_names(&bytes, 1000, 2).unwrap(),
        ["Game\\config.xml", "Emu.exe"]
    );
    assert_eq!(table_names(&bytes, 1001, 2).err(), Some(NameError::Names));
    assert_eq!(table_names(&bytes, 1000, 1).err(), Some(NameError::Names));
    let duplicates = Value::Map(vec![
        entry(25, Value::Text("a".into())),
        entry(25, Value::Text("b".into())),
    ]);
    assert_eq!(
        table_names(&encode_table(1000, vec![duplicates]), 1000, 1).err(),
        Some(NameError::Names)
    );
    let mut trailing = bytes;
    trailing.push(0);
    assert_eq!(
        table_names(&trailing, 1000, 2).err(),
        Some(NameError::Names)
    );
}

#[test]
fn name_plan_rejects_noncanonical_transports() {
    let valid = "/3/68945e01-8f25-494c-b7f2-4c6874d2ec02/d27c8cb5-47cd-4ce3-936e-f5251badf9b9.box";
    assert!(valid_box_path(valid));
    for invalid in [
        format!("https://example.invalid{valid}"),
        format!("/{valid}"),
        format!("{valid}?v=2"),
        valid.to_ascii_uppercase(),
        valid.replace("/3/", "/../"),
    ] {
        assert!(!valid_box_path(&invalid));
    }
}

#[test]
fn signed_file_records_reject_ambiguous_ids_or_size() {
    let simple = || Value::Map(vec![entry(24, integer(2)), entry(2, integer(7))]);
    assert!(file_records(&[simple()], 7).is_ok());
    assert_eq!(
        file_records(&[simple()], 8).err(),
        Some(NameError::Metadata)
    );
    assert_eq!(
        file_records(&[simple(), simple()], 14).err(),
        Some(NameError::Metadata)
    );
}
