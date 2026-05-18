use turnkey_ssh_ca_poc::openssh_wire::{
    mpint_positive, name_list_blob, split_first_string, string, string_str,
};

#[test]
fn encodes_ssh_string() {
    assert_eq!(string_str("ssh-ed25519").unwrap(), {
        let mut expected = vec![0, 0, 0, 11];
        expected.extend_from_slice(b"ssh-ed25519");
        expected
    });
}

#[test]
fn encodes_principals_as_nested_strings() {
    let principals = vec!["leo".to_string(), "root".to_string()];
    let blob = name_list_blob(&principals).unwrap();
    let wrapped = string(&blob).unwrap();
    assert_eq!(
        hex::encode(wrapped),
        "0000000f000000036c656f00000004726f6f74"
    );
}

#[test]
fn positive_mpint_gets_sign_padding() {
    assert_eq!(
        hex::encode(mpint_positive(&[0x80]).unwrap()),
        "000000020080"
    );
    assert_eq!(hex::encode(mpint_positive(&[0x7f]).unwrap()), "000000017f");
    assert_eq!(
        hex::encode(mpint_positive(&[0, 0, 1]).unwrap()),
        "0000000101"
    );
}

#[test]
fn splits_key_algorithm() {
    let mut raw = string_str("ssh-ed25519").unwrap();
    raw.extend_from_slice(&[1, 2, 3]);
    let (alg, rest) = split_first_string(&raw).unwrap();
    assert_eq!(alg, "ssh-ed25519");
    assert_eq!(rest, &[1, 2, 3]);
}
