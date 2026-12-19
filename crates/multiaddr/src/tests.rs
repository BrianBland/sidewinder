use crate::vectors::{BASE58, IP4_INVALID, IP6, IP6_INVALID, MULTIADDRS, PEERS};
use crate::{base58, decode_public_key, encode_public_key, format_ip6, parse_ip4, parse_ip6, Component, Error, Multiaddr, PeerId, KEY_TYPE_SECP256K1};

#[test]
fn base58_matches_oracle_both_ways() {
    for case in BASE58 {
        let mut text = Vec::new();
        base58::encode(case.0, &mut text);
        assert_eq!(text.as_slice(), case.1);
        let mut bytes = Vec::new();
        base58::decode(case.1, &mut bytes).unwrap();
        assert_eq!(bytes.as_slice(), case.0);
    }
}

#[test]
fn base58_rejects_characters_outside_the_alphabet() {
    let rejected: &[&[u8]] = &[b"0", b"O", b"I", b"l", b"abc+", b"ab c", b"\xff"];
    for text in rejected {
        let mut bytes = Vec::new();
        assert_eq!(base58::decode(text, &mut bytes), Err(Error::InvalidBase58));
    }
}

#[test]
fn peer_ids_match_oracle() {
    for case in PEERS {
        let mut encoded = Vec::new();
        encode_public_key(case.0, case.1, &mut encoded);
        assert_eq!(encoded.as_slice(), case.2);
        let view = decode_public_key(case.2).unwrap();
        assert_eq!(view.key_type, case.0);
        assert_eq!(view.data.of(case.2), case.1);
        let peer = PeerId::from_public_key_protobuf(case.2);
        assert_eq!(peer.as_bytes(), case.3);
        let mut text = Vec::new();
        peer.to_base58(&mut text);
        assert_eq!(text.as_slice(), case.4);
        assert_eq!(PeerId::from_base58(case.4), Ok(peer));
        assert_eq!(PeerId::from_multihash(case.3), Ok(peer));
        if case.0 == KEY_TYPE_SECP256K1 {
            let mut key = [0u8; 33];
            for index in 0..33 {
                key[index] = case.1[index];
            }
            assert_eq!(PeerId::from_secp256k1(&key), peer);
            assert_eq!(peer.secp256k1_key(), Some(key));
            assert_eq!(&text[0..6], b"16Uiu2");
        } else {
            assert_eq!(peer.secp256k1_key(), None);
        }
    }
}

#[test]
fn malformed_multihashes_are_rejected() {
    let secp = PEERS[0].3;
    assert_eq!(PeerId::from_multihash(&secp[0..secp.len() - 1]), Err(Error::InvalidPeerId));
    let mut longer = Vec::new();
    longer.extend_from_slice(secp);
    longer.push(0);
    assert_eq!(PeerId::from_multihash(&longer), Err(Error::InvalidPeerId));
    let mut wrong_code = Vec::new();
    wrong_code.extend_from_slice(secp);
    wrong_code[0] = 0x13;
    assert_eq!(PeerId::from_multihash(&wrong_code), Err(Error::InvalidPeerId));
    let mut short_digest = vec![0x12u8, 31];
    short_digest.extend_from_slice(&[7u8; 31]);
    assert_eq!(PeerId::from_multihash(&short_digest), Err(Error::InvalidPeerId));
    let mut oversized_inline = vec![0u8, 43];
    oversized_inline.extend_from_slice(&[7u8; 43]);
    assert_eq!(PeerId::from_multihash(&oversized_inline), Err(Error::InvalidPeerId));
    assert_eq!(PeerId::from_multihash(&[]), Err(Error::InvalidPeerId));
    assert_eq!(PeerId::from_base58(&[b'z'; 65]), Err(Error::InvalidPeerId));
}

#[test]
fn ip6_text_matches_oracle() {
    for case in IP6 {
        assert_eq!(parse_ip6(case.0), Some(case.1));
        let mut text = Vec::new();
        format_ip6(&case.1, &mut text);
        assert_eq!(text.as_slice(), case.2);
        assert_eq!(parse_ip6(case.2), Some(case.1));
    }
    for text in IP6_INVALID {
        assert_eq!(parse_ip6(text), None);
    }
    for text in IP4_INVALID {
        assert_eq!(parse_ip4(text), None);
    }
}

#[test]
fn multiaddrs_match_oracle_in_text_and_binary() {
    for case in MULTIADDRS {
        let parsed = Multiaddr::parse(case.0).unwrap();
        let mut binary = Vec::new();
        parsed.encode(&mut binary);
        assert_eq!(binary.as_slice(), case.1);
        let decoded = Multiaddr::decode(case.1).unwrap();
        assert_eq!(decoded, parsed);
        let mut text = Vec::new();
        decoded.format(&mut text);
        assert_eq!(text.as_slice(), case.0);
        for cut in 1..case.1.len() {
            match Multiaddr::decode(&case.1[0..cut]) {
                Ok(shorter) => assert!(shorter.components.len() < parsed.components.len()),
                Err(error) => assert!(error == Error::Truncated || error == Error::InvalidPeerId),
            }
        }
    }
}

#[test]
fn malformed_multiaddr_text_is_rejected() {
    let cases: &[(&[u8], Error)] = &[
        (b"", Error::InvalidText),
        (b"ip4/1.2.3.4", Error::InvalidText),
        (b"/ip4", Error::InvalidText),
        (b"/ip4/1.2.3.4/tcp", Error::InvalidText),
        (b"/ip4/1.2.3.4/", Error::InvalidText),
        (b"/ip4/1.2.3/tcp/1", Error::InvalidAddress),
        (b"/ip6/1::2::3/tcp/1", Error::InvalidAddress),
        (b"/ip4/1.2.3.4/tcp/65536", Error::InvalidPort),
        (b"/ip4/1.2.3.4/tcp/01", Error::InvalidPort),
        (b"/ip4/1.2.3.4/tcp/", Error::InvalidPort),
        (b"/ip4/1.2.3.4/tcp/x", Error::InvalidPort),
        (b"/dns4/example.com/tcp/1", Error::UnsupportedProtocol),
        (b"/p2p/0OIl", Error::InvalidBase58),
        (b"/p2p/abc", Error::InvalidPeerId),
    ];
    for case in cases {
        assert_eq!(Multiaddr::parse(case.0), Err(case.1));
    }
    assert_eq!(Multiaddr::decode(&[0x35, 0x01, 0x61]), Err(Error::UnsupportedProtocol));
}

#[test]
fn last_peer_component_is_reported() {
    let parsed = Multiaddr::parse(MULTIADDRS[2].0).unwrap();
    let expected = PeerId::from_multihash(PEERS[0].3).unwrap();
    assert_eq!(parsed.peer_id(), Some(expected));
    assert_eq!(parsed.components[2], Component::P2p(expected));
    assert_eq!(Multiaddr::parse(MULTIADDRS[0].0).unwrap().peer_id(), None);
}
