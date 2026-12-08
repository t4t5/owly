//! C-OWL frame vectors and deterministic parser regression tests.

use owly_awdl::channel::{Channel, SLOTS};
use owly_awdl::frame::{self, Received, subtype};
use owly_awdl::tlv::{
    Advert, DataPathState, ElectionParams, HtCapabilities, SyncParams, kind, parse_arpa,
    parse_version, tlvs,
};
use owly_awdl::{Action, Config, Error, Input, MacAddr, Node, Presence, RadioConstraints, Time};

const OWL_MAC: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x01, 0x00]);
const PSF_OWL: &[u8] = include_bytes!("vectors/psf_owl.bin");
const MIF_OWL: &[u8] = include_bytes!("vectors/mif_owl.bin");

// The frames are OWL's, so this checks agreement with OWL. Frames from Apple
// devices are in `tests/captures/`.
// spec: AWDL-6, AWDL-17
#[test]
fn frames_from_c_owl_decode_and_their_sender_becomes_a_valid_peer() {
    for (name, bytes, expected_subtype) in [
        ("psf_owl", PSF_OWL, subtype::PSF),
        ("mif_owl", MIF_OWL, subtype::MIF),
    ] {
        let Received::Action {
            header,
            subtype,
            tlvs: tlv_bytes,
            ..
        } = frame::parse(bytes).unwrap_or_else(|e| panic!("parse {name}: {e:?}"))
        else {
            panic!("{name} did not parse as Action");
        };
        assert_eq!(subtype, expected_subtype, "{name} subtype");
        assert_eq!(header.src, OWL_MAC, "{name} src MAC");
        assert_eq!(header.bssid, owly_awdl::BSSID, "{name} BSSID");

        let advert = Advert::parse(tlv_bytes).unwrap_or_else(|e| panic!("{name} Advert: {e:?}"));
        let sync = advert.sync.expect("missing SyncParams");
        assert_eq!(sync.master, OWL_MAC);
        assert_eq!(sync.master_channel, 6);
        let ep = advert.election.expect("missing ElectionParams");
        assert_eq!(ep.master, OWL_MAC);
        assert_eq!(ep.master_metric, 60);
        let seq = advert.sequence.expect("missing Sequence");
        assert_eq!(seq.channels(), [6; SLOTS]);
        assert_eq!(advert.version, Some((0x34, 1)));
        assert_eq!(
            advert.data_path.and_then(|dp| dp.country),
            Some([b'X', b'0', 0])
        );
        if expected_subtype == subtype::MIF {
            assert_eq!(advert.name.as_deref(), Some("xxxxxxxxxxxxxxxxxxxxxxxx"));
        } else {
            assert_eq!(advert.name, None);
        }

        for res in tlvs(tlv_bytes) {
            let tlv = res.unwrap_or_else(|e| panic!("{name} tlv: {e:?}"));
            match tlv.kind {
                kind::SYNC_PARAMS => {
                    assert_eq!(SyncParams::parse(tlv.value).expect("SyncParams"), sync);
                }
                kind::ELECTION_PARAMS => {
                    let e1 = ElectionParams::parse_v1(tlv.value).expect("ElectionV1");
                    assert_eq!(e1.master, OWL_MAC);
                    assert_eq!(e1.master_metric, 60);
                }
                kind::ELECTION_PARAMS_V2 => {
                    let e2 = ElectionParams::parse_v2(tlv.value).expect("ElectionV2");
                    assert_eq!(e2.master, OWL_MAC);
                    assert_eq!(e2.master_metric, 60);
                }
                kind::HT_CAPABILITIES => {
                    HtCapabilities::parse(tlv.value).expect("HtCapabilities");
                }
                kind::DATA_PATH_STATE => {
                    let dp = DataPathState::parse(tlv.value).expect("DataPathState");
                    assert_eq!(dp.country, Some([b'X', b'0', 0]));
                }
                kind::ARPA => {
                    let host = parse_arpa(tlv.value).expect("Arpa");
                    assert_eq!(host, "xxxxxxxxxxxxxxxxxxxxxxxx");
                }
                kind::VERSION => {
                    assert_eq!(parse_version(tlv.value).expect("Version"), (0x34, 1));
                }
                _ => {}
            }
        }
    }

    let radio = RadioConstraints {
        channel: Channel(6),
        presence: Presence::Fixed,
    };
    let mut node = Node::new(
        Config::new(MacAddr([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]), "rx", radio),
        Time(0),
    );
    let psf_actions: Vec<Action> = node
        .handle(Input::Frame {
            rx_time: Time(10_000),
            rssi: Some(-40),
            bytes: PSF_OWL,
        })
        .collect();
    assert!(
        !psf_actions.iter().any(|a| matches!(a, Action::PeerUp(_))),
        "PSF alone must not promote peer before MIF"
    );
    assert!(node.peer(OWL_MAC).is_some_and(|p| !p.valid));

    let actions: Vec<Action> = node
        .handle(Input::Frame {
            rx_time: Time(20_000),
            rssi: Some(-40),
            bytes: MIF_OWL,
        })
        .collect();
    assert!(
        actions
            .iter()
            .any(|a| matches!(a, Action::PeerUp(p) if p.mac == OWL_MAC && p.name == "xxxxxxxxxxxxxxxxxxxxxxxx")),
        "expected PeerUp for {OWL_MAC}, actions={actions:?}"
    );
    assert!(node.peer(OWL_MAC).is_some_and(|p| p.valid));
}

// The padding is added here: the recorded MIF ends at its last TLV.
// spec: AWDL-5
#[test]
fn mif_owl_accepts_short_zero_padding_and_rejects_nonzero_tail() {
    let Received::Action {
        tlvs: base_tlvs, ..
    } = frame::parse(MIF_OWL).expect("parse mif_owl")
    else {
        panic!("mif_owl did not parse as Action");
    };
    let expected = Advert::parse(base_tlvs).expect("parse mif_owl Advert");

    for pad in [&[0x00][..], &[0x00, 0x00][..]] {
        let mut frame_bytes = MIF_OWL.to_vec();
        frame_bytes.extend_from_slice(pad);
        let Received::Action { tlvs: inner, .. } =
            frame::parse(&frame_bytes).unwrap_or_else(|e| panic!("pad {pad:02x?}: {e:?}"))
        else {
            panic!("padded mif_owl did not parse as Action");
        };
        let advert =
            Advert::parse(inner).unwrap_or_else(|e| panic!("Advert pad {pad:02x?}: {e:?}"));
        assert_eq!(advert, expected);
    }

    for tail in [&[0x01][..], &[0x04, 0x00][..], &[0x00, 0x01][..]] {
        let mut frame_bytes = MIF_OWL.to_vec();
        frame_bytes.extend_from_slice(tail);
        let Received::Action { tlvs: inner, .. } =
            frame::parse(&frame_bytes).unwrap_or_else(|e| panic!("tail {tail:02x?}: {e:?}"))
        else {
            panic!("nonzero-tail mif_owl did not parse as Action");
        };
        assert_eq!(
            Advert::parse(inner),
            Err(Error::Truncated),
            "tail {tail:02x?} should be rejected as Truncated"
        );
    }
}

// Targeted deterministic regression suite; continuous fuzzing lives in
// fuzz/fuzz_targets/awdl.rs via `just fuzz`.
#[test]
fn malformed_and_mutated_frames_never_panic() {
    let radio = RadioConstraints {
        channel: Channel(149),
        presence: Presence::Fixed,
    };
    let mut node = Node::new(
        Config::new(MacAddr([0x02, 0x99, 0x88, 0x77, 0x66, 0x55]), "fuzz", radio),
        Time(0),
    );

    let mut state: u64 = 0x1234_5678_9abc_def0;
    let mut next_u64 = || -> u64 {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };

    let mut case_idx = 0u64;
    for len in [0usize, 1, 2, 16, 24, 36, 40, 64, 128, 256, 512] {
        for fill in [0x00u8, 0xffu8] {
            let buf = vec![fill; len];
            exercise_parsers(&buf, &mut node, Time(10_000 + case_idx * 100));
            case_idx += 1;
        }
    }

    for _ in 0..300 {
        let len = (next_u64() as usize) % 512;
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = next_u64() as u8;
        }
        exercise_parsers(&buf, &mut node, Time(100_000 + case_idx * 100));
        case_idx += 1;
    }

    let corpus = [PSF_OWL, MIF_OWL];
    for i in 0..300 {
        let base = corpus[i % corpus.len()];
        let trunc = ((next_u64() as usize) % (base.len() + 1)).max(1);
        let mut mutated = base[..trunc].to_vec();
        if !mutated.is_empty() {
            let idx = (next_u64() as usize) % mutated.len();
            mutated[idx] ^= (next_u64() as u8) | 1;
        }
        exercise_parsers(&mutated, &mut node, Time(1_000_000 + case_idx * 100));
        case_idx += 1;
    }
}

fn exercise_parsers(bytes: &[u8], node: &mut Node, now: Time) {
    let _ = frame::parse_header(bytes);
    let _ = Advert::parse(bytes);
    if let Ok(Received::Action { tlvs: inner, .. }) = frame::parse(bytes) {
        let _ = Advert::parse(inner);
        for t in tlvs(inner).flatten() {
            let _ = SyncParams::parse(t.value);
            let _ = ElectionParams::parse_v1(t.value);
            let _ = ElectionParams::parse_v2(t.value);
            let _ = HtCapabilities::parse(t.value);
            let _ = DataPathState::parse(t.value);
            let _ = parse_arpa(t.value);
            let _ = parse_version(t.value);
        }
    }
    let _ = node
        .handle(Input::Frame {
            rx_time: now,
            rssi: Some(-60),
            bytes,
        })
        .count();
}
