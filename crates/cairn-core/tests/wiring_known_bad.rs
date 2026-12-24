//! `NodeConfig::known_bad` reaches the pairing. A node refuses to pair with a peer whose static key is on the
//! list its firmware ships (§6.5, §13 P-06, threat model TM-1), whichever
//! side of the pairing it is on, and pairs with everybody else.

#![cfg(feature = "pairing")]
#![forbid(unsafe_code)]

mod wiring_support;

use cairn_core::cert::parse_and_verify_certificate;
use cairn_core::controller::{Mode, PairResult};
use cairn_core::node::NodeConfig;
use cairn_sim::phone::Phone;
use wiring_support as ws;

const PK_LEN: usize = cairn_primitives::xwing::PK_LEN;

/// The X-Wing key in a node's certificate.
fn static_key(side: &ws::Side) -> [u8; PK_LEN] {
    let cert = side.node.certificate().expect("provisioned");
    let card = parse_and_verify_certificate(cert).expect("valid");
    *card.card.xwing_ek
}

/// A provisioned node that boots with `bad` as its firmware's list.
fn with_list(phone_seed: u64, start: u128, bad: [u8; PK_LEN]) -> ws::Side {
    let config = NodeConfig {
        known_bad: Box::leak(Box::new([bad])),
        ..ws::config()
    };
    let rng = ws::SeqEntropy { next: start };
    let node = ws::N::boot(ws::medium(), rng, config).expect("boot").0;
    ws::provision(node, Phone::from_seed(phone_seed))
}

#[test]
fn a_node_refuses_a_peer_key_on_its_firmwares_list() {
    for listed_is_initiator in [false, true] {
        for mode in [Mode::Optical, Mode::Sas] {
            let mut bad = ws::provisioned(1, 1 << 64);
            let mut careful = with_list(2, 2 << 64, static_key(&bad));
            if listed_is_initiator {
                ws::pair(&mut bad, &mut careful, mode, &mut ws::pass);
            } else {
                ws::pair(&mut careful, &mut bad, mode, &mut ws::pass);
            }
            assert!(ws::rows(&careful.node).is_empty(), "{mode:?}");
            assert!(ws::rows(&bad.node).is_empty(), "{mode:?}");
            assert!(!careful.results().contains(&PairResult::Paired));
            assert_eq!(careful.sas, None, "refused before any digits");

            // Held: another peer is not refused.
            let mut good = ws::provisioned(3, 3 << 64);
            ws::pair(&mut careful, &mut good, mode, &mut ws::pass);
            assert_eq!(ws::rows(&careful.node).len(), 1, "{mode:?}");
        }
    }
}
