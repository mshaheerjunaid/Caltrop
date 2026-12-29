//! The diversity pin: a per-server floor on tier strength, in the spirit of
//! HSTS and of the post-quantum pinning ideas discussed for the web.
//!
//! After a handshake at some strength, the client refuses anything weaker for
//! that server, so an attacker who has broken one family cannot push a pinned
//! client back to a tier that depends on it. Like HSTS it leaves the first
//! visit exposed, which the threat model lists as an accepted risk.

use caltrop_params::TierId;
use std::collections::HashMap;

#[derive(Clone, Debug, Default)]
pub struct PinStore {
    pins: HashMap<String, TierId>,
}

impl PinStore {
    pub fn new() -> PinStore {
        PinStore::default()
    }

    pub fn pin_for(&self, server_name: &str) -> Option<TierId> {
        self.pins.get(server_name).copied()
    }

    /// Records a completed handshake. The pin only ever rises.
    pub fn record(&mut self, server_name: &str, tier: TierId) {
        match self.pins.get(server_name) {
            Some(p) if p.strength_rank() >= tier.strength_rank() => {}
            _ => {
                self.pins.insert(server_name.to_string(), tier);
            }
        }
    }

    /// Clears a pin, for example after an operator declares a family broken
    /// and the server has to move to another tier.
    pub fn clear(&mut self, server_name: &str) {
        self.pins.remove(server_name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_only_rises() {
        let mut p = PinStore::new();
        p.record("a.example", TierId::T2);
        p.record("a.example", TierId::T0);
        assert_eq!(p.pin_for("a.example"), Some(TierId::T2));
        p.record("a.example", TierId::T3);
        assert_eq!(p.pin_for("a.example"), Some(TierId::T3));
    }
}
