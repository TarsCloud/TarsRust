//! Mod Hash selector implementation aligned with TarsGo
//! (`tars/selector/modhash/modhash.go`).

use parking_lot::RwLock;
use tars_core::{Result, TarsError};
use tars_protocol::Endpoint;
use super::weight::build_static_weight_list;
use super::{Message, Selector};

struct ModHashState {
    nodes: Vec<Endpoint>,
    weight_list: Option<Vec<usize>>,
}

/// Mod Hash selector - selects endpoint based on `hash % len` (with optional static weights)
pub struct ModHash {
    enable_weight: bool,
    state: RwLock<ModHashState>,
}

impl Default for ModHash {
    fn default() -> Self {
        Self::new()
    }
}

impl ModHash {
    /// Create a new Mod Hash selector (static weight auto-applied when all endpoints use static weight)
    pub fn new() -> Self {
        Self::with_weight(true)
    }

    /// Create a new Mod Hash selector with explicit static weight toggle,
    /// matching TarsGo `modhash.New(enableWeight)`.
    pub fn with_weight(enable_weight: bool) -> Self {
        Self {
            enable_weight,
            state: RwLock::new(ModHashState {
                nodes: Vec::new(),
                weight_list: None,
            }),
        }
    }

    /// Create with initial endpoints
    pub fn with_nodes(nodes: Vec<Endpoint>) -> Self {
        let selector = Self::new();
        selector.refresh(nodes);
        selector
    }

    fn rebuild_weight_list(&self, state: &mut ModHashState) {
        state.weight_list = if self.enable_weight {
            build_static_weight_list(&state.nodes)
        } else {
            None
        };
    }
}

impl Selector for ModHash {
    fn select(&self, msg: &dyn Message) -> Result<Endpoint> {
        let state = self.state.read();
        if state.nodes.is_empty() {
            return Err(TarsError::NoEndpoint);
        }

        let hash_code = msg.hash_code() as usize;
        let idx = if let Some(ref wlist) = state.weight_list {
            wlist[hash_code % wlist.len()]
        } else {
            hash_code % state.nodes.len()
        };
        Ok(state.nodes[idx].clone())
    }

    fn refresh(&self, nodes: Vec<Endpoint>) {
        let mut state = self.state.write();
        state.nodes = nodes;
        self.rebuild_weight_list(&mut state);
    }

    fn add(&self, node: Endpoint) -> Result<()> {
        let mut state = self.state.write();
        if !state.nodes.contains(&node) {
            state.nodes.push(node);
            self.rebuild_weight_list(&mut state);
        }
        Ok(())
    }

    fn remove(&self, node: &Endpoint) -> Result<()> {
        let mut state = self.state.write();
        state.nodes.retain(|n| n != node);
        self.rebuild_weight_list(&mut state);
        Ok(())
    }

    fn all(&self) -> Vec<Endpoint> {
        self.state.read().nodes.clone()
    }

    fn len(&self) -> usize {
        self.state.read().nodes.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::selector::{DefaultMessage, HashType};
    use tars_protocol::endpoint::WeightType;

    fn make_weighted_ep(port: u16, weight: u32) -> Endpoint {
        let mut ep = Endpoint::tcp("127.0.0.1", port);
        ep.weight = weight;
        ep.weight_type = WeightType::StaticWeight.as_i16();
        ep
    }

    #[test]
    fn test_modhash_empty() {
        let selector = ModHash::new();
        let msg = DefaultMessage::with_hash(123, HashType::ModHash);
        assert!(selector.select(&msg).is_err());
    }

    #[test]
    fn test_modhash_single() {
        let nodes = vec![Endpoint::tcp("127.0.0.1", 10000)];
        let selector = ModHash::with_nodes(nodes);
        let msg = DefaultMessage::with_hash(123, HashType::ModHash);

        let ep = selector.select(&msg).unwrap();
        assert_eq!(ep.port, 10000);
    }

    #[test]
    fn test_modhash_consistent() {
        let nodes = vec![
            Endpoint::tcp("127.0.0.1", 10000),
            Endpoint::tcp("127.0.0.1", 10001),
            Endpoint::tcp("127.0.0.1", 10002),
        ];
        let selector = ModHash::with_nodes(nodes);
        let msg = DefaultMessage::with_hash(12345, HashType::ModHash);

        let ep1 = selector.select(&msg).unwrap();
        let ep2 = selector.select(&msg).unwrap();
        assert_eq!(ep1.port, ep2.port);
        assert_eq!(ep1.port, 10000);
    }

    #[test]
    fn test_modhash_distribution() {
        let nodes = vec![
            Endpoint::tcp("127.0.0.1", 10000),
            Endpoint::tcp("127.0.0.1", 10001),
            Endpoint::tcp("127.0.0.1", 10002),
        ];
        let selector = ModHash::with_nodes(nodes);

        let msg0 = DefaultMessage::with_hash(0, HashType::ModHash);
        let msg1 = DefaultMessage::with_hash(1, HashType::ModHash);
        let msg2 = DefaultMessage::with_hash(2, HashType::ModHash);

        assert_eq!(selector.select(&msg0).unwrap().port, 10000);
        assert_eq!(selector.select(&msg1).unwrap().port, 10001);
        assert_eq!(selector.select(&msg2).unwrap().port, 10002);
    }

    #[test]
    fn test_modhash_static_weight() {
        let nodes = vec![
            make_weighted_ep(10000, 100),
            make_weighted_ep(10001, 200),
        ];
        let selector = ModHash::with_nodes(nodes.clone());
        // Weight list has 15 items: 5 of port 10000, 10 of port 10001
        let mut c0 = 0;
        let mut c1 = 0;
        for h in 0..15u32 {
            let msg = DefaultMessage::with_hash(h, HashType::ModHash);
            if selector.select(&msg).unwrap().port == 10000 {
                c0 += 1;
            } else {
                c1 += 1;
            }
        }
        assert_eq!(c0, 5);
        assert_eq!(c1, 10);

        // Disabled weight ignores static weights
        let unweighted = ModHash::with_weight(false);
        unweighted.refresh(nodes);
        assert_eq!(
            unweighted
                .select(&DefaultMessage::with_hash(0, HashType::ModHash))
                .unwrap()
                .port,
            10000
        );
        assert_eq!(
            unweighted
                .select(&DefaultMessage::with_hash(1, HashType::ModHash))
                .unwrap()
                .port,
            10001
        );
    }
}
