//! Random selector implementation aligned with TarsGo
//! (`tars/selector/random/random.go`).

use parking_lot::RwLock;
use rand::Rng;
use tars_core::{Result, TarsError};
use tars_protocol::Endpoint;
use super::weight::build_static_weight_list;
use super::{Message, Selector};

struct RandomState {
    nodes: Vec<Endpoint>,
    weight_list: Option<Vec<usize>>,
}

/// Random selector - randomly selects an endpoint (with optional static weights)
pub struct Random {
    enable_weight: bool,
    state: RwLock<RandomState>,
}

impl Default for Random {
    fn default() -> Self {
        Self::new()
    }
}

impl Random {
    /// Create a new Random selector (static weight auto-applied when all endpoints use static weight)
    pub fn new() -> Self {
        Self::with_weight(true)
    }

    /// Create a new Random selector with explicit static weight toggle,
    /// matching TarsGo `random.New(enableWeight)`.
    pub fn with_weight(enable_weight: bool) -> Self {
        Self {
            enable_weight,
            state: RwLock::new(RandomState {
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

    fn rebuild_weight_list(&self, state: &mut RandomState) {
        state.weight_list = if self.enable_weight {
            build_static_weight_list(&state.nodes)
        } else {
            None
        };
    }
}

impl Selector for Random {
    fn select(&self, _msg: &dyn Message) -> Result<Endpoint> {
        let state = self.state.read();
        if state.nodes.is_empty() {
            return Err(TarsError::NoEndpoint);
        }

        let mut rng = rand::thread_rng();
        let idx = if let Some(ref wlist) = state.weight_list {
            wlist[rng.gen_range(0..wlist.len())]
        } else {
            rng.gen_range(0..state.nodes.len())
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
    use crate::selector::DefaultMessage;
    use std::collections::HashSet;
    use tars_protocol::endpoint::WeightType;

    fn make_weighted_ep(port: u16, weight: u32) -> Endpoint {
        let mut ep = Endpoint::tcp("127.0.0.1", port);
        ep.weight = weight;
        ep.weight_type = WeightType::StaticWeight.as_i16();
        ep
    }

    #[test]
    fn test_random_empty() {
        let selector = Random::new();
        let msg = DefaultMessage::new();
        assert!(selector.select(&msg).is_err());
    }

    #[test]
    fn test_random_single() {
        let nodes = vec![Endpoint::tcp("127.0.0.1", 10000)];
        let selector = Random::with_nodes(nodes);
        let msg = DefaultMessage::new();

        let ep = selector.select(&msg).unwrap();
        assert_eq!(ep.port, 10000);
    }

    #[test]
    fn test_random_multiple() {
        let nodes = vec![
            Endpoint::tcp("127.0.0.1", 10000),
            Endpoint::tcp("127.0.0.1", 10001),
            Endpoint::tcp("127.0.0.1", 10002),
        ];
        let selector = Random::with_nodes(nodes);
        let msg = DefaultMessage::new();

        let ports: HashSet<u16> = (0..100)
            .map(|_| selector.select(&msg).unwrap().port)
            .collect();

        assert!(ports.len() > 1);
    }

    #[test]
    fn test_random_static_weight() {
        let nodes = vec![
            make_weighted_ep(10000, 10),
            make_weighted_ep(10001, 90),
        ];
        let selector = Random::with_nodes(nodes);
        let msg = DefaultMessage::new();

        let mut c0 = 0;
        let mut c1 = 0;
        for _ in 0..2000 {
            if selector.select(&msg).unwrap().port == 10000 {
                c0 += 1;
            } else {
                c1 += 1;
            }
        }
        assert!(c1 > c0 * 3, "Expected heavier node to be selected much more often: {} vs {}", c1, c0);
    }
}
