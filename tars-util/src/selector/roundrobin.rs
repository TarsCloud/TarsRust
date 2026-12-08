//! Round Robin selector implementation aligned with TarsGo
//! (`tars/selector/roundrobin/round_robin.go`).

use std::sync::atomic::{AtomicUsize, Ordering};
use parking_lot::RwLock;
use rand::Rng;
use tars_core::{Result, TarsError};
use tars_protocol::Endpoint;
use super::weight::build_static_weight_list;
use super::{Message, Selector};

struct RoundRobinState {
    nodes: Vec<Endpoint>,
    weight_list: Option<Vec<usize>>,
}

/// Round Robin selector - cycles through endpoints in order (or weighted order when static weights are configured)
pub struct RoundRobin {
    enable_weight: bool,
    state: RwLock<RoundRobinState>,
    last_position: AtomicUsize,
    last_static_weight_position: AtomicUsize,
}

impl Default for RoundRobin {
    fn default() -> Self {
        Self::new()
    }
}

impl RoundRobin {
    /// Create a new Round Robin selector (static weight auto-applied when all endpoints use static weight)
    pub fn new() -> Self {
        Self::with_weight(true)
    }

    /// Create a new Round Robin selector with explicit static weight toggle,
    /// matching TarsGo `roundrobin.New(enableWeight)`.
    pub fn with_weight(enable_weight: bool) -> Self {
        Self {
            enable_weight,
            state: RwLock::new(RoundRobinState {
                nodes: Vec::new(),
                weight_list: None,
            }),
            last_position: AtomicUsize::new(0),
            last_static_weight_position: AtomicUsize::new(0),
        }
    }

    /// Create with initial endpoints
    pub fn with_nodes(nodes: Vec<Endpoint>) -> Self {
        let selector = Self::new();
        selector.refresh(nodes);
        selector
    }

    /// Rebuild weight cache and randomize initial offsets matching `round_robin.go:97-109`.
    fn rebuild_locked(&self, state: &mut RoundRobinState) {
        let mut rng = rand::thread_rng();
        let last_pos = if !state.nodes.is_empty() {
            rng.gen_range(0..state.nodes.len())
        } else {
            0
        };
        self.last_position.store(last_pos, Ordering::Relaxed);

        state.weight_list = if self.enable_weight {
            build_static_weight_list(&state.nodes)
        } else {
            None
        };

        let last_weight_pos = match state.weight_list {
            Some(ref wlist) if !wlist.is_empty() => rng.gen_range(0..wlist.len()),
            _ => 0,
        };
        self.last_static_weight_position
            .store(last_weight_pos, Ordering::Relaxed);
    }
}

impl Selector for RoundRobin {
    fn select(&self, _msg: &dyn Message) -> Result<Endpoint> {
        let state = self.state.read();
        if state.nodes.is_empty() {
            return Err(TarsError::NoEndpoint);
        }

        let idx = if let Some(ref wlist) = state.weight_list {
            let step = self
                .last_static_weight_position
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_add(1);
            wlist[step % wlist.len()]
        } else {
            let step = self
                .last_position
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_add(1);
            step % state.nodes.len()
        };
        Ok(state.nodes[idx].clone())
    }

    fn refresh(&self, nodes: Vec<Endpoint>) {
        let mut state = self.state.write();
        state.nodes = nodes;
        self.rebuild_locked(&mut state);
    }

    fn add(&self, node: Endpoint) -> Result<()> {
        let mut state = self.state.write();
        if !state.nodes.contains(&node) {
            state.nodes.push(node);
            self.rebuild_locked(&mut state);
        }
        Ok(())
    }

    fn remove(&self, node: &Endpoint) -> Result<()> {
        let mut state = self.state.write();
        state.nodes.retain(|n| n != node);
        self.rebuild_locked(&mut state);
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

    #[test]
    fn test_roundrobin_empty() {
        let selector = RoundRobin::new();
        let msg = DefaultMessage::new();
        assert!(selector.select(&msg).is_err());
    }

    #[test]
    fn test_roundrobin_single() {
        let nodes = vec![Endpoint::tcp("127.0.0.1", 10000)];
        let selector = RoundRobin::with_nodes(nodes);
        let msg = DefaultMessage::new();

        let ep1 = selector.select(&msg).unwrap();
        let ep2 = selector.select(&msg).unwrap();
        assert_eq!(ep1.port, 10000);
        assert_eq!(ep2.port, 10000);
    }

    #[test]
    fn test_roundrobin_multiple() {
        let nodes = vec![
            Endpoint::tcp("127.0.0.1", 10000),
            Endpoint::tcp("127.0.0.1", 10001),
            Endpoint::tcp("127.0.0.1", 10002),
        ];
        let selector = RoundRobin::with_nodes(nodes);
        let msg = DefaultMessage::new();

        let ports: Vec<u16> = (0..6).map(|_| selector.select(&msg).unwrap().port).collect();

        // Should cycle through in order regardless of randomized initial offset
        assert_eq!(ports[0], ports[3]);
        assert_eq!(ports[1], ports[4]);
        assert_eq!(ports[2], ports[5]);
        let unique: HashSet<u16> = ports[0..3].iter().copied().collect();
        assert_eq!(unique.len(), 3);
    }

    #[test]
    fn test_roundrobin_randomizes_initial_offset() {
        let nodes: Vec<Endpoint> = (0..20)
            .map(|i| Endpoint::tcp("127.0.0.1", 10000 + i))
            .collect();
        let msg = DefaultMessage::new();
        let first_ports: HashSet<u16> = (0..30)
            .map(|_| {
                let rr = RoundRobin::with_nodes(nodes.clone());
                rr.select(&msg).unwrap().port
            })
            .collect();
        assert!(
            first_ports.len() > 1,
            "Expected randomized initial offsets across rebuilds"
        );
    }

    #[test]
    fn test_roundrobin_add_remove() {
        let selector = RoundRobin::new();

        let ep1 = Endpoint::tcp("127.0.0.1", 10000);
        let ep2 = Endpoint::tcp("127.0.0.1", 10001);

        selector.add(ep1.clone()).unwrap();
        selector.add(ep2.clone()).unwrap();
        assert_eq!(selector.len(), 2);

        selector.remove(&ep1).unwrap();
        assert_eq!(selector.len(), 1);
    }

    #[test]
    fn test_roundrobin_refresh() {
        let nodes = vec![Endpoint::tcp("127.0.0.1", 10000)];
        let selector = RoundRobin::with_nodes(nodes);
        assert_eq!(selector.len(), 1);

        let new_nodes = vec![
            Endpoint::tcp("127.0.0.1", 10001),
            Endpoint::tcp("127.0.0.1", 10002),
        ];
        selector.refresh(new_nodes);
        assert_eq!(selector.len(), 2);
    }
}
