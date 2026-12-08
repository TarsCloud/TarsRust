//! Consistent Hash selector implementation (aligned with TarsGo/TarsCpp MD5 hash ring)

use std::collections::HashMap;
use md5::{Digest, Md5};
use parking_lot::RwLock;
use tars_core::{consts, Result, TarsError};
use tars_protocol::Endpoint;
use super::{Message, Selector};

/// Consistent hash algorithm compatible with TarsGo / TarsCpp
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConsistentHashAlg {
    /// Ketama MD5 hash (4 virtual points per MD5 digest)
    #[default]
    Ketama,
    /// Tars default MD5 XOR-folded hash
    Default,
}

impl ConsistentHashAlg {
    /// Hash a string key into a 32-bit ring position matching TarsGo/TarsCpp
    pub fn hash_str(self, key: &str) -> u32 {
        let digest = Md5::digest(key.as_bytes());
        match self {
            ConsistentHashAlg::Ketama => {
                u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]])
            }
            ConsistentHashAlg::Default => {
                let w0 = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]);
                let w1 = u32::from_le_bytes([digest[4], digest[5], digest[6], digest[7]]);
                let w2 = u32::from_le_bytes([digest[8], digest[9], digest[10], digest[11]]);
                let w3 = u32::from_le_bytes([digest[12], digest[13], digest[14], digest[15]]);
                w0 ^ w1 ^ w2 ^ w3
            }
        }
    }
}

/// Unified ring state guarded by a single lock to avoid torn views
struct RingState {
    ring: HashMap<u32, Endpoint>,
    sorted_keys: Vec<u32>,
    nodes: Vec<Endpoint>,
}

impl RingState {
    fn new() -> Self {
        Self {
            ring: HashMap::new(),
            sorted_keys: Vec::new(),
            nodes: Vec::new(),
        }
    }

    fn rebuild(&mut self, nodes: Vec<Endpoint>, alg: ConsistentHashAlg) {
        self.ring.clear();
        self.sorted_keys.clear();
        self.nodes = nodes;
        for node in &self.nodes {
            Self::insert_node(&mut self.ring, &mut self.sorted_keys, node, alg);
        }
        self.sorted_keys.sort_unstable();
        self.sorted_keys.dedup();
    }

    fn insert_node(
        ring: &mut HashMap<u32, Endpoint>,
        sorted_keys: &mut Vec<u32>,
        node: &Endpoint,
        alg: ConsistentHashAlg,
    ) {
        let addr = node.address();
        for i in 0..consts::CON_HASH_VIRTUAL_NODES {
            let vhost = format!("{}_{}", addr, i);
            match alg {
                ConsistentHashAlg::Ketama => {
                    let digest = Md5::digest(vhost.as_bytes());
                    for k in 0..4 {
                        let base = 4 * k;
                        let key = u32::from_le_bytes([
                            digest[base],
                            digest[base + 1],
                            digest[base + 2],
                            digest[base + 3],
                        ]);
                        ring.insert(key, node.clone());
                        sorted_keys.push(key);
                    }
                }
                ConsistentHashAlg::Default => {
                    let key = alg.hash_str(&vhost);
                    ring.insert(key, node.clone());
                    sorted_keys.push(key);
                }
            }
        }
    }

    fn find_endpoint(&self, hash: u32) -> Option<Endpoint> {
        if self.sorted_keys.is_empty() {
            return None;
        }
        let key = match self.sorted_keys.binary_search(&hash) {
            Ok(idx) => self.sorted_keys[idx],
            Err(idx) => {
                if idx >= self.sorted_keys.len() {
                    self.sorted_keys[0]
                } else {
                    self.sorted_keys[idx]
                }
            }
        };
        self.ring.get(&key).cloned()
    }
}

/// Consistent Hash selector with virtual nodes
pub struct ConsistentHash {
    alg: ConsistentHashAlg,
    state: RwLock<RingState>,
}

impl Default for ConsistentHash {
    fn default() -> Self {
        Self::new()
    }
}

impl ConsistentHash {
    /// Create a new Consistent Hash selector (Ketama MD5 by default, matching TarsGo)
    pub fn new() -> Self {
        Self::with_algorithm(ConsistentHashAlg::Ketama)
    }

    /// Create a new Consistent Hash selector with a specific hash algorithm
    pub fn with_algorithm(alg: ConsistentHashAlg) -> Self {
        Self {
            alg,
            state: RwLock::new(RingState::new()),
        }
    }

    /// Create with initial endpoints
    pub fn with_nodes(nodes: Vec<Endpoint>) -> Self {
        let selector = Self::new();
        selector.refresh(nodes);
        selector
    }

    /// Hash a string key with this selector's algorithm
    pub fn hash_key(&self, key: &str) -> u32 {
        self.alg.hash_str(key)
    }

    /// Find an endpoint by string key
    pub fn find_by_str(&self, key: &str) -> Result<Endpoint> {
        let hash = self.alg.hash_str(key);
        let state = self.state.read();
        state.find_endpoint(hash).ok_or(TarsError::NoEndpoint)
    }
}

impl Selector for ConsistentHash {
    fn select(&self, msg: &dyn Message) -> Result<Endpoint> {
        let state = self.state.read();
        state.find_endpoint(msg.hash_code()).ok_or(TarsError::NoEndpoint)
    }

    fn refresh(&self, nodes: Vec<Endpoint>) {
        let mut state = self.state.write();
        state.rebuild(nodes, self.alg);
    }

    fn add(&self, node: Endpoint) -> Result<()> {
        let mut state = self.state.write();
        if !state.nodes.contains(&node) {
            state.nodes.push(node.clone());
            let RingState {
                ref mut ring,
                ref mut sorted_keys,
                ..
            } = *state;
            RingState::insert_node(ring, sorted_keys, &node, self.alg);
            sorted_keys.sort_unstable();
            sorted_keys.dedup();
        }
        Ok(())
    }

    fn remove(&self, node: &Endpoint) -> Result<()> {
        let mut state = self.state.write();
        let remaining: Vec<Endpoint> = state
            .nodes
            .iter()
            .filter(|n| *n != node)
            .cloned()
            .collect();
        state.rebuild(remaining, self.alg);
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

    #[test]
    fn test_consistenthash_empty() {
        let selector = ConsistentHash::new();
        let msg = DefaultMessage::with_hash(123, HashType::ConsistentHash);
        assert!(selector.select(&msg).is_err());
    }

    #[test]
    fn test_consistenthash_single() {
        let nodes = vec![Endpoint::tcp("127.0.0.1", 10000)];
        let selector = ConsistentHash::with_nodes(nodes);
        let msg = DefaultMessage::with_hash(123, HashType::ConsistentHash);

        let ep = selector.select(&msg).unwrap();
        assert_eq!(ep.port, 10000);
    }

    #[test]
    fn test_consistenthash_consistent() {
        let nodes = vec![
            Endpoint::tcp("127.0.0.1", 10000),
            Endpoint::tcp("127.0.0.1", 10001),
            Endpoint::tcp("127.0.0.1", 10002),
        ];
        let selector = ConsistentHash::with_nodes(nodes);
        let msg = DefaultMessage::with_hash(12345, HashType::ConsistentHash);

        let ep1 = selector.select(&msg).unwrap();
        let ep2 = selector.select(&msg).unwrap();
        assert_eq!(ep1.port, ep2.port);
    }

    #[test]
    fn test_consistenthash_distribution() {
        let nodes = vec![
            Endpoint::tcp("127.0.0.1", 10000),
            Endpoint::tcp("127.0.0.1", 10001),
            Endpoint::tcp("127.0.0.1", 10002),
        ];
        let selector = ConsistentHash::with_nodes(nodes);

        let mut counts = HashMap::new();
        for i in 0..1000 {
            let h = selector.hash_key(&format!("req_{}", i));
            let msg = DefaultMessage::with_hash(h, HashType::ConsistentHash);
            let ep = selector.select(&msg).unwrap();
            *counts.entry(ep.port).or_insert(0) += 1;
        }

        assert_eq!(counts.len(), 3);
        for count in counts.values() {
            assert!(*count > 0);
        }
    }

    #[test]
    fn test_consistenthash_minimal_disruption() {
        let nodes = vec![
            Endpoint::tcp("127.0.0.1", 10000),
            Endpoint::tcp("127.0.0.1", 10001),
            Endpoint::tcp("127.0.0.1", 10002),
        ];
        let selector = ConsistentHash::with_nodes(nodes);

        let hash_values: Vec<u32> = (0..100)
            .map(|i| selector.hash_key(&format!("key_{}", i)))
            .collect();

        let initial: Vec<_> = hash_values
            .iter()
            .map(|&h| {
                let msg = DefaultMessage::with_hash(h, HashType::ConsistentHash);
                selector.select(&msg).unwrap().port
            })
            .collect();

        selector.add(Endpoint::tcp("127.0.0.1", 10003)).unwrap();

        let mut changed = 0;
        for (i, &h) in hash_values.iter().enumerate() {
            let msg = DefaultMessage::with_hash(h, HashType::ConsistentHash);
            let new_port = selector.select(&msg).unwrap().port;
            if new_port != initial[i] {
                changed += 1;
            }
        }

        assert!(changed < 50, "Too many changes: {}", changed);
    }
}
