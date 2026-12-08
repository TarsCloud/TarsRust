//! Consistent Hash selector implementation aligned with TarsGo
//! (`tars/selector/consistenthash/consistenthash_new.go`).

use std::collections::{HashMap, HashSet};
use md5::{Digest, Md5};
use parking_lot::RwLock;
use tars_core::{consts, Result, TarsError};
use tars_protocol::{endpoint::WeightType, Endpoint};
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

/// Controls whether static node weights are applied when computing virtual nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WeightMode {
    /// Explicit setting matching TarsGo `consistenthash.New(enableWeight, hashType)`.
    Explicit(bool),
    /// Automatically enable static weights iff all endpoints have `WeightType::StaticWeight`
    /// (matching TarsGo `endpointManager.updateActiveEp`).
    Auto,
}

/// Unified ring state guarded by a single lock to avoid torn views
struct RingState {
    ring: HashMap<u32, Endpoint>,
    sorted_keys: Vec<u32>,
    nodes: Vec<Endpoint>,
    hosts: HashSet<String>,
}

impl RingState {
    fn new() -> Self {
        Self {
            ring: HashMap::new(),
            sorted_keys: Vec::new(),
            nodes: Vec::new(),
            hosts: HashSet::new(),
        }
    }

    fn effective_enable_weight(weight_mode: WeightMode, nodes: &[Endpoint]) -> bool {
        match weight_mode {
            WeightMode::Explicit(enabled) => enabled,
            WeightMode::Auto => {
                !nodes.is_empty()
                    && nodes
                        .iter()
                        .all(|ep| ep.get_weight_type() == WeightType::StaticWeight)
            }
        }
    }

    /// Compute virtual-node loop iterations matching `consistenthash_new.go:226-238`:
    /// `weight` starts as `replicates` (100) or `ep.weight` (when weight is enabled),
    /// and if `weight > 0`, divides by `4` (clamping `0` up to `1`).
    fn calc_weight(enable_weight: bool, replicates: usize, node: &Endpoint) -> usize {
        let mut weight: i32 = if enable_weight {
            node.weight as i32
        } else {
            replicates as i32
        };
        if weight > 0 {
            weight /= 4;
            if weight == 0 {
                weight = 1;
            }
        }
        if weight > 0 {
            weight as usize
        } else {
            0
        }
    }

    fn rebuild(
        &mut self,
        nodes: Vec<Endpoint>,
        alg: ConsistentHashAlg,
        weight_mode: WeightMode,
        replicates: usize,
    ) {
        self.ring.clear();
        self.sorted_keys.clear();
        self.hosts.clear();
        self.nodes.clear();

        // Deduplicate by `ep.host` (`ep.HashKey()`), keeping first occurrence like TarsGo `addLocked`
        for node in nodes {
            if self.hosts.insert(node.host.clone()) {
                self.nodes.push(node);
            }
        }

        let enable_weight = Self::effective_enable_weight(weight_mode, &self.nodes);
        for node in &self.nodes {
            Self::insert_node(
                &mut self.ring,
                &mut self.sorted_keys,
                node,
                alg,
                enable_weight,
                replicates,
            );
        }
        self.sorted_keys.sort_unstable();
        self.sorted_keys.dedup();
    }

    fn insert_node(
        ring: &mut HashMap<u32, Endpoint>,
        sorted_keys: &mut Vec<u32>,
        node: &Endpoint,
        alg: ConsistentHashAlg,
        enable_weight: bool,
        replicates: usize,
    ) {
        let weight = Self::calc_weight(enable_weight, replicates, node);
        // Virtual node key MUST use `node.host` ONLY (`ep.HashKey()`), NOT `host:port`!
        let hash_key = &node.host;
        for i in 0..weight {
            let vhost = format!("{}_{}", hash_key, i);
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
    weight_mode: WeightMode,
    replicates: usize,
    state: RwLock<RingState>,
}

impl Default for ConsistentHash {
    fn default() -> Self {
        Self::new()
    }
}

impl ConsistentHash {
    /// Create a new Consistent Hash selector (Ketama MD5, auto static-weight detection)
    pub fn new() -> Self {
        Self::with_algorithm(ConsistentHashAlg::Ketama)
    }

    /// Create a new Consistent Hash selector with explicit weight toggle and hash algorithm,
    /// matching TarsGo `consistenthash.New(enableWeight, hashType)`.
    pub fn with_options(enable_weight: bool, alg: ConsistentHashAlg) -> Self {
        Self {
            alg,
            weight_mode: WeightMode::Explicit(enable_weight),
            replicates: consts::CON_HASH_VIRTUAL_NODES,
            state: RwLock::new(RingState::new()),
        }
    }

    /// Create a new Consistent Hash selector with a specific hash algorithm
    pub fn with_algorithm(alg: ConsistentHashAlg) -> Self {
        Self {
            alg,
            weight_mode: WeightMode::Auto,
            replicates: consts::CON_HASH_VIRTUAL_NODES,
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

    /// Find an endpoint by 32-bit hash key (matching TarsGo `FindInt32`)
    pub fn find_int32(&self, key: u32) -> Option<Endpoint> {
        self.state.read().find_endpoint(key)
    }

    /// Number of virtual points currently on the hash ring
    pub fn ring_len(&self) -> usize {
        self.state.read().sorted_keys.len()
    }
}

impl Selector for ConsistentHash {
    fn select(&self, msg: &dyn Message) -> Result<Endpoint> {
        let state = self.state.read();
        state.find_endpoint(msg.hash_code()).ok_or(TarsError::NoEndpoint)
    }

    fn refresh(&self, nodes: Vec<Endpoint>) {
        let mut state = self.state.write();
        state.rebuild(nodes, self.alg, self.weight_mode, self.replicates);
    }

    fn add(&self, node: Endpoint) -> Result<()> {
        let mut state = self.state.write();
        if !state.hosts.contains(&node.host) {
            let mut nodes = state.nodes.clone();
            nodes.push(node);
            state.rebuild(nodes, self.alg, self.weight_mode, self.replicates);
        }
        Ok(())
    }

    fn remove(&self, node: &Endpoint) -> Result<()> {
        let mut state = self.state.write();
        let remaining: Vec<Endpoint> = state
            .nodes
            .iter()
            .filter(|n| n.host != node.host)
            .cloned()
            .collect();
        state.rebuild(remaining, self.alg, self.weight_mode, self.replicates);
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
    use crate::selector::{hash_func::hash_new, DefaultMessage, HashType};

    fn make_weighted_ep(host: &str, port: u16, weight: u32) -> Endpoint {
        let mut ep = Endpoint::tcp(host, port);
        ep.weight = weight;
        ep.weight_type = WeightType::StaticWeight.as_i16();
        ep
    }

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
        // Default replicates=100 -> 100/4=25 iterations * 4 Ketama points = 100 points
        assert_eq!(selector.ring_len(), 100);
    }

    #[test]
    fn test_consistenthash_virtual_node_counts_match_tarsgo() {
        // Ketama, weight disabled: 100 / 4 = 25 -> 25 * 4 = 100 ring points per host
        let ketama = ConsistentHash::with_options(false, ConsistentHashAlg::Ketama);
        ketama.add(Endpoint::tcp("10.0.0.1", 10000)).unwrap();
        assert_eq!(ketama.ring_len(), 100);

        // Default, weight disabled: 100 / 4 = 25 -> 25 ring points per host
        let def = ConsistentHash::with_options(false, ConsistentHashAlg::Default);
        def.add(Endpoint::tcp("10.0.0.1", 10000)).unwrap();
        assert_eq!(def.ring_len(), 25);

        // Weight enabled with small weight (1..3 -> /4 == 0 -> clamped to 1)
        let small_w = ConsistentHash::with_options(true, ConsistentHashAlg::Ketama);
        small_w.add(make_weighted_ep("10.0.0.1", 10000, 3)).unwrap();
        assert_eq!(small_w.ring_len(), 4); // 1 * 4

        let small_w_def = ConsistentHash::with_options(true, ConsistentHashAlg::Default);
        small_w_def.add(make_weighted_ep("10.0.0.1", 10000, 3)).unwrap();
        assert_eq!(small_w_def.ring_len(), 1);

        // Weight enabled with weight 0 -> 0 points
        let zero_w = ConsistentHash::with_options(true, ConsistentHashAlg::Ketama);
        zero_w.add(make_weighted_ep("10.0.0.1", 10000, 0)).unwrap();
        assert_eq!(zero_w.ring_len(), 0);

        // Weight enabled with weight 200 -> 200 / 4 = 50 -> 50 * 4 = 200 points
        let big_w = ConsistentHash::with_options(true, ConsistentHashAlg::Ketama);
        big_w.add(make_weighted_ep("10.0.0.1", 10000, 200)).unwrap();
        assert_eq!(big_w.ring_len(), 200);
    }

    #[test]
    fn test_consistenthash_uses_host_only_matching_tarsgo() {
        // Two selectors with same hosts on different ports MUST produce identical rings
        let s1 = ConsistentHash::with_nodes(vec![
            Endpoint::tcp("10.160.129.102", 10000),
            Endpoint::tcp("10.160.129.105", 10001),
        ]);
        let s2 = ConsistentHash::with_nodes(vec![
            Endpoint::tcp("10.160.129.102", 29999),
            Endpoint::tcp("10.160.129.105", 38888),
        ]);

        for key in ["#12723353", "#12723353_native", "user_1", "user_2", "alpha", "beta"] {
            let h = hash_new(key);
            assert_eq!(s1.find_int32(h).unwrap().host, s2.find_int32(h).unwrap().host);
        }

        // Verify KetamaHashAlg.Hash("1.1.1.1") matches TarsGo consistenthash_new_test.go
        assert_eq!(ConsistentHashAlg::Ketama.hash_str("1.1.1.1"), 329_942_752);

        // Verify exact TarsGo `TestConsistentHash` routing vectors (DefaultHash, 50 ring points)
        let ch_def = ConsistentHash::with_options(false, ConsistentHashAlg::Default);
        ch_def.add(Endpoint::tcp("10.160.129.102", 0)).unwrap();
        ch_def.add(Endpoint::tcp("10.160.129.105", 0)).unwrap();
        assert_eq!(ch_def.ring_len(), 50);

        // Golden outputs from running TarsGo `go test -v ./tars/selector/consistenthash -run TestConsistentHash`
        assert_eq!(
            ch_def.find_int32(hash_new("#12723353")).unwrap().host,
            "10.160.129.105"
        );
        assert_eq!(
            ch_def.find_int32(hash_new("#12723353_native")).unwrap().host,
            "10.160.129.102"
        );
        // First & last ring keys in TarsGo TestConsistentHash
        assert_eq!(ch_def.find_int32(91_362_693).unwrap().host, "10.160.129.105");
        assert_eq!(ch_def.find_int32(278_696_483).unwrap().host, "10.160.129.102");
        assert_eq!(ch_def.find_int32(4_269_468_613).unwrap().host, "10.160.129.105");

        // Verify exact virtual key for "10.160.129.102_0" is present in the ring
        let expected_vkey = ConsistentHashAlg::Default.hash_str("10.160.129.102_0");
        assert_eq!(ch_def.find_int32(expected_vkey).unwrap().host, "10.160.129.102");
    }

    #[test]
    fn test_consistenthash_consistent() {
        let nodes = vec![
            Endpoint::tcp("10.0.0.1", 10000),
            Endpoint::tcp("10.0.0.2", 10001),
            Endpoint::tcp("10.0.0.3", 10002),
        ];
        let selector = ConsistentHash::with_nodes(nodes);
        let msg = DefaultMessage::with_hash(12345, HashType::ConsistentHash);

        let ep1 = selector.select(&msg).unwrap();
        let ep2 = selector.select(&msg).unwrap();
        assert_eq!(ep1.host, ep2.host);
    }

    #[test]
    fn test_consistenthash_distribution() {
        let nodes = vec![
            Endpoint::tcp("10.0.0.1", 10000),
            Endpoint::tcp("10.0.0.2", 10001),
            Endpoint::tcp("10.0.0.3", 10002),
        ];
        let selector = ConsistentHash::with_nodes(nodes);

        let mut counts = HashMap::new();
        for i in 0..1000 {
            let h = selector.hash_key(&format!("req_{}", i));
            let msg = DefaultMessage::with_hash(h, HashType::ConsistentHash);
            let ep = selector.select(&msg).unwrap();
            *counts.entry(ep.host).or_insert(0) += 1;
        }

        assert_eq!(counts.len(), 3);
        for count in counts.values() {
            assert!(*count > 0);
        }
    }

    #[test]
    fn test_consistenthash_weighted_distribution() {
        // Weight 100 vs 400 -> 25*4=100 points vs 100*4=400 points (1:4 ratio)
        let nodes = vec![
            make_weighted_ep("10.0.0.1", 10000, 100),
            make_weighted_ep("10.0.0.2", 10001, 400),
        ];
        let selector = ConsistentHash::with_nodes(nodes);
        assert_eq!(selector.ring_len(), 500);

        let mut count_1 = 0;
        let mut count_2 = 0;
        for i in 0..2000 {
            let h = selector.hash_key(&format!("weighted_req_{}", i));
            let ep = selector.find_int32(h).unwrap();
            if ep.host == "10.0.0.1" {
                count_1 += 1;
            } else {
                count_2 += 1;
            }
        }
        assert!(count_2 > count_1 * 2, "Expected weighted node to get much more traffic: {} vs {}", count_2, count_1);
    }

    #[test]
    fn test_consistenthash_minimal_disruption() {
        let nodes = vec![
            Endpoint::tcp("10.0.0.1", 10000),
            Endpoint::tcp("10.0.0.2", 10001),
            Endpoint::tcp("10.0.0.3", 10002),
        ];
        let selector = ConsistentHash::with_nodes(nodes);

        let hash_values: Vec<u32> = (0..100)
            .map(|i| selector.hash_key(&format!("key_{}", i)))
            .collect();

        let initial: Vec<_> = hash_values
            .iter()
            .map(|&h| {
                let msg = DefaultMessage::with_hash(h, HashType::ConsistentHash);
                selector.select(&msg).unwrap().host
            })
            .collect();

        selector.add(Endpoint::tcp("10.0.0.4", 10003)).unwrap();

        let mut changed = 0;
        for (i, &h) in hash_values.iter().enumerate() {
            let msg = DefaultMessage::with_hash(h, HashType::ConsistentHash);
            let new_host = selector.select(&msg).unwrap().host;
            if new_host != initial[i] {
                changed += 1;
            }
        }

        assert!(changed < 50, "Too many changes: {}", changed);
    }
}
