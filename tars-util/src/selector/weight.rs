//! Weight-based selection utilities aligned with TarsGo (`tars/selector/selector.go`).

use tars_protocol::{endpoint::WeightType, Endpoint};

const MIN_STATIC_WEIGHT_LIMIT: i32 = 10;
const MAX_STATIC_WEIGHT_LIMIT: i32 = 100;

/// Build a static weight list for weighted selection, matching TarsGo's
/// `selector.BuildStaticWeightList` (`tars/selector/selector.go:51-119`).
///
/// The returned vector contains endpoint indices distributed proportionally to
/// each endpoint's static weight. Returns `None` if `endpoints` is empty or if
/// any endpoint does not have `WeightType::StaticWeight`.
pub fn build_static_weight_list(endpoints: &[Endpoint]) -> Option<Vec<usize>> {
    if endpoints.is_empty() {
        return None;
    }

    let mut total_capacity: usize = 0;
    let mut min_weight: i32 = i32::MAX;
    let mut max_weight: i32 = i32::MIN;

    for node in endpoints {
        if node.get_weight_type() != WeightType::StaticWeight {
            return None;
        }
        let weight = node.weight as i32;
        total_capacity = total_capacity.saturating_add(weight.max(0) as usize);
        if max_weight < weight {
            max_weight = weight;
        }
        if min_weight > weight {
            min_weight = weight;
        }
    }

    let (max_range, mut total_weight) = if min_weight > 0 {
        let mut r = max_weight / min_weight;
        if r < MIN_STATIC_WEIGHT_LIMIT {
            r = MIN_STATIC_WEIGHT_LIMIT;
        }
        if r > MAX_STATIC_WEIGHT_LIMIT {
            r = MAX_STATIC_WEIGHT_LIMIT;
        }
        (r, 0i32)
    } else {
        (1i32, 1i32)
    };

    let mut weight_to_id: Vec<(i32, usize)> = Vec::new();
    let mut id_to_weight: Vec<i32> = vec![0; endpoints.len()];
    let mut static_weight_router_cache: Vec<usize> =
        Vec::with_capacity(total_capacity.saturating_add(100));

    for (idx, node) in endpoints.iter().enumerate() {
        let weight = if max_weight > 0 {
            ((node.weight as i64 * max_range as i64) / max_weight as i64) as i32
        } else {
            0
        };
        if weight > 0 {
            total_weight += weight;
            id_to_weight[idx] = weight;
            weight_to_id.push((weight, idx));
        } else {
            static_weight_router_cache.push(idx);
        }
    }

    if !weight_to_id.is_empty() {
        // Pre-compute endpoint strings once for deterministic tie-breaking matching
        // TarsGo's `endpoints[a].String() < endpoints[b].String()`.
        let ep_strings: Vec<String> = endpoints
            .iter()
            .map(|ep| ep.to_endpoint_string())
            .collect();

        for _ in 0..total_weight {
            weight_to_id.sort_by(|a, b| {
                if a.0 == b.0 {
                    ep_strings[a.1].cmp(&ep_strings[b.1])
                } else {
                    a.0.cmp(&b.0)
                }
            });

            let mut mul_temp = Vec::with_capacity(weight_to_id.len());
            let mut first = true;
            for &(cur_weight, idx) in weight_to_id.iter().rev() {
                if first {
                    first = false;
                    static_weight_router_cache.push(idx);
                    mul_temp.push((cur_weight - total_weight + id_to_weight[idx], idx));
                } else {
                    mul_temp.push((cur_weight + id_to_weight[idx], idx));
                }
            }
            weight_to_id = mul_temp;
        }
    }

    if static_weight_router_cache.is_empty() {
        None
    } else {
        Some(static_weight_router_cache)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_weighted_endpoint(host: &str, port: u16, weight: u32) -> Endpoint {
        Endpoint {
            host: host.to_string(),
            port,
            timeout: 3000,
            istcp: 1,
            weight,
            weight_type: WeightType::StaticWeight.as_i16(),
            ..Default::default()
        }
    }

    #[test]
    fn test_build_weight_list_empty() {
        assert!(build_static_weight_list(&[]).is_none());
    }

    #[test]
    fn test_build_weight_list_non_static() {
        let endpoints = vec![Endpoint::tcp("127.0.0.1", 10000)];
        assert!(build_static_weight_list(&endpoints).is_none());
    }

    #[test]
    fn test_build_weight_list_mixed_weight_types() {
        let endpoints = vec![
            make_weighted_endpoint("127.0.0.1", 10000, 100),
            Endpoint::tcp("127.0.0.1", 10001),
        ];
        assert!(build_static_weight_list(&endpoints).is_none());
    }

    #[test]
    fn test_build_weight_list_equal_weights() {
        let endpoints = vec![
            make_weighted_endpoint("127.0.0.1", 10000, 100),
            make_weighted_endpoint("127.0.0.1", 10001, 100),
            make_weighted_endpoint("127.0.0.1", 10002, 100),
        ];

        let list = build_static_weight_list(&endpoints).unwrap();
        // maxRange = clamp(100/100, 10, 100) = 10; each weight = 10; total = 30
        assert_eq!(list.len(), 30);

        let counts: Vec<usize> = (0..3)
            .map(|i| list.iter().filter(|&&idx| idx == i).count())
            .collect();
        assert_eq!(counts, vec![10, 10, 10]);

        // Deterministic tie-breaking: largest endpoint String() picked first on equal weights
        assert_eq!(list[0], 2);
        assert_eq!(list[1], 1);
        assert_eq!(list[2], 0);
    }

    #[test]
    fn test_build_weight_list_different_weights() {
        let endpoints = vec![
            make_weighted_endpoint("127.0.0.1", 10000, 100),
            make_weighted_endpoint("127.0.0.1", 10001, 200),
        ];

        let list = build_static_weight_list(&endpoints).unwrap();

        let count_0 = list.iter().filter(|&&idx| idx == 0).count();
        let count_1 = list.iter().filter(|&&idx| idx == 1).count();
        // maxRange = 10; normalized = [5, 10]; total = 15
        assert_eq!(count_0, 5);
        assert_eq!(count_1, 10);
    }

    #[test]
    fn test_build_weight_list_min_weight_zero() {
        // When min_weight == 0: max_range = 1, total_weight starts at 1.
        // ep0 (weight=0) -> normalized 0 -> appended once directly
        // ep1 (weight=100) -> normalized 1 -> total_weight becomes 2 -> 2 loop iterations
        let endpoints = vec![
            make_weighted_endpoint("127.0.0.1", 10000, 0),
            make_weighted_endpoint("127.0.0.1", 10001, 100),
        ];

        let list = build_static_weight_list(&endpoints).unwrap();
        assert_eq!(list, vec![0, 1, 1]);
    }

    #[test]
    fn test_build_weight_list_all_zero_weights() {
        let endpoints = vec![
            make_weighted_endpoint("127.0.0.1", 10000, 0),
            make_weighted_endpoint("127.0.0.1", 10001, 0),
        ];

        let list = build_static_weight_list(&endpoints).unwrap();
        assert_eq!(list, vec![0, 1]);
    }

    #[test]
    fn test_build_weight_list_zero_normalized_weight() {
        // Ratio > MAX_STATIC_WEIGHT_LIMIT (100): max_range clamped to 100.
        // ep0 (weight=1) * 100 / 200 = 0 -> appended directly once
        // ep1 (weight=200) * 100 / 200 = 100 -> 100 entries
        let endpoints = vec![
            make_weighted_endpoint("127.0.0.1", 10000, 1),
            make_weighted_endpoint("127.0.0.1", 10001, 200),
        ];

        let list = build_static_weight_list(&endpoints).unwrap();
        let count_0 = list.iter().filter(|&&idx| idx == 0).count();
        let count_1 = list.iter().filter(|&&idx| idx == 1).count();
        assert_eq!(count_0, 1);
        assert_eq!(count_1, 100);
        assert_eq!(list[0], 0);
    }

    #[test]
    fn test_weight_distribution() {
        let endpoints = vec![
            make_weighted_endpoint("127.0.0.1", 10000, 10),
            make_weighted_endpoint("127.0.0.1", 10001, 30),
            make_weighted_endpoint("127.0.0.1", 10002, 60),
        ];

        let list = build_static_weight_list(&endpoints).unwrap();
        let counts: Vec<usize> = (0..3)
            .map(|i| list.iter().filter(|&&idx| idx == i).count())
            .collect();

        // maxRange = clamp(60/10, 10, 100) = 10
        // normalized = [10*10/60=1, 30*10/60=5, 60*10/60=10]
        assert_eq!(counts, vec![1, 5, 10]);
    }
}
