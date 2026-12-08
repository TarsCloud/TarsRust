//! String hash functions aligned with TarsGo (`tars/hash_func.go`) and TarsCpp (`tc_hash_fun.h`).

/// Simple multiplicative string hash (`h = 5 * h + c`), matching TarsGo `HashString`.
pub fn hash_string(s: &str) -> u32 {
    let mut h: u32 = 0;
    for c in s.chars() {
        h = h.wrapping_mul(5).wrapping_add(c as u32);
    }
    h
}

/// ELF string hash, matching TarsGo `Hash`.
pub fn hash(s: &str) -> u32 {
    let mut h: u32 = 0;
    for c in s.chars() {
        h = (h << 4).wrapping_add(c as u32);
        let g = h & 0xF000_0000;
        if g != 0 {
            h ^= g >> 24;
            h ^= g;
        }
    }
    h
}

/// Jenkins one-at-a-time string hash (returning 1 when result is 0), matching TarsGo `HashNew`.
pub fn hash_new(s: &str) -> u32 {
    let mut value: u32 = 0;
    for c in s.chars() {
        value = value.wrapping_add(c as u32);
        value = value.wrapping_add(value << 10);
        value ^= value >> 6;
    }
    value = value.wrapping_add(value << 3);
    value ^= value >> 11;
    value = value.wrapping_add(value << 15);
    if value == 0 {
        1
    } else {
        value
    }
}

/// Alias for `hash_new`, matching TarsGo `MagicStringHash`.
pub fn magic_string_hash(s: &str) -> u32 {
    hash_new(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hash_string() {
        assert_eq!(hash_string(""), 0);
        // 'a' = 97 -> 97
        assert_eq!(hash_string("a"), 97);
        // "ab" -> 5*97 + 98 = 583
        assert_eq!(hash_string("ab"), 583);
        // Longer string with wrapping
        let mut expected: u32 = 0;
        for c in "tars.hello.world.1234567890".chars() {
            expected = expected.wrapping_mul(5).wrapping_add(c as u32);
        }
        assert_eq!(hash_string("tars.hello.world.1234567890"), expected);
    }

    #[test]
    fn test_hash_elf() {
        assert_eq!(hash(""), 0);
        assert_eq!(hash("a"), 97);
        // Verify bit-folding triggers when high nibble is non-zero
        let h = hash("abcdefghijk");
        assert_eq!(h & 0xF000_0000, 0);
        assert_ne!(h, 0);
    }

    #[test]
    fn test_hash_new_and_magic_string_hash() {
        // Empty string produces 0 before guard, so must return 1
        assert_eq!(hash_new(""), 1);
        assert_eq!(magic_string_hash(""), 1);

        // Known reference values verified directly against TarsGo `tars/hash_func.go`
        assert_eq!(hash_new("a"), 3_392_050_242);
        assert_eq!(hash_new("#12723353"), 1_476_478_819);
        assert_eq!(magic_string_hash("#12723353"), 1_476_478_819);
        assert_eq!(hash_new("#12723353_native"), 268_793_112);
        assert_eq!(hash_new("tars"), 1_848_813_570);
    }
}
