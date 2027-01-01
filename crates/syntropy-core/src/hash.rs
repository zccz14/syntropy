//! Deterministic cross-version probe identity and lightweight time/TTL parsers.

const FNV_OFFSET_BASIS: u64 = 0xcbf29ce484222325;
const FNV_PRIME: u64 = 0x100000001b3;

#[inline]
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

#[inline]
fn fnv_feed(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash ^= 0xff;
    hash.wrapping_mul(FNV_PRIME)
}

/// Mix three 64-bit hashes into one order-sensitive 64-bit hash.
#[inline]
pub fn mix_hashes(a: u64, b: u64, c: u64) -> u64 {
    let mut h = FNV_OFFSET_BASIS;
    h = fnv_feed(h, &a.to_le_bytes());
    h = fnv_feed(h, &b.to_le_bytes());
    h = fnv_feed(h, &c.to_le_bytes());
    h
}

/// Normalize a source file path so `file!()` and filesystem walks produce identical strings.
pub fn normalize_path(path: &str) -> String {
    let replaced = path.replace('\\', "/");
    let trimmed = replaced.trim_start_matches("./");
    trimmed.to_string()
}

/// Build the canonical probe scope:
/// - If an explicit `id` is provided, scope is `id:<explicit_id>` (survives file moves & renames).
/// - Otherwise scope is `<normalized_file>::<fn_name>` (survives edits elsewhere in the file/function).
pub fn probe_scope(explicit_id: Option<&str>, file: &str, fn_name: &str) -> String {
    if let Some(id) = explicit_id {
        format!("id:{id}")
    } else if fn_name.is_empty() {
        format!("{}::<block>", normalize_path(file))
    } else {
        format!("{}::{fn_name}", normalize_path(file))
    }
}

/// Compute a deterministic 64-bit probe ID from scope, semantic branch path, and local semantic hash.
pub fn compute_scoped_probe_id(
    explicit_id: Option<&str>,
    file: &str,
    fn_name: &str,
    branch_path: &str,
    semantic_hash: u64,
) -> u64 {
    let scope = probe_scope(explicit_id, file, fn_name);
    let mut h = FNV_OFFSET_BASIS;
    h = fnv_feed(h, scope.as_bytes());
    h = fnv_feed(h, branch_path.as_bytes());
    h = fnv_feed(h, &semantic_hash.to_le_bytes());
    h
}

/// Backwards-compatible helper without explicit ID.
pub fn compute_probe_id(file: &str, fn_name: &str, branch_path: &str, semantic_hash: u64) -> u64 {
    compute_scoped_probe_id(None, file, fn_name, branch_path, semantic_hash)
}

/// Format a probe ID as 16-char lowercase hex.
pub fn format_probe_id(id: u64) -> String {
    format!("{id:016x}")
}

/// Parse a human-friendly TTL string such as `"30d"`, `"12h"`, `"45m"`, `"90s"`, or `"2w"`.
pub fn parse_ttl_secs(input: &str) -> Result<u64, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("TTL cannot be empty".to_string());
    }
    let (num_part, unit) = s.split_at(s.len() - 1);
    let value: u64 = num_part
        .parse()
        .map_err(|_| format!("invalid TTL `{input}` (expected e.g. `30d`, `12h`, `2w`, `60s`)"))?;
    let mult: u64 = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        "w" => 604_800,
        _ => {
            return Err(format!(
                "unsupported TTL unit `{unit}` in `{input}` (expected s/m/h/d/w)"
            ));
        }
    };
    value
        .checked_mul(mult)
        .ok_or_else(|| format!("TTL overflow in `{input}`"))
}

/// Parse `YYYY-MM-DD` (UTC midnight) or an integer Unix timestamp into seconds since epoch.
pub fn parse_date_utc_unix(input: &str) -> Result<u64, String> {
    let s = input.trim();
    if let Ok(ts) = s.parse::<u64>() {
        return Ok(ts);
    }
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 3 {
        return Err(format!(
            "invalid date `{input}` (expected `YYYY-MM-DD` or unix seconds)"
        ));
    }
    let year: i64 = parts[0]
        .parse()
        .map_err(|_| format!("invalid year in `{input}`"))?;
    let month: u32 = parts[1]
        .parse()
        .map_err(|_| format!("invalid month in `{input}`"))?;
    let day: u32 = parts[2]
        .parse()
        .map_err(|_| format!("invalid day in `{input}`"))?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(format!("out-of-range calendar date `{input}`"));
    }
    let days = days_from_civil(year, month, day)?;
    if days < 0 {
        return Err(format!("date `{input}` predates Unix epoch"));
    }
    Ok((days as u64) * 86_400)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> Result<i64, String> {
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap {
                29
            } else {
                28
            }
        }
        _ => return Err(format!("invalid month {month}")),
    };
    if day > max_day {
        return Err(format!("invalid day {day} for {year:04}-{month:02}"));
    }
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Ok(era * 146_097 + (doe as i64) - 719_468)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_windows_and_relative_paths() {
        assert_eq!(normalize_path("./src\\main.rs"), "src/main.rs");
        assert_eq!(normalize_path("crates/a/src/lib.rs"), "crates/a/src/lib.rs");
    }

    #[test]
    fn explicit_id_survives_file_move_and_fn_rename() {
        let a =
            compute_scoped_probe_id(Some("orders.route"), "src/old.rs", "old_fn", "fn_entry", 0);
        let b = compute_scoped_probe_id(
            Some("orders.route"),
            "src/new/mod.rs",
            "new_fn",
            "fn_entry",
            0,
        );
        assert_eq!(a, b);
    }

    #[test]
    fn parses_ttl_units() {
        assert_eq!(parse_ttl_secs("30d").unwrap(), 30 * 86_400);
        assert_eq!(parse_ttl_secs("2w").unwrap(), 14 * 86_400);
        assert_eq!(parse_ttl_secs("12h").unwrap(), 43_200);
        assert_eq!(parse_ttl_secs("15m").unwrap(), 900);
        assert_eq!(parse_ttl_secs("45s").unwrap(), 45);
        assert!(parse_ttl_secs("30x").is_err());
    }

    #[test]
    fn parses_iso_dates() {
        assert_eq!(parse_date_utc_unix("1970-01-01").unwrap(), 0);
        assert_eq!(parse_date_utc_unix("2027-01-01").unwrap(), 1_798_761_600);
        assert!(parse_date_utc_unix("2026-02-29").is_err());
        assert!(parse_date_utc_unix("2028-02-29").is_ok());
    }
}
