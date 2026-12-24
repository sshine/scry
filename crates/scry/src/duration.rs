use std::fmt;
use std::str::FromStr;
use std::time::Duration;

/// Go-style duration value, e.g. `30s`, `10m`, `1h30m`, `500ms`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GoDuration(pub Duration);

impl FromStr for GoDuration {
    type Err = String;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        if input.is_empty() {
            return Err("invalid duration \"\"".to_string());
        }
        let mut rest = input;
        let mut negative = false;
        if let Some(stripped) = rest.strip_prefix('-') {
            negative = true;
            rest = stripped;
        } else if let Some(stripped) = rest.strip_prefix('+') {
            rest = stripped;
        }
        if rest == "0" {
            return Ok(Self(Duration::ZERO));
        }
        let mut total = Duration::ZERO;
        while !rest.is_empty() {
            let digits_end = rest
                .find(|c: char| !c.is_ascii_digit() && c != '.')
                .ok_or_else(|| format!("invalid duration \"{input}\" missing unit"))?;
            if digits_end == 0 {
                return Err(format!("invalid duration \"{input}\""));
            }
            let number: f64 = rest[..digits_end]
                .parse()
                .map_err(|_| format!("invalid duration \"{input}\""))?;
            rest = &rest[digits_end..];
            let unit_end = rest
                .find(|c: char| c.is_ascii_digit() || c == '.')
                .unwrap_or(rest.len());
            if unit_end == 0 {
                return Err(format!("invalid duration \"{input}\" missing unit"));
            }
            let unit = &rest[..unit_end];
            rest = &rest[unit_end..];
            let millis = match unit {
                "ns" => number / 1_000_000.0,
                "us" | "µs" | "μs" => number / 1_000.0,
                "ms" => number,
                "s" => number * 1_000.0,
                "m" => number * 60_000.0,
                "h" => number * 3_600_000.0,
                _ => return Err(format!("unknown unit \"{unit}\" in duration \"{input}\"")),
            };
            if !millis.is_finite() || millis < 0.0 {
                return Err(format!("invalid duration \"{input}\""));
            }
            total += Duration::from_secs_f64(millis / 1_000.0);
        }
        if negative {
            return Err("negative duration is not allowed".to_string());
        }
        Ok(Self(total))
    }
}

impl fmt::Display for GoDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.0)
    }
}
