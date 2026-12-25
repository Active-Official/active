//! Type system primitives and first-class units

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Unit {
    // Time
    Nanoseconds,
    Microseconds,
    Milliseconds,
    Seconds,
    Minutes,
    Hours,
    Days,
    Weeks,
    // Bytes (binary)
    Bytes,
    Kibibytes,
    Mebibytes,
    Gibibytes,
    Tebibytes,
    Pebibytes,
    Exbibytes,
    // Bytes (decimal aliases)
    Kilobytes,
    Megabytes,
    Gigabytes,
    Terabytes,
    // Rate
    PerSecond,
    PerMinute,
    PerHour,
    RequestsPerSecond,
    RequestsPerMinute,
    RequestsPerHour,
    // Percent (dimensionless ratio, 100% = 1.0)
    Percent,
    // Frequency (canonical hertz; SI spellings, case-sensitive)
    Hertz,
    Kilohertz,
    Megahertz,
    Gigahertz,
    Terahertz,
    // Bits (canonical bits; case-distinct from bytes: b≠B, Mb≠MB)
    Bits,
    Kilobits,
    Megabits,
    Gigabits,
    // Data rates (canonical bits/sec; MB/s converts through megabytes)
    BitsPerSecond,
    KilobitsPerSecond,
    MegabitsPerSecond,
    GigabitsPerSecond,
    MegabytesPerSecond,
    // AI-age units: token counts, inference throughput, compute (FLOPS).
    Tokens,
    KiloTokens,
    MegaTokens,
    TokensPerSecond,
    Flops,
    TeraFlops,
    PetaFlops,
    // Domain SI units (each canonicalizes to its coherent SI value).
    Pascal,
    Bar,
    Psi,
    Volts,
    Amperes,
    Watts,
    Joules,
    KilowattHours,
    Newtons,
    // Angle (canonical radians), rotation rate (retained rpm),
    // length (canonical meters, long-form only), mass (canonical kg).
    Degrees,
    Radians,
    Rpm,
    Meters,
    Kilometers,
    Kilograms,
    Grams,
    // Temperature (canonical kelvin, affine) and decibels (log special):
    // equality-and-ordering-only (see Unit::is_non_arithmetic).
    Kelvin,
    Celsius,
    Fahrenheit,
    Decibel,
    // Custom
    Custom(String),
}

/// The unit suffixes the lexer admits immediately after a number. This is
/// the single table: the lexer and the foreign-format importer both use
/// it, so an imported unit can never spell something the parser would not
/// lex as one unit (SOLID-020). The importer validates against this list
/// and emits the canonical [`Unit::suffix`], never the untrusted text.
pub const ADMITTED_UNIT_SUFFIXES: &[&str] = &[
    "ns", "us", "µs", "ms", "s", "m", "h", "d", "B", "KiB", "MiB", "GiB", "TiB", "KB", "MB", "GB",
    "TB", "/s", "/m", "/h", "per_s", "per_m", "per_h", "req/s", "req_s", "/req/s", "/req/m",
    "/req/h", "req/m", "req_m", "req/h", "req_h", "%", "Hz", "kHz", "MHz", "GHz", "THz", "b", "Kb",
    "Mb", "Gb", "bps", "Kbps", "Mbps", "Gbps", "MB/s", "week", "sec", "min", "tokens", "ktokens",
    "Mtokens", "tok/s", "FLOPS", "TFLOPS", "PFLOPS", "Pa", "bar", "psi", "V", "A", "W", "J", "kWh",
    "N", "deg", "rad", "rpm", "meter", "km", "kg", "g", "PiB", "EiB", "K", "Cel", "Fahr", "dB",
];

/// Parse a unit suffix only when the lexer would admit it: exactly one
/// entry from [`ADMITTED_UNIT_SUFFIXES`], with no whitespace, punctuation,
/// trailing text, or the `Custom` fallback of [`Unit::from_suffix`]
/// (SOLID-020).
pub fn unit_from_admitted(suffix: &str) -> Option<Unit> {
    if ADMITTED_UNIT_SUFFIXES.contains(&suffix) {
        Unit::from_suffix(suffix)
    } else {
        None
    }
}

impl Unit {
    pub fn from_suffix(s: &str) -> Option<Self> {
        match s {
            "ns" => Some(Unit::Nanoseconds),
            "us" | "µs" => Some(Unit::Microseconds),
            "ms" => Some(Unit::Milliseconds),
            "s" => Some(Unit::Seconds),
            "m" => Some(Unit::Minutes),
            "h" => Some(Unit::Hours),
            "d" => Some(Unit::Days),
            "week" => Some(Unit::Weeks),
            "sec" => Some(Unit::Seconds),
            "min" => Some(Unit::Minutes),

            "B" => Some(Unit::Bytes),
            "KiB" => Some(Unit::Kibibytes),
            "MiB" => Some(Unit::Mebibytes),
            "GiB" => Some(Unit::Gibibytes),
            "TiB" => Some(Unit::Tebibytes),
            "PiB" => Some(Unit::Pebibytes),
            "EiB" => Some(Unit::Exbibytes),

            "KB" => Some(Unit::Kilobytes),
            "MB" => Some(Unit::Megabytes),
            "GB" => Some(Unit::Gigabytes),
            "TB" => Some(Unit::Terabytes),

            "/s" | "per_s" => Some(Unit::PerSecond),
            "/m" | "per_m" => Some(Unit::PerMinute),
            "/h" | "per_h" => Some(Unit::PerHour),
            "req/s" | "req_s" => Some(Unit::RequestsPerSecond),
            "/req/s" => Some(Unit::RequestsPerSecond),
            "/req/m" => Some(Unit::RequestsPerMinute),
            "/req/h" => Some(Unit::RequestsPerHour),
            "%" => Some(Unit::Percent),
            "Hz" => Some(Unit::Hertz),
            "kHz" => Some(Unit::Kilohertz),
            "MHz" => Some(Unit::Megahertz),
            "GHz" => Some(Unit::Gigahertz),
            "THz" => Some(Unit::Terahertz),
            "b" => Some(Unit::Bits),
            "Kb" => Some(Unit::Kilobits),
            "Mb" => Some(Unit::Megabits),
            "Gb" => Some(Unit::Gigabits),
            "bps" => Some(Unit::BitsPerSecond),
            "Kbps" => Some(Unit::KilobitsPerSecond),
            "Mbps" => Some(Unit::MegabitsPerSecond),
            "Gbps" => Some(Unit::GigabitsPerSecond),
            "MB/s" => Some(Unit::MegabytesPerSecond),
            "tokens" => Some(Unit::Tokens),
            "ktokens" => Some(Unit::KiloTokens),
            "Mtokens" => Some(Unit::MegaTokens),
            "tok/s" => Some(Unit::TokensPerSecond),
            "FLOPS" => Some(Unit::Flops),
            "TFLOPS" => Some(Unit::TeraFlops),
            "PFLOPS" => Some(Unit::PetaFlops),
            "Pa" => Some(Unit::Pascal),
            "bar" => Some(Unit::Bar),
            "psi" => Some(Unit::Psi),
            "V" => Some(Unit::Volts),
            "A" => Some(Unit::Amperes),
            "W" => Some(Unit::Watts),
            "J" => Some(Unit::Joules),
            "kWh" => Some(Unit::KilowattHours),
            "N" => Some(Unit::Newtons),
            "deg" => Some(Unit::Degrees),
            "rad" => Some(Unit::Radians),
            "rpm" => Some(Unit::Rpm),
            "meter" => Some(Unit::Meters),
            "km" => Some(Unit::Kilometers),
            "kg" => Some(Unit::Kilograms),
            "g" => Some(Unit::Grams),
            "K" => Some(Unit::Kelvin),
            "Cel" => Some(Unit::Celsius),
            "Fahr" => Some(Unit::Fahrenheit),
            "dB" => Some(Unit::Decibel),
            "req/m" | "req_m" => Some(Unit::RequestsPerMinute),
            "req/h" | "req_h" => Some(Unit::RequestsPerHour),

            other => Some(Unit::Custom(other.to_string())),
        }
    }

    /// The canonical source suffix for this unit (inverse of `from_suffix`).
    pub fn suffix(&self) -> String {
        match self {
            Unit::Nanoseconds => "ns".into(),
            Unit::Microseconds => "us".into(),
            Unit::Milliseconds => "ms".into(),
            Unit::Seconds => "s".into(),
            Unit::Minutes => "m".into(),
            Unit::Hours => "h".into(),
            Unit::Days => "d".into(),
            // `week` respells to canonical `ms` form via DurationMs values;
            // the suffix itself stays re-parseable for round-trips.
            Unit::Weeks => "week".into(),
            Unit::Bytes => "B".into(),
            Unit::Kibibytes => "KiB".into(),
            Unit::Mebibytes => "MiB".into(),
            Unit::Gibibytes => "GiB".into(),
            Unit::Tebibytes => "TiB".into(),
            Unit::Pebibytes => "PiB".into(),
            Unit::Exbibytes => "EiB".into(),
            Unit::Kilobytes => "KB".into(),
            Unit::Megabytes => "MB".into(),
            Unit::Gigabytes => "GB".into(),
            Unit::Terabytes => "TB".into(),
            Unit::PerSecond => "/s".into(),
            Unit::PerMinute => "/m".into(),
            Unit::PerHour => "/h".into(),
            Unit::RequestsPerSecond => "req/s".into(),
            Unit::RequestsPerMinute => "req/m".into(),
            Unit::RequestsPerHour => "req/h".into(),
            Unit::Percent => "%".into(),
            // All frequency spellings canonicalize to Hz (mirrors us->µs:
            // one canonical spelling, always re-parseable).
            Unit::Hertz | Unit::Kilohertz | Unit::Megahertz | Unit::Gigahertz | Unit::Terahertz => {
                "Hz".into()
            }
            // Bits canonicalize to `b`; all data rates to `bps`
            // (MB/s converts through megabytes at normalization).
            Unit::Bits | Unit::Kilobits | Unit::Megabits | Unit::Gigabits => "b".into(),
            Unit::BitsPerSecond
            | Unit::KilobitsPerSecond
            | Unit::MegabitsPerSecond
            | Unit::GigabitsPerSecond
            | Unit::MegabytesPerSecond => "bps".into(),
            // Token counts canonicalize to `tokens`; throughput to `tok/s`;
            // compute to `FLOPS`.
            Unit::Tokens | Unit::KiloTokens | Unit::MegaTokens => "tokens".into(),
            Unit::TokensPerSecond => "tok/s".into(),
            Unit::Flops | Unit::TeraFlops | Unit::PetaFlops => "FLOPS".into(),
            // Domain SI canonicals (each spells its coherent SI unit).
            Unit::Pascal | Unit::Bar | Unit::Psi => "Pa".into(),
            Unit::Volts => "V".into(),
            Unit::Amperes => "A".into(),
            Unit::Watts => "W".into(),
            Unit::Joules | Unit::KilowattHours => "J".into(),
            Unit::Newtons => "N".into(),
            // Angles canonicalize to `rad`; rpm is its own retained dimension.
            Unit::Degrees | Unit::Radians => "rad".into(),
            Unit::Rpm => "rpm".into(),
            // Length canonicalizes to `meter` (never `m`); mass to `kg`.
            Unit::Meters | Unit::Kilometers => "meter".into(),
            Unit::Kilograms | Unit::Grams => "kg".into(),
            // Temperature canonicalizes to `K`; decibels stay `dB`.
            Unit::Kelvin | Unit::Celsius | Unit::Fahrenheit => "K".into(),
            Unit::Decibel => "dB".into(),
            Unit::Custom(s) => s.clone(),
        }
    }

    /// Absolute temperatures and decibels admit equality and ordering
    /// through their canonical forms, but never arithmetic: affine and
    /// logarithmic values do not add (`20Cel + 20Cel` and `3dB + 3dB`
    /// are dimensional TypeErrors, spec Ch. 4 §4.1).
    pub fn is_non_arithmetic(&self) -> bool {
        matches!(
            self,
            Unit::Kelvin | Unit::Celsius | Unit::Fahrenheit | Unit::Decibel
        )
    }

    /// The exact source spelling of this unit: `from_suffix(spelling())`
    /// returns the same variant, so `{amount}{spelling()}` re-parses as this
    /// unit. Distinct from [`Self::suffix`], which is the canonical
    /// *dimension* spelling used once the amount has been normalized
    /// (JSON/TOML export, content hashes). A scaled unit whose amount is
    /// still the source amount must keep its own spelling: `2km` is
    /// 2000 metres, so rendering it as `2meter` changes the value.
    pub fn spelling(&self) -> String {
        match self {
            Unit::Nanoseconds => "ns".into(),
            Unit::Microseconds => "us".into(),
            Unit::Milliseconds => "ms".into(),
            Unit::Seconds => "s".into(),
            Unit::Minutes => "m".into(),
            Unit::Hours => "h".into(),
            Unit::Days => "d".into(),
            Unit::Weeks => "week".into(),
            Unit::Bytes => "B".into(),
            Unit::Kibibytes => "KiB".into(),
            Unit::Mebibytes => "MiB".into(),
            Unit::Gibibytes => "GiB".into(),
            Unit::Tebibytes => "TiB".into(),
            Unit::Pebibytes => "PiB".into(),
            Unit::Exbibytes => "EiB".into(),
            Unit::Kilobytes => "KB".into(),
            Unit::Megabytes => "MB".into(),
            Unit::Gigabytes => "GB".into(),
            Unit::Terabytes => "TB".into(),
            Unit::PerSecond => "/s".into(),
            Unit::PerMinute => "/m".into(),
            Unit::PerHour => "/h".into(),
            Unit::RequestsPerSecond => "req/s".into(),
            Unit::RequestsPerMinute => "req/m".into(),
            Unit::RequestsPerHour => "req/h".into(),
            Unit::Percent => "%".into(),
            Unit::Hertz => "Hz".into(),
            Unit::Kilohertz => "kHz".into(),
            Unit::Megahertz => "MHz".into(),
            Unit::Gigahertz => "GHz".into(),
            Unit::Terahertz => "THz".into(),
            Unit::Bits => "b".into(),
            Unit::Kilobits => "Kb".into(),
            Unit::Megabits => "Mb".into(),
            Unit::Gigabits => "Gb".into(),
            Unit::BitsPerSecond => "bps".into(),
            Unit::KilobitsPerSecond => "Kbps".into(),
            Unit::MegabitsPerSecond => "Mbps".into(),
            Unit::GigabitsPerSecond => "Gbps".into(),
            Unit::MegabytesPerSecond => "MB/s".into(),
            Unit::Tokens => "tokens".into(),
            Unit::KiloTokens => "ktokens".into(),
            Unit::MegaTokens => "Mtokens".into(),
            Unit::TokensPerSecond => "tok/s".into(),
            Unit::Flops => "FLOPS".into(),
            Unit::TeraFlops => "TFLOPS".into(),
            Unit::PetaFlops => "PFLOPS".into(),
            Unit::Pascal => "Pa".into(),
            Unit::Bar => "bar".into(),
            Unit::Psi => "psi".into(),
            Unit::Volts => "V".into(),
            Unit::Amperes => "A".into(),
            Unit::Watts => "W".into(),
            Unit::Joules => "J".into(),
            Unit::KilowattHours => "kWh".into(),
            Unit::Newtons => "N".into(),
            Unit::Degrees => "deg".into(),
            Unit::Radians => "rad".into(),
            Unit::Rpm => "rpm".into(),
            Unit::Meters => "meter".into(),
            Unit::Kilometers => "km".into(),
            Unit::Kilograms => "kg".into(),
            Unit::Grams => "g".into(),
            Unit::Kelvin => "K".into(),
            Unit::Celsius => "Cel".into(),
            Unit::Fahrenheit => "Fahr".into(),
            Unit::Decibel => "dB".into(),
            Unit::Custom(s) => {
                // A custom unit is identified by its suffix string, and the
                // language only ever creates one for a suffix that is NOT
                // defined (Unit::from_suffix maps every unknown string to
                // Custom). A host that constructs Custom("km") by hand makes
                // a value with no source spelling: "km" re-parses as
                // Kilometers. Fail loudly in tests rather than silently
                // changing the unit identity in a format pass.
                debug_assert!(
                    matches!(Unit::from_suffix(s), Some(Unit::Custom(ref known)) if known == s),
                    "custom unit {s:?} reuses a defined unit spelling and cannot round-trip"
                );
                s.clone()
            }
        }
    }

    /// Render a quantity amount in source spelling. Percent is special:
    /// the canonical value is the ratio (100% = 1.0) but the spelled form
    /// is percent-form (`25%`, never `0.25%`), so this multiplies back.
    /// Every other unit renders `{amount}{spelling}` (spec Ch. 4 §4.2);
    /// the amount is assumed NOT to be normalized, which holds for source
    /// literals and for evaluated values (evaluation normalizes the unit
    /// at the same time as the amount, so the pair stays consistent).
    pub fn format_amount(&self, amount: f64) -> String {
        match self {
            Unit::Percent => format!("{}%", amount * 100.0),
            _ => format!("{}{}", amount, self.spelling()),
        }
    }

    /// Normalize a numeric value + time unit into milliseconds.
    pub fn normalize_time_to_ms(&self, value: f64) -> Option<u64> {
        let ms = match self {
            Unit::Nanoseconds => value / 1_000_000.0,
            Unit::Microseconds => value / 1_000.0,
            Unit::Milliseconds => value,
            Unit::Seconds => value * 1_000.0,
            Unit::Minutes => value * 60_000.0,
            Unit::Hours => value * 3_600_000.0,
            Unit::Days => value * 86_400_000.0,
            Unit::Weeks => value * 604_800_000.0,
            _ => return None,
        };
        Some(ms.round().max(0.0) as u64)
    }

    /// Normalize an **integer** magnitude + time unit into milliseconds
    /// without the f64 round trip (SOLID-096). A value at or above 2^53 is
    /// not representable in f64, so the float path would silently change
    /// it; integer inputs stay exact. Rounding matches `f64::round` for
    /// non-negative fractions (half away from zero), and a negative
    /// magnitude clamps to zero like the float path.
    pub fn normalize_time_to_ms_int(&self, value: i64) -> Option<u64> {
        let (num, den): (u128, u128) = match self {
            Unit::Nanoseconds => (1, 1_000_000),
            Unit::Microseconds => (1, 1_000),
            Unit::Milliseconds => (1, 1),
            Unit::Seconds => (1_000, 1),
            Unit::Minutes => (60_000, 1),
            Unit::Hours => (3_600_000, 1),
            Unit::Days => (86_400_000, 1),
            Unit::Weeks => (604_800_000, 1),
            _ => return None,
        };
        if value < 0 {
            return Some(0);
        }
        let scaled = (value as u128).saturating_mul(num);
        let ms = if den == 1 {
            scaled
        } else {
            // Half-up keeps `1500us` at 2ms, matching the float path.
            scaled.saturating_add(den / 2) / den
        };
        Some(u64::try_from(ms).unwrap_or(u64::MAX))
    }

    /// Normalize a numeric value + byte unit into bytes.
    pub fn normalize_to_bytes(&self, value: f64) -> Option<u64> {
        let bytes = match self {
            Unit::Bytes => value,
            Unit::Kibibytes => value * 1024.0,
            Unit::Mebibytes => value * 1024.0 * 1024.0,
            Unit::Gibibytes => value * 1024.0 * 1024.0 * 1024.0,
            Unit::Tebibytes => value * 1024.0 * 1024.0 * 1024.0 * 1024.0,
            Unit::Pebibytes => value * 1024.0 * 1024.0 * 1024.0 * 1024.0 * 1024.0,
            Unit::Exbibytes => value * 1024.0 * 1024.0 * 1024.0 * 1024.0 * 1024.0 * 1024.0,
            Unit::Kilobytes => value * 1000.0,
            Unit::Megabytes => value * 1000.0 * 1000.0,
            Unit::Gigabytes => value * 1000.0 * 1000.0 * 1000.0,
            Unit::Terabytes => value * 1000.0 * 1000.0 * 1000.0 * 1000.0,
            _ => return None,
        };
        Some(bytes.round().max(0.0) as u64)
    }
}

#[derive(Debug, Clone)]
pub enum Constraint {
    MinMax { min: Option<i64>, max: Option<i64> },
    Enum(Vec<String>),
    Pattern(String),
    Odd,
    Custom(String),
}

#[derive(Debug, Clone)]
pub enum ActiveType {
    Null,
    Bool,
    Int,
    Float,
    String,
    Duration,
    Bytes,
    Table {
        closed: bool,
    },
    Enum(Vec<String>),
    Secret,
    /// Content-addressed blob (PROPOSAL §1.1, spec/blob.md): bare
    /// `Blob` or `Blob(media_type = "...", max_size = N)`.
    Blob,
    /// L-P63: a deterministic instant (epoch seconds in the pinned window).
    Instant,
    Any,
    /// A schema disjunction (L-P10): the entry's branches live on
    /// `SchemaField.one_of` as schema nodes, so per-branch constraints
    /// and nested tables survive; this variant only marks the entry and
    /// names it. The full branch list renders through
    /// `SchemaField::type_label`.
    OneOf,
}

impl ActiveType {
    /// Bare type names valid without arguments (spec §2.10).
    /// `Array` needs `<T>`, `Enum` needs `(…)` — both are E020 bare.
    /// `Table` bare means any open table.
    pub fn bare(name: &str) -> Option<ActiveType> {
        match name {
            "Null" => Some(ActiveType::Null),
            "Bool" => Some(ActiveType::Bool),
            "Int" => Some(ActiveType::Int),
            "Float" => Some(ActiveType::Float),
            "String" => Some(ActiveType::String),
            "Duration" => Some(ActiveType::Duration),
            "Bytes" => Some(ActiveType::Bytes),
            "Table" => Some(ActiveType::Table { closed: false }),
            "Secret" => Some(ActiveType::Secret),
            "Blob" => Some(ActiveType::Blob),
            "Instant" => Some(ActiveType::Instant),
            "Any" => Some(ActiveType::Any),
            _ => None,
        }
    }
}

impl ActiveType {
    /// Human-readable name for diagnostics and documentation.
    pub fn name(&self) -> String {
        match self {
            ActiveType::Null => "Null".into(),
            ActiveType::Bool => "Bool".into(),
            ActiveType::Int => "Int".into(),
            ActiveType::Float => "Float".into(),
            ActiveType::String => "String".into(),
            ActiveType::Duration => "Duration".into(),
            ActiveType::Bytes => "Bytes".into(),
            ActiveType::Table { closed } => {
                if *closed {
                    "Table(closed)".into()
                } else {
                    "Table".into()
                }
            }
            ActiveType::Enum(values) => format!("Enum({})", values.join(", ")),
            ActiveType::Secret => "Secret".into(),
            ActiveType::Blob => "Blob".into(),
            ActiveType::Instant => "Instant".into(),
            ActiveType::Any => "Any".into(),
            ActiveType::OneOf => "OneOf".into(),
        }
    }
}

/// L-P63: the admitted instant window, epoch seconds
/// 0001-01-01T00:00:00Z ..= 9999-12-31T23:59:59Z.
pub const INSTANT_MIN_EPOCH_S: i64 = -62_135_596_800;
pub const INSTANT_MAX_EPOCH_S: i64 = 253_402_300_799;

pub fn instant_in_window(epoch: i64) -> bool {
    (INSTANT_MIN_EPOCH_S..=INSTANT_MAX_EPOCH_S).contains(&epoch)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u32;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// Why an `--at` / manifest instant spelling was refused (M1/M2/M3 exact
/// reason strings). `Expected` covers every non-date-shaped failure;
/// a well-shaped date with year 0000 is `Year`; an epoch-shaped token
/// (even beyond i64) outside the window is `Epoch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstantParseError {
    Expected,
    Year,
    Epoch,
}

impl InstantParseError {
    pub fn reason(&self) -> &'static str {
        match self {
            InstantParseError::Expected => "expected YYYY-MM-DDTHH:MM:SSZ or epoch seconds",
            InstantParseError::Year => "year outside 0001-9999",
            InstantParseError::Epoch => "epoch seconds outside [-62135596800, 253402300799]",
        }
    }
}

/// Parse an `--at` value: strict uppercase RFC-3339 seconds
/// (`YYYY-MM-DDTHH:MM:SSZ`, years 0001-9999, leap-aware) or an epoch
/// token matching `0|-?[1-9][0-9]*` in the admitted window.
pub fn parse_instant_value(text: &str) -> Result<i64, InstantParseError> {
    let bytes = text.as_bytes();
    let is_digit = |b: u8| b.is_ascii_digit();
    let date_shaped = bytes.len() == 20
        && is_digit(bytes[0])
        && is_digit(bytes[1])
        && is_digit(bytes[2])
        && is_digit(bytes[3])
        && bytes[4] == b'-'
        && is_digit(bytes[5])
        && is_digit(bytes[6])
        && bytes[7] == b'-'
        && is_digit(bytes[8])
        && is_digit(bytes[9])
        && bytes[10] == b'T'
        && is_digit(bytes[11])
        && is_digit(bytes[12])
        && bytes[13] == b':'
        && is_digit(bytes[14])
        && is_digit(bytes[15])
        && bytes[16] == b':'
        && is_digit(bytes[17])
        && is_digit(bytes[18])
        && bytes[19] == b'Z';
    if date_shaped {
        return parse_rfc3339_instant(text);
    }
    // Epoch grammar: 0 | -?(0| [1-9][0-9]*), with -0 refused as Expected
    // (M1/M2/M3: -0 is a non-matching token on the CLI spelling).
    let digits = text.strip_prefix('-').unwrap_or(text);
    let epoch_shaped = !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && (digits == "0" && !text.starts_with('-') || digits.as_bytes()[0] != b'0');
    if epoch_shaped {
        return match text.parse::<i64>() {
            Ok(value) if instant_in_window(value) => Ok(value),
            // A well-shaped integer beyond i64 is still the epoch reason.
            _ => Err(InstantParseError::Epoch),
        };
    }
    Err(InstantParseError::Expected)
}

/// Parse ONLY the uppercase RFC-3339 seconds form
/// (`YYYY-MM-DDTHH:MM:SSZ`, years 0001-9999, leap-aware). Used by the
/// conformance manifest `at` field, which admits a date-time string but
/// never a quoted epoch (the epoch spelling is the integer token only).
pub fn parse_rfc3339_instant(text: &str) -> Result<i64, InstantParseError> {
    let bytes = text.as_bytes();
    let is_digit = |b: u8| b.is_ascii_digit();
    let date_shaped = bytes.len() == 20
        && is_digit(bytes[0])
        && is_digit(bytes[1])
        && is_digit(bytes[2])
        && is_digit(bytes[3])
        && bytes[4] == b'-'
        && is_digit(bytes[5])
        && is_digit(bytes[6])
        && bytes[7] == b'-'
        && is_digit(bytes[8])
        && is_digit(bytes[9])
        && bytes[10] == b'T'
        && is_digit(bytes[11])
        && is_digit(bytes[12])
        && bytes[13] == b':'
        && is_digit(bytes[14])
        && is_digit(bytes[15])
        && bytes[16] == b':'
        && is_digit(bytes[17])
        && is_digit(bytes[18])
        && bytes[19] == b'Z';
    if !date_shaped {
        return Err(InstantParseError::Expected);
    }
    let pair =
        |i: usize| -> i64 { i64::from(bytes[i] - b'0') * 10 + i64::from(bytes[i + 1] - b'0') };
    let year = pair(0) * 100 + pair(2);
    if year == 0 {
        return Err(InstantParseError::Year);
    }
    let (month, day, hour, minute, second) = (pair(5), pair(8), pair(11), pair(14), pair(17));
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    };
    if !(1..=12).contains(&month)
        || !(1..=max_day).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(InstantParseError::Expected);
    }
    let days = days_from_civil(year, month as u32, day as u32);
    Ok(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Normalised RFC-3339 UTC seconds for an in-window epoch. Out-of-window
/// epochs render their proleptic date verbatim (year may exceed 9999 or
/// go non-positive); callers that promise the normalised form only pass
/// in-window values.
pub fn format_instant_rfc3339(epoch: i64) -> String {
    let days = epoch.div_euclid(86_400);
    let secs = epoch.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3_600,
        (secs % 3_600) / 60,
        secs % 60
    )
}
