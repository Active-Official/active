# Timestamps the Active way (L-020)

Active has no datetime type, by design: instants smuggle calendars,
zones, and arithmetic that configs rarely need and often get wrong.
TOML/YAML datetimes import as RFC 3339 strings with W008, and the
blessed pattern below keeps them honest.

## The pattern

```active
schema = { at = String(pattern = "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$") }
at = "2026-10-19T12:00:00Z"
```

`active check` passes. Write `"tomorrow"` instead and the schema
refuses with `T003: schema violation at 'at': does not match pattern`
at the exact span. Constraints do the validation a datetime type would
promise, without the type system paying for calendars.

## Ordering and arithmetic

Active compares numbers, durations, and same-unit quantities; it does
not order strings. `"2024-..." < "2025-..."` is refused with
`T001: type error: unsupported binary op Lt on string and string`, so
a stamp is for display, validation, and equality (`==`), never for
ordering.

Compare instants through an integer epoch that travels with the stamp:

```active
schema = {
  expires_at = String(pattern = "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"),
  expires_at_epoch = Int,
  now_epoch = Int,
}
expires_at = "2026-10-19T12:00:00Z"
expires_at_epoch = 1792411200
now_epoch = 1792400000
live = expires_at_epoch > now_epoch
same = expires_at == "2026-10-19T12:00:00Z"
```

The producer writes both fields, and `@intent` should say they are the
same instant. Expiry and rotation decisions compare the integers; the
string stays the human-readable, pattern-checked record. Keep one
format per field (document it in `@intent`); mixed formats do not
compare.

Durations stay first-class (`30s`, `5m`) for everything time math
touches: a deadline is a duration after a stamped start, never instant
arithmetic, and a duration compares with another duration in the same
unit family:

```active
ttl = 45m
healthy = ttl > 0s
```

## Why not a type

A datetime type would need zones, daylight rules, parsing leniency
choices, and ordering semantics: an entire calendar smuggled into a
config language whose promise is explicitness. Strings plus patterns
keep the complexity where it belongs (one visible regex) instead of
inside every value.
