# Vendor data

`pypi_to_crates.toml` — the PyPI→crate map used by the `crate_map` kind. It is embedded in the
runner binary with `include_str!`, so a job needs no network and no extra image file.

- Source: `nonagenticai/coding-security`, `src/data/pypi_to_crates.toml` (the retired service's
  versioned map), copied 2026-12-04.
- Source sha256: `e030d55696691cf4d244e18688b925e1e8e7dda71d876b13ee1c11552f803eab`
- `map_version = "2026-11-04.2"`

The map is facts only: a package absent from it is reported in `unmapped`, never guessed. Bump
`map_version` on every change and update the source hash above.
