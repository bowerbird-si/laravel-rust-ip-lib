# Conformance

PHP is the oracle. The pinned PHP project in `php/` runs every case in `cases/` through
mlocati/ip-lib and writes the results to `fixtures/`. The Rust tests compare the package's
output with those fixtures.

```text
conformance/
├── cases/       inputs, one case per call or scenario, each with a stable id
├── php/         the Composer project that pins mlocati/ip-lib 1.22.4
├── fixtures/    PHP's output, generated and committed, with provenance
└── generate.sh  the regeneration command named in parity.toml
```

Regenerate in the pinned image (`[environment] image` in `parity.toml`), then compare:

```sh
scripts/kit parity regenerate
scripts/kit parity check     # fails if the committed fixtures differ from what PHP generates
```

Never edit a fixture by hand. The php-parity skill describes cases, diffs and differences from PHP.

For a larger comparison after installing the locked Composer dependencies,
run the following from the repository root. The Go twin accepts the same
absolute path with `IPLIB_CASES` and `go test -count=1 -run TestPHP .`.

```sh
python3 conformance/sample.py | php conformance/php/generate.php --stream > /tmp/ip-sample.jsonl
IPLIB_CASES=/tmp/ip-sample.jsonl cargo test -p laravel-rust-ip-lib-core --test conformance php
```
