# IOC Harvester

A Binary Ninja plugin that extracts indicators of compromise (IOCs) from the
strings of a binary, validates them, and exports them as JSON, CSV or a
STIX 2.1 bundle.

Everything runs locally. The plugin makes no network connections and collects
no telemetry.

## Commands

All commands live under the **Plugins > IOC Harvester** menu.

| Command | Context | What it does |
| --- | --- | --- |
| `IOC Harvester > Harvest IOCs from strings` | view | Scans every string Binary Ninja found (ASCII, UTF-8, UTF-16, UTF-32) in a cancellable background task and shows a plain-text report grouped by type. |
| `IOC Harvester > Harvest IOCs from selection` | selection | Scans the selected bytes directly, as ASCII and as UTF-16LE at both byte alignments (non-ASCII bytes are ignored). At most 16 MiB of a selection is scanned; the report says when a selection was cut. |
| `IOC Harvester > Export IOCs > JSON...` | view | Harvests all strings and writes a JSON array of `{type, value, offset, confidence, raw}` objects. |
| `IOC Harvester > Export IOCs > CSV...` | view | Same data as CSV (RFC 4180, CRLF, hex offsets). |
| `IOC Harvester > Export IOCs > STIX 2.1 bundle...` | view | A STIX 2.1 bundle with one `indicator` per distinct IOC. |
| `IOC Harvester > Decode IPv4 and port at address` | address | Shows the 4 bytes at the address as an IPv4 address in network byte order and byte-swapped, plus the first two bytes as a network-order port. |
| `IOC Harvester > Decode integer as IPv4 and port...` | view | Asks for an integer (for example a constant from the disassembly) and shows it as IPv4 in both byte orders and, for 16-bit values, as a port after `htons`. |

Offsets in reports and exports are virtual addresses in the view. For strings
the address is exact for every supported encoding, including multi-byte
UTF-8 and UTF-16/UTF-32 strings.

## What is extracted

| Type | Rules |
| --- | --- |
| `url` | `http://` and `https://` only. The host must be a domain with a known TLD, a valid IPv4 address or a bracketed IPv6 address; the port must be 0-65535. Scheme and host are lowercased, the path keeps its case. Trailing sentence punctuation and unbalanced closing brackets are trimmed. A URL nested inside another URL is reported separately. The part after `://` is limited to 2048 characters. |
| `domain` | RFC 1123 host names whose last label is in the bundled TLD list. Values are lowercased. Names that are path components (`C:\temp\x.zip`, `/var/www/x.zip`) are skipped. Internationalized names are matched only in punycode (`xn--`) form. |
| `ipv4` | Dotted quads; every octet must be 0-255 without leading zeros. Addresses inside longer dotted-number runs (version strings, OIDs such as `1.3.6.1.4.1`), `0.0.0.0/8` and `255.255.255.255` are skipped. |
| `ipv6` | Full and compressed forms, including a dotted IPv4 tail. Values are normalized to RFC 5952 text form. Identifiers such as `std::string` or `Foo::Bar` and the unspecified address `::` are skipped. |
| `email` | `local@domain` with a known TLD; the domain is lowercased. |
| `md5`, `sha1`, `sha256` | Standalone hex strings of exactly 32, 40 or 64 digits, any case (lowercased in the output). Placeholder-like values (no digits, no letters, or fewer than 5 distinct symbols, e.g. `000...0` or `deadbeef...`) are skipped. |
| `btc_address` | Mainnet Bitcoin addresses. Legacy `1...` (P2PKH) and `3...` (P2SH) addresses must pass the Base58Check checksum `SHA256(SHA256(payload))[:4]`; `bc1...` SegWit addresses must pass the Bech32 (v0) or Bech32m (v1+) checksum and witness-program rules. |
| `registry_key` | Paths that start with `HKEY_LOCAL_MACHINE`, `HKEY_CURRENT_USER`, `HKEY_CLASSES_ROOT`, `HKEY_USERS`, `HKEY_CURRENT_CONFIG`, `HKEY_PERFORMANCE_DATA` or the short forms `HKLM`, `HKCU`, `HKCR`, `HKU`, `HKCC` (also `HKLM:\`), followed by at least one subkey. The hive is expanded to its full name; doubled backslashes are collapsed. |
| `file_path` | Windows drive paths (`C:\...`, `C:/...`), UNC and device paths (`\\server\share\...`, `\\.\pipe\name`), environment-variable paths (`%APPDATA%\...`), Unix absolute paths with at least two components (`/etc/passwd`) and home paths (`~/.ssh/id_rsa`). Windows separators are normalized to `\`. |

Path-like values (registry keys and file paths) may contain spaces inside a
component (`Program Files`, `Windows NT`). The last component ends at its
first whitespace, and a component also ends there when a command-line switch
(`/v`, `-k`), a drive, an environment variable or another registry hive
follows, so `reg add HKCU\...\Run /v x /d C:\a.exe` yields the key
`HKEY_CURRENT_USER\...\Run` and the path `C:\a.exe`.

The bundled TLD list is the IANA root zone list (version 2026112900, 1435
entries) plus `onion`.

### Confidence

Every IOC carries a heuristic confidence between 0 and 1. It is a fixed score
per rule, not a probability:

| Type | Confidence |
| --- | --- |
| `btc_address` | 0.95 |
| `url` | 0.90 |
| `email`, `registry_key` | 0.85 |
| `ipv4` | 0.80 public; 0.50 for non-public addresses and public addresses ending in `.0` |
| `file_path` | 0.75 Windows drive/UNC/environment paths; 0.60 Unix and home paths |
| `sha256` / `sha1` / `md5` | 0.70 / 0.65 / 0.60 |
| `ipv6` | 0.70 public; 0.50 non-public |
| `domain` | 0.60; 0.35 when written with uppercase letters (`System.Net`); 0.25 when the TLD is also a common file extension (`README.md`, `libc.so`, `setup.py`, `x.zip`, ...) or a two-label name starts with a common code identifier (`window.top`, `this.data`) |

"Non-public" IPv4 means 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12,
192.0.0/24, 192.0.2/24, 192.168/16, 198.18/15, 198.51.100/24, 203.0.113/24,
224/4 and 240/4. "Public" IPv6 means global unicast (2000::/3) outside the
documentation prefixes 2001:db8::/32 and 3fff::/20.

When the same `(type, value)` occurs several times, deduplication keeps the
lowest address and the highest confidence.

## Settings

Under **Settings > IOC Harvester**:

| Key | Default | Meaning |
| --- | --- | --- |
| `iocHarvester.minConfidence` | `0.4` | IOCs below this confidence are not reported or exported. |
| `iocHarvester.types` | all types | Which IOC types to extract (names as in the table above). Unknown entries are ignored with a log warning. |
| `iocHarvester.includeNonPublicIPs` | `false` | Also report non-public IPv4/IPv6 addresses. |
| `iocHarvester.dedupe` | `true` | Report each `(type, value)` once. |
| `iocHarvester.defangReport` | `true` | Show URLs, domains, IPs and e-mail addresses defanged (`hxxp`, `[.]`, `[@]`, `[:]`) in the on-screen report. Exports are never defanged. |

## Export formats

- **JSON**: an array of `{"type", "value", "offset", "confidence", "raw"}`
  objects; `offset` is an integer address. The output is ASCII-only.
- **CSV**: header `type,value,offset,confidence,raw`; `offset` is hex
  (`0x401000`), confidence has two decimals. Cells that start with `=`, `+`,
  `-`, `@`, TAB or CR are prefixed with `'` so spreadsheets do not evaluate
  them; lone surrogates and control characters other than TAB/CR/LF are
  replaced with U+FFFD.
- **STIX 2.1**: a `bundle` of `indicator` objects with `pattern_type: stix`,
  `indicator_types: ["unknown"]` (extraction says nothing about intent), an
  integer `confidence` (0-100) and the first address in `description`. Patterns
  use `ipv4-addr`, `ipv6-addr`, `domain-name`, `url`, `email-addr`,
  `file:hashes.'MD5'|'SHA-1'|'SHA-256'`, `windows-registry-key:key` and
  `file:name` / `file:parent_directory_ref.path`. Bitcoin addresses use
  `cryptocurrency-wallet:value`, which is not a STIX 2.1 core object type.

## Python API

The extraction logic is a pure standard-library package
(`ioc_harvester/core`) with no Binary Ninja dependency:

- `core.extractors`: `extract_ipv4`, `extract_ipv6`, `extract_domains`,
  `extract_urls`, `extract_emails`, `extract_hashes`, `extract_registry_keys`,
  `extract_file_paths`, `extract_btc_addresses` and `extract_all`. Each takes
  `str` (or bytes, decoded as Latin-1) and returns `IOC(type, value, offset,
  confidence, raw)` objects where `raw` is the exact matched text at `offset`.
- `core.validators`: `is_valid_ipv4`, `is_valid_ipv6`, `is_public_ip`,
  `is_valid_domain`, `base58_decode`, `base58check_valid`, `segwit_decode`,
  `is_btc_address` and the bundled `TLD_SET`.
- `core.defang`: `defang_url`, `defang_ip`, `defang_domain`, `defang_email`,
  `defang` (by IOC type) and `refang` / `refang_url`, which also accept the
  common variants `(.)`, `{.}`, `[dot]`, `[:]`, `[://]`, `[at]` and `hXXp`.
  `refang(defang_url(s)) == s` for any `s` that contains no defanging tokens.
- `core.exporters`: `to_json`, `to_csv`, `to_stix21`, `to_text_report`.
- `core.ip_render`: `int_to_ipv4` (network byte order; `little_endian=True`
  byte-swaps first), `is_plausible_ip`, `htons`.

Malformed input to a parser raises `core.ParseError` (a `ValueError`) and
nothing else. All inputs are bounded: texts are limited to 32 Mi characters,
each extractor returns at most 100,000 results, and URL, path, domain and
Base58/Bech32 lengths have fixed caps.

## Limitations

- Extraction is pattern based. Expect false positives, especially for domains
  in code-heavy binaries; the confidence score and the minimum-confidence
  setting are the intended filter.
- The last component of a registry key or file path ends at its first
  whitespace, so `HKLM\Software\Vendor (x64)` is reported as
  `HKEY_LOCAL_MACHINE\Software\Vendor`.
- Only `http`/`https` URLs are recognized. Internationalized domain names are
  recognized only in punycode form.
- The selection scan reads ASCII and UTF-16LE; strings in other encodings are
  covered by the strings command.

## Installation

Copy (or clone) this folder into the Binary Ninja user plugin directory and
restart Binary Ninja. The plugin needs Python 3.10 or newer and has no
third-party dependencies.

## Development

The tests run without Binary Ninja: `tests/fake_binaryninja` provides a stub
of the API calls the plugin uses, and `tests/conftest.py` puts it on
`sys.path`. The plugin commands are therefore tested against that stub, not
inside a running Binary Ninja.

`tests/test_api_contract.py` keeps the stub honest: when a Binary Ninja
installation is found (or `BN_PYTHON_PATH` points at its `python`
directory), it parses the real Python bindings with `ast`, without importing
them, and checks the signatures, enum values and re-exports the plugin relies
on. It has been run against Binary Ninja 6.0.10905; without an installation
it is skipped.

```
python -m pip install pytest
python -m pytest tests/ -v
```

With `pytest-cov` installed, `python -m pytest --cov` reports coverage of
`ioc_harvester/core` and fails below 90%.

## License

MIT, see [LICENSE](LICENSE).
