# IOC Harvester

A Binary Ninja plugin that extracts indicators of compromise (IOCs) from the
strings of a binary, validates them, and exports them as JSON, CSV or a
STIX 2.1 bundle.

Everything runs locally. The plugin makes no network connections and collects
no telemetry.

## Installation

Clone or copy this folder into the Binary Ninja user plugins folder and
restart Binary Ninja, or install it from the Extension Manager
(Plugins > Manage Extensions) once it is listed there. The plugin needs
Python 3.10 or newer and has no third-party dependencies.

## Usage

All commands live under the **Plugins > IOC Harvester** menu.

| Command | Context | What it does |
| --- | --- | --- |
| `Plugins > IOC Harvester > Harvest IOCs from strings` | view | Scans every string Binary Ninja found (ASCII, UTF-8, UTF-16, UTF-32) in a cancellable background task and shows a plain-text report grouped by type. |
| `Plugins > IOC Harvester > Harvest IOCs from selection` | selection | Scans the selected bytes directly, as ASCII and as UTF-16LE at both byte alignments (non-ASCII bytes are ignored). At most 16 MiB of a selection is scanned; the report says when a selection was cut. |
| `Plugins > IOC Harvester > Export IOCs > JSON...` | view | Harvests all strings and writes a JSON array of `{type, value, offset, confidence, raw}` objects. |
| `Plugins > IOC Harvester > Export IOCs > CSV...` | view | Same data as CSV (RFC 4180, CRLF, hex offsets). |
| `Plugins > IOC Harvester > Export IOCs > STIX 2.1 bundle...` | view | A STIX 2.1 bundle with one `indicator` per distinct IOC. |
| `Plugins > IOC Harvester > Decode IPv4 and port at address` | address | Shows the 4 bytes at the address as an IPv4 address in network byte order and byte-swapped, plus the first two bytes as a network-order port. |
| `Plugins > IOC Harvester > Decode integer as IPv4 and port...` | view | Asks for an integer (for example a constant from the disassembly) and shows it as IPv4 in both byte orders and, for 16-bit values, as a port after `htons`. |

Offsets in reports and exports are virtual addresses in the view. For strings
the address is exact for every supported encoding, including multi-byte
UTF-8 and UTF-16/UTF-32 strings.

## What is extracted

| Type | Rules |
| --- | --- |
| `url` | `http://` and `https://` only. The host must be a domain whose top-level domain passes the rules below, a valid IPv4 address or a bracketed IPv6 address; the port must be 0-65535. Scheme and host are lowercased, the path keeps its case. Trailing sentence punctuation and unbalanced closing brackets are trimmed. A URL nested inside another URL is reported separately. The part after `://` is limited to 2048 characters. |
| `domain` | RFC 1123 host names whose top-level domain passes the rules below. Values are lowercased. Names that are path components (`C:\temp\x.zip`, `/var/www/x.zip`) are skipped. Internationalized names are matched only in punycode (`xn--`) form. |
| `ipv4` | Dotted quads; every octet must be 0-255 without leading zeros. Addresses inside longer dotted-number runs (version strings, OIDs such as `1.3.6.1.4.1`), `0.0.0.0/8` and `255.255.255.255` are skipped. A quad directly after a version key (`version="6.0.0.0"` in an assembly manifest, `Version=4.0.0.0` in a .NET assembly reference, `FileVersion: 1.2.3.4`, JSON `"version": "1.2.3.4"`, XML `<version>1.2.3.4`, `AssemblyVersion("1.2.3.4")`) is kept at a lower confidence. The key is a whole word (`conversion` or `subversion` is not one); a bare `version` needs `=`, `:`, `(` or `>` after it, while `FileVersion`, `ProductVersion`, `AssemblyVersion`, `AssemblyFileVersion` and `ManifestVersion` may also be followed by blanks only. |
| `ipv6` | Full and compressed forms, including a dotted IPv4 tail. Values are normalized to RFC 5952 text form. Identifiers such as `std::string` or `Foo::Bar` and the unspecified address `::` are skipped. |
| `email` | `local@domain` where the domain's top-level domain passes the rules below; the domain is lowercased. |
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

### Top-level domains

No list of delegated top-level domains is bundled. The last label of a
domain, a URL host or an e-mail domain must be 2-63 ASCII letters
(RFC 1123, RFC 3696), an IDNA A-label starting with `xn--` (RFC 5890), or
`onion` (RFC 7686). These are never accepted:

- names that do not resolve in the public DNS: `example`, `invalid`,
  `localhost`, `test` (RFC 6761), `local` (RFC 6762), `alt` (RFC 9476),
  `internal`, and the private-network names `corp`, `home`, `lan` and
  `localdomain`;
- common file name extensions that are not top-level domains, such as `dll`,
  `exe`, `sys`, `json` and `txt`, so `kernel32.dll` is not a domain.

A domain whose top-level domain has two letters (the country-code form),
starts with `xn--`, is `onion` or is one of a short list of widely used
generic top-level domains (`com`, `net`, `org`, `edu`, `gov`, `mil`, `int`,
`arpa`, `info`, `biz`, `xyz`, `top`, `online`, `site` and a few more) gets the
normal domain confidence. Any other top-level domain gets 0.35, below the
default minimum, because code such as `runtime.mallocgc` has the same shape.

### Confidence

Every IOC carries a heuristic confidence between 0 and 1. It is a fixed score
per rule, not a probability:

| Type | Confidence |
| --- | --- |
| `btc_address` | 0.95 |
| `url` | 0.90 |
| `email`, `registry_key` | 0.85 |
| `ipv4` | 0.80 public; 0.50 for non-public addresses and public addresses ending in `.0`; 0.30 directly after a version key (`version="`, `Version=`, `FileVersion:`, `"version": "`, `<version>`, `AssemblyVersion("`) |
| `file_path` | 0.75 Windows drive/UNC/environment paths; 0.60 Unix and home paths |
| `sha256` / `sha1` / `md5` | 0.70 / 0.65 / 0.60 |
| `ipv6` | 0.70 public; 0.50 non-public |
| `domain` | 0.60; 0.35 when the top-level domain is not one of the common forms above, or when the name is written with uppercase letters (`System.Net`); 0.25 when the top-level domain is also a common file extension (`README.md`, `libc.so`, `setup.py`, `x.zip`, ...) or a two-label name starts with a common code identifier (`window.top`, `this.data`) |

"Non-public" IPv4 means 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12,
192.0.0/24, 192.0.2/24, 192.168/16, 198.18/15, 198.51.100/24, 203.0.113/24,
224/4 and 240/4. "Public" IPv6 means global unicast (2000::/3) outside the
documentation prefixes 2001:db8::/32 and 3fff::/20.

When the same `(type, value)` occurs several times, deduplication keeps the
lowest address and the highest confidence.

## Settings

Under **Settings > IOC Harvester**:

| Key | Title | Default | Meaning |
| --- | --- | --- | --- |
| `ioc_harvester.minConfidence` | Minimum confidence | `0.4` | IOCs below this confidence are not reported or exported. |
| `ioc_harvester.types` | IOC types | all types | Which IOC types to extract (names as in the table above). Unknown entries are ignored with a log warning. |
| `ioc_harvester.includeNonPublicIPs` | Include non-public IP addresses | `false` | Also report non-public IPv4/IPv6 addresses. |
| `ioc_harvester.dedupe` | Deduplicate | `true` | Report each `(type, value)` once. |
| `ioc_harvester.defangReport` | Defang values in the report | `true` | Show URLs, domains, IPs and e-mail addresses defanged (`hxxp`, `[.]`, `[@]`, `[:]`) in the on-screen report. Exports are never defanged. |

These are report preferences, so they are kept in the user scope only and are
not copied into project settings or analysis databases.

The first release used the group `iocHarvester` (for example
`iocHarvester.minConfidence`). Each setting lists its old key under
`aliases`, Binary Ninja's schema property for deprecated keys, so values saved
under the old names keep applying after an upgrade.

## Export formats

- **JSON**: an array of `{"type", "value", "offset", "confidence", "raw"}`
  objects; `offset` is an integer address. The output is ASCII-only, and lone
  surrogates are replaced with U+FFFD so strict JSON parsers accept it.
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

Lone surrogates (undecodable UTF-8 bytes or broken UTF-16 in a string) become
U+FFFD in every format.

When the export may be incomplete (the result limit was reached, a string was
not scanned in full, or candidates over the length limits were skipped), the
file says so: the JSON output becomes an object `{"incomplete": true,
"notes": [...], "iocs": [...]}`, the CSV output ends with one row per note
whose first cell starts with `# `, and the STIX bundle carries a `note`
object whose `content` holds the notes. The same notes are logged as
warnings and shown in the report, where the count reads "At least N IOC(s)".

## Python API

The extraction logic is a pure standard-library package
(`ioc_harvester/core`) with no Binary Ninja dependency:

- `core.extractors`: `extract_ipv4`, `extract_ipv6`, `extract_domains`,
  `extract_urls`, `extract_emails`, `extract_hashes`, `extract_registry_keys`,
  `extract_file_paths`, `extract_btc_addresses` and `extract_all`. Each takes
  `str` (or bytes, decoded as Latin-1) and returns `IOC(type, value, offset,
  confidence, raw)` objects where `raw` is the exact matched text at `offset`.
  `extract_domains`, `extract_urls`, `extract_emails` and `extract_all` accept
  `tlds=`, a fixed set of top-level domains (for example your own copy of a
  published list) that replaces the rules above.
- `core.validators`: `is_valid_ipv4`, `is_valid_ipv6`, `is_public_ip`,
  `is_valid_domain`, `is_plausible_tld`, `is_common_tld`, `base58_decode`,
  `base58check_valid`, `segwit_decode` and `is_btc_address`.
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
Base58/Bech32 lengths have fixed caps. Long texts are scanned in windows of
1 Mi characters, so no single regex call holds the GIL for long.
`extract_all(..., should_cancel=...)` polls the callback about every 256 Ki
characters and raises `core.errors.HarvestCancelled` when it returns True;
`harvest.harvest` reports that as `HarvestResult.cancelled`.

## Limitations

- Extraction is pattern based. Expect false positives, especially for domains
  in code-heavy binaries; the confidence score and the minimum-confidence
  setting are the intended filter.
- No list of delegated top-level domains is bundled (see "Top-level
  domains"). A real but less common top-level domain therefore looks the same
  as a code identifier: such domains are reported with confidence 0.35 and
  are hidden at the default minimum of 0.4. URL hosts and e-mail domains are
  accepted on their syntax alone, so a made-up top-level domain after
  `http://` or `@` is reported.
- The last component of a registry key or file path ends at its first
  whitespace, so `HKLM\Software\Vendor (x64)` is reported as
  `HKEY_LOCAL_MACHINE\Software\Vendor`.
- Only `http`/`https` URLs are recognized. Internationalized domain names are
  recognized only in punycode form.
- The `includeNonPublicIPs` setting filters only the `ipv4` and `ipv6` IOCs.
  URLs are not filtered by their host: with the setting off,
  `http://127.0.0.1:8080/x` is still reported as a `url` (its bare address is
  not reported as an `ipv4`).
- The selection scan reads ASCII and UTF-16LE; strings in other encodings are
  covered by the strings command.
- Strings longer than 1 MiB are scanned only up to their first MiB, and a
  selection is scanned only as far as Binary Ninja can read it (the report
  and the log say when fewer bytes were read than selected, and how many
  strings were cut).
- A candidate over a length limit (URL part after `://` over 2048
  characters, registry key or path over 1024 characters, path segment over
  255 characters or more than 64 segments) is skipped; the report, the export
  and the log give the number skipped.

## Prior art

Extracting indicators of compromise from text is well-trodden ground, and
this plugin is indebted to the projects that established it. With sincere
thanks to their authors:

- [iocextract](https://github.com/InQuest/iocextract) by InQuest Labs
  (GPL-2.0) extracts URLs, IP addresses, e-mail addresses, hashes and more
  from text, including defanged indicators, and can refang them.
- [ioc-finder](https://github.com/fhightower/ioc-finder) by Floyd Hightower
  (LGPL-3.0) parses a wide range of indicators and observables from text
  with grammars.
- [MSTICPy](https://github.com/microsoft/msticpy) by Microsoft (MIT) includes
  IoCExtract, which finds indicators in text and data with regular
  expressions.
- [CyberChef](https://github.com/gchq/CyberChef) by GCHQ (Apache-2.0) offers
  operations that extract URLs, domains, IP addresses and e-mail addresses
  and that defang URLs and IP addresses.
- [IoC Ninja](https://github.com/CX330Blake/ioc_ninja) by CX330 (MIT)
  extracts indicators of compromise from a binary inside Binary Ninja.

iocextract, ioc-finder, MSTICPy and CyberChef are mature projects with a much
wider scope, and IoC Ninja is a fellow Binary Ninja plugin that covers similar
ground. IOC Harvester is a small,
independent helper that brings basic extraction to the strings and
selections of a Binary Ninja view. No code from these projects is used; this
implementation follows the public specifications it names: the RFCs for host
names, IPv4 and IPv6 addresses, BIP 173 (Pieter Wuille and Greg Maxwell) and
BIP 350 (Pieter Wuille) for Bech32 and Bech32m addresses, and the OASIS STIX
2.1 specification for the bundle export. This plugin is not affiliated with
or endorsed by these projects, their authors or the authors of those
specifications.

Where it overlaps IoC Ninja, IOC Harvester adds a STIX 2.1 bundle export
alongside CSV and JSON,
decoding of an IPv4 address and port held as a numeric constant in either
byte order, scanning of the raw bytes of a selection for ASCII and UTF-16
text, and Base58Check and Bech32 or Bech32m validation for Bitcoin
addresses.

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

The commands CI runs (on Linux and Windows with Python 3.10 to 3.13):

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
python -m coverage report
```

`coverage report` covers `ioc_harvester/core` and fails below 90%.

Optional environment variables:

| Variable | Effect |
| --- | --- |
| `BN_PYTHON_PATH` | The `python` directory of a Binary Ninja installation for `tests/test_api_contract.py` (otherwise the usual install locations are tried, and the test is skipped when none is found). |
| `IOC_HARVESTER_PERF` | Any non-empty value also checks a 10-second time limit on each pathological-input test, a benchmark for a quiet machine. By default no test compares elapsed time. |

No third-party code or data is bundled. `ioc_harvester/core/PROVENANCE.md`
records where the plugin's word lists and constants come from, and
`tests/PROVENANCE.md` where the test data comes from.

## License

MIT, see [LICENSE](LICENSE).
