# Provenance of the plugin's data

No third-party code or data is bundled with IOC Harvester. Everything in
`ioc_harvester/` was written for this plugin from the public specifications
named below.

## No list of top-level domains

The first release bundled a copy of the IANA list of top-level domains
(`tlds-alpha-by-domain.txt`). That file carries no license notice, and the
IANA licensing statement (https://www.iana.org/help/licensing-terms) covers
the protocol registries without naming the root zone list. To be safe, the
list is no longer bundled. Top-level domains are checked by syntax rules
instead (see the README sections "Top-level domains" and "Limitations").
Users who want the strict check can pass their own copy of the list to the
Python API (`tlds=`); the plugin never downloads it.

## Hand-written word lists

These short lists were written for this plugin; they are not copied from any
other list or project:

- `validators.NON_PUBLIC_TLDS`: names reserved for special use by RFC 6761
  (`example`, `invalid`, `localhost`, `test`), RFC 6762 (`local`) and
  RFC 9476 (`alt`), the private-use name `internal` reserved by ICANN, and the
  private-network names `corp`, `home`, `lan` and `localdomain`.
- `validators.SPECIAL_USE_TLDS`: `onion` (RFC 7686).
- `validators.COMMON_TLDS`: the generic top-level domains named in RFC 1591
  and RFC 3172, plus a short selection of widely used generic top-level
  domains.
- `validators.FILE_EXTENSIONS`, `extractors.AMBIGUOUS_TLDS` and
  `extractors.CODE_PREFIXES`: common file name extensions and common code
  identifiers.

## Constants from public specifications

- Bech32 and Bech32m: the character set, the checksum generator and the
  final constants of BIP 173 and BIP 350 (https://github.com/bitcoin/bips).
  BIP 173 gives the generator as packed constants; this plugin writes it as
  the polynomial g(x) over GF(32) that those constants encode and computes
  the checksum by its own polynomial arithmetic.
- Base58Check: the Bitcoin Base58 alphabet and the double SHA-256 checksum.
- IPv4 and IPv6 special-purpose ranges: RFC 6890, RFC 1918, RFC 6598,
  RFC 5737, RFC 3849 and RFC 9637; IPv6 text forms: RFC 4291 section 2.2 and
  RFC 5952.
- STIX 2.1 object and pattern names: the OASIS STIX 2.1 specification.
