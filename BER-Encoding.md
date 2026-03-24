# BER Encoding

Basic Encoding Rules (BER), defined in [ITU-T X.690](https://www.itu.int/rec/T-REC-X.690), is the wire encoding used by SNMP for all protocol data units. Every value on the wire — from the outer message wrapper down to individual integer values — uses the same TLV (Tag-Length-Value) structure.

This page covers the encoding scheme itself, independent of SNMP. See [SNMP Packet Structure](SNMP-Packet-Structure) for how SNMP uses these building blocks.

## TLV Structure

Every BER-encoded value consists of three fields:

```
┌───────┬────────┬──────────┐
│  Tag  │ Length │ Contents │
│ 1+ B  │ 1+ B  │ 0+ B     │
└───────┴────────┴──────────┘
```

- **Tag** identifies _what_ the value is (type, class)
- **Length** says how many bytes the contents occupy
- **Contents** is the encoded data (may itself contain nested TLVs)

The total byte count of a TLV is: `len(tag) + len(length field) + len(contents)`.

## Tag Byte

For tag numbers 0–30 (which covers everything in SNMP), the tag is a single byte:

```mermaid
---
title: "BER Tag Byte (low tag number)"
---
packet-beta
0-1: "Class"
2: "C"
3-7: "Tag Number"
```

| Bits | Field | Meaning |
|------|-------|---------|
| 7–6 (MSB) | Class | `00` = Universal, `01` = Application, `10` = Context-specific, `11` = Private |
| 5 | Constructed | `0` = Primitive (contents are raw data), `1` = Constructed (contents are nested TLVs) |
| 4–0 | Tag number | 0–30 as unsigned integer |

> **Bit numbering note:** This page numbers bits 7–0 (MSB–LSB), the standard convention in programming. ITU-T X.690 uses 8–1 instead, so X.690's "bits 8 and 7" correspond to "bits 7–6" here.

### Worked example: 0x30

`0x30` = `00110000₂`:
- Bits 7–6 = `00` → Universal class
- Bit 5 = `1` → Constructed (contains nested TLVs)
- Bits 4–0 = `10000` = 16 → tag number 16 (SEQUENCE)

This is why SEQUENCE is `0x30`, not `0x10` — the constructed bit adds `0x20`.

### Worked example: 0xA2

`0xA2` = `10100010₂`:
- Bits 7–6 = `10` → Context-specific class
- Bit 5 = `1` → Constructed
- Bits 4–0 = `00010` = 2 → context tag [2]

This is the wire tag for `Response-PDU ::= [2] IMPLICIT PDU` — see [IMPLICIT Tagging](#implicit-tagging) below.

> **High tag numbers** (≥31) use a multi-byte encoding where bits 4–0 of the first byte are all `1`, and subsequent bytes encode the tag number in base-128. SNMP does not use any tag numbers ≥31 in standard operations.

## Length Encoding

The length field encodes the number of bytes in the **contents** (not including the tag or the length field itself).

```mermaid
flowchart TD
    A["Read first length byte"] --> B{"Bit 7 = 0?"}
    B -->|Yes| C["Short form\nBits 6–0 = content length\n(0–127 bytes)"]
    B -->|No| D{"Bits 6–0 = 0?"}
    D -->|Yes| E["Indefinite form (0x80)\nProhibited in SNMP\n(RFC 3417 §8)"]
    D -->|No| F["Long form\nBits 6–0 = N\nRead next N bytes as\nunsigned integer = content length"]
```

### Short form (content length ≤ 127)

A single byte. Bit 7 is `0`, bits 6–0 encode the length.

```mermaid
---
title: "Short form length byte"
---
packet-beta
0: "0"
1-7: "Content length (0–127)"
```

```
Example: 0x04 = 00000100₂ → content length = 4 bytes
```

### Long form (content length > 127, or optionally any length)

An initial byte followed by one or more length bytes. Bit 7 of the initial byte is `1`, and bits 6–0 give the count of subsequent length bytes.

```mermaid
---
title: "Long form length bytes"
---
packet-beta
0: "1"
1-7: "N (number of following length bytes)"
8-15: "Length byte 1 (MSB)"
16-23: "... up to length byte N (LSB)"
```

```
Example: 82 01 c0

  82 = 10000010₂ → bit 7 = 1 (long form), bits 6–0 = 2 (two length bytes follow)
  01 c0           → content length = 0x01C0 = 448 bytes
```

The total TLV overhead for this encoding is 1 (tag) + 3 (length field) = 4 bytes.

### Short vs long form: sender's choice

BER explicitly makes the choice between short and long form **a sender's option** (X.690 §8.1.3.3). A sender may use long form even when the content length would fit in short form. Within long form, using more length bytes than the minimum is also a sender's option (X.690 §8.1.3.5 note 2).

RFC 3417 §8 reinforces this for SNMP: _"when using the definite-long form, it is permissible to use more than the minimum number of length octets necessary to encode the length field."_ RFC 3417's own usage example (§8.1) demonstrates this — it encodes a 57-byte content length as `82 00 39` (3 bytes) rather than the minimal `39` (1 byte).

An SNMP agent that always uses long-form length encoding is fully compliant. Parsers **must** accept both forms. That said, the universal convention is minimal encoding: use short form when the content length is ≤ 127, and long form with the fewest length bytes necessary otherwise. Implementations that deviate from this are rare but valid.

> **DER/CER are different.** DER (X.690 §10.1) requires the minimum number of length octets. CER (X.690 §9.1) requires indefinite form for constructed types and minimum-length for primitive types. SNMP uses BER, not DER or CER, so these restrictions do not apply.

### Indefinite form (0x80)

The initial byte is `0x80` (bit 7 = 1, bits 6–0 = 0). Contents are terminated by two `0x00` bytes (end-of-contents octets). This form is **prohibited in SNMP** — RFC 3417 §8 requires definite-form length encoding only.

### gosnmp: `parseLength`

gosnmp's `parseLength` function (helper.go) returns **two values**: `(length, cursor)`, where:
- `length` = total TLV byte count (tag + length field + contents)
- `cursor` = byte offset where the contents begin (past the tag + length field)

This is an important convention — `length` is _not_ the content length alone. Code that checks `length > len(data)` is checking whether the complete TLV fits in the available bytes.

## Nesting

Constructed types (those with bit 5 = 1 in the tag) contain **complete TLV encodings** as their contents. Each outer SEQUENCE's length field tells you exactly how far its contents extend, regardless of what the inner TLVs declare.

```mermaid
flowchart LR
    subgraph outer ["SEQUENCE (0x30) — length: 20 bytes"]
        direction LR
        subgraph tlv1 ["INTEGER (0x02)\nlength: 3"]
            v1["value\nbytes"]
        end
        subgraph tlv2 ["OCTET STRING (0x04)\nlength: 11"]
            v2["value\nbytes"]
        end
    end
```

This nesting property is the foundation of robust parsing: if a parser uses the outer SEQUENCE length to bound how far inner parsing can read, a malformed inner TLV (e.g. one that declares more content bytes than actually exist) cannot corrupt parsing of subsequent siblings. This is the core issue addressed in gosnmp's bounded varbind parsing work — see [SNMP Packet Structure: Common Malformations](SNMP-Packet-Structure#common-malformations).

## IMPLICIT Tagging

ASN.1 allows types to be tagged with context-specific numbers using the `IMPLICIT` keyword. On the wire, IMPLICIT tagging **replaces** the original tag byte but keeps the same content encoding.

For example, the SNMP PDU types are defined as:

```asn1
Response-PDU ::= [2] IMPLICIT PDU
```

where `PDU` is defined as a `SEQUENCE`. Without IMPLICIT, this would be encoded with the SEQUENCE tag `0x30`. With `[2] IMPLICIT`, the tag becomes:

- Class = Context-specific (`10`)
- Constructed = yes (`1`, because the underlying SEQUENCE is constructed)
- Tag number = 2 (`00010`)
- Result: `10100010₂` = `0xA2`

The contents are identical to what a SEQUENCE would contain — only the tag byte changes. This is why all SNMP PDU types use tags in the `0xA0`–`0xA8` range rather than `0x30`.

## Tag Reference

All tags that appear in SNMP PDUs, grouped by class. The "P/C" column indicates Primitive or Constructed encoding.

### Universal class (`00______`)

| Tag | Hex | P/C | ASN.1 Type | gosnmp constant | Notes |
|-----|-----|-----|------------|-----------------|-------|
| 1 | `0x01` | P | BOOLEAN | `Boolean` | Rarely seen in SNMP |
| 2 | `0x02` | P | INTEGER | `Integer` | Signed, variable-length |
| 3 | `0x03` | P | BIT STRING | `BitString` | Rarely seen in SNMP |
| 4 | `0x04` | P | OCTET STRING | `OctetString` | Arbitrary byte string |
| 5 | `0x05` | P | NULL | `Null` | Zero-length contents |
| 6 | `0x06` | P | OBJECT IDENTIFIER | `ObjectIdentifier` | See [OID encoding](SNMP-Packet-Structure#oid-wire-encoding) |
| 16 | `0x30` | C | SEQUENCE / SEQUENCE OF | — | Message, VarBindList, VarBind wrappers |

### Application class (`01______`) — SMI types

These are defined by the SNMP Structure of Management Information (RFC 2578).

| Tag | Hex | P/C | SMI Type | gosnmp constant | Notes |
|-----|-----|-----|----------|-----------------|-------|
| 0 | `0x40` | P | IpAddress | `IPAddress` | 4 bytes (IPv4). gosnmp also accepts 16 (IPv6) and 0 (nil) |
| 1 | `0x41` | P | Counter32 | `Counter32` | Unsigned 32-bit, wraps at 2³²−1 |
| 2 | `0x42` | P | Gauge32 | `Gauge32` | Unsigned 32-bit, latches at max |
| 3 | `0x43` | P | TimeTicks | `TimeTicks` | Hundredths of a second since epoch |
| 4 | `0x44` | P | Opaque | `Opaque` | Wraps arbitrary ASN.1. May contain sub-typed floats/doubles |
| 5 | `0x45` | P | NsapAddress | `NsapAddress` | Defined in RFC 1442, removed in RFC 2578. Rarely seen |
| 6 | `0x46` | P | Counter64 | `Counter64` | Unsigned 64-bit, SNMPv2c+ only |
| 7 | `0x47` | P | Unsigned32 | `Uinteger32` | Equivalent to Gauge32, rarely used |

### Context-specific class (`10______`) — exception values and PDU types

**Exception values** (primitive, used in VarBind responses):

| Tag | Hex | P/C | Meaning | gosnmp constant |
|-----|-----|-----|---------|-----------------|
| 0 | `0x80` | P | noSuchObject | `NoSuchObject` |
| 1 | `0x81` | P | noSuchInstance | `NoSuchInstance` |
| 2 | `0x82` | P | endOfMibView | `EndOfMibView` |

**PDU types** (constructed, IMPLICIT over SEQUENCE — see [SNMP Packet Structure](SNMP-Packet-Structure#pdu-types)):

| Tag | Hex | P/C | PDU Type | RFC 3416 definition |
|-----|-----|-----|----------|---------------------|
| 0 | `0xA0` | C | GetRequest | `[0] IMPLICIT PDU` |
| 1 | `0xA1` | C | GetNextRequest | `[1] IMPLICIT PDU` |
| 2 | `0xA2` | C | Response | `[2] IMPLICIT PDU` |
| 3 | `0xA3` | C | SetRequest | `[3] IMPLICIT PDU` |
| 4 | `0xA4` | C | _(obsolete: Trap-PDU)_ | SNMPv1 Trap, different body layout |
| 5 | `0xA5` | C | GetBulkRequest | `[5] IMPLICIT BulkPDU` |
| 6 | `0xA6` | C | InformRequest | `[6] IMPLICIT PDU` |
| 7 | `0xA7` | C | SNMPv2-Trap | `[7] IMPLICIT PDU` |
| 8 | `0xA8` | C | Report | `[8] IMPLICIT PDU` |

> **Note:** `0xA4` (SNMPv1 Trap-PDU) has a different body layout from all other PDUs — it contains enterprise OID, agent address, generic/specific trap numbers, and a timestamp, rather than request-id/error-status/error-index. See RFC 1157 §4.1.6.

### Opaque sub-types

These appear inside Opaque (0x44) wrappers and encode IEEE 754 floating-point values. They originate from a Net-SNMP extension (draft-perkins-float) that never became a full RFC, but are widely implemented across SNMP libraries and devices (e.g. UPS MIBs).

The tag uses BER's high-tag-number encoding (X.690 §8.1.2.4): the first byte `0x9F` indicates context-specific class with tag number ≥31, and the second byte gives the actual sub-type number.

| Tag bytes | P/C | gosnmp constant | Type |
|-----------|-----|-----------------|------|
| `0x9F 0x78` | P | `OpaqueFloat` | IEEE 754 single-precision float |
| `0x9F 0x79` | P | `OpaqueDouble` | IEEE 754 double-precision float |
