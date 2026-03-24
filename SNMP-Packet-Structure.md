# SNMP Packet Structure

How SNMP messages are encoded on the wire using [BER](BER-Encoding). Covers SNMPv1 and SNMPv2c message framing, PDU layout, VarBind structure, OID encoding, and common malformation patterns.

## Message Wrapper

SNMPv1 (RFC 1157) and SNMPv2c (RFC 1901) use the same outer structure:

```asn1
Message ::= SEQUENCE {
    version      INTEGER,       -- 0 = SNMPv1, 1 = SNMPv2c (3 = SNMPv3, different structure)
    community    OCTET STRING,  -- e.g. "public"
    data         PDU            -- one of the PDU types below
}
```

On the wire, this is a SEQUENCE (`0x30`) containing three TLVs:

```mermaid
flowchart TD
    msg["<b>SNMP Message</b><br/>SEQUENCE (0x30)"]
    msg --> ver["<b>version</b><br/>INTEGER (0x02)<br/>0 or 1"]
    msg --> comm["<b>community</b><br/>OCTET STRING (0x04)<br/>e.g. 'public'"]
    msg --> pdu["<b>PDU</b><br/>context-tagged (0xA0–0xA8)<br/>[N] IMPLICIT SEQUENCE"]

    pdu --> rid["<b>request-id</b><br/>INTEGER (0x02)"]
    pdu --> es["<b>error-status</b><br/>INTEGER (0x02)"]
    pdu --> ei["<b>error-index</b><br/>INTEGER (0x02)"]
    pdu --> vbl["<b>VarBindList</b><br/>SEQUENCE (0x30)"]

    vbl --> vb1["<b>VarBind</b><br/>SEQUENCE (0x30)"]
    vbl --> vb2["<b>VarBind</b><br/>SEQUENCE (0x30)"]
    vbl --> vbn["..."]

    vb1 --> oid1["<b>name</b><br/>OID (0x06)"]
    vb1 --> val1["<b>value</b><br/>any type"]
```

Every box in this diagram is a complete [TLV](BER-Encoding#tlv-structure). The SEQUENCE lengths at each level bound how far inner parsing should read.

## PDU Types

All PDU types use `[N] IMPLICIT SEQUENCE` — the SEQUENCE tag `0x30` is replaced by a context-specific constructed tag `0xA0 + N` (see [IMPLICIT Tagging](BER-Encoding#implicit-tagging)). The body layout is the same across most types:

| Tag | PDU Type | Body |
|-----|----------|------|
| `0xA0` | GetRequest | request-id, error-status (0), error-index (0), VarBindList |
| `0xA1` | GetNextRequest | same |
| `0xA2` | Response (GetResponse in v1) | request-id, error-status, error-index, VarBindList |
| `0xA3` | SetRequest | same |
| `0xA5` | GetBulkRequest | request-id, **non-repeaters**, **max-repetitions**, VarBindList |
| `0xA6` | InformRequest | request-id, error-status (0), error-index (0), VarBindList |
| `0xA7` | SNMPv2-Trap | request-id, error-status (0), error-index (0), VarBindList |
| `0xA8` | Report | request-id, error-status (0), error-index (0), VarBindList |

GetBulkRequest replaces error-status/error-index with non-repeaters and max-repetitions (same wire position, different semantics). InformRequest and SNMPv2-Trap use the standard PDU body (RFC 3416 §4.2.6–4.2.7). Report is defined for SNMPv3 engine-to-engine communication (RFC 3416 §4.4).

> `0xA4` (SNMPv1 Trap-PDU) has a completely different body layout — enterprise OID, agent address, generic trap, specific trap, timestamp, VarBindList. See RFC 1157 §4.1.6.

## VarBind Structure

Each VarBind is a SEQUENCE containing exactly two elements: a name (OID) and a value:

```asn1
-- RFC 3416 §3
VarBind ::= SEQUENCE {
    name ObjectName,           -- always an OID (0x06)
    CHOICE {
        value          ObjectSyntax,        -- any SMI type
        unSpecified    NULL,                -- in requests
        noSuchObject   [0] IMPLICIT NULL,   -- 0x80
        noSuchInstance [1] IMPLICIT NULL,   -- 0x81
        endOfMibView   [2] IMPLICIT NULL    -- 0x82
    }
}

VarBindList ::= SEQUENCE (SIZE (0..max-bindings)) OF VarBind
```

The VarBind SEQUENCE length encompasses exactly the OID TLV + value TLV. This length is the parsing boundary — inner errors within one VarBind should not affect parsing of the next.

## OID Wire Encoding

### Terminology

The standards use overlapping terminology for the parts of an OID:

| Term | Source | Meaning |
|------|--------|---------|
| **component** | X.680 (ASN.1) | An individual numeric value in the OID — e.g. `.1.3.6.1` has four components |
| **arc** | X.680 (ASN.1) | An edge in the OID registration tree. Conceptually equivalent to a component, but emphasises the tree structure rather than the numeric value |
| **sub-identifier** | RFC 2578 (SMI) | Synonym for component, with SMI constraints: at most 128 per OID, each ≤ 2³²−1 |
| **subidentifier** | X.690 (BER) | A unit of the _encoded_ form. There is one fewer subidentifier than components, because the first two components are packed into a single subidentifier |

This page uses **component** for the logical values (matching gosnmp's internal terminology) and **subidentifier** only when discussing the wire encoding.

### Encoding rules

OBJECT IDENTIFIER values use a compact encoding defined in X.690 §8.19. The contents octets are a concatenated series of subidentifiers:

1. The first two components are packed into a single subidentifier: `40 × first + second`
2. Each remaining component maps 1:1 to a subidentifier, encoded in base-128 with bit 7 as a continuation flag

An OID with N components produces N−1 subidentifiers on the wire.

### Worked example: `.1.3.6.1.4.1.14988`

| Component(s) | Subidentifier bytes | Explanation |
|-------------|---------------------|-------------|
| `.1.3` | `2b` | 40×1 + 3 = 43 = `0x2B` (two components → one subidentifier) |
| `.6` | `06` | Single byte, ≤ 127 |
| `.1` | `01` | Single byte |
| `.4` | `04` | Single byte |
| `.1` | `01` | Single byte |
| `.14988` | `f5 0c` | 14988 in base-128: `(14988 >> 7) \| 0x80` = `0xF5`, `14988 & 0x7F` = `0x0C` |

7 components produce 6 subidentifiers (7 bytes). Full OID TLV: `06 07 2b 06 01 04 01 f5 0c` (tag `0x06`, length 7, contents).

### Base-128 encoding

Each subidentifier is encoded as one or more bytes. Values ≤ 127 are a single byte. Values > 127 are split into 7-bit groups, most significant first, with bit 7 (the high bit) set on all but the last byte:

```
14988 = 0x3A8C = 11101010001100₂ (14 bits)
Split into 7-bit groups:  1110101   0001100
                          (117)     (12)
Add continuation bits:   11110101  00001100
                          0xF5      0x0C
```

## Annotated Hex Dump

A complete SNMPv2c GetResponse with two VarBinds: sysDescr.0 = `"router"` and sysUpTime.0 = 123456 ticks (64 bytes total).

### Byte map

```mermaid
---
title: "SNMPv2c GetResponse (64 bytes)"
---
packet-beta
0-1: "Message SEQ (30 3e)"
2-4: "version (02 01 01)"
5-12: "community (04 06 'public')"
13-14: "Response-PDU (a2 31)"
15-17: "request-id (02 01 01)"
18-20: "error-status (02 01 00)"
21-23: "error-index (02 01 00)"
24-25: "VBL SEQ (30 26)"
26-27: "VB1 SEQ (30 12)"
28-37: "VB1 OID .1.3.6.1.2.1.1.1.0"
38-45: "VB1 val: 'router'"
46-47: "VB2 SEQ (30 10)"
48-57: "VB2 OID .1.3.6.1.2.1.1.3.0"
58-63: "VB2 val: 123456"
```

### Detailed breakdown

<!-- OID .1.3.6.1.2.1.1.1.0 (sysDescr.0) = 2b 06 01 02 01 01 01 00 = 8 bytes
     OID .1.3.6.1.2.1.1.3.0 (sysUpTime.0) = 2b 06 01 02 01 01 03 00 = 8 bytes
     "router" = 72 6f 75 74 65 72 = 6 bytes
     123456 = 0x0001E240 = 4 bytes

     VarBind 1 body: OID TLV (06 08 + 8 bytes = 10) + OctetString TLV (04 06 + 6 bytes = 8) = 18
     VarBind 1:      30 12 + 18 bytes = 20

     VarBind 2 body: OID TLV (06 08 + 8 bytes = 10) + TimeTicks TLV (43 04 + 4 bytes = 6) = 16
     VarBind 2:      30 10 + 16 bytes = 18

     VarBindList body: 20 + 18 = 38
     VarBindList:      30 26 + 38 bytes = 40

     PDU body: req-id (02 01 01 = 3) + err-status (02 01 00 = 3) + err-index (02 01 00 = 3) + VBL (40) = 49
     PDU:      a2 31 + 49 bytes = 51

     Message body: version (02 01 01 = 3) + community (04 06 + 6 = 8) + PDU (51) = 62
     Message:      30 3e + 62 bytes = 64 total
-->

```
 Offset  Hex                                     Meaning
 ──────  ──────────────────────────────────────  ──────────────────────────────────
 SNMP Message
 00      30 3e                                   SEQUENCE, length 62 — SNMP Message
 ┃
 ┃ Header fields
 02      ├─ 02 01 01                             INTEGER (1) — version: SNMPv2c
 05      ├─ 04 06 70 75 62 6c 69 63              OCTET STRING (6) — community: "public"
 ┃
 ┃ Response-PDU
 0d      └─ a2 31                                [2] IMPLICIT SEQUENCE, length 49 — Response-PDU
 ┃         ┃
 0f         ├─ 02 01 01                          INTEGER (1) — request-id: 1
 12         ├─ 02 01 00                          INTEGER (0) — error-status: noError
 15         ├─ 02 01 00                          INTEGER (0) — error-index: 0
 ┃         ┃
 ┃         ┃ VarBindList
 18         └─ 30 26                             SEQUENCE, length 38 — VarBindList
 ┃            ┃
 ┃            ┃ VarBind 1: sysDescr.0 = "router"
 1a            ├─ 30 12                          SEQUENCE, length 18 — VarBind
 ┃            ┃  ┃
 1c            ┃  ├─ 06 08                       OID, length 8
               ┃  ┃     2b 06 01 02 01 01 01 00        .1.3.6.1.2.1.1.1.0 (sysDescr.0)
 26            ┃  └─ 04 06                       OCTET STRING, length 6
               ┃        72 6f 75 74 65 72               "router"
 ┃            ┃
 ┃            ┃ VarBind 2: sysUpTime.0 = 123456
 2e            └─ 30 10                          SEQUENCE, length 16 — VarBind
 ┃               ┃
 30               ├─ 06 08                       OID, length 8
                  ┃     2b 06 01 02 01 01 03 00        .1.3.6.1.2.1.1.3.0 (sysUpTime.0)
 3a               └─ 43 04                       TimeTicks, length 4
                        00 01 e2 40                     123456 (hundredths of a second)
```

### Reading the nesting

Every SEQUENCE length tells you exactly where its contents end:

| Level | Tag at offset | Length | Contents span | End offset |
|-------|--------------|--------|---------------|------------|
| Message | `30` at 0x00 | 62 | 0x02–0x3f | 0x40 |
| PDU | `a2` at 0x0d | 49 | 0x0f–0x3f | 0x40 |
| VarBindList | `30` at 0x18 | 38 | 0x1a–0x3f | 0x40 |
| VarBind 1 | `30` at 0x1a | 18 | 0x1c–0x2d | 0x2e |
| VarBind 2 | `30` at 0x2e | 16 | 0x30–0x3f | 0x40 |

VarBind 1 ends at 0x2e. VarBind 2 starts at 0x2e. These boundaries should be enforced by the parser — a malformed value TLV inside VarBind 1 must not read past 0x2e into VarBind 2's bytes.

## Common Malformations

Real-world SNMP devices sometimes produce non-conformant packets. These are patterns observed in production, with references to the gosnmp issues they caused.

### Value TLV length overstated (off-by-one)

**Seen in:** MikroTik devices (prometheus/snmp_exporter#1312, #1515, #1182)

The device returns a large OCTET STRING (e.g. an ASCII-art banner) where the BER length field declares one more content byte than actually exists:

```
Value TLV:  04 82 01 c0 [447 bytes of content]
                         ^^^^^^^^
                         Header says 448 (0x01C0) content bytes,
                         but only 447 are present
```

The varbind SEQUENCE length is typically correct (computed from actual bytes on the wire), so the structural framing at the SEQUENCE level is intact — only the value TLV's content length is wrong.

#### Impact without bounded parsing

If the parser passes all remaining VarBindList bytes to the value decoder (rather than bounding to the VarBind SEQUENCE length), two things can happen:

**Last varbind:** No subsequent bytes to borrow. The value decoder detects `length > available` and returns a truncation error:
```
error decoding value: bytes: 04 82 01 c0 ... err: truncated (data 451 length 452)
```

**Non-last varbind:** The value decoder silently reads one byte from the next varbind's header. The cursor advances past the true boundary, landing mid-header of the next varbind. The byte at that offset is not `0x30`:
```
expected a sequence when unmarshalling a VB, got 24
```

The varying hex values reported across issues (`02`, `12`, `18`, `24`, `25`) correspond to whatever byte is at the corrupted offset — they are not meaningful error codes, just whatever data happened to be there.

#### Impact with bounded parsing

When the parser bounds inner parsing to the VarBind SEQUENCE length, the off-by-one is contained within the affected varbind. The value TLV claims more bytes than the bounded slice contains, so the error is detected at the correct varbind rather than corrupting the next one. Subsequent varbinds parse normally.

### Cross-varbind data leakage

A generalisation of the off-by-one case. Any time a value TLV's declared length exceeds the actual content within its varbind, an unbounded parser will read bytes belonging to the next varbind. This can cause:

- The current varbind's value to contain bytes from the next varbind (data leakage)
- The next varbind's parsing to fail with misleading errors
- Cascading failures through all subsequent varbinds

Bounded parsing prevents this by construction — each varbind's inner parsers receive a slice limited to that varbind's SEQUENCE length.

### Trailing bytes after PDU SEQUENCE

**See:** gosnmp#526

Some devices send extra bytes after the outer SNMP message SEQUENCE. A strict parser that checks `len(packet) == declared_length` rejects these. net-snmp silently ignores trailing bytes.

### Zero-length OID

**See:** gosnmp#387, gosnmp#564, influxdata/telegraf#9917

A varbind with OID encoded as `06 00` (OBJECT IDENTIFIER, zero content bytes). The X.690 encoding requires at least one subidentifier (encoding the first two components), so this is technically invalid. net-snmp accepts it and returns OID `0.0`.
