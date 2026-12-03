# Overview

## Output
When the database is generated, it will be structured as shown below:

```
dist/v1/index.tzsi{.ndjson}
dist/v1/Europe/London.tzs{.ndjson}
...
```

## NDJSON
When accessing NDJSON formatted data, follow below for how it is structured.

> This will reference schemas available in `schemas/{name}.schema.json`

### General

- Whole file is encoded using UTF-8
- Each line is serialised with NDJSON
- Each line ends with a `/n` newline character
- Each file ends with a trailing `\n` newline character.

### Integrity Trailer
Each file ends with a integrity trailer, the `Content Hash` always exists. Then an optional number of `Content Signature`s may follow.

#### Content Hash
The `Content Hash` is a BASE_64 encoded SHA-256 hash of the file's content.

This is generated from all data before integrity trailer, including the newline of the last data line.

#### Content Signature
The optional `Content Signature` is generated from a user provided private/public key using the `Content Hash` digest followed by a generated timestamp at time of creation that is stored as a 8-byte little-endian signed integer.

Currently the only signing algorithm supported is ed25519.

### Index File
The index file is structured as shown below. It contains the index header, zone `Content Hash`'s, hash and optional signatures.

```
index-header.schema.json
index-entry.schema.json
...
hash.schema.json
{signature.schema.json}
...
```

### Zone File
The zone file is structured as shown below. It contains the zone header, zone transitions, hash and optional signatures.

```
zone-header.schema.json
zone-transition.schema.json
...
hash.schema.json
{signature.schema.json}
...
```
