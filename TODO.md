# TODO
## Minor
- Split the code into separate modules
- Check comments make sense
- New field in zone header to indicate number of transitions

## Major
- Output custom binary format as well as NDJSON (smaller and requires no base64 or json decoders)
- Could use abbreviation table (separate file) to reduce size of zone files
- Unit-Testing
- Sign data separately from generation
    - Allow for appending signatures
    - Expand algorithm support (use HMAC for local usage)
- Create a `.tzsb{.ndjson}` (bundle) that contains the whole database

## Stable Release
- Deploy demo static-site without integrity signatures
- Deploy releases and distribute program binary
