# TZslim
Compact timezone database format, designed for easy access to the latest offsets.

> [!CAUTION]
> Experimental & Work-In-Progress

## Goal
- Allow for applications/embedded devices to download the latest relevant timestamp information
- No legacy zones
- Smaller memory footprint required
    - Must be streamable and line-oriented
- Only store latest available timezone data; plus a reasonable number of future transitions
- Be easy to pass & validate when stale
    - Store pre-expanded transitions, so no complicated tz logic
- Be cacheable and hostable on CDNs/S3 via a static-site
- Integrity checking built-in via content hash with cryptographic signature, allowing for a device to request over unencrypted HTTP

## AI/LLM Disclaimer
Originally vibe coded at initial commit (474a9bc), however later code will be cleaned up manually by human and improved. AI/LLM may still be used to generate small sections of code or as a starting point.

Following the [0RWX](https://0rwx.com) model it started off `AI:X` and is transitioning to `AI:R`.

## License
This project is Copyright (c) 2026 Leo Spratt, licences shown below:

    Apache-2.0. Full license found in `LICENSE.txt`
