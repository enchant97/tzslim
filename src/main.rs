//! Generate compact per-zone timezone files (NDJSON) for microcontrollers.
//!
//! The timezone database is NOT compiled in. On every run the tool looks up the
//! latest release of the `tzdata` package on PyPI (precompiled TZif files, the
//! same data IANA publishes), downloads it if it is not already cached, checks
//! its SHA-256 against the digest PyPI reports, and reads it at runtime.
//! Use `--tzdata-dir` to point at any directory of compiled TZif files instead
//! (e.g. /usr/share/zoneinfo, or the output of `zic`), or `--tzdata-bundled`
//! to use the database compiled into the binary (needs `--features bundled`).
//!
//! Zone file (site/v1/Europe/London.tzs.ndjson):
//!
//! ```text
//! {"v":"2026b","n":"Europe/London","a":"GMT","o":0,"u":1924991999}
//! {"t":1774832400,"o":3600,"a":"BST"}
//! {"t":1792976400,"o":0,"a":"GMT"}
//! {"h":"<base64 sha256 of every byte above>"}
//! {"a":"ed25519","v":"<base64 of signature: hash+timestamp>","k":"<base64 sha256 of public key>","t":1795723895}
//! ```
//! The integrity trailer is always the LAST line before any signature lines.
//! `hash` covers every byte before it, including the newline ending the last data line.
//!
//! The ed25519 signature is made over the 32 raw bytes of the SHA-256 digest
//! followed by `timestamp` as an 8-byte little-endian unsigned integer.

mod acquisition;
mod args;
mod data_model;

use std::fs;

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::SigningKey;
use jiff::{Span, Timestamp, tz::TimeZone};

use crate::{
    acquisition::open_database,
    args::{BuildArgs, Cli, Command},
    data_model::*,
};

const INDEX_FILE_EXT: &'static str = ".tzsi";
const ZONE_FILE_EXT: &'static str = ".tzs";

// --------------------------------------------------------------------------
// Commands
// --------------------------------------------------------------------------
fn keygen() -> Result<()> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| anyhow::anyhow!("rng failure: {e}"))?;
    let key = SigningKey::from_bytes(&seed);
    println!("TZ_SIGNING_KEY (keep secret, store as a CI secret):");
    println!("{}", B64.encode(seed));
    println!("Public key (embed on the device):");
    let public = key.verifying_key().to_bytes();
    println!("{}", B64.encode(public));
    println!("Key id (SHA-256 of the public key, appears as \"key\" in signatures):");
    println!("{}", B64.encode(key_id(&public)));
    Ok(())
}

fn build(args: BuildArgs) -> Result<()> {
    // One creation time for the whole run; it goes into every signature.
    let created = Timestamp::now();

    let key = if args.sign {
        Some(match &args.signing_key_file {
            Some(path) => fs::read_to_string(path)
                .with_context(|| format!("could not read signing key file {}", path.display()))?,
            None => args.signing_key.clone().context(
                "--sign needs --signing-key-file, --signing-key, $TZ_SIGNING_KEY_FILE or $TZ_SIGNING_KEY",
            )?,
        })
    } else {
        None
    };
    let integrity = Integrity::new(key.as_deref())?;

    let (db, version, source) =
        open_database(args.tzdata_bundled, args.tzdata_dir, args.cache_dir)?;

    // Transitions are listed from the creation time up to this many calendar years later.
    let end = created
        .to_zoned_datetime(TimeZone::UTC)
        .checked_add(Span::new().years(i64::from(args.years)))?
        .timestamp()
        .as_second();

    let mut names: Vec<String> = db.available().map(|n| n.as_str().to_owned()).collect();
    names.sort();
    if names.is_empty() {
        bail!("no zones found in {source}");
    }

    let mut index = Vec::with_capacity(names.len());
    for name in &names {
        let tz = db.get(name).with_context(|| format!("loading {name}"))?;

        let info = tz.to_offset_info(created);
        let (mut cur_off, mut cur_abbr) = (info.offset().seconds(), info.abbreviation().to_owned());
        let header = ZoneHeader {
            tz_version: &version,
            iana_name: name,
            abbreviation: cur_abbr.clone(),
            offset: cur_off,
            valid_until: end,
        };

        // Only keep transitions that change what a device would display.
        let mut transitions = Vec::new();
        for tr in tz
            .following(created)
            .take_while(|t| t.timestamp().as_second() < end)
        {
            let (off, abbr) = (tr.offset().seconds(), tr.abbreviation());
            if off != cur_off || abbr != cur_abbr {
                transitions.push(Transition {
                    timestamp: tr.timestamp().as_second(),
                    offset: off,
                    abbreviation: abbr.to_owned(),
                });
                cur_off = off;
                cur_abbr = abbr.to_owned();
            }
        }

        let (file, trailer) = integrity.seal(
            ZoneDoc {
                header,
                transitions,
            }
            .body()?,
        )?;

        let path = args.out.join(format!("{name}{ZONE_FILE_EXT}.ndjson"));
        fs::create_dir_all(path.parent().unwrap())?;
        fs::write(&path, file)?;
        index.push((name.as_str(), trailer.hash));
    }

    let mut body = Vec::new();
    push_line(
        &mut body,
        &IndexHeader {
            tz_version: &version,
            generated_at: created.as_second(),
        },
    )?;
    for (zone_name, hash) in index {
        push_line(&mut body, &IndexRow { zone_name, hash })?;
    }
    fs::write(
        args.out.join(format!("index{INDEX_FILE_EXT}.ndjson")),
        integrity.seal(body)?.0,
    )?;

    eprintln!(
        "wrote {} zones to {} (tzdata {version})",
        names.len(),
        args.out.display()
    );
    Ok(())
}

fn main() -> Result<()> {
    match Cli::get_cli().command {
        Command::Keygen => keygen(),
        Command::Build(args) => build(args),
    }
}
