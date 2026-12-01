//! `cairn-pair`: a host demo of the pairing app (identity, provisioning, optical secret).
//! AI-written, no human review. The passphrase comes from the environment variable
//! `CAIRN_PAIR_PASSPHRASE` (a demo convenience, not a product choice).
//!
//! Exit status: 0 done, 1 refused, 2 usage.
#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

use cairn_core::controller::ControllerMsg;
use cairn_pairing_app::{from_hex, to_hex, OpticalSecret, OsRandom, Vault};
use cairn_primitives::xwing;
use zeroize::Zeroizing;

const USAGE: &str = "usage:
  cairn-pair init <vault>                      new identity, sealed under $CAIRN_PAIR_PASSPHRASE
  cairn-pair show <vault>                      identity fingerprint and node count
  cairn-pair demo-key-report <out>             a KEY_REPORT for a fresh X-Wing key (stands in for a node)
  cairn-pair provision <vault> <key_report> <cert_install_out> <now> <not_after>
  cairn-pair revoke <vault> <node_fp_hex> <out>  the REVOKE frame for a node
  cairn-pair optical                           a new optical secret: QR bytes (hex) and typed code
  cairn-pair scan <code_or_qr_hex>             check a typed code or scanned QR bytes";

enum Fail {
    Usage,
    Refused(String),
}

fn refused(what: impl core::fmt::Debug) -> Fail {
    Fail::Refused(format!("{what:?}"))
}

fn passphrase() -> Result<Zeroizing<Vec<u8>>, Fail> {
    match std::env::var_os("CAIRN_PAIR_PASSPHRASE") {
        Some(p) => Ok(Zeroizing::new(p.into_encoded_bytes())),
        None => Err(Fail::Refused("CAIRN_PAIR_PASSPHRASE is not set".into())),
    }
}

fn read(path: &str) -> Result<Vec<u8>, Fail> {
    std::fs::read(path).map_err(|e| Fail::Refused(format!("{path}: {e}")))
}

/// Writes through a temporary file and a rename, so a crash leaves the old file whole.
fn write(path: &str, bytes: &[u8]) -> Result<(), Fail> {
    let tmp = format!("{path}.tmp");
    std::fs::write(&tmp, bytes)
        .and_then(|()| std::fs::rename(&tmp, path))
        .map_err(|e| Fail::Refused(format!("{path}: {e}")))
}

fn open(path: &str) -> Result<(Vault, Zeroizing<Vec<u8>>), Fail> {
    let pass = passphrase()?;
    let vault = Vault::open(&read(path)?, &pass).map_err(refused)?;
    Ok((vault, pass))
}

fn number(s: &str) -> Result<u64, Fail> {
    s.parse().map_err(|_| Fail::Usage)
}

fn run(args: &[String]) -> Result<(), Fail> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["init", vault] => {
            if Path::new(vault).exists() {
                return Err(Fail::Refused(format!("{vault} exists; not overwritten")));
            }
            let pass = passphrase()?;
            let v = Vault::create(&mut OsRandom).map_err(refused)?;
            write(vault, &v.seal(&pass, &mut OsRandom).map_err(refused)?)?;
            println!("identity: {}", to_hex(&v.fingerprint()));
        }
        ["show", vault] => {
            let (v, _) = open(vault)?;
            println!("identity: {}", to_hex(&v.fingerprint()));
            println!("nodes: {}", v.nodes().len());
            for n in v.nodes() {
                println!("node: {} not_after {}", to_hex(&n.fingerprint), n.not_after);
            }
        }
        ["demo-key-report", out] => {
            let seed = cairn_primitives::SecretBytes::new(*cairn_pairing_app_draw()?);
            let (_, ek) = xwing::keygen_derand(&seed).map_err(refused)?;
            write(out, &ControllerMsg::key_report(&ek).encode())?;
        }
        ["provision", vault, report, out, now, not_after] => {
            let (now, not_after) = (number(now)?, number(not_after)?);
            let (mut v, pass) = open(vault)?;
            let install = v
                .on_key_report(&read(report)?, now, not_after, &mut OsRandom)
                .map_err(refused)?;
            // Keep the new record (with its revocation preimage) before releasing the cert.
            write(vault, &v.seal(&pass, &mut OsRandom).map_err(refused)?)?;
            write(out, &install)?;
            let node = v.nodes().last().ok_or_else(|| refused("no record"))?;
            println!("node: {}", to_hex(&node.fingerprint));
        }
        ["revoke", vault, fp, out] => {
            let fp: [u8; 32] = from_hex(fp)
                .and_then(|b| b.try_into().ok())
                .ok_or(Fail::Usage)?;
            let (v, _) = open(vault)?;
            write(out, &v.revocation_frame(&fp).map_err(refused)?)?;
        }
        ["optical"] => {
            let os = OpticalSecret::generate(&mut OsRandom).map_err(refused)?;
            println!("qr: {}", to_hex(&os.to_qr_bytes()[..]));
            println!("code: {}", os.to_code().as_str());
        }
        ["scan", input] => {
            let os = match from_hex(input) {
                Some(bytes) if bytes.len() == cairn_pairing_app::optical::QR_LEN => {
                    OpticalSecret::from_qr_bytes(&bytes)
                }
                _ => OpticalSecret::from_code(input),
            }
            .map_err(refused)?;
            println!("qr: {}", to_hex(&os.to_qr_bytes()[..]));
        }
        _ => return Err(Fail::Usage),
    }
    Ok(())
}

/// 32 bytes from the operating system for the demo node key.
fn cairn_pairing_app_draw() -> Result<Zeroizing<[u8; 32]>, Fail> {
    let mut seed = Zeroizing::new([0u8; 32]);
    cairn_pairing_app::RandomSource::fill(&mut OsRandom, &mut seed[..]).map_err(refused)?;
    Ok(seed)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Fail::Usage) => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
        Err(Fail::Refused(why)) => {
            eprintln!("refused: {why}");
            ExitCode::from(1)
        }
    }
}
