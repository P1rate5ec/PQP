//! Item 5: `cairn-pair` does items 1 to 3 end to end on a host.
#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::{Command, Output};

use cairn_core::cert::check_cert_install;
use cairn_core::controller::ControllerMsg;

const BIN: &str = env!("CARGO_BIN_EXE_cairn-pair");
const PASS: &str = "correct horse battery staple";

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("cairn-pair-cli-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn run(args: &[&str], pass: Option<&str>) -> Output {
    let mut c = Command::new(BIN);
    c.args(args).env_remove("CAIRN_PAIR_PASSPHRASE");
    if let Some(p) = pass {
        c.env("CAIRN_PAIR_PASSPHRASE", p);
    }
    c.output().expect("run cairn-pair")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn field(out: &str, key: &str) -> String {
    out.lines()
        .find_map(|l| l.strip_prefix(&format!("{key}: ")))
        .unwrap_or_else(|| panic!("no {key} in {out}"))
        .trim()
        .to_string()
}

#[test]
fn init_provision_revoke_and_the_optical_secret_end_to_end() {
    let d = dir("e2e");
    let vault = d.join("vault.bin");
    let vault_s = vault.to_str().unwrap();

    let o = run(&["init", vault_s], Some(PASS));
    assert!(o.status.success(), "{o:?}");
    let fp = field(&stdout(&o), "identity");
    assert_eq!(fp.len(), 64);
    // A second init does not overwrite the identity.
    assert!(!run(&["init", vault_s], Some(PASS)).status.success());

    let o = run(&["show", vault_s], Some(PASS));
    assert!(o.status.success());
    assert_eq!(field(&stdout(&o), "identity"), fp);
    assert_eq!(field(&stdout(&o), "nodes"), "0");
    let o = run(&["show", vault_s], Some("wrong passphrase!!"));
    assert_eq!(o.status.code(), Some(1), "wrong passphrase refused");

    let report = d.join("key_report.bin");
    let install = d.join("cert_install.bin");
    let o = run(&["demo-key-report", report.to_str().unwrap()], None);
    assert!(o.status.success(), "{o:?}");
    let o = run(
        &[
            "provision",
            vault_s,
            report.to_str().unwrap(),
            install.to_str().unwrap(),
            "1800000000",
            "1900000000",
        ],
        Some(PASS),
    );
    assert!(o.status.success(), "{o:?}");
    let node_fp = field(&stdout(&o), "node");
    let report_bytes = std::fs::read(&report).unwrap();
    let install_bytes = std::fs::read(&install).unwrap();
    let ek: [u8; 1216] = report_bytes[1..].try_into().unwrap();
    let cert = match ControllerMsg::parse_from_phone(&install_bytes) {
        Ok(ControllerMsg::CertInstall(c)) => c,
        other => panic!("{other:?}"),
    };
    check_cert_install(&cert[..], &ek).expect("cairn-core installs it");
    let o = run(&["show", vault_s], Some(PASS));
    assert_eq!(field(&stdout(&o), "nodes"), "1");

    let revoke = d.join("revoke.bin");
    let o = run(
        &["revoke", vault_s, &node_fp, revoke.to_str().unwrap()],
        Some(PASS),
    );
    assert!(o.status.success(), "{o:?}");
    assert_eq!(std::fs::read(&revoke).unwrap().len(), 33);

    let o = run(&["optical"], None);
    assert!(o.status.success());
    let qr = field(&stdout(&o), "qr");
    let code = field(&stdout(&o), "code");
    assert_eq!(qr.len(), 68, "34 bytes in hex");
    let o = run(&["scan", &code], None);
    assert!(o.status.success(), "{o:?}");
    assert_eq!(field(&stdout(&o), "qr"), qr);
    let o = run(&["scan", &qr], None);
    assert!(o.status.success(), "{o:?}");
    let mut typo = code.clone().into_bytes();
    typo[0] = if typo[0] == b'A' { b'B' } else { b'A' };
    let o = run(&["scan", &String::from_utf8(typo).unwrap()], None);
    assert_eq!(o.status.code(), Some(1), "a typo is refused");

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn usage_errors_exit_2_and_missing_passphrase_is_refused() {
    assert_eq!(run(&[], None).status.code(), Some(2));
    assert_eq!(run(&["nonsense"], None).status.code(), Some(2));
    let d = dir("nopass");
    let v = d.join("v.bin");
    assert_eq!(
        run(&["init", v.to_str().unwrap()], None).status.code(),
        Some(1)
    );
    assert!(!v.exists());
    let _ = std::fs::remove_dir_all(&d);
}
