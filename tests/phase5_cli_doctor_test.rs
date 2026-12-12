use p2pgate_rs::config_loader::{
    load_and_validate_config, redact_config_json, save_config, summarize_config,
};
use p2pgate_rs::doctor::run_doctor;
use p2pgate_rs::i18n::{t, Language};
use p2pgate_rs::quickstart::{create_server_password_config, write_quickstart_file};
use std::process::Command;

#[test]
fn test_config_quickstart_redact_and_doctor() {
    let tmp_dir = std::env::temp_dir().join("p2pgate_rs_phase5_test");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let cfg_path = tmp_dir.join("config.json");
    let setup = create_server_password_config(18022, 18022).unwrap();
    save_config(&cfg_path, &setup.config).unwrap();

    let qs_path = tmp_dir.join("quickstart.txt");
    write_quickstart_file(
        &qs_path,
        &cfg_path,
        &setup.master_secret,
        &setup.password,
        18022,
    )
    .unwrap();
    assert!(qs_path.exists());

    let loaded = load_and_validate_config(&cfg_path).unwrap();
    assert_eq!(loaded.target_port, 18022);

    let redacted = redact_config_json(&loaded);
    assert!(redacted["masterSecret"]
        .as_str()
        .unwrap()
        .starts_with("<redacted sha256:"));
    assert_eq!(
        redacted["authPin"]["unattended"].as_str().unwrap(),
        "<scram-verifier:set>"
    );

    let summary = summarize_config(&loaded);
    assert_eq!(summary["mode"], "server");
    assert_eq!(summary["targetPort"], 18022);

    let report = run_doctor(&cfg_path);
    assert!(report.ok);

    assert_eq!(Language::parse(Some("th-TH")), Some(Language::Th));
    assert_eq!(t(Language::Th, "สวัสดี", "Hello"), "สวัสดี");

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_cli_binary_subcommands() {
    let exe = env!("CARGO_BIN_EXE_p2pgate-rs");
    let tmp_dir = std::env::temp_dir().join("p2pgate_rs_cli_bin_test");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let cfg_path = tmp_dir.join("config.json");
    let key_path = tmp_dir.join("client-key.json");

    let out_setup = Command::new(exe)
        .args([
            "setup",
            "--config",
            cfg_path.to_str().unwrap(),
            "--port",
            "8022",
        ])
        .output()
        .unwrap();
    assert!(out_setup.status.success());

    let out_keygen = Command::new(exe)
        .args([
            "keygen",
            "--key",
            key_path.to_str().unwrap(),
            "--passphrase",
            "PassphraseForTest#2026",
        ])
        .output()
        .unwrap();
    assert!(out_keygen.status.success());

    let out_cfg_show = Command::new(exe)
        .args(["config", "show", "--config", cfg_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out_cfg_show.status.success());
    let stdout_show = String::from_utf8_lossy(&out_cfg_show.stdout);
    assert!(stdout_show.contains("<redacted sha256:"));

    let out_doc = Command::new(exe)
        .args([
            "doctor",
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out_doc.status.success());

    let _ = std::fs::remove_dir_all(&tmp_dir);
}
