use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::TempDir;

fn command_with_temp_home() -> (Command, TempDir) {
    let tmp = TempDir::new().expect("temp dir should be created");
    let mut cmd = Command::cargo_bin("vaultwarden-cli").expect("binary should build");
    cmd.env("HOME", tmp.path());
    cmd.env("XDG_CONFIG_HOME", tmp.path());
    (cmd, tmp)
}

#[test]
fn cli_requires_profile_for_tenant_isolation() {
    let (mut cmd, _tmp) = command_with_temp_home();
    cmd.arg("status")
        .assert()
        .failure()
        .stderr(predicate::str::contains("--profile"));
}

#[test]
fn login_requires_client_secret_without_keyring_fallback() {
    let (mut cmd, _tmp) = command_with_temp_home();
    cmd.args([
        "--profile",
        "agent-alpha",
        "login",
        "--server",
        "https://vault.example.com",
        "--client-id",
        "user.abc",
    ])
    .assert()
    .failure()
    .stderr(predicate::str::contains("Client secret is required"));
}

#[test]
fn login_rejects_secret_cli_flag() {
    let (mut cmd, _tmp) = command_with_temp_home();
    cmd.args([
        "--profile",
        "agent-alpha",
        "login",
        "--server",
        "https://vault.example.com",
        "--client-id",
        "user.abc",
        "--client-secret",
        "dont-allow-this",
    ])
    .assert()
    .failure()
    .stderr(predicate::str::contains(
        "unexpected argument '--client-secret'",
    ));
}

#[test]
fn status_emits_machine_readable_json() {
    let (mut cmd, _tmp) = command_with_temp_home();
    cmd.args(["--profile", "agent-alpha", "status"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"profile\": \"agent-alpha\""))
        .stdout(predicate::str::contains("\"logged_in\": false"))
        .stdout(predicate::str::contains("\"token_expired\": false"));
}

#[test]
fn cli_rejects_password_flag_instead_of_stdin_mode() {
    let (mut cmd, _tmp) = command_with_temp_home();
    cmd.args(["--profile", "agent-alpha", "--password", "secret", "status"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("unexpected argument '--password'"));
}

#[test]
fn write_create_requires_password_stdin_with_stdin_input() {
    let (mut cmd, _tmp) = command_with_temp_home();
    cmd.args([
        "--profile",
        "agent-alpha",
        "write",
        "create",
        "--input",
        "-",
    ])
    .assert()
    .failure()
    .stdout(predicate::str::contains("\"code\": \"VALIDATION_ERROR\""))
    .stdout(predicate::str::contains("--password-stdin is required"));
}

#[test]
fn run_rejects_name_and_positional_item_together() {
    let (mut cmd, _tmp) = command_with_temp_home();
    cmd.args([
        "--profile",
        "agent-alpha",
        "run",
        "--name",
        "named-item",
        "positional-item",
    ])
    .assert()
    .failure()
    .stderr(predicate::str::contains(
        "Use either --name or positional item arguments, not both",
    ));
}

#[test]
fn get_rejects_username_and_password_only_together() {
    let (mut cmd, _tmp) = command_with_temp_home();
    cmd.args(["--profile", "agent-alpha", "get", "-u", "-p", "item"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("cannot be used with"))
        .stderr(predicate::str::contains("--username-only"))
        .stderr(predicate::str::contains("--password-only"));
}

#[test]
fn get_uri_rejects_username_and_password_only_together() {
    let (mut cmd, _tmp) = command_with_temp_home();
    cmd.args([
        "--profile",
        "agent-alpha",
        "get-uri",
        "-u",
        "-p",
        "https://example.com",
    ])
    .assert()
    .failure()
    .stderr(predicate::str::contains("cannot be used with"))
    .stderr(predicate::str::contains("--username-only"))
    .stderr(predicate::str::contains("--password-only"));
}

#[test]
fn write_move_rejects_folder_id_and_clear_folder_together() {
    let (mut cmd, _tmp) = command_with_temp_home();
    cmd.args([
        "--profile",
        "agent-alpha",
        "write",
        "move",
        "--id",
        "cipher-id",
        "--if-revision",
        "2026-04-21T00:00:00Z",
        "--folder-id",
        "folder-id",
        "--clear-folder",
    ])
    .assert()
    .failure()
    .stderr(predicate::str::contains("cannot be used with"))
    .stderr(predicate::str::contains("--folder-id"))
    .stderr(predicate::str::contains("--clear-folder"));
}

#[test]
fn get_and_run_errors_do_not_recommend_legacy_secret_flags() {
    for args in [
        vec!["--profile", "agent-alpha", "get", "item"],
        vec!["--profile", "agent-alpha", "run", "--name", "item"],
    ] {
        let (mut cmd, _tmp) = command_with_temp_home();
        let output = cmd.args(args).output().expect("command should run");
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("--password or"), "stderr: {stderr}");
        assert!(!stderr.contains("--client-secret or"), "stderr: {stderr}");
        assert!(!stderr.contains("VAULTWARDEN_PASSWORD"), "stderr: {stderr}");
        assert!(
            !stderr.contains("VAULTWARDEN_CLIENT_SECRET"),
            "stderr: {stderr}"
        );
    }
}
