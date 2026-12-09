mod support;

use support::server_binary;

use std::{
    net::TcpListener,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

fn configured_server_command(api_url: &str) -> Command {
    let mut command = Command::new(server_binary());
    command
        .env(
            "INFISICAL_MCP_BEARER_CURRENT",
            "current-gateway-bearer-value-0001",
        )
        .env_remove("INFISICAL_MCP_BEARER_PREVIOUS")
        .env("INFISICAL_MCP_IDENTITY_JWKS_URL", "http://127.0.0.1:9/jwks")
        .env("INFISICAL_MCP_IDENTITY_ISSUER", "https://gateway.test")
        .env_remove("INFISICAL_MCP_IDENTITY_ALLOW_PRIVATE_HTTP")
        .env("INFISICAL_API_URL", api_url)
        .env_remove("INFISICAL_API_ALLOW_PRIVATE_HTTP")
        .env("INFISICAL_UNIVERSAL_AUTH_CLIENT_ID", "cli-test-client")
        .env(
            "INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET",
            "cli-test-client-secret",
        )
        .env_remove("INFISICAL_UNIVERSAL_AUTH_ORGANIZATION_SLUG")
        .env_remove("INFISICAL_MCP_AUTHENTIK_ISSUER")
        .env_remove("INFISICAL_MCP_AUTHENTIK_JWKS_URL")
        .env_remove("INFISICAL_MCP_AUTHENTIK_AUDIENCE")
        .env_remove("INFISICAL_MCP_AUTHENTIK_ACTOR");
    // Tests that need approval or file settings set them; none are inherited.
    for (variable, _) in std::env::vars_os() {
        if variable.to_str().is_some_and(|name| {
            name.starts_with("INFISICAL_MCP_APPROVAL_")
                || name.starts_with("INFISICAL_MCP_FILE_")
                || name == "INFISICAL_MCP_HUMAN_APPROVAL_ENABLED"
        }) {
            command.env_remove(variable);
        }
    }
    command
}

#[test]
fn version_reports_the_workspace_package_version() {
    let output = Command::new(server_binary())
        .arg("--version")
        .output()
        .expect("version command must start");

    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).expect("version output must be UTF-8"),
        format!("mcp-infisical-rs {}\n", env!("CARGO_PKG_VERSION"))
    );
    assert!(output.stderr.is_empty());
}

#[test]
fn human_approval_cannot_be_silently_bypassed_using_stdio() {
    let output = Command::new(server_binary())
        .args(["--transport", "stdio"])
        .env_clear()
        .env("INFISICAL_MCP_HUMAN_APPROVAL_ENABLED", "true")
        .output()
        .expect("server command must start");
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("human approval requires HTTP transport")
    );
}

#[test]
fn server_fails_closed_when_gateway_credentials_are_missing() {
    let output = Command::new(server_binary())
        .env_remove("INFISICAL_MCP_BEARER_CURRENT")
        .env_remove("INFISICAL_MCP_BEARER_PREVIOUS")
        .env_remove("INFISICAL_MCP_IDENTITY_ISSUER")
        .env_remove("INFISICAL_MCP_IDENTITY_JWKS_URL")
        .env_remove("INFISICAL_MCP_IDENTITY_ALLOW_PRIVATE_HTTP")
        .env_remove("INFISICAL_API_ALLOW_PRIVATE_HTTP")
        .output()
        .expect("server command must start");

    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8(output.stderr).expect("bootstrap error must be UTF-8"),
        "configuration error: missing required environment variable INFISICAL_MCP_BEARER_CURRENT\n"
    );
}

#[test]
fn server_fails_closed_when_infisical_credentials_are_missing() {
    let output = Command::new(server_binary())
        .env(
            "INFISICAL_MCP_BEARER_CURRENT",
            "current-gateway-bearer-value-0001",
        )
        .env("INFISICAL_MCP_IDENTITY_JWKS_URL", "http://127.0.0.1:9/jwks")
        .env("INFISICAL_MCP_IDENTITY_ISSUER", "https://gateway.test")
        .env_remove("INFISICAL_MCP_IDENTITY_ALLOW_PRIVATE_HTTP")
        .env_remove("INFISICAL_API_URL")
        .env_remove("INFISICAL_UNIVERSAL_AUTH_CLIENT_ID")
        .env_remove("INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET")
        .env_remove("INFISICAL_UNIVERSAL_AUTH_ORGANIZATION_SLUG")
        .env_remove("INFISICAL_API_ALLOW_PRIVATE_HTTP")
        .output()
        .expect("server command must start");

    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8(output.stderr).expect("bootstrap error must be UTF-8"),
        "configuration error: missing required environment variable INFISICAL_API_URL\n"
    );
}

#[test]
fn server_rejects_a_malformed_identity_private_http_opt_in() {
    for invalid in ["", " ", " true ", "false ", "TRUE", "yes"] {
        let output = configured_server_command("http://127.0.0.1:9")
            .env("INFISICAL_MCP_IDENTITY_ALLOW_PRIVATE_HTTP", invalid)
            .output()
            .expect("server command must start");

        assert_eq!(output.status.code(), Some(2), "{invalid:?}");
        assert!(output.stdout.is_empty(), "{invalid:?}");
        assert_eq!(
            String::from_utf8(output.stderr).expect("bootstrap error must be UTF-8"),
            "configuration error: invalid value for INFISICAL_MCP_IDENTITY_ALLOW_PRIVATE_HTTP: expected true or false\n",
            "{invalid:?}"
        );
    }
}

#[test]
fn server_refuses_to_start_with_a_partial_authentik_configuration() {
    let output = configured_server_command("http://127.0.0.1:9")
        .env(
            "INFISICAL_MCP_AUTHENTIK_ISSUER",
            "https://auth.test/application/o/tyk-upstream-infisical/",
        )
        .env(
            "INFISICAL_MCP_AUTHENTIK_JWKS_URL",
            "https://auth.test/application/o/tyk-upstream-infisical/jwks/",
        )
        .env("INFISICAL_MCP_AUTHENTIK_ACTOR", "tyk-exchange")
        .output()
        .expect("server command must start");

    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8(output.stderr).expect("bootstrap error must be UTF-8"),
        "configuration error: invalid value for INFISICAL_MCP_AUTHENTIK_AUDIENCE: set all four INFISICAL_MCP_AUTHENTIK_* variables, or none of them\n"
    );
}

#[test]
fn server_refuses_an_authentik_issuer_equal_to_the_gateway_issuer() {
    let output = configured_server_command("http://127.0.0.1:9")
        .env("INFISICAL_MCP_AUTHENTIK_ISSUER", "https://gateway.test")
        .env(
            "INFISICAL_MCP_AUTHENTIK_JWKS_URL",
            "https://auth.test/application/o/tyk-upstream-infisical/jwks/",
        )
        .env(
            "INFISICAL_MCP_AUTHENTIK_AUDIENCE",
            "http://infisical-mcp:8000/mcp",
        )
        .env("INFISICAL_MCP_AUTHENTIK_ACTOR", "tyk-exchange")
        .output()
        .expect("server command must start");

    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        String::from_utf8(output.stderr).expect("bootstrap error must be UTF-8"),
        "configuration error: invalid value for INFISICAL_MCP_AUTHENTIK_ISSUER: must differ from INFISICAL_MCP_IDENTITY_ISSUER\n"
    );
}

#[test]
fn server_refuses_authentik_tokens_with_files_but_no_human_approval() {
    let output = configured_server_command("http://127.0.0.1:9")
        .env(
            "INFISICAL_MCP_AUTHENTIK_ISSUER",
            "https://auth.test/application/o/tyk-upstream-infisical/",
        )
        .env(
            "INFISICAL_MCP_AUTHENTIK_JWKS_URL",
            "https://auth.test/application/o/tyk-upstream-infisical/jwks/",
        )
        .env(
            "INFISICAL_MCP_AUTHENTIK_AUDIENCE",
            "http://infisical-mcp:8000/mcp",
        )
        .env("INFISICAL_MCP_AUTHENTIK_ACTOR", "tyk-exchange")
        .env("INFISICAL_MCP_FILE_PUBLIC_URL", "http://infisical-mcp:8000")
        .env_remove("INFISICAL_MCP_HUMAN_APPROVAL_ENABLED")
        .output()
        .expect("server command must start");

    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        String::from_utf8(output.stderr).expect("bootstrap error must be UTF-8"),
        "configuration error: invalid value for INFISICAL_MCP_AUTHENTIK_ISSUER: Authentik tokens with file transfers require human approval\n"
    );
}

#[cfg(unix)]
#[test]
fn server_refuses_an_authentik_setting_that_is_not_utf8() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    let output = configured_server_command("http://127.0.0.1:9")
        .env(
            "INFISICAL_MCP_AUTHENTIK_ISSUER",
            "https://auth.test/application/o/tyk-upstream-infisical/",
        )
        .env(
            "INFISICAL_MCP_AUTHENTIK_JWKS_URL",
            "https://auth.test/application/o/tyk-upstream-infisical/jwks/",
        )
        .env(
            "INFISICAL_MCP_AUTHENTIK_AUDIENCE",
            OsStr::from_bytes(b"http://infisical-mcp:8000/\xffmcp"),
        )
        .env("INFISICAL_MCP_AUTHENTIK_ACTOR", "tyk-exchange")
        .output()
        .expect("server command must start");

    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8(output.stderr).expect("bootstrap error must be UTF-8"),
        "configuration error: invalid value for INFISICAL_MCP_AUTHENTIK_AUDIENCE: must be valid UTF-8\n"
    );
}

#[test]
fn authentik_settings_are_refused_for_stdio() {
    let output = Command::new(server_binary())
        .args(["--transport", "stdio"])
        .env_clear()
        .env("INFISICAL_MCP_AUTHENTIK_ACTOR", "tyk-exchange")
        .output()
        .expect("server command must start");
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8(output.stderr).unwrap().contains(
        "INFISICAL_MCP_AUTHENTIK_ACTOR: Authentik tokens require the HTTP gateway profile"
    ));
}

#[test]
fn server_rejects_a_malformed_private_http_opt_in() {
    for invalid in ["", " ", " true ", "false ", "TRUE", "yes"] {
        let output = configured_server_command("http://server:8080")
            .env("INFISICAL_API_ALLOW_PRIVATE_HTTP", invalid)
            .output()
            .expect("server command must start");

        assert_eq!(output.status.code(), Some(2), "{invalid:?}");
        assert!(output.stdout.is_empty(), "{invalid:?}");
        assert_eq!(
            String::from_utf8(output.stderr).expect("bootstrap error must be UTF-8"),
            "configuration error: invalid value for INFISICAL_API_ALLOW_PRIVATE_HTTP: expected true or false\n",
            "{invalid:?}"
        );
    }
}

#[test]
fn private_service_url_requires_the_explicit_true_opt_in() {
    for value in [None, Some("false")] {
        let mut command = configured_server_command("http://server:8080");
        if let Some(value) = value {
            command.env("INFISICAL_API_ALLOW_PRIVATE_HTTP", value);
        }
        let output = command.output().expect("server command must start");

        assert_eq!(output.status.code(), Some(2), "{value:?}");
        assert!(output.stdout.is_empty(), "{value:?}");
        assert_eq!(
            String::from_utf8(output.stderr).expect("bootstrap error must be UTF-8"),
            "configuration error: Infisical API URL must be HTTPS, loopback HTTP, or explicitly allowed private HTTP without userinfo, query, fragment, or path\n",
            "{value:?}"
        );
    }
}

#[tokio::test]
async fn native_healthcheck_needs_only_the_listener_coordinates() {
    let health_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/healthz"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&health_server)
        .await;
    let proxy_server = MockServer::start().await;
    let port = health_server.address().port();
    let proxy_url = proxy_server.uri();

    let output = tokio::task::spawn_blocking(move || {
        Command::new(server_binary())
            .args([
                "--healthcheck",
                "--host",
                "127.0.0.1",
                "--port",
                &port.to_string(),
            ])
            .env("HTTP_PROXY", &proxy_url)
            .env("http_proxy", &proxy_url)
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .env_remove("INFISICAL_MCP_BEARER_CURRENT")
            .env_remove("INFISICAL_MCP_BEARER_PREVIOUS")
            .env_remove("INFISICAL_MCP_IDENTITY_ISSUER")
            .env_remove("INFISICAL_MCP_IDENTITY_JWKS_URL")
            .env_remove("INFISICAL_MCP_IDENTITY_ALLOW_PRIVATE_HTTP")
            .env_remove("INFISICAL_API_ALLOW_PRIVATE_HTTP")
            .output()
            .expect("healthcheck command must start")
    })
    .await
    .expect("healthcheck task must finish");

    assert_eq!(
        health_server.received_requests().await.unwrap().len(),
        1,
        "healthcheck must make exactly one request to the local listener"
    );
    assert!(
        proxy_server.received_requests().await.unwrap().is_empty(),
        "healthcheck must ignore environment proxies"
    );
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
}

#[cfg(unix)]
#[test]
fn sigterm_uses_the_graceful_shutdown_path() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("reserve isolated server port");
    let port = listener.local_addr().expect("reserved address").port();
    drop(listener);

    let mut child = configured_server_command("http://server:8080")
        .args(["--host", "127.0.0.1", "--port", &port.to_string()])
        .env("INFISICAL_API_ALLOW_PRIVATE_HTTP", "true")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("server command must start");

    let ready_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(
            child.try_wait().expect("inspect child status").is_none(),
            "server exited before becoming healthy"
        );
        assert!(
            Instant::now() < ready_deadline,
            "server did not start in time"
        );
        let healthcheck = Command::new(server_binary())
            .args([
                "--healthcheck",
                "--host",
                "127.0.0.1",
                "--port",
                &port.to_string(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("healthcheck command must start");
        if healthcheck.success() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    let signal_status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("send SIGTERM");
    assert!(signal_status.success());

    let exit_deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.try_wait().expect("inspect shutdown status") {
            break status;
        }
        if Instant::now() >= exit_deadline {
            child.kill().expect("terminate stuck test child");
            panic!("server did not shut down after SIGTERM");
        }
        thread::sleep(Duration::from_millis(10));
    };
    assert!(status.success(), "SIGTERM must produce a clean exit");
}
