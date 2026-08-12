use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_zip::base::read::mem::ZipFileReader;
use rayhunter::analysis::analyzer::AnalyzerConfig;
use rayhunter_daemon::analysis::AnalysisWriter;
use rayhunter_daemon::config::GpsMode;
use rayhunter_daemon::qmdl_store::RecordingStore;
use tempfile::TempDir;

const STARTUP_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

struct DaemonGuard {
    child: Option<Child>,
    stderr: Arc<Mutex<Vec<u8>>>,
}

impl DaemonGuard {
    fn stderr_dump(&self) -> String {
        let buf = self.stderr.lock().unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    }

    fn shutdown(&mut self, timeout: Duration) -> std::io::Result<ExitStatus> {
        let mut child = self
            .child
            .take()
            .expect("daemon already shut down or never started");

        #[cfg(unix)]
        {
            let pid = child.id() as libc::pid_t;
            // SAFETY: child.id() returns the OS pid of a process we own.
            unsafe { libc::kill(pid, libc::SIGINT) };
        }
        #[cfg(not(unix))]
        {
            let _ = child.kill();
        }

        let start = Instant::now();
        loop {
            match child.try_wait()? {
                Some(status) => return Ok(status),
                None => {
                    if start.elapsed() >= timeout {
                        let _ = child.kill();
                        return child.wait();
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn pick_free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local_addr").port()
}

fn wait_for_port(port: u16, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

struct Daemon {
    guard: DaemonGuard,
    base: String,
}

impl Daemon {
    async fn get(&self, path: &str) -> reqwest::Response {
        test_client()
            .get(format!("{}{path}", self.base))
            .send()
            .await
            .unwrap_or_else(|e| panic!("GET {path} failed: {e}"))
    }

    async fn get_bytes(&self, path: &str) -> Vec<u8> {
        self.get(path)
            .await
            .bytes()
            .await
            .expect("could not read response body")
            .to_vec()
    }
}

/// Spawns a daemon in debug mode against a fresh store, with `extra_config`
/// appended to the generated config.toml.
fn spawn_daemon(tmp: &TempDir, extra_config: &str) -> Daemon {
    let port = pick_free_port();
    let qmdl_dir = tmp.path().join("qmdl");
    std::fs::create_dir_all(&qmdl_dir).unwrap();
    // The daemon refuses to create a store in debug_mode, so seed an empty
    // manifest unless the caller already populated one (see
    // seed_closed_entry): the daemon loads the manifest once at startup and
    // never hot-reloads it, so pre-existing recordings must already be on
    // disk before it's spawned. See init_qmdl_store in daemon/src/main.rs.
    let manifest_path = qmdl_dir.join("manifest.toml");
    if !manifest_path.exists() {
        std::fs::write(&manifest_path, "entries = []\n").unwrap();
    }

    let config_path = tmp.path().join("config.toml");
    std::fs::write(
        &config_path,
        format!(
            "qmdl_store_path = \"{}\"\nport = {}\ndebug_mode = true\n{}",
            qmdl_dir.display(),
            port,
            extra_config,
        ),
    )
    .unwrap();

    let daemon_bin = env!("CARGO_BIN_EXE_rayhunter-daemon");
    let mut child = Command::new(daemon_bin)
        .arg(&config_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn daemon");

    let stderr_buf: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    if let Some(mut pipe) = child.stderr.take() {
        let sink = stderr_buf.clone();
        std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => sink.lock().unwrap().extend_from_slice(&chunk[..n]),
                }
            }
        });
    }

    let guard = DaemonGuard {
        child: Some(child),
        stderr: stderr_buf,
    };

    if !wait_for_port(port, STARTUP_TIMEOUT) {
        panic!(
            "daemon did not start listening on {port} within {STARTUP_TIMEOUT:?}\n--- daemon stderr ---\n{}",
            guard.stderr_dump(),
        );
    }

    // reqwest's rustls backend gets pulled in via feature unification with the
    // daemon's production deps. The test process needs its own crypto provider.
    rayhunter_daemon::crypto_provider::install_default();

    Daemon {
        guard,
        base: format!("http://127.0.0.1:{port}"),
    }
}

fn test_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .gzip(true)
        .build()
        .unwrap()
}

const AUTH_CONFIG: &str = "auth_username = \"orca\"\nauth_password = \"stingray\"\n";

#[tokio::test(flavor = "current_thread")]
async fn daemon_serves_index_and_api() {
    let tmp = TempDir::new().unwrap();
    let mut daemon = spawn_daemon(&tmp, "");
    let client = test_client();

    let resp = client
        .get(format!("{}/index.html", daemon.base))
        .send()
        .await
        .expect("GET /index.html failed");
    assert!(
        resp.status().is_success(),
        "GET /index.html returned {}",
        resp.status(),
    );
    let body = resp.text().await.expect("could not read index.html body");
    assert!(
        body.contains("Rayhunter"),
        "decompressed index.html body did not contain 'Rayhunter' marker (len={})",
        body.len(),
    );

    let resp = client
        .get(format!("{}/api/qmdl-manifest", daemon.base))
        .send()
        .await
        .expect("GET /api/qmdl-manifest failed");
    assert!(
        resp.status().is_success(),
        "GET /api/qmdl-manifest returned {}",
        resp.status(),
    );

    let status = daemon
        .guard
        .shutdown(SHUTDOWN_TIMEOUT)
        .expect("waiting for daemon exit failed");
    assert!(
        status.success(),
        "daemon did not exit cleanly after SIGINT: {status}\n--- daemon stderr ---\n{}",
        daemon.guard.stderr_dump(),
    );
}

#[tokio::test(flavor = "current_thread")]
async fn auth_unset_allows_anonymous_access() {
    let tmp = TempDir::new().unwrap();
    let mut daemon = spawn_daemon(&tmp, "");
    let resp = test_client()
        .get(format!("{}/api/qmdl-manifest", daemon.base))
        .send()
        .await
        .expect("request failed");
    assert_eq!(resp.status(), 200, "auth is off; anonymous must succeed");
    daemon.guard.shutdown(SHUTDOWN_TIMEOUT).unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn auth_set_rejects_missing_and_wrong_credentials() {
    let tmp = TempDir::new().unwrap();
    let mut daemon = spawn_daemon(&tmp, AUTH_CONFIG);
    let client = test_client();
    let url = format!("{}/api/qmdl-manifest", daemon.base);

    let resp = client
        .get(&url)
        .send()
        .await
        .expect("no-header request failed");
    assert_eq!(resp.status(), 401, "no credentials must be rejected");
    assert!(
        resp.headers().contains_key("www-authenticate"),
        "401 must carry a WWW-Authenticate header",
    );

    let resp = client
        .get(&url)
        .basic_auth("orca", Some("wrong"))
        .send()
        .await
        .expect("wrong-password request failed");
    assert_eq!(resp.status(), 401, "wrong password must be rejected");

    let resp = client
        .get(&url)
        .basic_auth("wrong", Some("stingray"))
        .send()
        .await
        .expect("wrong-user request failed");
    assert_eq!(resp.status(), 401, "wrong username must be rejected");

    daemon.guard.shutdown(SHUTDOWN_TIMEOUT).unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn auth_set_accepts_correct_credentials_and_redacts_password() {
    let tmp = TempDir::new().unwrap();
    let mut daemon = spawn_daemon(&tmp, AUTH_CONFIG);
    let client = test_client();

    let resp = client
        .get(format!("{}/api/qmdl-manifest", daemon.base))
        .basic_auth("orca", Some("stingray"))
        .send()
        .await
        .expect("authed request failed");
    assert_eq!(resp.status(), 200, "correct credentials must succeed");

    let raw = client
        .get(format!("{}/api/config", daemon.base))
        .basic_auth("orca", Some("stingray"))
        .send()
        .await
        .expect("config request failed")
        .text()
        .await
        .expect("could not read config body");
    let body: serde_json::Value = serde_json::from_str(&raw).expect("config body was not JSON");
    assert!(
        body["auth_password"].is_null(),
        "GET /api/config leaked auth_password: {raw}",
    );
    assert_eq!(
        body["auth_username"], "orca",
        "auth_username should still be visible so the UI can tell auth is on",
    );

    daemon.guard.shutdown(SHUTDOWN_TIMEOUT).unwrap();
}

/// A username with no password enforces nothing. The API must not report it as
/// enabled auth, and must not accept a POST that would create that state.
#[tokio::test(flavor = "current_thread")]
async fn half_configured_auth_is_reported_and_rejected() {
    let tmp = TempDir::new().unwrap();
    let mut daemon = spawn_daemon(&tmp, "auth_username = \"orca\"\n");
    let client = test_client();

    let raw = client
        .get(format!("{}/api/config", daemon.base))
        .send()
        .await
        .expect("config request failed")
        .text()
        .await
        .expect("could not read config body");
    let mut body: serde_json::Value = serde_json::from_str(&raw).expect("config body was not JSON");
    assert!(
        body["auth_username"].is_null(),
        "half-configured auth must not report a username, or the UI hides the warning: {raw}",
    );

    body["auth_username"] = serde_json::json!("orca");
    let resp = client
        .post(format!("{}/api/config", daemon.base))
        .header("Content-Type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .expect("config POST failed");
    assert_eq!(
        resp.status(),
        400,
        "a username with no password must be rejected, not silently ignored",
    );

    daemon.guard.shutdown(SHUTDOWN_TIMEOUT).unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn auth_protects_static_files_too() {
    let tmp = TempDir::new().unwrap();
    let mut daemon = spawn_daemon(&tmp, AUTH_CONFIG);
    let resp = test_client()
        .get(format!("{}/index.html", daemon.base))
        .send()
        .await
        .expect("static request failed");
    assert_eq!(resp.status(), 401, "static files must be behind auth too");
    daemon.guard.shutdown(SHUTDOWN_TIMEOUT).unwrap();
}

/// Bytes big enough that `/api/zip` won't reject the entry as empty. Nothing
/// reads this as real QMDL framing in these tests: the plaintext case never
/// asks for `/api/zip`, and the encrypted case ships the ciphertext through
/// verbatim (see `get_zip` in daemon/src/server.rs).
const SEED_QMDL_SIZE_BYTES: usize = 16;

/// Seeds a closed recording entry directly in the store directory, with a
/// real summary sidecar produced by `AnalysisWriter` (matching what a
/// completed capture looks like once analysis has run).
///
/// This can't go through the HTTP API: `start_recording`/`stop_recording`
/// return 403 in debug_mode (see daemon/src/diag.rs), which is the mode
/// `spawn_daemon` always uses. And the running daemon loads its manifest once
/// at startup with no hot-reload, so the entry must exist on disk *before*
/// the daemon in question is spawned. Returns the entry's name.
async fn seed_closed_entry(qmdl_dir: &Path) -> String {
    let mut store = RecordingStore::create(qmdl_dir)
        .await
        .expect("create store");
    let (_qmdl_file, analysis_file) = store
        .new_entry(GpsMode::Disabled)
        .await
        .expect("create entry");
    let name = store.manifest.entries[0].name.clone();

    AnalysisWriter::new(
        analysis_file,
        store.summary_path(0),
        &AnalyzerConfig::default(),
    )
    .await
    .expect("create analysis writer")
    .close()
    .await
    .expect("write summary sidecar");

    store
        .update_current_entry_qmdl_size(SEED_QMDL_SIZE_BYTES)
        .await
        .expect("set qmdl size");
    store.close_current_entry().await.expect("close entry");
    name
}

/// Encrypts an already-seeded, closed entry to a freshly generated age
/// recipient, mirroring `RecordingStore::encrypt_entry`'s own unit tests in
/// daemon/src/qmdl_store.rs. Must run before the daemon that will serve
/// `name` is spawned, for the same reason as `seed_closed_entry`.
async fn encrypt_entry(qmdl_dir: &Path, name: &str) {
    let mut store = RecordingStore::load(qmdl_dir).await.expect("load store");
    let identity = age::x25519::Identity::generate();
    store
        .encrypt_entry(name, &identity.to_public().to_string())
        .await
        .expect("encrypt entry");
}

/// Whether a ZIP archive (as raw bytes) contains a member named `filename`.
async fn zip_contains(zip_bytes: &[u8], filename: &str) -> bool {
    let reader = ZipFileReader::new(zip_bytes.to_vec())
        .await
        .expect("read zip");
    reader
        .file()
        .entries()
        .iter()
        .any(|entry| entry.filename().as_str().unwrap() == filename)
}

#[tokio::test(flavor = "current_thread")]
async fn analysis_summary_404_for_unknown_name() {
    let tmp = TempDir::new().unwrap();
    let mut daemon = spawn_daemon(&tmp, "");

    let resp = daemon.get("/api/analysis-summary/does-not-exist").await;
    assert_eq!(resp.status(), 404);

    daemon.guard.shutdown(SHUTDOWN_TIMEOUT).unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn analysis_summary_returns_json_for_a_recording() {
    let tmp = TempDir::new().unwrap();
    let qmdl_dir = tmp.path().join("qmdl");
    std::fs::create_dir_all(&qmdl_dir).unwrap();
    let name = seed_closed_entry(&qmdl_dir).await;
    let mut daemon = spawn_daemon(&tmp, "");

    let resp = daemon.get(&format!("/api/analysis-summary/{name}")).await;
    assert_eq!(resp.status(), 200);
    let raw = resp.text().await.expect("could not read summary body");
    let v: serde_json::Value = serde_json::from_str(&raw).expect("summary body was not JSON");
    assert!(v["messages"].is_object());
    assert!(v["cells"].is_array());
    assert!(v["uplink_messages"].is_number());

    daemon.guard.shutdown(SHUTDOWN_TIMEOUT).unwrap();
}

/// The regression this guards: `is_file_encrypted` must keep excluding
/// `FileKind::Summary`, or an encrypted entry's summary would be looked up
/// at a `.age` path that `encrypt_entry` never wrote — 404 where the UI
/// expects 200, and silently missing from the ZIP.
#[tokio::test(flavor = "current_thread")]
async fn summary_survives_encryption_and_zip() {
    let tmp = TempDir::new().unwrap();
    let qmdl_dir = tmp.path().join("qmdl");
    std::fs::create_dir_all(&qmdl_dir).unwrap();
    let name = seed_closed_entry(&qmdl_dir).await;
    encrypt_entry(&qmdl_dir, &name).await;
    let mut daemon = spawn_daemon(&tmp, "");

    assert_eq!(
        daemon
            .get(&format!("/api/analysis-summary/{name}"))
            .await
            .status(),
        200,
        "the summary sidecar is deliberately left unencrypted",
    );

    let zip = daemon.get_bytes(&format!("/api/zip/{name}")).await;
    assert!(
        zip_contains(&zip, &format!("{name}-summary.json")).await,
        "an encrypted capture's ZIP must still carry its plaintext summary",
    );

    daemon.guard.shutdown(SHUTDOWN_TIMEOUT).unwrap();
}
