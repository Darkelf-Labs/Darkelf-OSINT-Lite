use anyhow::{Context, Result, ensure};
use reqwest::{Proxy, blocking::Client, redirect::Policy};
use std::{
    io::Write,
    net::{SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use tempfile::NamedTempFile;

struct ChildGuard {
    child: Child,
    _config: NamedTempFile,
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub struct ManagedTor {
    port: Option<u16>,
    backend: &'static str,
    _child: Option<ChildGuard>,
}
impl ManagedTor {
    pub fn port(&self) -> Option<u16> {
        self.port
    }
    pub fn backend(&self) -> &'static str {
        self.backend
    }
}

fn listening(port: u16) -> bool {
    TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(500),
    )
    .is_ok()
}
fn verified(port: u16) -> bool {
    if !listening(port) {
        return false;
    }
    let result = (|| -> Result<bool> {
        let client = Client::builder()
            .no_proxy()
            .proxy(Proxy::all(format!("socks5h://127.0.0.1:{port}"))?)
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(12))
            .build()?;
        let data: serde_json::Value = client
            .get("https://check.torproject.org/api/ip")
            .send()?
            .error_for_status()?
            .json()?;
        Ok(data["IsTor"].as_bool() == Some(true))
    })();
    result.unwrap_or(false)
}
struct Bundle {
    tor: PathBuf,
    geoip: PathBuf,
    geoip6: PathBuf,
}
fn bundle() -> Result<Bundle> {
    let exe = std::env::current_exe()?.canonicalize()?;
    let prefix = exe
        .parent()
        .and_then(std::path::Path::parent)
        .context("Cannot locate installation prefix")?;
    let installed = prefix.join("share").join("darkelf-osint-lite").join("tor");
    let dev = prefix.parent().map(|p| {
        p.join("wheel-data")
            .join("data")
            .join("share")
            .join("darkelf-osint-lite")
            .join("tor")
    });
    let root = if installed.join("darkelf-bundle.json").is_file() {
        installed
    } else {
        dev.filter(|p| p.join("darkelf-bundle.json").is_file())
            .context(
                "Verified Tor Expert Bundle is missing; build the wheel or prepare the bundle",
            )?
    }
    .canonicalize()?;
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("darkelf-bundle.json"))?)?;
    ensure!(
        manifest["bundle_version"].as_str() == Some("16.0.4"),
        "Unexpected Tor Expert Bundle version"
    );
    let resolve = |key: &str| -> Result<PathBuf> {
        let rel = manifest[key]
            .as_str()
            .context("Malformed Tor bundle manifest")?;
        let path = root.join(rel).canonicalize()?;
        ensure!(
            path.starts_with(&root) && path.is_file(),
            "Invalid Tor bundle path"
        );
        Ok(path)
    };
    Ok(Bundle {
        tor: resolve("tor")?,
        geoip: resolve("geoip")?,
        geoip6: resolve("geoip6")?,
    })
}
fn spawn_expert() -> Result<ManagedTor> {
    let bundle = bundle()?;
    let reservation = TcpListener::bind(("127.0.0.1", 0))?;
    let port = reservation.local_addr()?.port();
    let mut config = tempfile::Builder::new()
        .prefix("darkelf-tor-")
        .suffix(".torrc")
        .tempfile()?;
    config.write_all(
        b"# Darkelf managed Tor configuration
",
    )?;
    config.as_file().sync_all()?;
    drop(reservation);
    // Persistent state avoids recreating guard selection on each launch.
    let state = dirs::data_local_dir()
        .context("User data directory unavailable")?
        .join("Darkelf")
        .join("tor-expert");
    std::fs::create_dir_all(&state)?;
    ensure!(
        !std::fs::symlink_metadata(&state)?.file_type().is_symlink(),
        "Tor state directory must not be a symlink"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))?;
        let permissions = std::fs::metadata(&bundle.tor)?.permissions();
        if permissions.mode() & 0o111 == 0 {
            std::fs::set_permissions(
                &bundle.tor,
                std::fs::Permissions::from_mode(permissions.mode() | 0o100),
            )?;
        }
    }
    let mut command = Command::new(&bundle.tor);
    command
        .current_dir(
            bundle
                .tor
                .parent()
                .context("Tor executable directory missing")?,
        )
        .arg("-f")
        .arg(config.path())
        .arg("--SocksPort")
        .arg(format!("127.0.0.1:{port}"))
        .arg("--DataDirectory")
        .arg(&state)
        .arg("--GeoIPFile")
        .arg(&bundle.geoip)
        .arg("--GeoIPv6File")
        .arg(&bundle.geoip6)
        .args(["--ClientOnly", "1", "--ControlPort", "0"])
        .arg("--__OwningControllerProcess")
        .arg(std::process::id().to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(target_os = "linux")]
    command.env(
        "LD_LIBRARY_PATH",
        bundle
            .tor
            .parent()
            .context("Tor executable directory missing")?,
    );
    let child = command
        .spawn()
        .context("Could not launch bundled Tor Expert runtime")?;
    let mut guard = ChildGuard {
        child,
        _config: config,
    };
    eprintln!("Starting bundled Tor; verifying Tor connectivity...");
    let deadline = Instant::now() + Duration::from_secs(120);
    while Instant::now() < deadline {
        if let Some(status) = guard.child.try_wait()? {
            anyhow::bail!("Bundled Tor exited before verification: {status}");
        }
        if verified(port) && guard.child.try_wait()?.is_none() {
            return Ok(ManagedTor {
                port: Some(port),
                backend: "Bundled Tor Expert 0.4.9.18",
                _child: Some(guard),
            });
        }
        thread::sleep(Duration::from_secs(2));
    }
    anyhow::bail!("Bundled Tor failed verification within 120 seconds")
}
pub fn start(explicit: Option<u16>, force_bundled: bool) -> Result<ManagedTor> {
    if let Some(port) = explicit {
        ensure!(
            verified(port),
            "Explicit Tor port {port} could not be verified"
        );
        return Ok(ManagedTor {
            port: Some(port),
            backend: "External Tor (verified)",
            _child: None,
        });
    }
    if !force_bundled {
        for port in [9050, 9052, 9150] {
            if verified(port) {
                return Ok(ManagedTor {
                    port: Some(port),
                    backend: "External Tor (verified)",
                    _child: None,
                });
            }
        }
    }
    match spawn_expert() {
        Ok(tor) => Ok(tor),
        Err(error) if force_bundled => Err(error),
        Err(error) => {
            eprintln!("Tor unavailable: {error}");
            Ok(ManagedTor {
                port: None,
                backend: "Unavailable (external requests require consent)",
                _child: None,
            })
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn closed_port_does_not_verify() {
        assert!(!verified(0));
    }
}
