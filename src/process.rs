//! Bounded execution of provider processes.
//!
//! A provider that waits for input, entropy or a hardware token must not hold a
//! test open indefinitely. Every JDK, OpenSSL and Bouncy Castle process started by
//! PQTandem runs under one wall-clock limit and is stopped when it exceeds it.
//! Only that process is stopped. Children of a wrapper script can outlive it.
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

/// Largest amount of each output stream kept in memory. The rest is discarded.
const CAPTURE_LIMIT: usize = 4 * 1024 * 1024;
static LIMIT_MILLIS: AtomicU64 = AtomicU64::new(120_000);

/// Set the wall-clock limit for each provider process this library starts.
/// The default is 120 seconds. A process that exceeds the limit is stopped and
/// its test is reported as an error, never as a pass or an incompatibility.
pub fn set_process_timeout(limit: Duration) {
    let millis = u64::try_from(limit.as_millis()).unwrap_or(u64::MAX);
    LIMIT_MILLIS.store(millis.max(1), Ordering::Relaxed);
}

fn process_timeout() -> Duration {
    Duration::from_millis(LIMIT_MILLIS.load(Ordering::Relaxed))
}

/// Why a provider process produced no result.
#[derive(Debug)]
pub enum RunError {
    /// The executable could not be started or observed.
    Launch(io::Error),
    /// The process was stopped after the configured limit.
    TimedOut,
}

fn drain(stream: Option<impl Read + Send + 'static>) -> Receiver<Vec<u8>> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut kept = Vec::new();
        if let Some(mut stream) = stream {
            let mut block = [0; 8192];
            // Keep reading past the limit so a talkative process cannot block on a full pipe.
            while let Ok(read) = stream.read(&mut block) {
                if read == 0 {
                    break;
                }
                let room = CAPTURE_LIMIT.saturating_sub(kept.len());
                kept.extend_from_slice(&block[..read.min(room)]);
            }
        }
        let _ = sender.send(kept);
    });
    receiver
}

/// Run `command` with closed stdin under the configured limit and capture its output.
pub fn output(command: &mut Command) -> Result<Output, RunError> {
    output_within(command, process_timeout())
}

fn output_within(command: &mut Command, limit: Duration) -> Result<Output, RunError> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(RunError::Launch)?;
    let stdout = drain(child.stdout.take());
    let stderr = drain(child.stderr.take());
    let deadline = Instant::now() + limit;
    let mut pause = Duration::from_millis(1);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if Instant::now() >= deadline => break Err(RunError::TimedOut),
            Ok(None) => {
                thread::sleep(pause);
                pause = (pause * 2).min(Duration::from_millis(20));
            }
            Err(err) => break Err(RunError::Launch(err)),
        }
    };
    let status = match status {
        Ok(status) => status,
        Err(err) => {
            // The readers are left to finish on their own: a surviving descendant
            // of the stopped process can keep the pipes open.
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
    };
    // The process has exited. Its output normally follows at once.
    let grace = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_secs(1));
    match (stdout.recv_timeout(grace), stderr.recv_timeout(grace)) {
        (Ok(stdout), Ok(stderr)) => Ok(Output {
            status,
            stdout,
            stderr,
        }),
        _ => Err(RunError::TimedOut),
    }
}

/// A token that starts like an absolute Unix, UNC or drive-letter path.
fn names_local_path(line: &str) -> bool {
    line.split(|c: char| c.is_whitespace() || "\"'()[]<>=,;".contains(c))
        .any(|token| {
            let bytes = token.as_bytes();
            token.starts_with(['/', '\\'])
                || (bytes.len() > 2
                    && bytes[0].is_ascii_alphabetic()
                    && bytes[1] == b':'
                    && matches!(bytes[2], b'/' | b'\\'))
        })
}

/// First line of a provider's error stream that can be quoted in a report, reduced
/// to printable ASCII. Reports are shared, so a line is skipped when it names an
/// absolute path or is an OpenSSL error-queue entry, which carries the source path
/// used when that library was built.
pub fn diagnostic(stderr: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(stderr);
    let line = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.contains(":error:") && !names_local_path(line))?;
    let printable: String = line
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(160)
        .collect();
    (!printable.is_empty()).then_some(printable)
}

/// SHA-256 of a file, as lowercase hexadecimal.
pub fn file_sha256(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut digest = Sha256::new();
    let mut block = [0; 64 * 1024];
    loop {
        let read = file.read(&mut block)?;
        if read == 0 {
            return Ok(format!("{:x}", digest.finalize()));
        }
        digest.update(&block[..read]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    const SLEEP: &str = "PQTANDEM_TEST_SLEEP";

    // Run as a child process by the tests below. Returns at once in a normal test run.
    #[test]
    fn helper_sleeps_when_asked() {
        if env::var_os(SLEEP).is_some() {
            thread::sleep(Duration::from_secs(120));
        }
    }

    fn helper() -> Command {
        let mut command = Command::new(env::current_exe().unwrap());
        command.args(["--exact", "process::tests::helper_sleeps_when_asked"]);
        command
    }

    #[test]
    fn a_process_that_does_not_return_is_stopped_at_the_limit() {
        let started = Instant::now();
        let result = output_within(helper().env(SLEEP, "1"), Duration::from_millis(400));
        assert!(matches!(result, Err(RunError::TimedOut)), "{result:?}");
        assert!(started.elapsed() < Duration::from_secs(30));
    }

    #[test]
    fn a_completed_process_returns_its_status_and_output() {
        let result = output_within(helper().env_remove(SLEEP), Duration::from_secs(60)).unwrap();
        assert!(result.status.success());
        assert!(String::from_utf8_lossy(&result.stdout).contains("1 passed"));
    }

    #[test]
    fn a_missing_executable_is_a_launch_failure() {
        let dir = tempfile::tempdir().unwrap();
        let mut absent = Command::new(dir.path().join("absent"));
        assert!(matches!(
            output_within(&mut absent, Duration::from_secs(5)),
            Err(RunError::Launch(_))
        ));
    }

    #[test]
    fn diagnostics_keep_one_printable_line() {
        assert_eq!(
            diagnostic(b"\n  Could not read key\x07 from public.der\nsecond line\n").as_deref(),
            Some("Could not read key from public.der")
        );
        assert_eq!(diagnostic(b" \n\t\n"), None);
        assert_eq!(diagnostic(&[b'a'; 400]).unwrap().len(), 160);
    }

    #[test]
    fn diagnostics_leave_out_lines_that_name_local_paths() {
        let queue = "40A7C4D5:error:0308010C:digital envelope routines:fetch:unsupported:/home/u/openssl/crypto/evp/evp_fetch.c:375:";
        let mixed = format!(
            "WARNING: can't open config file: /home/u/ssl/openssl.cnf\n{queue}\npkeyutl: Error initializing context\n"
        );
        assert_eq!(
            diagnostic(mixed.as_bytes()).as_deref(),
            Some("pkeyutl: Error initializing context")
        );
        for private in [
            queue,
            "Cannot read C:\\Users\\u\\key.der",
            "open('D:/keys/public.der') failed",
            "\\\\server\\share\\key.der: access denied",
        ] {
            assert_eq!(diagnostic(private.as_bytes()), None, "{private}");
        }
        // A file name relative to the temporary work directory stays readable.
        assert_eq!(
            diagnostic(b"Could not read public key from public.der").as_deref(),
            Some("Could not read public key from public.der")
        );
    }

    #[test]
    fn file_digest_matches_a_known_value() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("abc");
        std::fs::write(&path, b"abc").unwrap();
        assert_eq!(
            file_sha256(&path).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
