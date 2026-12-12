use std::env;
use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pqtandem::catalog::{catalog, fips_profiles};
use pqtandem::jdk_openssl::probe_jdk_openssl;
use pqtandem::openssl_probe::probe_openssl;
use pqtandem::{compare_jdks, export_case, verify_case};
use serde::Serialize;
mod external_cli;

const USAGE: &str = "\
PQTandem

Usage: pqtandem catalog
       pqtandem probe-openssl --left <OPENSSL> --right <OPENSSL> [--algorithm <NAME>] [--timeout <SECONDS>]
       pqtandem probe-jdk-openssl --jdk <JDK_HOME> --openssl <OPENSSL> [--timeout <SECONDS>]
       pqtandem probe-oqs --library <LIBOQS> --include <HEADERS> [--python <PYTHON3>] [--cc <CC>] [--jobs <N>] [--timeout <SECONDS>] [--stateful-vectors <DIR> | --skip-stateful]
       pqtandem probe-stateful --jdk <JDK_HOME> --bc-jar <BCPROV_JAR> [--timeout <SECONDS>]
       pqtandem compare --left-jdk <JDK_HOME> --right-jdk <JDK_HOME> [--timeout <SECONDS>]
       pqtandem export-case --jdk <JDK_HOME> --out <NEW_CASE.json> [--timeout <SECONDS>]
       pqtandem verify-case --jdk <JDK_HOME> --in <CASE.json> [--timeout <SECONDS>]
       pqtandem --help | --version

catalog prints the offline inventory, standardization status and parameter sets.
probe-openssl checks all 18 FIPS 203/204/205 profiles by default, in both directions.
probe-jdk-openssl exchanges ML-DSA and ML-KEM public keys, signatures and ciphertexts
between the Java and OpenSSL implementations. Private keys stay where they were generated.
probe-oqs exercises the enabled KEM and stateless signature algorithms in a liboqs build.
Enabled stateful signatures count as not tested unless it receives --stateful-vectors
or --skip-stateful.
probe-stateful signs once per fresh test key and verifies with a Bouncy Castle provider.
compare tests ML-DSA-65 PKCS#8 compatibility in both directions.
export-case writes a new public signature fixture.
verify-case checks the fixture on another JDK.
All testing commands write JSON to stdout, with the PQTandem version and UTC start time.
JDK options take full installation directories.
--timeout limits each provider process (default 120 seconds). probe-oqs applies it to each
profile (default 180). A process that exceeds the limit is stopped and reported as an error.
Exit codes: 0 = passed, 1 = incompatible, 2 = invalid input or incomplete test.";

/// Commands whose provider processes this program starts and limits itself.
/// `probe-oqs` forwards `--timeout` to its adapter, which applies it per profile.
const TIMED_COMMANDS: [&str; 6] = [
    "probe-openssl",
    "probe-jdk-openssl",
    "probe-stateful",
    "compare",
    "export-case",
    "verify-case",
];

/// Remove `--timeout <SECONDS>` from the arguments of a timed command.
fn take_timeout(args: &mut Vec<OsString>) -> Result<Option<Duration>, String> {
    let timed = args
        .first()
        .and_then(|command| command.to_str())
        .is_some_and(|command| TIMED_COMMANDS.contains(&command));
    let mut timeout = None;
    while timed && let Some(at) = args.iter().position(|arg| arg == "--timeout") {
        let seconds = args
            .get(at + 1)
            .and_then(|value| value.to_str())
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|seconds| (1..=86_400).contains(seconds))
            .ok_or("--timeout needs a whole number of seconds from 1 to 86400.")?;
        if timeout.replace(Duration::from_secs(seconds)).is_some() {
            return Err("--timeout was specified more than once.".into());
        }
        args.drain(at..=at + 1);
    }
    Ok(timeout)
}

#[derive(Debug, PartialEq)]
enum Request {
    Catalog,
    ProbeOpenSsl {
        left: PathBuf,
        right: PathBuf,
        algorithm: Option<String>,
    },
    JdkOpenSsl {
        jdk: PathBuf,
        openssl: PathBuf,
    },
    Stateful {
        jdk: PathBuf,
        jar: PathBuf,
    },
    ProbeOqs {
        python: PathBuf,
        args: Vec<OsString>,
    },
    Compare {
        left: PathBuf,
        right: PathBuf,
    },
    Export {
        jdk: PathBuf,
        out: PathBuf,
    },
    Verify {
        jdk: PathBuf,
        input: PathBuf,
    },
    Help,
    Version,
}

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Request, String> {
    let mut args = args.into_iter();
    let command = args.next();
    let command = command.as_deref().and_then(OsStr::to_str);
    let (first_flag, second_flag) = match command {
        Some("--help" | "-h") => return Ok(Request::Help),
        Some("--version" | "-V") => return Ok(Request::Version),
        Some("catalog") => {
            return match args.next() {
                None => Ok(Request::Catalog),
                Some(flag) if flag == "--help" || flag == "-h" => Ok(Request::Help),
                _ => Err("catalog takes no arguments.".into()),
            };
        }
        Some("probe-openssl") => ("--left", "--right"),
        Some("probe-jdk-openssl") => ("--jdk", "--openssl"),
        Some("probe-stateful") => ("--jdk", "--bc-jar"),
        Some("probe-oqs") => {
            let mut python = None;
            let mut forwarded = Vec::new();
            while let Some(arg) = args.next() {
                if arg == "--help" || arg == "-h" {
                    return Ok(Request::Help);
                }
                if arg == "--python" {
                    let value = args
                        .next()
                        .filter(|v| !v.is_empty() && !v.to_string_lossy().starts_with('-'))
                        .ok_or("--python needs a Python 3 executable.")?;
                    if python.replace(value).is_some() {
                        return Err("--python was specified more than once.".into());
                    }
                } else {
                    forwarded.push(arg);
                }
            }
            return Ok(Request::ProbeOqs {
                python: python
                    .unwrap_or_else(|| if cfg!(windows) { "python" } else { "python3" }.into())
                    .into(),
                args: forwarded,
            });
        }
        Some("compare") => ("--left-jdk", "--right-jdk"),
        Some("export-case") => ("--jdk", "--out"),
        Some("verify-case") => ("--jdk", "--in"),
        _ => return Err("Unknown or missing command. Use pqtandem --help.".into()),
    };

    let mut first = None;
    let mut second = None;
    let mut algorithm = None;
    while let Some(flag) = args.next() {
        let name = flag.to_str().unwrap_or_default();
        if command == Some("probe-openssl") && name == "--algorithm" {
            let value = args.next().and_then(|v| v.into_string().ok());
            let value = value
                .filter(|v| !v.starts_with('-') && !v.is_empty())
                .ok_or("--algorithm needs a profile name.")?;
            if algorithm.replace(value).is_some() {
                return Err("--algorithm was specified more than once.".into());
            }
            continue;
        }
        let slot = if name == first_flag {
            &mut first
        } else if name == second_flag {
            &mut second
        } else if matches!(name, "--help" | "-h") {
            return Ok(Request::Help);
        } else {
            return Err(format!("Expected {first_flag} or {second_flag}."));
        };
        if slot.is_some() {
            return Err(format!("{name} was specified more than once."));
        }
        let path = args.next().ok_or_else(|| format!("{name} needs a path."))?;
        if path.is_empty() || path == first_flag || path == second_flag || path == "--algorithm" {
            return Err(format!("{name} needs a path."));
        }
        *slot = Some(PathBuf::from(path));
    }
    let first = first.ok_or_else(|| format!("Missing {first_flag}."))?;
    let second = second.ok_or_else(|| format!("Missing {second_flag}."))?;
    Ok(match command {
        Some("probe-openssl") => Request::ProbeOpenSsl {
            left: first,
            right: second,
            algorithm,
        },
        Some("probe-jdk-openssl") => Request::JdkOpenSsl {
            jdk: first,
            openssl: second,
        },
        Some("probe-stateful") => Request::Stateful {
            jdk: first,
            jar: second,
        },
        Some("compare") => Request::Compare {
            left: first,
            right: second,
        },
        Some("export-case") => Request::Export {
            jdk: first,
            out: second,
        },
        Some("verify-case") => Request::Verify {
            jdk: first,
            input: second,
        },
        _ => unreachable!("command validated before reading options"),
    })
}

fn report_to_stdout(report: &impl Serialize) -> io::Result<()> {
    let mut output = io::BufWriter::new(io::stdout().lock());
    serde_json::to_writer_pretty(&mut output, report)?;
    writeln!(output)?;
    output.flush()
}

fn print(report: &impl Serialize, code: i32) -> ExitCode {
    match report_to_stdout(report) {
        Ok(()) => ExitCode::from(code as u8),
        Err(err) => {
            eprintln!("Could not write JSON report: {err}");
            ExitCode::from(2)
        }
    }
}

static STARTED_AT: OnceLock<String> = OnceLock::new();

/// A test report with the two facts that tell one run from another: the PQTandem
/// build that produced it and when the run began.
#[derive(Serialize)]
struct Stamped<'a, T: Serialize> {
    #[serde(flatten)]
    report: &'a T,
    pqtandem_version: &'static str,
    started_at: &'a str,
}

fn finish(report: &impl Serialize, code: i32) -> ExitCode {
    let stamped = Stamped {
        report,
        pqtandem_version: env!("CARGO_PKG_VERSION"),
        started_at: STARTED_AT.get_or_init(|| utc_timestamp(SystemTime::now())),
    };
    print(&stamped, code)
}

/// RFC 3339 UTC time to the second, for example `2026-12-12T09:30:00Z`.
fn utc_timestamp(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let (days, rest) = ((seconds / 86_400) as i64, seconds % 86_400);
    // Days since 1970-01-01 to a civil date in the proleptic Gregorian calendar.
    let shifted = days + 719_468;
    let (era, day_of_era) = (shifted.div_euclid(146_097), shifted.rem_euclid(146_097));
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

fn main() -> ExitCode {
    STARTED_AT.get_or_init(|| utc_timestamp(SystemTime::now()));
    let mut args: Vec<OsString> = env::args_os().skip(1).collect();
    let request = take_timeout(&mut args).and_then(|timeout| {
        if let Some(limit) = timeout {
            pqtandem::set_process_timeout(limit);
        }
        parse_args(args)
    });
    let request = match request {
        Ok(request) => request,
        Err(err) => {
            eprintln!("{err}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match request {
        Request::Catalog => return print(&catalog(), 0),
        Request::ProbeOqs { python, args } => {
            return external_cli::finish("probe-oqs", external_cli::oqs(&python, &args));
        }
        Request::Stateful { jdk, jar } => {
            return external_cli::finish("stateful-signatures", external_cli::stateful(&jdk, &jar));
        }
        Request::JdkOpenSsl { jdk, openssl } => {
            let report = probe_jdk_openssl(&jdk, &openssl);
            return finish(&report, report.exit_code());
        }
        Request::ProbeOpenSsl {
            left,
            right,
            algorithm,
        } => {
            let mut profiles = fips_profiles();
            if let Some(name) = algorithm {
                profiles.retain(|p| p.name.eq_ignore_ascii_case(&name));
                if profiles.is_empty() {
                    eprintln!("Unknown OpenSSL test profile {name}. See pqtandem catalog.");
                    return ExitCode::from(2);
                }
            }
            let report = probe_openssl(&left, &right, &profiles);
            if report.same_executable {
                eprintln!(
                    "Both sides are the same executable file. This run is a self-test, \
                     not an exchange between two installations."
                );
            }
            return finish(&report, report.exit_code());
        }
        Request::Help => println!("{USAGE}"),
        Request::Version => println!("PQTandem {}", env!("CARGO_PKG_VERSION")),
        Request::Compare { left, right } => {
            let report = compare_jdks(&left, &right);
            return finish(&report, report.exit_code());
        }
        Request::Export { jdk, out } => {
            let report = export_case(&jdk, &out);
            return finish(&report, report.exit_code());
        }
        Request::Verify { jdk, input } => {
            let report = verify_case(&jdk, &input);
            return finish(&report, report.exit_code());
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_jdk_paths_with_spaces_in_either_flag_order() {
        let args = ["compare", "--right-jdk", "jdk B", "--left-jdk", "jdk A"];
        assert_eq!(
            parse_args(args.map(OsString::from)),
            Ok(Request::Compare {
                left: "jdk A".into(),
                right: "jdk B".into()
            })
        );
    }

    #[test]
    fn missing_values_or_duplicate_flags_are_usage_errors() {
        let examples: &[&[&str]] = &[
            &["compare", "--left-jdk", "--right-jdk", "jdk"],
            &["compare", "--left-jdk", "jdk", "--left-jdk", "duplicate"],
            &["compare", "--left-jdk", "jdk"],
            &["catalog", "anything"],
            &["probe-oqs", "--library", "liboqs.so", "--python"],
            &[
                "probe-openssl",
                "--left",
                "a",
                "--right",
                "b",
                "--algorithm",
            ],
            &[
                "probe-openssl",
                "--left",
                "a",
                "--right",
                "b",
                "--algorithm",
                "ML-KEM-512",
                "--algorithm",
                "ML-KEM-768",
            ],
        ];
        for example in examples {
            assert!(parse_args(example.iter().map(OsString::from)).is_err());
        }
    }

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn timeout_is_removed_before_the_command_options_are_read() {
        let mut args = os(&[
            "compare",
            "--left-jdk",
            "a",
            "--timeout",
            "45",
            "--right-jdk",
            "b",
        ]);
        assert_eq!(take_timeout(&mut args), Ok(Some(Duration::from_secs(45))));
        assert_eq!(
            parse_args(args),
            Ok(Request::Compare {
                left: "a".into(),
                right: "b".into()
            })
        );
        let mut untimed = os(&["compare", "--left-jdk", "a", "--right-jdk", "b"]);
        assert_eq!(take_timeout(&mut untimed), Ok(None));
    }

    #[test]
    fn timeout_needs_one_value_in_range() {
        for bad in [
            &["compare", "--timeout"][..],
            &["compare", "--timeout", "0"],
            &["compare", "--timeout", "soon"],
            &["compare", "--timeout", "86401"],
            &["compare", "--timeout", "5", "--timeout", "6"],
        ] {
            assert!(take_timeout(&mut os(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_liboqs_adapter_receives_its_own_timeout_option() {
        let mut args = os(&["probe-oqs", "--library", "liboqs.so", "--timeout", "30"]);
        assert_eq!(take_timeout(&mut args), Ok(None));
        assert_eq!(args.len(), 5);
    }

    #[test]
    fn timestamps_are_utc_calendar_dates() {
        let at = |seconds| utc_timestamp(UNIX_EPOCH + Duration::from_secs(seconds));
        assert_eq!(at(0), "1970-01-01T00:00:00Z");
        assert_eq!(at(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(at(1_797_033_600 + 86_399), "2026-12-12T23:59:59Z");
        assert_eq!(at(4_102_444_800), "2100-01-01T00:00:00Z");
    }

    #[test]
    fn parses_provider_commands_without_treating_profile_names_as_paths() {
        assert_eq!(
            parse_args(["catalog"].map(OsString::from)).unwrap(),
            Request::Catalog
        );
        let opts = [
            "probe-openssl",
            "--algorithm",
            "ML-KEM-768",
            "--right",
            "right path",
            "--left",
            "left path",
        ];
        assert_eq!(
            parse_args(opts.map(OsString::from)).unwrap(),
            Request::ProbeOpenSsl {
                left: "left path".into(),
                right: "right path".into(),
                algorithm: Some("ML-KEM-768".into())
            }
        );
    }
}
