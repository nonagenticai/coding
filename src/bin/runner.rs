//! `coding-runner` — the in-pod job executor.
//!
//! It is the ENTRYPOINT of every runner image. It takes **no arguments** in a Pod, where it works
//! in `/tmp` and empties `/tmp/src`; `--work-dir` names another directory. The job arrives in the
//! `CODING_JOB_SPEC` environment variable set by [`coding::sandbox`], and the outcome leaves as one
//! NDJSON line on stdout.
//!
//! It never talks to Kubernetes and never starts a container. Kata gives it a VM; the runner
//! only runs the fixed command plan for its kind.

use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use coding::runner::exec::{self, Cancellation};
use coding::runner::result::{RunnerResult, Status, emit};
use coding::runner::spec::{RunnerSpec, SPEC_ENV};

#[tokio::main]
async fn main() -> ExitCode {
    // Harden the runner process for same-uid readers before reading the job spec: with
    // PR_SET_DUMPABLE=0 a same-uid child cannot read `/proc/<runner>/environ` (which carries the
    // job spec and any remaining job-scoped tokens). Children also get an explicit environment
    // allowlist; this closes the `/proc` read path as well.
    process_hardening::disable_dumpable();
    let mut arguments = std::env::args().skip(1);
    let mut work_dir = PathBuf::from(exec::WORK_DIR);
    if let Some(first) = arguments.next() {
        match first.as_str() {
            // The image build's smoke test runs this without a cluster or a job.
            "--version" | "-V" => {
                println!("coding-runner {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "--help" | "-h" => {
                print_help();
                return ExitCode::SUCCESS;
            }
            "--work-dir" => {
                let (Some(dir), None) = (arguments.next(), arguments.next()) else {
                    eprintln!("coding-runner: --work-dir takes one directory");
                    return ExitCode::from(2);
                };
                work_dir = match checked_work_dir(&dir) {
                    Ok(checked) => checked,
                    Err(reason) => {
                        eprintln!("coding-runner: --work-dir {dir:?} {reason}");
                        return ExitCode::from(2);
                    }
                };
            }
            other => {
                eprintln!(
                    "coding-runner: unexpected argument {other:?}; a Pod passes the job in {SPEC_ENV}",
                );
                print_help();
                return ExitCode::from(2);
            }
        }
    }

    let spec = match RunnerSpec::from_env() {
        Ok(spec) => spec,
        Err(err) => {
            let message = err.to_string();
            let written =
                emit(&RunnerResult::new(Status::InvalidSpec, message.clone()).with_error(message));
            return outcome(written);
        }
    };

    println!("{}", coding::log_text::start_line(&spec.job_id));
    let mut cancel = match Cancellation::new() {
        Ok(cancel) => cancel,
        Err(err) => {
            let message = format!("could not subscribe to SIGTERM: {err}");
            let written =
                emit(&RunnerResult::new(Status::Failed, message.clone()).with_error(message));
            return outcome(written);
        }
    };

    let result = exec::run_in(&spec, &mut cancel, &work_dir).await;
    outcome(emit(&result))
}

/// The directory of `--work-dir`. Its `src` is emptied, so a path that can mean another place than
/// it says is refused.
fn checked_work_dir(dir: &str) -> Result<PathBuf, String> {
    let given = Path::new(dir);
    if !given.is_absolute() {
        return Err("is not an absolute path".to_owned());
    }
    if given.components().any(|part| part == Component::ParentDir) {
        return Err("contains `..`".to_owned());
    }
    // Without a trailing slash, which would make the check below follow a link.
    let path: PathBuf = given.components().collect();
    if path.parent().is_none() {
        return Err("is the root directory".to_owned());
    }
    match std::fs::symlink_metadata(&path) {
        Ok(found) if found.is_symlink() => Err("is a symbolic link".to_owned()),
        Ok(found) if !found.is_dir() => Err("is not a directory".to_owned()),
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("cannot be checked: {err}"))
        }
        _ => Ok(path),
    }
}

/// Exit 0 whenever a result line was written: a failing check is data, not a runner crash.
fn outcome(written: bool) -> ExitCode {
    if written {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn print_help() {
    println!(
        "coding-runner {version}\n\n\
         In a Pod: reads {SPEC_ENV} (JSON) and writes one line {{\"coding_result\": …}} to stdout.\n\
         \n\
         Usage:\n  \
         coding-runner                   run the job in {SPEC_ENV}\n  \
         coding-runner --work-dir <dir>  the same, in <dir> instead of /tmp; <dir>/src is emptied\n  \
         coding-runner --version         print the version (image smoke test)\n",
        version = env!("CARGO_PKG_VERSION"),
    );
}

/// Same-uid `/proc` hardening for the runner process.
///
/// The runner executes repository-controlled children as the same uid. Without
/// `PR_SET_DUMPABLE=0` a child can read `/proc/<runner-pid>/environ` and recover the job spec or
/// any token the runner holds. Setting the process non-dumpable makes those proc entries owned by
/// root and inaccessible to the same-uid child; it is set once at startup, best effort.
#[cfg(target_os = "linux")]
mod process_hardening {
    use std::os::raw::c_int;

    #[cfg(test)]
    const PR_GET_DUMPABLE: c_int = 3;
    const PR_SET_DUMPABLE: c_int = 4;

    unsafe extern "C" {
        fn prctl(option: c_int, ...) -> c_int;
    }

    pub(super) fn disable_dumpable() {
        // SAFETY: `prctl(PR_SET_DUMPABLE, 0)` takes integer option/argument values only and does
        // not dereference pointers; the call is Linux-specific and has no memory side effects.
        let _status = unsafe { prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) };
    }

    #[cfg(test)]
    pub(super) fn dumpable() -> c_int {
        // SAFETY: `prctl(PR_GET_DUMPABLE)` only reads process state and takes no pointers.
        unsafe { prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) }
    }
}

#[cfg(not(target_os = "linux"))]
mod process_hardening {
    pub(super) fn disable_dumpable() {}
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #[test]
    fn runner_sets_dumpable_zero() {
        super::process_hardening::disable_dumpable();
        assert_eq!(super::process_hardening::dumpable(), 0);
    }
}
