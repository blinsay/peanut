mod sbpl;

use std::ffi::{CStr, CString};
use std::fmt::Write;
use std::{io, ptr};
use std::{os::unix::process::CommandExt, process::Command};

use anyhow::Context;
use clap::Parser;

use crate::sbpl::{FileFilter, MachFilter, SysctlFilter};

/// pnut is a low-level macos sandboxing tool.
///
/// It works by generating a macOS Seatbelt policy, modifying the current
/// command's environment, sandboxing itself, and calling execvp() to run the
/// command inside the sandbox.
///
/// pnut is not as low-level as writing sbpl yourself, and allows some amount of
/// DWIM commands without understanding the seatbelt lisp. However, it does not
/// come with any reusable policy - to sandbox an application you still need a
/// low-level understanding of your application, macos, and how to debug it.
///
/// When specifying arguments to pnut, you specify a filter. Filters are either
/// literal arguments or label-prefixed arguments like `subpath:/usr/lib`.
///
/// * File filters - Arguments that accept a file (like allow-ro or deny-rw)
///   will treat any given path as a literal path, with no interpretation or
///   shell expansion. To allow a subpath or a regex match instead, prefix
///   the argument with the `subpath:` or `regex:` labels. For example,
///   `--allow-ro subpath:/usr/lib` would allow read-only access to any
///   subpath of /usr/lib. Not specifying a prefix is equivalent to
///   specifying `literal:/some/path`.
///
/// * Sysctl filters - When allowing sysctls, a sysctl name can be specified
///   with no label, or a regex can be used by prefixing the name with `regex:`.
///
/// * Mach filters - Mach lookups can be allowed based on a global name (the
///   default), a local name, or a regex. Use `global:`, `local:`, `global-regex:`
///   or `local-regex:` to specify.
#[derive(Debug, Parser)]
struct Args {
    /// Dump the generated seatbelt policy to stdout instead of execing the program.
    ///
    /// The generated policy should reflect most of the behavior of the sandbox
    /// the program will execute in, but notably will not include the
    /// environment or the path to the executable resolved by execvp.
    #[clap(long)]
    dump_policy: bool,

    /// Clear the environment before executing the program.
    #[clap(long)]
    clear_env: bool,

    /// Set an environment variable. Values must be of the form FOO=bar.
    #[clap(long)]
    set_env: Vec<String>,

    #[clap(flatten)]
    sandbox: SandboxArgs,

    #[clap(hide = true)]
    cmd: String,

    #[clap(hide_short_help = true, hide_long_help = true)]
    args: Vec<String>,
}

#[derive(Debug, clap::Args)]
struct SandboxArgs {
    /// Allow the process to fork. Disabled by default.
    #[clap(long)]
    allow_fork: bool,

    /// Allow the process to create and access a tty. Allows both modifying an
    /// existing tty and creating a new one with openpty().
    #[clap(long)]
    allow_tty: bool,

    /// Allow read-only access to a file filter.
    #[clap(long)]
    allow_ro: Vec<FileFilter>,

    /// Allow read-write access to a file filter.
    #[clap(long)]
    allow_rw: Vec<FileFilter>,

    /// Deny all access to a file filter.
    #[clap(long)]
    deny_rw: Vec<FileFilter>,

    /// Allow a sysctl read based on the filter.
    #[clap(long)]
    allow_sysctl_read: Vec<SysctlFilter>,

    /// Allow a sysctl write based on the filter.
    #[clap(long)]
    allow_sysctl_write: Vec<SysctlFilter>,

    /// Allow a mach lookup with a filter.
    #[clap(long)]
    allow_mach_lookup: Vec<MachFilter>,

    /// Enable all network access.
    #[clap(long, conflicts_with = "deny_network")]
    allow_network: bool,

    /// Disable all network access.
    #[clap(long, conflicts_with = "allow_network")]
    deny_network: bool,
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("peanut is a macos-only tool");
    std::process::exit(1);
}

#[cfg(target_os = "macos")]
fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    let policy = build_policy(args.sandbox);
    let policy = fmt_policy(BASE_POLICY, &policy);

    if args.dump_policy {
        println!("{policy}");
        return Ok(());
    }

    let mut cmd = Command::new(args.cmd);
    cmd.args(args.args);

    if args.clear_env {
        cmd.env_clear();
    }
    for arg in args.set_env {
        let (k, v) = match arg.split_once('=') {
            Some((k, v)) => (k, v),
            None => anyhow::bail!("env values must be of the form KEY=value. '{arg}' is invalid"),
        };
        cmd.env(k, v);
    }

    // todo: not safe to unwrap if we're provided a base profile
    let policy = CString::new(policy).unwrap();
    unsafe {
        cmd.pre_exec(move || apply_policy(&policy));
    }

    Err(cmd.exec()).context("exec failed")
}

/// Apply a sandbox policy to the current process using `sandbox_init`.
///
/// # Safety
///
/// `policy` must be a valid NUL-terminated C string containing a syntactically
/// correct SBPL policy. This calls the macOS `sandbox_init` FFI function.
pub unsafe fn apply_policy(policy: &CStr) -> std::io::Result<()> {
    let mut err: *mut i8 = ptr::null_mut();

    // safety: calling a macos platform api
    let res = unsafe { sandbox_init(policy.as_ptr(), 0, &mut err) };

    if res == 0 {
        Ok(())
    } else {
        let msg = if err.is_null() {
            "sandbox_init failed with an unknown error".to_string()
        } else {
            // safety: err is a c string allocated by sandbox_init
            unsafe { CStr::from_ptr(err) }.to_string_lossy().to_string()
        };
        Err(io::Error::other(msg))
    }
}

unsafe extern "C" {
    fn sandbox_init(profile: *const i8, flags: u64, errorbuf: *mut *mut i8) -> i32;

    // TODO: we could also free the error if sandbox_init fails, but we're just
    // letting the program crash and freeing memory that way instead.
    //
    // fn sandbox_free_error(errorbuf: *mut i8);
}

fn fmt_policy(base_policy: &str, policies: &[sbpl::Expr]) -> String {
    // allocate enough for the base policy and 16 bytes per extra policy. this
    // is probably not enough but it's a starting guess.
    let mut buf = String::with_capacity(base_policy.len() + policies.len() * 16);

    writeln!(&mut buf, "{base_policy}").unwrap();

    writeln!(&mut buf, ";; --- peanut generated policy ---").unwrap();
    for policy in policies {
        writeln!(&mut buf, "{policy}").unwrap();
        writeln!(&mut buf).unwrap();
    }

    buf.shrink_to_fit();
    buf
}

fn build_policy(args: SandboxArgs) -> Vec<sbpl::Expr> {
    let mut policy_exprs = vec![];

    // forking and execing
    //
    // we're always going to allow the process to exec, because otherwise we
    // can't exec the child. it's unclear if this should be in the base policy
    // and we should just make it clear that you HAVE to allow this in the base
    // policy, or we should always inject it here.
    policy_exprs.push(sbpl::expr!("allow", "process-exec*"));
    if args.allow_fork {
        policy_exprs.push(sbpl::expr!("allow", "process-fork"));
    }

    // mach lookups
    policy_exprs.push(sbpl::expr_append!(
        sbpl::expr!("allow", "mach-lookup"),
        args.allow_mach_lookup
    ));

    // allow using a tty. allows both a static existing pty and a dynamic pty
    // created with openpty()
    //
    // inspired by the seatbelt policy in Codex and in Apple's com.apple.neagent
    // system profile.
    if args.allow_tty {
        // allow openpty
        policy_exprs.push(sbpl::expr!("allow", "pseudo-tty"));
        policy_exprs.push(sbpl::expr!(
            "allow",
            "file-read*",
            "file-ioctl",
            FileFilter::Literal("/dev/ptmx".to_string()),
        ));
        policy_exprs.push(sbpl::expr!(
            "allow",
            "file-read*",
            "file-write*",
            sbpl::expr!(
                "require-all",
                sbpl::expr_regex!("^/dev/ttys[0-9]*"),
                sbpl::expr!("extension", sbpl::Atom::str("com.apple.sandbox.pty"))
            )
        ));

        // ptys created before the policy was applied
        policy_exprs.push(sbpl::expr!(
            "allow",
            "file-ioctl",
            sbpl::expr_regex!("^/dev/ttys[0-9]+")
        ));
    }

    // sysctls
    policy_exprs.push(sbpl::expr_append!(
        sbpl::expr!("allow", "sysctl-read"),
        args.allow_sysctl_read
    ));
    policy_exprs.push(sbpl::expr_append!(
        sbpl::expr!("allow", "sysctl-write"),
        args.allow_sysctl_write
    ));

    // file access
    policy_exprs.push(sbpl::expr_append!(
        sbpl::expr!("allow", "file-read*"),
        args.allow_ro
    ));
    policy_exprs.push(sbpl::expr_append!(
        sbpl::expr!("allow", "file-read*", "file-write*"),
        args.allow_rw,
    ));
    policy_exprs.push(sbpl::expr_append!(
        sbpl::expr!("deny", "file-read*", "file-write*"),
        args.deny_rw,
    ));

    // network access
    if args.allow_network {
        policy_exprs.push(sbpl::expr!("allow", "network*"));
    } else if args.deny_network {
        policy_exprs.push(sbpl::expr!("deny", "network*"));
    }

    policy_exprs
}

const BASE_POLICY: &str = r#";; peanut base policy
(version 1)

;; deny the world
(deny default)

;; in /System/Library/Sandbox/Profiles/system.sb there is a comment
;; that says this is necessary for all processes to get their current
;; working directory. this appears to be true even for programs that
;; never call getcwd explicitly.
(allow file-read* file-test-existence
       (literal "/"))
"#;
