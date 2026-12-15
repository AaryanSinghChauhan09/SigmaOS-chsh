// SPDX-License-Identifier: GPL-3.0-or-later
//! CLI for the SigmaOS `chsh` port — faithful to shadow(1) chsh:
//! process_root_flag(-R) pre-scan, permuting getopt_long("hR:s:"),
//! user lookup, check_perms (uid match, restricted shell, PAM),
//! interactive Login Shell prompt, field validation, and the pwio
//! /etc/passwd update. Diagnostics use basename(argv[0]) for shadow's
//! own messages and argv[0] verbatim for getopt's.

use sigmaos_chsh::*;
use std::ffi::OsString;
use std::process::ExitCode;

const OPTSTRING: &str = "hR:s:";
const PROG_FALLBACK: &str = "chsh";

struct LongOpt {
    name: &'static str,
    val: char,
    has_arg: bool,
}

const LONGOPTS: &[LongOpt] = &[
    LongOpt {
        name: "help",
        val: 'h',
        has_arg: false,
    },
    LongOpt {
        name: "root",
        val: 'R',
        has_arg: true,
    },
    LongOpt {
        name: "shell",
        val: 's',
        has_arg: true,
    },
];

fn argv0() -> String {
    std::env::args()
        .next()
        .unwrap_or_else(|| PROG_FALLBACK.to_string())
}

fn prog() -> String {
    basename(&argv0())
}

const E_USAGE: i32 = 2;
const E_SUCCESS: i32 = 0;

fn usage(status: i32) -> ! {
    let text = format!(
        "Usage: {} [options] [LOGIN]\n\nOptions:\n\
         \x20 -h, --help                    display this help message and exit\n\
         \x20 -R, --root CHROOT_DIR         directory to chroot into\n\
         \x20 -s, --shell SHELL             new login shell for the user account\n\n",
        prog()
    );
    if status == E_SUCCESS {
        print!("{text}");
    } else {
        eprint!("{text}");
    }
    std::process::exit(status);
}

/// glibc getopt_long diagnostic + '?' return emulation.
fn getopt_error(msg: &str) -> ! {
    // getopt prints to stderr with argv[0] verbatim, then returns '?'
    // and the caller runs usage(E_USAGE). We print here and exit via
    // the caller path — return is impossible, so exit directly after
    // printing usage ourselves? No: caller prints usage. Use a sentinel.
    eprintln!("{}: {}", argv0(), msg);
    usage(E_USAGE);
}

struct Parsed {
    sflg: bool,
    loginsh: String,
    operands: Vec<OsString>,
}

/// getopt_long(argc, argv, "hR:s:") with permutation.
fn parse_args(args: &[OsString]) -> Parsed {
    let mut p = Parsed {
        sflg: false,
        loginsh: String::new(),
        operands: Vec::new(),
    };
    let mut i = 0;
    let mut end_opts = false;
    while i < args.len() {
        let arg = args[i].to_string_lossy().into_owned();
        if end_opts || !arg.starts_with('-') || arg == "-" {
            p.operands.push(args[i].clone());
            i += 1;
            continue;
        }
        if arg == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (name, attached) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (long, None),
            };
            let matches: Vec<&LongOpt> = LONGOPTS
                .iter()
                .filter(|lo| lo.name.starts_with(name))
                .collect();
            let lo = if matches.len() == 1 {
                matches[0]
            } else if matches.is_empty() {
                getopt_error(&format!("unrecognized option '--{long}'"));
            } else if let Some(exact) = matches.iter().find(|lo| lo.name == name) {
                exact
            } else {
                let list = matches
                    .iter()
                    .map(|lo| format!("'--{}'", lo.name))
                    .collect::<Vec<_>>()
                    .join(" ");
                getopt_error(&format!(
                    "option '--{long}' is ambiguous; possibilities: {list}"
                ));
            };
            let mut optarg: Option<String> = attached;
            if lo.has_arg {
                if optarg.is_none() {
                    if i + 1 < args.len() {
                        i += 1;
                        optarg = Some(args[i].to_string_lossy().into_owned());
                    } else {
                        getopt_error(&format!("option '--{}' requires an argument", lo.name));
                    }
                }
            } else if optarg.is_some() {
                getopt_error(&format!("option '--{}' doesn't allow an argument", lo.name));
            }
            apply_long(&mut p, lo.val, optarg);
        } else {
            // short option cluster; an option with a required arg takes
            // the rest of the cluster or the next argv element.
            let chars: Vec<char> = arg[1..].chars().collect();
            let mut j = 0;
            while j < chars.len() {
                let c = chars[j];
                let spec = OPTSTRING.find(c);
                if spec.is_none() {
                    getopt_error(&format!("invalid option -- '{c}'"));
                }
                let needs_arg = OPTSTRING.as_bytes()[spec.unwrap() + 1] == b':';
                let mut optarg: Option<String> = None;
                if needs_arg {
                    if j + 1 < chars.len() {
                        optarg = Some(chars[j + 1..].iter().collect());
                        j = chars.len();
                    } else if i + 1 < args.len() {
                        i += 1;
                        optarg = Some(args[i].to_string_lossy().into_owned());
                    } else {
                        getopt_error(&format!("option requires an argument -- '{c}'"));
                    }
                }
                apply_short(&mut p, c, optarg);
                j += 1;
            }
        }
        i += 1;
    }
    p
}

fn apply_long(p: &mut Parsed, val: char, optarg: Option<String>) {
    match val {
        'h' => usage(E_SUCCESS),
        'R' => {} // no-op; already handled by process_root_flag
        's' => {
            p.sflg = true;
            let mut s = optarg.unwrap_or_default();
            // STRFCPY(loginsh, optarg): fixed BUFSIZ buffer truncation.
            s.truncate(8191);
            p.loginsh = s;
        }
        _ => unreachable!(),
    }
}

fn apply_short(p: &mut Parsed, c: char, optarg: Option<String>) {
    apply_long(p, c, optarg)
}

fn main() -> ExitCode {
    sanitize_env();
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();

    // process_root_flag("-R", argc, argv) — raw argv scan, before getopt.
    process_root_flag("-R", &args);

    let amroot = unsafe { libc::getuid() } == 0;

    let parsed = parse_args(&args);

    // argc > optind + 1 -> usage(E_USAGE)
    if parsed.operands.len() > 1 {
        usage(E_USAGE);
    }

    let (user, pw) = if let Some(u) = parsed.operands.first() {
        let name = u.to_string_lossy().into_owned();
        match xgetpwnam(&name) {
            Some(p) => (name, p),
            None => {
                eprintln!("{}: user '{}' does not exist", prog(), name);
                return exit_with(1);
            }
        }
    } else {
        match get_my_pwent() {
            Some(p) => {
                let n = p.name.clone();
                (n, p)
            }
            None => {
                eprintln!("{}: Cannot determine your user name.", prog());
                return exit_with(1);
            }
        }
    };

    // check_perms()
    if !amroot && pw.uid != unsafe { libc::getuid() } {
        eprintln!("You may not change the shell for '{}'.", pw.name);
        return exit_with(1);
    }
    if !amroot && is_restricted_shell(&pw.shell) {
        eprintln!("You may not change the shell for '{}'.", pw.name);
        return exit_with(1);
    }
    if let Err(code) = pam_check_perms(&prog()) {
        return exit_with(code);
    }

    // login shell: from passwd or -s
    let mut loginsh = if parsed.sflg {
        parsed.loginsh.clone()
    } else {
        // STRFCPY(loginsh, pw->pw_shell) into BUFSIZ buffer.
        let mut s = pw.shell.clone();
        s.truncate(8191);
        s
    };

    if !parsed.sflg {
        println!("Changing the login shell for {}", user);
        // new_fields(): prompt then change_field on loginsh
        println!("Enter the new value, or press ENTER for the default");
        change_field(&mut loginsh, "Login Shell");
    }

    if valid_field(&loginsh, ":,=\n") != 0 {
        eprintln!("{}: Invalid entry: {}", prog(), loginsh);
        return exit_with(1);
    }
    if !amroot
        && (is_restricted_shell(&loginsh)
            || unsafe { libc::access(cstr(&loginsh).as_ptr(), libc::X_OK) } != 0)
    {
        eprintln!("{}: {} is an invalid shell", prog(), loginsh);
        return exit_with(1);
    }
    if unsafe { libc::access(cstr(&loginsh).as_ptr(), libc::F_OK) } != 0 {
        eprintln!("{}: Warning: {} does not exist", prog(), loginsh);
    } else if unsafe { libc::access(cstr(&loginsh).as_ptr(), libc::X_OK) } != 0 {
        eprintln!("{}: Warning: {} is not executable", prog(), loginsh);
    }

    // update_shell()
    unsafe {
        if libc::setuid(0) != 0 {
            eprintln!("Cannot change ID to root.");
            return exit_with(1);
        }
    }
    // pwd_init(): ignore signals, unlimited rlimits, umask 0
    unsafe {
        libc::signal(libc::SIGALRM, libc::SIG_IGN);
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        libc::signal(libc::SIGINT, libc::SIG_IGN);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        libc::signal(libc::SIGQUIT, libc::SIG_IGN);
        libc::signal(libc::SIGTERM, libc::SIG_IGN);
        libc::signal(libc::SIGTSTP, libc::SIG_IGN);
        libc::signal(libc::SIGTTOU, libc::SIG_IGN);
        libc::umask(0);
    }

    if pw_lock().is_err() {
        eprintln!("{}: cannot lock {}; try again later.", prog(), PASSWD_FILE);
        return exit_with(1);
    }
    let mut db = match PwDb::open_write() {
        Some(d) => d,
        None => {
            eprintln!("{}: cannot open {}", prog(), PASSWD_FILE);
            db_unlock_quiet();
            return exit_with(1);
        }
    };
    if db.locate(&user).is_none() {
        eprintln!(
            "{}: user '{}' does not exist in {}",
            prog(),
            user,
            PASSWD_FILE
        );
        db_unlock_quiet();
        return exit_with(1);
    }
    if db.replace(&user, &loginsh).is_none() {
        eprintln!(
            "{}: failed to prepare the new {} entry '{}'",
            prog(),
            PASSWD_FILE,
            user
        );
        db_unlock_quiet();
        return exit_with(1);
    }
    if !db.close() {
        eprintln!(
            "{}: failure while writing changes to {}",
            prog(),
            PASSWD_FILE
        );
        db_unlock_quiet();
        return exit_with(1);
    }
    db.unlock();
    pw_unlock();
    exit_with(E_SUCCESS)
}

fn db_unlock_quiet() {
    pw_unlock();
}
