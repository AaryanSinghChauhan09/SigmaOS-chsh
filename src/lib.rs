// SPDX-License-Identifier: GPL-3.0-or-later
//! SigmaOS-chsh core library — faithful port of shadow(1) chsh:
//! env sanitization, -R/--root chroot handling, getpwnam/getpwuid lookup,
//! /etc/shells membership, PAM authentication, interactive shell prompt,
//! field validation, and the pwio /etc/passwd update machinery
//! (lock file protocol, backup, atomic rename).

use std::ffi::{CStr, CString, OsString};
use std::io::{Read, Write};

use std::path::Path;
use std::process::ExitCode;

pub const PASSWD_FILE: &str = "/etc/passwd";
pub const SHELLS_FILE: &str = "/etc/shells";
const E_BAD_ARG: i32 = 3;
const E_NOPERM: i32 = 1;

// ---------------------------------------------------------------------------
// Program identity / environment
// ---------------------------------------------------------------------------

/// Basename(): strip directory portion (and trailing slashes are kept
/// verbatim like shadow's implementation).
pub fn basename(path: &str) -> String {
    match path.rfind('/') {
        Some(i) if i > 0 => path[i + 1..].to_string(),
        Some(_) => path[1..].to_string(),
        None => path.to_string(),
    }
}

/// sanitize_env(): drop forbidden-prefixed variables and slash-bearing
/// LC_*/LANG*/LANGUAGE* entries from the process environment.
pub fn sanitize_env() {
    let forbid = [
        "_RLD_=",
        "BASH_ENV=",
        "ENV=",
        "IFS=",
        "KRB_CONF=",
        "LD_",
        "LIBPATH=",
        "MAIL=",
        "NLSPATH=",
        "PATH=",
        "SHELL=",
        "SHLIB_PATH=",
        "HOME=",
    ];
    let noslash = ["LANG=", "LANGUAGE=", "LC_"];
    let keys: Vec<OsString> = std::env::vars_os().map(|(k, _)| k).collect();
    for k in keys {
        let s = k.to_string_lossy();
        let kv = format!("{}=", s);
        if forbid.iter().any(|p| kv.starts_with(p)) {
            unsafe { libc::unsetenv(cstr(&kv).as_ptr()) };
            continue;
        }
        if noslash.iter().any(|p| kv.starts_with(p)) && s.contains('/') {
            unsafe { libc::unsetenv(cstr(&kv).as_ptr()) };
        }
    }
}

pub fn cstr(s: &str) -> CString {
    CString::new(s).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// passwd database access (NSS via libc)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Passwd {
    pub name: String,
    pub passwd: String,
    pub uid: u32,
    pub gid: u32,
    pub gecos: String,
    pub dir: String,
    pub shell: String,
}

unsafe fn field_str(p: *const libc::c_char) -> String {
    if p.is_null() {
        String::new()
    } else {
        CStr::from_ptr(p).to_string_lossy().into_owned()
    }
}

unsafe fn pw_dup(pw: *const libc::passwd) -> Option<Passwd> {
    if pw.is_null() {
        return None;
    }
    Some(Passwd {
        name: field_str((*pw).pw_name),
        passwd: field_str((*pw).pw_passwd),
        uid: (*pw).pw_uid,
        gid: (*pw).pw_gid,
        gecos: field_str((*pw).pw_gecos),
        dir: field_str((*pw).pw_dir),
        shell: field_str((*pw).pw_shell),
    })
}

/// xgetpwnam(): getpwnam_r loop, NULL on failure.
pub fn xgetpwnam(name: &str) -> Option<Passwd> {
    let c = cstr(name);
    unsafe {
        let mut pw: libc::passwd = std::mem::zeroed();
        let mut buf = vec![0u8; 1024];
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        loop {
            let rc = libc::getpwnam_r(
                c.as_ptr(),
                &mut pw,
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
                &mut result,
            );
            if rc == libc::ERANGE {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            if rc == 0 && !result.is_null() {
                return pw_dup(result);
            }
            return None;
        }
    }
}

/// xgetpwuid(): getpwuid_r loop, NULL on failure.
pub fn xgetpwuid(uid: u32) -> Option<Passwd> {
    unsafe {
        let mut pw: libc::passwd = std::mem::zeroed();
        let mut buf = vec![0u8; 1024];
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        loop {
            let rc = libc::getpwuid_r(
                uid,
                &mut pw,
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
                &mut result,
            );
            if rc == libc::ERANGE {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            if rc == 0 && !result.is_null() {
                return pw_dup(result);
            }
            return None;
        }
    }
}

/// getlogin(3): login name of the session leader, or NULL.
pub fn getlogin_name() -> Option<String> {
    unsafe {
        let p = libc::getlogin();
        if p.is_null() {
            None
        } else {
            let s = CStr::from_ptr(p).to_string_lossy().into_owned();
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        }
    }
}

/// get_my_pwent(): getlogin() name whose uid matches ruid, else ruid.
pub fn get_my_pwent() -> Option<Passwd> {
    let ruid = unsafe { libc::getuid() };
    if let Some(name) = getlogin_name() {
        if let Some(pw) = xgetpwnam(&name) {
            if pw.uid == ruid {
                return Some(pw);
            }
        }
    }
    xgetpwuid(ruid)
}

// ---------------------------------------------------------------------------
// /etc/shells
// ---------------------------------------------------------------------------

mod shell_ffi {
    use std::ffi::c_char;
    unsafe extern "C" {
        pub fn setusershell();
        pub fn getusershell() -> *mut c_char;
        pub fn endusershell();
        pub fn lckpwdf() -> i32;
        pub fn ulckpwdf();
    }
}

/// shell_is_listed(): getusershell() membership in /etc/shells.
pub fn shell_is_listed(sh: &str) -> bool {
    unsafe {
        shell_ffi::setusershell();
        let mut found = false;
        loop {
            let p = shell_ffi::getusershell();
            if p.is_null() {
                break;
            }
            if CStr::from_ptr(p).to_bytes() == sh.as_bytes() {
                found = true;
                break;
            }
        }
        shell_ffi::endusershell();
        found
    }
}

/// is_restricted_shell(): shells not in /etc/shells are restricted.
pub fn is_restricted_shell(sh: &str) -> bool {
    !shell_is_listed(sh)
}

// ---------------------------------------------------------------------------
// field validation / interactive edit
// ---------------------------------------------------------------------------

/// valid_field(): -1 illegal chars, 1 non-printable, 0 ok.
pub fn valid_field(field: &str, illegal: &str) -> i32 {
    if field.is_empty() && field.is_empty() {
        // NULL check is meaningless for &str; empty string is valid here.
    }
    for c in field.chars() {
        if illegal.contains(c) {
            return -1;
        }
    }
    for c in field.chars() {
        if (c as u32) < 0x20 || (c as u32) == 0x7f {
            return 1;
        }
    }
    0
}

/// change_field(): prompt "\tPROMPT [value]: ", read a line, trim and
/// copy into buf when non-empty. maxsize capped at 200 like the C code.
pub fn change_field(buf: &mut String, prompt: &str) {
    let maxsize = buf.len().min(200);
    print!("\t{prompt} [{buf}]: ");
    let _ = std::io::stdout().flush();
    // fgets(newf, maxsize): accumulate until '\n', EOF, or maxsize-1 bytes.
    let mut newf: Vec<u8> = Vec::with_capacity(maxsize);
    let mut chunk = [0u8; 256];
    loop {
        if newf.len() + 1 >= maxsize {
            break;
        }
        let want = (maxsize - 1 - newf.len()).min(chunk.len());
        match std::io::stdin().read(&mut chunk[..want]) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                newf.extend_from_slice(&chunk[..n]);
                if newf.contains(&b'\n') {
                    break;
                }
            }
        }
    }
    let nl = match newf.iter().position(|&b| b == b'\n') {
        Some(i) => i,
        None => return,
    };
    let mut line: Vec<u8> = newf[..nl].to_vec();
    // Trim trailing isspace, then leading isspace (C order: trailing
    // first via backwards scan, then leading).
    while let Some(&b) = line.last() {
        if (b as char).is_whitespace() {
            line.pop();
        } else {
            break;
        }
    }
    let mut start = 0;
    while start < line.len() && (line[start] as char).is_whitespace() {
        start += 1;
    }
    line.drain(..start);
    if line.is_empty() {
        return;
    }
    *buf = String::from_utf8_lossy(&line).into_owned();
}

// ---------------------------------------------------------------------------
// pwio: /etc/passwd update machinery (shadow commonio)
// ---------------------------------------------------------------------------

const PASSWD_ENTRY_MAX_LENGTH: usize = 2048; // generous upper bound

/// sgetpwent(): parse one /etc/passwd line into a Passwd. Returns None
/// for malformed lines (wrong field count, bad uid/gid).
pub fn sgetpwent(line: &str) -> Option<Passwd> {
    if line.len() >= PASSWD_ENTRY_MAX_LENGTH {
        eprintln!("chsh: Too long passwd entry encountered, file corruption?");
        return None;
    }
    let fields: Vec<&str> = line.split(':').collect();
    // C loop requires exactly NFIELDS (7) fields: 6 colons.
    if fields.len() != 7 || fields[2].is_empty() || fields[3].is_empty() {
        return None;
    }
    let uid = parse_uid(fields[2])?;
    let gid = parse_uid(fields[3])?;
    Some(Passwd {
        name: fields[0].to_string(),
        passwd: fields[1].to_string(),
        uid,
        gid,
        gecos: fields[4].to_string(),
        dir: fields[5].to_string(),
        shell: fields[6].to_string(),
    })
}

fn parse_uid(s: &str) -> Option<u32> {
    // get_uid(): strtoll base 10, whole string, in uid_t range.
    if s.is_empty()
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'-' || b == b'+')
    {
        return None;
    }
    let v: i64 = s.parse().ok()?;
    if v < 0 || v > u32::MAX as i64 {
        return None;
    }
    Some(v as u32)
}

/// passwd_put(): glibc putpwent() format.
fn passwd_put(pw: &Passwd) -> String {
    format!(
        "{}:{}:{}:{}:{}:{}:{}\n",
        pw.name, pw.passwd, pw.uid, pw.gid, pw.gecos, pw.dir, pw.shell
    )
}

fn passwd_valid(pw: &Passwd) -> bool {
    pw.uid != u32::MAX
        && valid_field(&pw.name, ":\n") != -1
        && valid_field(&pw.passwd, ":\n") != -1
        && valid_field(&pw.gecos, ":\n") != -1
        && valid_field(&pw.dir, ":\n") != -1
        && valid_field(&pw.shell, ":\n") != -1
        && pw.name.len() + pw.passwd.len() + pw.gecos.len() + pw.dir.len() + pw.shell.len() + 100
            <= PASSWD_ENTRY_MAX_LENGTH
}

#[derive(Clone)]
struct Entry {
    line: Option<String>, // raw line without '\n' (None for new entries)
    pw: Option<Passwd>,   // parsed entry (None for NIS/unparseable lines)
    changed: bool,
}

pub struct PwDb {
    entries: Vec<Entry>,
    changed: bool,
}

impl PwDb {
    /// commonio_open(O_CREAT|O_RDWR): parses every line; NIS (+/-) and
    /// unparseable lines keep raw text only. Err(()) on open failure.
    pub fn open_write() -> Option<PwDb> {
        let data = match std::fs::read(PASSWD_FILE) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(_) => return None,
        };
        let mut entries = Vec::new();
        if data.is_empty() {
            return Some(PwDb {
                entries,
                changed: false,
            });
        }
        for raw in data.split(|&b| b == b'\n') {
            let line = String::from_utf8_lossy(raw).into_owned();
            let nis = line.starts_with('+') || line.starts_with('-');
            let pw = if nis { None } else { sgetpwent(&line) };
            entries.push(Entry {
                line: Some(line),
                pw,
                changed: false,
            });
        }
        // split() on trailing '\n' yields a final empty piece — C fgets
        // never produces a phantom empty line.
        if data.last() == Some(&b'\n') {
            entries.pop();
        }
        Some(PwDb {
            entries,
            changed: false,
        })
    }

    /// pw_locate(): first entry whose parsed name matches.
    pub fn locate(&self, name: &str) -> Option<Passwd> {
        self.entries
            .iter()
            .find_map(|e| e.pw.as_ref().filter(|p| p.name == name).cloned())
    }

    /// Replace the located entry's passwd data (pw_update core).
    /// Prints the duplicate-entry diagnostic itself like commonio_update.
    pub fn replace(&mut self, user: &str, newshell: &str) -> Option<()> {
        let mut newpw = self.locate(user)?;
        newpw.shell = newshell.to_string();
        if !passwd_valid(&newpw) {
            return None;
        }
        // commonio_update(): duplicate names are an error (message to
        // stderr), then the caller reports the prepare failure.
        let matches = self
            .entries
            .iter()
            .filter(|e| e.pw.as_ref().is_some_and(|p| p.name == user))
            .count();
        if matches > 1 {
            eprintln!(
                "Multiple entries named '{}' in {}. Please fix this with pwck or grpck.",
                user, PASSWD_FILE
            );
            return None;
        }
        for e in &mut self.entries {
            if let Some(p) = &e.pw {
                if p.name == user {
                    e.pw = Some(newpw);
                    e.changed = true;
                    self.changed = true;
                    return Some(());
                }
            }
        }
        // not found -> insert before first NIS entry (KEEP_NIS_AT_END)
        let pos = self
            .entries
            .iter()
            .position(|e| {
                e.line
                    .as_deref()
                    .is_some_and(|l| l.starts_with('+') || l.starts_with('-'))
            })
            .unwrap_or(self.entries.len());
        self.entries.insert(
            pos,
            Entry {
                line: None,
                pw: Some(newpw),
                changed: true,
            },
        );
        self.changed = true;
        Some(())
    }

    /// commonio_close(): if changed, write backup + new file + rename.
    /// Returns false on any write/rename failure.
    pub fn close(&mut self) -> bool {
        if !self.changed {
            return true;
        }
        // Backup: copy of the ORIGINAL file (we never modified it).
        let backup = format!("{PASSWD_FILE}-");
        if let Ok(data) = std::fs::read(PASSWD_FILE) {
            let _ = std::fs::write(&backup, &data);
        }
        // Write new file to passwd+ then rename.
        let tmp = format!("{PASSWD_FILE}+");
        let mut out = Vec::new();
        for e in &self.entries {
            if e.changed {
                if let Some(p) = &e.pw {
                    out.extend_from_slice(passwd_put(p).as_bytes());
                    continue;
                }
            }
            if let Some(l) = &e.line {
                out.extend_from_slice(l.as_bytes());
                out.push(b'\n');
            }
        }
        std::fs::write(&tmp, &out).is_ok() && {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644));
            }
            lrename(&tmp, PASSWD_FILE).is_ok()
        }
    }

    pub fn unlock(&self) {
        let lock = format!("{PASSWD_FILE}.lock");
        let _ = std::fs::remove_file(lock);
    }

    pub fn is_changed(&self) -> bool {
        self.changed
    }
}

fn err_text(e: &std::io::Error) -> String {
    // strerror() text without the Rust "(os error N)" suffix.
    let msg = e.to_string();
    msg.split(" (os error").next().unwrap_or(&msg).to_string()
}

/// lrename(): rename old->new; if new is a symlink, rename onto its
/// resolved target instead.
fn lrename(old: &str, new: &str) -> std::io::Result<()> {
    let target = Path::new(new);
    let dest = if target
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        std::fs::canonicalize(target).unwrap_or_else(|_| Path::new(new).to_path_buf())
    } else {
        Path::new(new).to_path_buf()
    };
    std::fs::rename(old, dest)
}

// ---------------------------------------------------------------------------
// pw_lock protocol (commonio_lock / do_lock_file)
// ---------------------------------------------------------------------------

/// Acquire the passwd lock. Uses lckpwdf() when available, then the
/// /etc/passwd.<pid> -> /etc/passwd.lock hardlink protocol with up to
/// 15 retries (1s apart). Returns Err on failure.
pub fn pw_lock() -> Result<(), String> {
    // lckpwdf() path: only on first lock.
    let lck_failed = unsafe { shell_ffi::lckpwdf() } == -1;
    if lck_failed {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("chsh: Permission denied.");
        }
        return Err("lckpwdf".to_string());
    }
    let file = format!("{PASSWD_FILE}.{}", std::process::id());
    let lock = format!("{PASSWD_FILE}.lock");
    for i in 0..15 {
        if i > 0 {
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        if do_lock_file(&file, &lock, i == 14)? {
            return Ok(());
        }
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("chsh: Permission denied.");
            return Err("lock".to_string());
        }
    }
    Err("lock".to_string())
}

/// do_lock_file(): create `file` containing the pid, hardlink to `lock`.
/// On contention, steal the lock if the recorded pid is dead.
fn do_lock_file(file: &str, lock: &str, log: bool) -> Result<bool, String> {
    let pid = std::process::id().to_string();
    if let Err(e) = std::fs::write(file, format!("{pid}\n")) {
        if log {
            eprintln!("chsh: {file}: {}", err_text(&e));
        }
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600));
    }
    if std::fs::hard_link(file, lock).is_ok() {
        // check_link_count: the file must have nlink==2.
        let ok = std::fs::metadata(file)
            .map(|m| {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    m.nlink() == 2
                }
                #[cfg(not(unix))]
                {
                    true
                }
            })
            .unwrap_or(false);
        let _ = std::fs::remove_file(file);
        if !ok && log {
            eprintln!("chsh: {file}: lock file already used (nlink: != 2)");
        }
        return Ok(ok);
    }
    // Lock exists: read pid, steal if dead.
    let content = match std::fs::read_to_string(lock) {
        Ok(c) => c,
        Err(e) => {
            if log {
                eprintln!("chsh: {lock}: {}", err_text(&e));
            }
            let _ = std::fs::remove_file(file);
            return Ok(false);
        }
    };
    if content.trim().is_empty() {
        if log {
            eprintln!("chsh: existing lock file {lock} without a PID");
        }
        let _ = std::fs::remove_file(file);
        return Ok(false);
    }
    let pid: i64 = match content.trim().parse() {
        Ok(p) => p,
        Err(_) => {
            if log {
                eprintln!(
                    "chsh: existing lock file {lock} with an invalid PID '{}'",
                    content.trim()
                );
            }
            let _ = std::fs::remove_file(file);
            return Ok(false);
        }
    };
    let alive = unsafe { libc::kill(pid as i32, 0) == 0 };
    if alive {
        if log {
            eprintln!("chsh: lock {lock} already used by PID {pid}");
        }
        let _ = std::fs::remove_file(file);
        return Ok(false);
    }
    if std::fs::remove_file(lock).is_err() {
        if log {
            eprintln!("chsh: cannot get lock {lock}");
        }
        let _ = std::fs::remove_file(file);
        return Ok(false);
    }
    match std::fs::hard_link(file, lock) {
        Ok(()) => {
            let _ = std::fs::remove_file(file);
            Ok(true)
        }
        Err(e) => {
            if log {
                eprintln!("chsh: cannot get lock {lock}: {}", err_text(&e));
            }
            let _ = std::fs::remove_file(file);
            Ok(false)
        }
    }
}

// ---------------------------------------------------------------------------
// PAM authentication (check_perms USE_PAM path)
// ---------------------------------------------------------------------------

mod pam_ffi {
    use std::ffi::{c_char, c_int, c_void};

    #[repr(C)]
    pub struct PamMessage {
        pub msg_style: c_int,
        pub msg: *const c_char,
    }

    #[repr(C)]
    pub struct PamResponse {
        pub resp: *mut c_char,
        pub resp_retcode: c_int,
    }

    #[repr(C)]
    pub struct PamConv {
        pub conv: unsafe extern "C" fn(
            c_int,
            *const *const PamMessage,
            *mut *mut PamResponse,
            *mut c_void,
        ) -> c_int,
        pub appdata_ptr: *mut c_void,
    }

    pub type PamHandle = c_void;

    unsafe extern "C" {
        pub fn pam_start(
            service_name: *const c_char,
            user: *const c_char,
            conv: *const PamConv,
            handle: *mut *mut PamHandle,
        ) -> c_int;
        pub fn pam_authenticate(handle: *mut PamHandle, flags: c_int) -> c_int;
        pub fn pam_acct_mgmt(handle: *mut PamHandle, flags: c_int) -> c_int;
        pub fn pam_end(handle: *mut PamHandle, status: c_int) -> c_int;
        pub fn pam_strerror(handle: *mut PamHandle, errnum: c_int) -> *const c_char;
        pub fn misc_conv(
            num_msg: c_int,
            msg: *const *const PamMessage,
            resp: *mut *mut PamResponse,
            appdata_ptr: *mut c_void,
        ) -> c_int;
    }
}

/// check_perms() PAM block: authenticate the CALLING user via the
/// "chsh" PAM service, then account management.
pub fn pam_check_perms(prog: &str) -> Result<(), i32> {
    use pam_ffi::*;
    let pampw = match get_my_pwent() {
        Some(p) => p,
        None => {
            eprintln!("{prog}: Cannot determine your user name.");
            return Err(E_NOPERM);
        }
    };
    let service = cstr("chsh");
    let user = cstr(&pampw.name);
    let conv = PamConv {
        conv: misc_conv,
        appdata_ptr: std::ptr::null_mut(),
    };
    let mut pamh: *mut PamHandle = std::ptr::null_mut();
    let mut retval = unsafe { pam_start(service.as_ptr(), user.as_ptr(), &conv, &mut pamh) };
    if retval == 0 {
        retval = unsafe { pam_authenticate(pamh, 0) };
    }
    if retval == 0 {
        retval = unsafe { pam_acct_mgmt(pamh, 0) };
    }
    if retval != 0 {
        let msg = unsafe {
            if pamh.is_null() {
                "PAM error".to_string()
            } else {
                let p = pam_strerror(pamh, retval);
                if p.is_null() {
                    "PAM error".to_string()
                } else {
                    CStr::from_ptr(p).to_string_lossy().into_owned()
                }
            }
        };
        eprintln!("{prog}: PAM: {}", msg);
        unsafe {
            if !pamh.is_null() {
                pam_end(pamh, retval);
            }
        }
        return Err(E_NOPERM);
    }
    unsafe {
        pam_end(pamh, retval);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// root flag / chroot
// ---------------------------------------------------------------------------

/// process_root_flag("-R", argc, argv): scan raw argv for -R/--root.
/// Exits with E_BAD_ARG on errors; chroots when a path is given.
pub fn process_root_flag(short_opt: &str, args: &[OsString]) -> Option<String> {
    let mut newroot: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].to_string_lossy().into_owned();
        let mut val: Option<String> = None;
        let matched = if a == "--root" || a == short_opt {
            true
        } else if let Some(rest) = a.strip_prefix("--root=") {
            val = Some(rest.to_string());
            true
        } else {
            false
        };
        if matched {
            if newroot.is_some() {
                eprintln!("chsh: multiple --root options");
                std::process::exit(E_BAD_ARG);
            }
            if let Some(v) = val {
                newroot = Some(v);
            } else if i + 1 == args.len() {
                eprintln!("chsh: option '{a}' requires an argument");
                std::process::exit(E_BAD_ARG);
            } else {
                i += 1;
                newroot = Some(args[i].to_string_lossy().into_owned());
            }
        }
        i += 1;
    }
    if let Some(root) = newroot {
        change_root(&root);
    }
    None
}

fn change_root(newroot: &str) {
    unsafe {
        let gid = libc::getgid();
        let uid = libc::getuid();
        if libc::setregid(gid, gid) != 0 || libc::setreuid(uid, uid) != 0 {
            let e = std::io::Error::last_os_error();
            eprintln!("chsh: failed to drop privileges ({})", err_text(&e));
            std::process::exit(1);
        }
    }
    if !newroot.starts_with('/') {
        eprintln!(
            "chsh: invalid chroot path '{}', only absolute paths are supported.",
            newroot
        );
        std::process::exit(E_BAD_ARG);
    }
    if unsafe { libc::access(cstr(newroot).as_ptr(), libc::F_OK) } != 0 {
        let e = std::io::Error::last_os_error();
        eprintln!(
            "chsh: cannot access chroot directory {}: {}",
            newroot,
            err_text(&e)
        );
        std::process::exit(E_BAD_ARG);
    }
    if unsafe { libc::chdir(cstr(newroot).as_ptr()) } != 0 {
        let e = std::io::Error::last_os_error();
        eprintln!(
            "chsh: cannot chdir to chroot directory {}: {}",
            newroot,
            err_text(&e)
        );
        std::process::exit(E_BAD_ARG);
    }
    if unsafe { libc::chroot(cstr(newroot).as_ptr()) } != 0 {
        let e = std::io::Error::last_os_error();
        eprintln!(
            "chsh: unable to chroot to directory {}: {}",
            newroot,
            err_text(&e)
        );
        std::process::exit(E_BAD_ARG);
    }
}

// ---------------------------------------------------------------------------
// helpers used by main.rs
// ---------------------------------------------------------------------------

pub fn exit_with(code: i32) -> ExitCode {
    ExitCode::from(code as u8)
}

/// pw_unlock(): remove the lock file and release lckpwdf().
pub fn pw_unlock() {
    unsafe {
        shell_ffi::ulckpwdf();
    }
    let _ = std::fs::remove_file(format!("{PASSWD_FILE}.lock"));
}
