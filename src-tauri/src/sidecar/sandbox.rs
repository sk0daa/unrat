//! Starts the analysis worker inside a Windows AppContainer and a job object.
//!
//! The AppContainer has no capabilities, so the worker cannot use the network and can only read the
//! folders granted below. The job caps memory, forbids child processes and ends the worker together
//! with the application.

use std::ffi::{c_void, OsStr};
use std::fs::File;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::process::Command;

use windows::core::{HRESULT, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    LocalFree, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, HLOCAL,
};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows::Win32::Security::{FreeSid, PSID, SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
    InitializeProcThreadAttributeList, ResumeThread, TerminateProcess, UpdateProcThreadAttribute,
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, DETACHED_PROCESS, EXTENDED_STARTUPINFO_PRESENT,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

use crate::models::{Error, Result};

const PROFILE: &str = "dev.unrat.worker";

pub struct Sandboxed {
    pub stdin: File,
    pub stdout: File,
    /// Diagnostics from the Java runtime. The engine itself writes nothing here.
    pub stderr: File,
    process: OwnedHandle,
    _job: OwnedHandle,
}

impl Sandboxed {
    /// Exit code, once the process has ended.
    pub fn exit_code(&self) -> Option<u32> {
        let mut code = 0;
        unsafe { GetExitCodeProcess(HANDLE(self.process.as_raw_handle()), &mut code) }.ok()?;
        (code != 259).then_some(code)
    }

    pub fn kill(&self) {
        // Failure means the process already ended.
        let _ = unsafe { TerminateProcess(HANDLE(self.process.as_raw_handle()), 1) };
    }
}

pub struct Launch<'a> {
    pub program: &'a Path,
    pub args: &'a [String],
    pub directory: &'a Path,
    /// Folders the worker may read.
    pub readable: &'a [&'a Path],
    pub memory: u64,
}

fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}

fn os(what: &str) -> impl Fn(windows::core::Error) -> Error + '_ {
    move |e| Error::new("worker", format!("{what} failed: {}", e.message()))
}

struct Sid(PSID);

impl Drop for Sid {
    fn drop(&mut self) {
        unsafe { FreeSid(self.0) };
    }
}

impl Sid {
    fn container() -> Result<Self> {
        // Two simultaneous first runs can collide while Windows sets up the profile.
        static SETUP: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = SETUP.lock();
        let name = wide(PROFILE);
        let label = wide("UNRAT analysis worker");
        let created = unsafe {
            CreateAppContainerProfile(
                PCWSTR(name.as_ptr()),
                PCWSTR(label.as_ptr()),
                PCWSTR(label.as_ptr()),
                None,
            )
        };
        // The profile persists between runs, so "already exists" is the usual answer.
        const EXISTS: HRESULT = HRESULT::from_win32(183);
        match created {
            Ok(sid) => Ok(Self(sid)),
            Err(e) if e.code() == EXISTS => {
                unsafe { DeriveAppContainerSidFromAppContainerName(PCWSTR(name.as_ptr())) }
                    .map(Self)
                    .map_err(os("Opening the sandbox profile"))
            }
            Err(e) => Err(os("Creating the sandbox profile")(e)),
        }
    }

    fn text(&self) -> Result<String> {
        let mut p = PWSTR::null();
        unsafe {
            ConvertSidToStringSidW(self.0, &mut p).map_err(os("Reading the sandbox identity"))?;
            let s = p.to_string().unwrap_or_default();
            LocalFree(Some(HLOCAL(p.0 as *mut c_void)));
            Ok(s)
        }
    }
}

/// Gives the container read access to one folder. Files created there later inherit it.
fn grant(sid: &str, folder: &Path) -> Result<()> {
    use std::os::windows::process::CommandExt;
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    let status = Command::new(Path::new(&root).join("System32").join("icacls.exe"))
        .arg(folder)
        .args(["/grant", &format!("*{sid}:(OI)(CI)(RX)"), "/q"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .creation_flags(0x0800_0000)
        .status()?;
    if status.success() {
        return Ok(());
    }
    // Program Files is already readable by every AppContainer and refuses changes without elevation.
    let protected = std::env::var_os("ProgramFiles").is_some_and(|p| folder.starts_with(p));
    if protected {
        Ok(())
    } else {
        Err(Error::new(
            "worker",
            "Could not prepare the analysis sandbox folder",
        ))
    }
}

fn owned(h: HANDLE) -> OwnedHandle {
    unsafe { OwnedHandle::from_raw_handle(h.0) }
}

fn pipe() -> Result<(OwnedHandle, OwnedHandle)> {
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: true.into(),
    };
    let (mut read, mut write) = (HANDLE::default(), HANDLE::default());
    unsafe { CreatePipe(&mut read, &mut write, Some(&attributes), 1 << 16) }
        .map_err(os("Creating a pipe"))?;
    Ok((owned(read), owned(write)))
}

fn private(h: &OwnedHandle) -> Result<()> {
    unsafe {
        SetHandleInformation(
            HANDLE(h.as_raw_handle()),
            HANDLE_FLAG_INHERIT.0,
            Default::default(),
        )
    }
    .map_err(os("Protecting a pipe"))
}

/// Quotes one argument the way the Microsoft C runtime parses it.
fn quote(arg: &str) -> String {
    let mut out = String::from("\"");
    let mut slashes = 0;
    for c in arg.chars() {
        if c == '\\' {
            slashes += 1;
            continue;
        }
        out.extend(std::iter::repeat_n(
            '\\',
            if c == '"' { slashes * 2 + 1 } else { slashes },
        ));
        slashes = 0;
        out.push(c);
    }
    out.extend(std::iter::repeat_n('\\', slashes * 2));
    out.push('"');
    out
}

fn job(memory: u64) -> Result<OwnedHandle> {
    let job = owned(
        unsafe { CreateJobObjectW(None, PCWSTR::null()) }.map_err(os("Creating the worker job"))?,
    );
    let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_JOB_MEMORY
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    info.BasicLimitInformation.ActiveProcessLimit = 1;
    info.JobMemoryLimit = memory as usize;
    unsafe {
        SetInformationJobObject(
            HANDLE(job.as_raw_handle()),
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const c_void,
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    }
    .map_err(os("Limiting the worker"))?;
    Ok(job)
}

pub fn spawn(launch: &Launch) -> Result<Sandboxed> {
    let sid = Sid::container()?;
    let text = sid.text()?;
    for folder in launch.readable {
        grant(&text, folder)?;
    }

    let (child_in, stdin) = pipe()?;
    let (stdout, child_out) = pipe()?;
    let (stderr, child_err) = pipe()?;
    private(&stdin)?;
    private(&stdout)?;
    private(&stderr)?;
    let job = job(launch.memory)?;

    let mut size = 0usize;
    // The first call only reports the required size and always "fails".
    let _ = unsafe { InitializeProcThreadAttributeList(None, 2, None, &mut size) };
    let mut storage = vec![0u64; size.div_ceil(8)];
    let list = LPPROC_THREAD_ATTRIBUTE_LIST(storage.as_mut_ptr().cast());
    unsafe { InitializeProcThreadAttributeList(Some(list), 2, None, &mut size) }
        .map_err(os("Preparing the sandbox"))?;

    let capabilities = SECURITY_CAPABILITIES {
        AppContainerSid: sid.0,
        ..Default::default()
    };
    let handles = [
        HANDLE(child_in.as_raw_handle()),
        HANDLE(child_out.as_raw_handle()),
        HANDLE(child_err.as_raw_handle()),
    ];
    let mut command: Vec<u16> = {
        let mut line = quote(&launch.program.to_string_lossy());
        for a in launch.args {
            line.push(' ');
            line.push_str(&quote(a));
        }
        wide(line)
    };
    // The worker sees nothing of the user's environment.
    let mut environment: Vec<u16> = Vec::new();
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    // Windows needs LOCALAPPDATA to locate the container's private folder.
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    for entry in [
        format!("LOCALAPPDATA={local}"),
        format!("SystemRoot={root}"),
        format!("windir={root}"),
    ] {
        environment.extend(wide(entry));
    }
    environment.push(0);

    let result = unsafe {
        let attributes = (|| {
            UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                Some(&capabilities as *const _ as *const c_void),
                size_of::<SECURITY_CAPABILITIES>(),
                None,
                None,
            )?;
            UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                Some(handles.as_ptr().cast()),
                std::mem::size_of_val(&handles),
                None,
                None,
            )
        })();
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = handles[0];
        startup.StartupInfo.hStdOutput = handles[1];
        startup.StartupInfo.hStdError = handles[2];
        startup.lpAttributeList = list;
        let mut info = PROCESS_INFORMATION::default();
        let started = attributes.and_then(|_| {
            CreateProcessW(
                PCWSTR(wide(launch.program).as_ptr()),
                Some(PWSTR(command.as_mut_ptr())),
                None,
                None,
                true,
                EXTENDED_STARTUPINFO_PRESENT
                    | CREATE_UNICODE_ENVIRONMENT
                    | DETACHED_PROCESS
                    | CREATE_SUSPENDED,
                Some(environment.as_ptr().cast()),
                PCWSTR(wide(launch.directory).as_ptr()),
                &startup.StartupInfo,
                &mut info,
            )
        });
        DeleteProcThreadAttributeList(list);
        started.map(|_| info)
    };
    let info = result.map_err(os("Starting the analysis worker"))?;
    let (process, thread) = (owned(info.hProcess), owned(info.hThread));
    let worker = Sandboxed {
        stdin: File::from(stdin),
        stdout: File::from(stdout),
        stderr: File::from(stderr),
        process,
        _job: job,
    };
    let assigned =
        unsafe { AssignProcessToJobObject(HANDLE(worker._job.as_raw_handle()), info.hProcess) };
    if let Err(e) = assigned {
        worker.kill();
        return Err(os("Limiting the worker")(e));
    }
    unsafe { ResumeThread(HANDLE(thread.as_raw_handle())) };
    Ok(worker)
}

#[cfg(test)]
mod tests {
    use super::quote;

    #[test]
    fn quotes_arguments() {
        assert_eq!(quote(r"C:\a b\"), r#""C:\a b\\""#);
        assert_eq!(quote(r#"a"b"#), r#""a\"b""#);
    }
}
