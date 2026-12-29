//! AIDesk 桌面特权服务：Session 0 仅监督进程，桌面能力留在交互会话 helper。
use anyhow::{Context, Result, ensure};
use std::{
    ffi::OsString,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use windows::Win32::{
    Foundation::{CloseHandle, HANDLE, WAIT_TIMEOUT},
    Security::{DuplicateTokenEx, SecurityIdentification, SetTokenInformation, TOKEN_ALL_ACCESS, TokenPrimary, TokenSessionId},
    System::{
        RemoteDesktop::WTSGetActiveConsoleSessionId,
        Threading::{
            CREATE_NO_WINDOW, CreateProcessAsUserW, GetCurrentProcess, OpenProcessToken, PROCESS_INFORMATION, STARTUPINFOW, TerminateProcess,
            WaitForSingleObject,
        },
    },
};
use windows::core::PWSTR;
use windows_service::{
    define_windows_service,
    service::{
        ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode, ServiceInfo, ServiceStartType, ServiceState,
        ServiceStatus, ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
    service_manager::{ServiceManager, ServiceManagerAccess},
};
const NAME: &str = "AIDeskDesktop";
const SAS_PIPE: &str = r"\\.\pipe\AIDesk.Desktop.Service.v1";
const PERIOD: Duration = Duration::from_millis(500);
define_windows_service!(ffi_service_main, service_main);

pub fn execute(command: &str) -> Result<()> {
    match command {
        "install" => execute_install(),
        "uninstall" => execute_uninstall(),
        "start" => execute_start(),
        "stop" => execute_stop(),
        "status" => execute_status(),
        "run" => service_dispatcher::start(NAME, ffi_service_main).context("start desktop service dispatcher"),
        "helper" => super::run_helper(),
        _ => anyhow::bail!("unknown desktop service command"),
    }
}
fn manager(access: ServiceManagerAccess) -> Result<ServiceManager> {
    Ok(ServiceManager::local_computer(None::<&str>, access)?)
}
fn installed_service(access: ServiceAccess) -> Result<windows_service::service::Service> {
    Ok(manager(ServiceManagerAccess::CONNECT)?.open_service(NAME, access)?)
}

pub(crate) fn owns_process(pid: u32) -> bool {
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
    };
    let Ok(service) = installed_service(ServiceAccess::QUERY_STATUS) else { return false };
    let Ok(status) = service.query_status() else { return false };
    let Some(service_pid) = status.process_id.filter(|&id| id != 0) else { return false };
    if pid == service_pid {
        return true;
    }
    if status.current_state != ServiceState::Running {
        return false;
    }
    unsafe {
        let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else { return false };
        let snapshot = Owned(snapshot);
        let mut entry = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        if Process32FirstW(snapshot.0, &mut entry).is_err() {
            return false;
        }
        loop {
            if entry.th32ProcessID == pid {
                return entry.th32ParentProcessID == service_pid;
            }
            if Process32NextW(snapshot.0, &mut entry).is_err() {
                return false;
            }
        }
    }
}
fn install_directory() -> Result<PathBuf> {
    use windows::Win32::{
        System::Com::CoTaskMemFree,
        UI::Shell::{FOLDERID_ProgramFiles, KNOWN_FOLDER_FLAG, SHGetKnownFolderPath},
    };
    let path = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramFiles, KNOWN_FOLDER_FLAG(0), None)? };
    let value = unsafe { path.to_string() };
    unsafe {
        CoTaskMemFree(Some(path.0.cast()));
    }
    Ok(PathBuf::from(value?).join("AIDesk Desktop Service"))
}
fn service_info(executable_path: PathBuf) -> ServiceInfo {
    ServiceInfo {
        name: NAME.into(),
        display_name: "AIDesk Desktop Service".into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path,
        launch_arguments: vec!["windows-service".into(), "run".into()],
        dependencies: vec![],
        account_name: None,
        account_password: None,
    }
}
fn wait_stopped(service: &windows_service::service::Service) -> Result<()> {
    let until = Instant::now() + Duration::from_secs(20);
    while service.query_status()?.current_state != ServiceState::Stopped {
        ensure!(Instant::now() < until, "desktop service stop timed out");
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}
fn execute_install() -> Result<()> {
    let manager =
        manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE).context("install requires administrator permission")?;
    if let Ok(service) = manager.open_service(NAME, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS) {
        if service.query_status()?.current_state != ServiceState::Stopped {
            service.stop()?;
            wait_stopped(&service)?;
        }
    }
    let directory = install_directory()?;
    std::fs::create_dir_all(&directory)?;
    // 安装目录必须位于受保护目录，拒绝重解析点，避免服务执行用户可替换的程序。
    use std::os::windows::fs::MetadataExt;
    ensure!(std::fs::symlink_metadata(&directory)?.file_attributes() & 0x400 == 0, "service directory must not be a reparse point");
    let destination = directory.join("aidesk-runtime.exe");
    if destination.exists() {
        ensure!(std::fs::symlink_metadata(&destination)?.file_attributes() & 0x400 == 0, "service executable must not be a reparse point");
    }
    if std::env::current_exe()? != destination {
        std::fs::copy(std::env::current_exe()?, &destination)?;
    }
    let info = service_info(destination);
    let service = match manager.open_service(NAME, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS) {
        Ok(service) => {
            service.change_config(&info)?;
            service
        }
        Err(_) => manager.create_service(&info, ServiceAccess::START | ServiceAccess::QUERY_STATUS)?,
    };
    service.start::<&str>(&[])?;
    println!("AIDesk Desktop Service installed. Running Hosts will reconnect automatically.");
    Ok(())
}
fn execute_start() -> Result<()> {
    installed_service(ServiceAccess::START)?.start::<&str>(&[])?;
    Ok(())
}
fn execute_stop() -> Result<()> {
    let service = installed_service(ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)?;
    if service.query_status()?.current_state != ServiceState::Stopped {
        service.stop()?;
        wait_stopped(&service)?;
    }
    Ok(())
}
fn execute_uninstall() -> Result<()> {
    execute_stop()?;
    installed_service(ServiceAccess::DELETE)?.delete()?;
    // 保留受保护安装文件，避免在仍有服务进程退出或用户程序使用文件时强制删除。
    println!("AIDesk Desktop Service uninstalled.");
    Ok(())
}
fn execute_status() -> Result<()> {
    match installed_service(ServiceAccess::QUERY_STATUS) {
        Ok(service) => {
            let session = super::session_id()?;
            let protocol = super::helper_protocol(session);
            let hint = super::upgrade_hint(protocol);
            let desktop = super::exchange(&super::Request::Desktop);
            let cursor = super::exchange(&super::Request::Cursor).ok();
            let statistics = super::exchange(&super::Request::Statistics).ok();
            println!(
                "{}",
                serde_json::json!({
                    "state":format!("{:?}",service.query_status()?.current_state),
                    "session":session,
                    "helper_protocol":protocol,
                    "required_protocol":super::desktop_frame::VERSION,
                    "update_required":hint.is_some(),
                    "desktop":desktop.as_ref().ok(),
                    "helper_error":hint.or_else(|| desktop.as_ref().err().map(ToString::to_string)),
                    "cursor":cursor,
                    "statistics":statistics,
                    "caller_is_system":crate::install::current_process_is_system(),
                })
            );
        }
        Err(e) => {
            println!("Unavailable: {e}");
            return Err(e);
        }
    }
    Ok(())
}
fn service_main(_: Vec<OsString>) {
    if let Err(error) = initialize_logs("service") {
        eprintln!("desktop service logging failed: {error}");
    }
    if let Err(e) = run_service() {
        crate::log!("AIDesk desktop service failed: {e:#}");
    }
}

pub(super) fn initialize_logs(name: &str) -> Result<()> {
    let executable = std::env::current_exe()?;
    let directory = executable.parent().context("service executable has no parent")?.join("logs");
    std::fs::create_dir_all(&directory)?;
    crate::service::redirect_to(&directory.join(format!("{name}.log")))
}
fn status(state: ServiceState) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    }
}
fn run_service() -> Result<()> {
    ensure!(crate::install::current_process_is_system(), "service requires LocalSystem");
    let stop = Arc::new(AtomicBool::new(false));
    let stopping = stop.clone();
    let handle = service_control_handler::register(NAME, move |event| match event {
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        ServiceControl::Stop | ServiceControl::Shutdown => {
            stopping.store(true, Ordering::Release);
            ServiceControlHandlerResult::NoError
        }
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    handle.set_service_status(status(ServiceState::Running))?;
    std::thread::Builder::new().name("desktop-sas".into()).spawn(|| {
        if let Err(e) = crate::pipe::serve(SAS_PIPE, crate::pipe::Access::Admins, |request| {
            if request != "sas" {
                return "error".into();
            }
            match crate::service::send_sas() {
                Ok(()) => "ok".into(),
                Err(e) => format!("error: {e}"),
            }
        }) {
            crate::log!("desktop service pipe: {e:#}");
        }
    })?;
    let mut helper: Option<Helper> = None;
    let mut retry = Instant::now();
    while !stop.load(Ordering::Acquire) {
        let session = unsafe { WTSGetActiveConsoleSessionId() };
        if helper.as_ref().is_some_and(|h| h.session != session || !h.running()) {
            drop(helper.take());
            retry = Instant::now() + PERIOD;
        }
        if helper.is_none() && session != u32::MAX && Instant::now() >= retry {
            match Helper::start(session) {
                Ok(h) => helper = Some(h),
                Err(e) => {
                    crate::log!("desktop helper start failed: {e:#}");
                    retry = Instant::now() + Duration::from_secs(3);
                }
            }
        }
        std::thread::sleep(PERIOD);
    }
    handle.set_service_status(status(ServiceState::StopPending))?;
    drop(helper);
    handle.set_service_status(status(ServiceState::Stopped))?;
    Ok(())
}
pub(super) fn request_sas() -> Result<()> {
    ensure!(crate::pipe::call_system(SAS_PIPE, "sas", Duration::from_secs(2))? == "ok", "service rejected secure attention request");
    Ok(())
}
struct Owned(HANDLE);
impl Drop for Owned {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}
struct Helper {
    session: u32,
    process: Owned,
    _job: Owned,
}
impl Helper {
    fn running(&self) -> bool {
        unsafe { WaitForSingleObject(self.process.0, 0) == WAIT_TIMEOUT }
    }
    fn start(session: u32) -> Result<Self> {
        use windows::Win32::System::{
            JobObjects::{
                AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
                JobObjectExtendedLimitInformation, SetInformationJobObject,
            },
            Threading::{CREATE_SUSPENDED, ResumeThread},
        };
        let exe = std::env::current_exe()?;
        let mut command: Vec<u16> = format!("\"{}\" windows-service helper", exe.display()).encode_utf16().chain([0]).collect();
        let mut desktop: Vec<u16> = "winsta0\\default".encode_utf16().chain([0]).collect();
        unsafe {
            // 服务崩溃也由内核回收 helper，避免遗留 SYSTEM 代理或重复监听管道。
            let job = Owned(CreateJobObjectW(None, None)?);
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                &limits as *const _ as *const _,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )?;
            let mut token = HANDLE::default();
            OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut token)?;
            let token = Owned(token);
            let mut duplicate = HANDLE::default();
            DuplicateTokenEx(token.0, TOKEN_ALL_ACCESS, None, SecurityIdentification, TokenPrimary, &mut duplicate)?;
            let duplicate = Owned(duplicate);
            SetTokenInformation(duplicate.0, TokenSessionId, &session as *const u32 as *const _, 4)?;
            let startup = STARTUPINFOW { cb: size_of::<STARTUPINFOW>() as u32, lpDesktop: PWSTR(desktop.as_mut_ptr()), ..Default::default() };
            let mut process = PROCESS_INFORMATION::default();
            CreateProcessAsUserW(
                Some(duplicate.0),
                None,
                Some(PWSTR(command.as_mut_ptr())),
                None,
                None,
                false,
                CREATE_NO_WINDOW | CREATE_SUSPENDED,
                None,
                None,
                &startup,
                &mut process,
            )?;
            let process_handle = Owned(process.hProcess);
            let thread = Owned(process.hThread);
            if let Err(error) = AssignProcessToJobObject(job.0, process_handle.0) {
                let _ = TerminateProcess(process_handle.0, 1);
                return Err(error.into());
            }
            ensure!(ResumeThread(thread.0) != u32::MAX, "resume desktop helper failed");
            Ok(Self { session, process: process_handle, _job: job })
        }
    }
}
impl Drop for Helper {
    fn drop(&mut self) {
        unsafe {
            if self.running() {
                let _ = TerminateProcess(self.process.0, 0);
                let _ = WaitForSingleObject(self.process.0, 5000);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn service_has_no_user_identity_or_host_arguments() {
        let info = service_info(PathBuf::from(r"C:\Program Files\AIDesk Desktop Service\aidesk-runtime.exe"));
        assert!(info.account_name.is_none());
        assert_eq!(info.launch_arguments, vec![OsString::from("windows-service"), OsString::from("run")]);
        assert!(info.dependencies.is_empty());
    }
    #[test]
    fn rejects_unknown_service_commands() {
        assert!(execute("host").is_err());
    }
    #[test]
    fn ordinary_test_process_is_not_a_desktop_service() {
        assert!(!owns_process(std::process::id()));
    }
}
