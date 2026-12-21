use super::{verified, verify_hash, win_bool};
use anyhow::{Context, Result, ensure};
use std::{
    ffi::OsString,
    io,
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::PathBuf,
    ptr, thread,
    time::Duration,
};
use windows_sys::Win32::{
    Devices::DeviceAndDriverInstallation::DiInstallDriverW,
    Foundation::{ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST},
    System::{Services::*, SystemInformation::GetSystemDirectoryW},
};

const SYS: &str = "BA788FFDC1BD95DD4AA0ECCB1B43A5E512EAE09FB2D8D623E7266BDE65D79E00";
const CAT: &str = "D241CCF64212232D9FAD0B775B63F93298B3621ABA097A0551945C73782EB9E8";
const INF: &str = "96D0C5AC0114BB2EFA31EC435F1EAA62438B45E9B0CCC9E39F3426DAF30066D5";

pub(super) fn package() -> Result<PathBuf> {
    verified("wfp/ProtonVPN.CalloutDriver.sys", SYS)?;
    verified("wfp/ProtonVPN.CalloutDriver.cat", CAT)?;
    verified("wfp/ProtonVPN.CalloutDriver.inf", INF)
}

struct Service(SC_HANDLE);
impl Drop for Service {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

fn existing(access: u32) -> Result<Option<Service>> {
    // SAFETY: local SCM, static service name, every successful open is owned.
    unsafe {
        let handle = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT);
        if handle.is_null() {
            return Err(io::Error::last_os_error().into());
        }
        let manager = Service(handle);
        let service = OpenServiceW(manager.0, windows_sys::w!("ProtonVPNCallout"), access);
        if service.is_null() {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
                return Ok(None);
            }
            return Err(err.into());
        }
        let service = Service(service);
        let mut buf = [0u16; 32768];
        let n = GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) as usize;
        ensure!(n > 0 && n < buf.len(), "Недоступен системный каталог");
        let file = PathBuf::from(OsString::from_wide(&buf[..n]))
            .join(r"drivers\ProtonVPN.CalloutDriver.sys");
        verify_hash(&file, SYS).context(
            "Уже установлен другой драйвер ProtonVPNCallout. Автоматическая замена отключена",
        )?;
        Ok(Some(service))
    }
}

// Only invoked by the explicit installation button. Never install on connect.
pub fn install() -> Result<String> {
    if existing(SERVICE_QUERY_STATUS)?.is_some() {
        return Ok("Драйвер WFP уже установлен.".into());
    }
    let path = package()?;
    let wide: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut reboot = 0;
    win_bool(unsafe { DiInstallDriverW(ptr::null_mut(), wide.as_ptr(), 0, &mut reboot) }).context(
        "Установка WFP. Нужны права администратора и поддержка подписанного драйвера в Windows",
    )?;
    if reboot != 0 {
        return Ok("Для завершения установки WFP перезагрузите Windows.".into());
    }
    ensure!(
        existing(SERVICE_QUERY_STATUS)?.is_some(),
        "Windows не зарегистрировала драйвер WFP"
    );
    Ok("Драйвер WFP установлен. Можно подключаться.".into())
}

fn required_service() -> Result<Service> {
    existing(SERVICE_QUERY_STATUS | SERVICE_START)?
        .context("Откройте «Приложения» и установите драйвер WFP от имени администратора")
}

pub(super) fn check_installed() -> Result<()> {
    required_service().map(drop)
}

pub(super) fn start() -> Result<()> {
    let service = required_service()?;
    // This demand-start kernel service may be shared. Never stop or remove it.
    if unsafe { StartServiceW(service.0, 0, ptr::null()) } == 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING as i32) {
            return Err(err).context("Запуск драйвера WFP");
        }
    }
    for _ in 0..50 {
        let mut status = SERVICE_STATUS::default();
        win_bool(unsafe { QueryServiceStatus(service.0, &mut status) })?;
        if status.dwCurrentState == SERVICE_RUNNING {
            return Ok(());
        }
        if status.dwCurrentState != SERVICE_START_PENDING {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    anyhow::bail!("Драйвер WFP не запущен")
}
