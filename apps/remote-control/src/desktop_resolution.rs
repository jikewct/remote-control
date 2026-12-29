//! 临时桌面模式由连接持有；同屏连接共享同一尺寸，最后一个持有者退出时恢复。
use anyhow::{Result, bail, ensure};
#[cfg(any(windows, test))]
use std::collections::{HashMap, HashSet};

#[cfg(any(windows, test))]
trait DisplayBackend {
    type Mode: Clone;
    fn current_mode(&mut self, name: &str) -> Result<Self::Mode>;
    fn set_size(&mut self, name: &str, width: u16, height: u16) -> Result<()>;
    fn restore_mode(&mut self, name: &str, mode: &Self::Mode) -> Result<()>;
}

#[cfg(any(windows, test))]
struct Lease<M> {
    original: M,
    size: (u16, u16),
    owners: HashSet<usize>,
}

#[cfg(any(windows, test))]
struct ResolutionManager<B: DisplayBackend> {
    backend: B,
    displays: HashMap<String, Lease<B::Mode>>,
    sessions: HashSet<usize>,
}

#[cfg(any(windows, test))]
impl<B: DisplayBackend> ResolutionManager<B> {
    fn new(backend: B) -> Self {
        Self { backend, displays: HashMap::new(), sessions: HashSet::new() }
    }

    fn apply(&mut self, session: usize, name: &str, width: u16, height: u16) -> Result<()> {
        ensure!(self.sessions.contains(&session), "远程连接已结束");
        ensure!(!name.is_empty(), "显示器尚未就绪");
        ensure!((640..=7680).contains(&width) && (480..=4320).contains(&height), "无效的桌面分辨率");
        if let Some(lease) = self.displays.get_mut(name) {
            ensure!(lease.size == (width, height), "另一连接已为此显示器选择其他分辨率");
            let previous = self.backend.current_mode(name)?;
            if let Err(error) = self.backend.set_size(name, width, height) {
                self.backend.restore_mode(name, &previous)?;
                return Err(error);
            }
            lease.owners.insert(session);
            return Ok(());
        }
        let original = self.backend.current_mode(name)?;
        // 先保存基线，再尝试修改；失败也保留尚未成功恢复的记录，供清理重试。
        self.displays.insert(name.into(), Lease { original, size: (width, height), owners: HashSet::new() });
        if let Err(error) = self.backend.set_size(name, width, height) {
            let lease = &self.displays[name];
            if let Err(restore) = self.backend.restore_mode(name, &lease.original) {
                bail!("{error:#}；恢复原分辨率也失败：{restore:#}");
            }
            self.displays.remove(name);
            return Err(error);
        }
        self.displays.get_mut(name).unwrap().owners.insert(session);
        Ok(())
    }

    fn release(&mut self, session: usize) {
        self.sessions.remove(&session);
        for lease in self.displays.values_mut() {
            lease.owners.remove(&session);
        }
        self.restore_idle();
    }

    fn restore_idle(&mut self) {
        self.displays.retain(|name, lease| {
            if !lease.owners.is_empty() {
                return true;
            }
            match self.backend.restore_mode(name, &lease.original) {
                Ok(()) => {
                    crate::log!("desktop resolution restored on {name}");
                    false
                }
                Err(error) => {
                    crate::log!("desktop resolution restore failed on {name}: {error:#}");
                    true
                }
            }
        });
    }
}

/// 会话结束（包括错误或取消）均释放自己的模式租约，不能恢复其它连接仍使用的屏幕。
pub(crate) struct SessionLease(#[cfg_attr(not(windows), allow(dead_code))] pub(crate) usize);
impl SessionLease {
    pub(crate) fn new(session: usize) -> Self {
        #[cfg(windows)]
        {
            native::MANAGER.lock().unwrap_or_else(|e| e.into_inner()).sessions.insert(session);
            native::start_restore_retry();
        }
        Self(session)
    }
}
impl Drop for SessionLease {
    fn drop(&mut self) {
        #[cfg(windows)]
        native::MANAGER.lock().unwrap_or_else(|e| e.into_inner()).release(self.0);
    }
}

pub(crate) fn apply(session: usize, monitor: &crate::proto::MonitorDesc, width: u16, height: u16) -> Result<()> {
    // 虚拟屏有自己的规格及生命周期，不能混用物理桌面的恢复基线。
    ensure!(!monitor.is_virtual, "虚拟显示器请使用其显示器规格设置");
    #[cfg(windows)]
    {
        native::MANAGER.lock().unwrap_or_else(|e| e.into_inner()).apply(session, &monitor.name, width, height)
    }
    #[cfg(not(windows))]
    {
        let _ = (session, width, height);
        bail!("远端不支持临时桌面分辨率")
    }
}

#[cfg(windows)]
mod native {
    use super::*;
    use std::sync::{LazyLock, Mutex};
    use windows::{
        Win32::Graphics::Gdi::{
            CDS_TEST, CDS_TYPE, ChangeDisplaySettingsExW, DEVMODEW, DISP_CHANGE_SUCCESSFUL, DM_BITSPERPEL, DM_DISPLAYFREQUENCY, DM_PELSHEIGHT,
            DM_PELSWIDTH, ENUM_CURRENT_SETTINGS, ENUM_DISPLAY_SETTINGS_MODE, EnumDisplaySettingsW,
        },
        core::HSTRING,
    };

    pub(super) struct WindowsDisplayBackend;
    pub(super) static MANAGER: LazyLock<Mutex<ResolutionManager<WindowsDisplayBackend>>> =
        LazyLock::new(|| Mutex::new(ResolutionManager::new(WindowsDisplayBackend)));

    pub(super) fn start_restore_retry() {
        static STARTED: std::sync::Once = std::sync::Once::new();
        STARTED.call_once(|| {
            // 安全桌面或驱动切换期间恢复可能被拒绝，保留原始模式并在桌面可用后重试。
            if let Err(error) = std::thread::Builder::new().name("desktop-mode-restore".into()).spawn(|| {
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    MANAGER.lock().unwrap_or_else(|e| e.into_inner()).restore_idle();
                }
            }) {
                crate::log!("desktop resolution restore watcher failed: {error}");
            }
        });
    }

    fn read_mode(name: &str, index: ENUM_DISPLAY_SETTINGS_MODE) -> Option<DEVMODEW> {
        let mut mode = DEVMODEW { dmSize: size_of::<DEVMODEW>() as u16, ..Default::default() };
        unsafe { EnumDisplaySettingsW(&HSTRING::from(name), index, &mut mode) }.as_bool().then_some(mode)
    }

    fn change_mode(name: &str, mode: &DEVMODEW) -> Result<()> {
        let name = HSTRING::from(name);
        let tested = unsafe { ChangeDisplaySettingsExW(&name, Some(mode), None, CDS_TEST, None) };
        ensure!(tested == DISP_CHANGE_SUCCESSFUL, "显示器不支持此模式，或当前桌面不允许修改分辨率（{tested:?}）");
        // 不写注册表，断开时恢复本次连接前的模式，而不是改动永久显示配置。
        let applied = unsafe { ChangeDisplaySettingsExW(&name, Some(mode), None, CDS_TYPE(0), None) };
        ensure!(applied == DISP_CHANGE_SUCCESSFUL, "Windows 修改分辨率失败（{applied:?}）");
        Ok(())
    }

    impl DisplayBackend for WindowsDisplayBackend {
        type Mode = DEVMODEW;
        fn current_mode(&mut self, name: &str) -> Result<DEVMODEW> {
            read_mode(name, ENUM_CURRENT_SETTINGS).ok_or_else(|| anyhow::anyhow!("无法读取显示器原始模式"))
        }
        fn set_size(&mut self, name: &str, width: u16, height: u16) -> Result<()> {
            let current = self.current_mode(name)?;
            if (current.dmPelsWidth, current.dmPelsHeight) == (u32::from(width), u32::from(height)) {
                return Ok(());
            }
            let mut selected = None;
            let mut index = 0;
            while let Some(mode) = read_mode(name, ENUM_DISPLAY_SETTINGS_MODE(index)) {
                if mode.dmPelsWidth == u32::from(width) && mode.dmPelsHeight == u32::from(height) && mode.dmBitsPerPel == current.dmBitsPerPel {
                    let exact = mode.dmDisplayFrequency == current.dmDisplayFrequency;
                    if selected.is_none() || exact {
                        selected = Some(mode);
                    }
                    if exact {
                        break;
                    }
                }
                index += 1;
            }
            let mut mode = selected.ok_or_else(|| anyhow::anyhow!("显示器不支持 {width}×{height}，保留原分辨率"))?;
            mode.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT | DM_DISPLAYFREQUENCY | DM_BITSPERPEL;
            change_mode(name, &mode)?;
            let applied = self.current_mode(name)?;
            ensure!((applied.dmPelsWidth, applied.dmPelsHeight) == (u32::from(width), u32::from(height)), "Windows 未确认所选分辨率");
            Ok(())
        }
        fn restore_mode(&mut self, name: &str, original: &DEVMODEW) -> Result<()> {
            let current = self.current_mode(name)?;
            if current.dmPelsWidth == original.dmPelsWidth
                && current.dmPelsHeight == original.dmPelsHeight
                && current.dmDisplayFrequency == original.dmDisplayFrequency
                && current.dmBitsPerPel == original.dmBitsPerPel
            {
                return Ok(());
            }
            let mut mode = *original;
            mode.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT | DM_DISPLAYFREQUENCY | DM_BITSPERPEL;
            change_mode(name, &mode)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Default)]
    struct FakeDisplay {
        mode: (u16, u16, u16),
        fail_apply: bool,
        fail_restore: bool,
        restores: usize,
    }
    impl DisplayBackend for FakeDisplay {
        type Mode = (u16, u16, u16);
        fn current_mode(&mut self, _: &str) -> Result<Self::Mode> {
            Ok(self.mode)
        }
        fn set_size(&mut self, _: &str, w: u16, h: u16) -> Result<()> {
            self.mode = (w, h, 60);
            ensure!(!self.fail_apply, "injected apply failure");
            Ok(())
        }
        fn restore_mode(&mut self, _: &str, mode: &Self::Mode) -> Result<()> {
            ensure!(!self.fail_restore, "injected restore failure");
            self.mode = *mode;
            self.restores += 1;
            Ok(())
        }
    }
    fn manager() -> ResolutionManager<FakeDisplay> {
        let mut manager = ResolutionManager::new(FakeDisplay { mode: (1280, 1024, 75), ..Default::default() });
        manager.sessions.extend([1, 2]);
        manager
    }
    #[test]
    fn shared_connections_restore_original_mode_only_after_last_owner() {
        let mut m = manager();
        m.apply(1, "display", 1920, 1080).unwrap();
        m.apply(2, "display", 1920, 1080).unwrap();
        m.release(1);
        assert_eq!(m.backend.mode, (1920, 1080, 60));
        assert_eq!(m.backend.restores, 0);
        m.release(2);
        assert_eq!(m.backend.mode, (1280, 1024, 75));
        assert!(m.displays.is_empty());
    }
    #[test]
    fn conflicting_connection_cannot_replace_baseline_or_restore_another_owner() {
        let mut m = manager();
        m.apply(1, "display", 1920, 1080).unwrap();
        assert!(m.apply(2, "display", 1600, 900).is_err());
        m.release(2);
        assert_eq!(m.backend.mode, (1920, 1080, 60));
        m.release(1);
        assert_eq!(m.backend.mode, (1280, 1024, 75));
    }
    #[test]
    fn failed_join_rolls_back_without_losing_the_first_owners_baseline() {
        let mut m = manager();
        m.apply(1, "display", 1920, 1080).unwrap();
        m.backend.mode = (1600, 900, 60);
        m.backend.fail_apply = true;
        assert!(m.apply(2, "display", 1920, 1080).is_err());
        assert_eq!(m.backend.mode, (1600, 900, 60));
        m.release(2);
        assert_eq!(m.backend.mode, (1600, 900, 60));
        m.release(1);
        assert_eq!(m.backend.mode, (1280, 1024, 75));
    }

    #[test]
    fn ended_connection_cannot_apply_a_late_queued_request() {
        let mut m = manager();
        m.apply(1, "display", 1920, 1080).unwrap();
        m.release(1);
        assert!(m.apply(1, "display", 1600, 900).is_err());
        assert_eq!(m.backend.mode, (1280, 1024, 75));
        assert!(m.displays.is_empty());
    }
    #[test]
    fn failed_mode_change_restores_the_original_refresh_rate() {
        let mut m = manager();
        m.backend.fail_apply = true;
        assert!(m.apply(1, "display", 1920, 1080).is_err());
        assert_eq!(m.backend.mode, (1280, 1024, 75));
        assert!(m.displays.is_empty());
    }
    #[test]
    fn partial_apply_failure_rolls_back_and_failed_restore_keeps_baseline_for_retry() {
        let mut m = manager();
        m.backend.fail_apply = true;
        m.backend.fail_restore = true;
        assert!(m.apply(1, "display", 1920, 1080).is_err());
        assert_eq!(m.displays["display"].original, (1280, 1024, 75));
        m.backend.fail_restore = false;
        m.release(1);
        assert_eq!(m.backend.mode, (1280, 1024, 75));
        assert!(m.displays.is_empty());
    }
}
