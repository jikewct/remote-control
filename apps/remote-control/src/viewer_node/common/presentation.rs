use crate::viewer_node::{AtomicBool, AtomicU8, Instant, Mutex, Ordering, PathBuf, tr};

/// 快速读取只看原子值；改变暂停状态与发送 SDK 事件必须按同一顺序完成，防止刚被取消的旧读任务覆盖新状态。
#[derive(Default)]
pub(in crate::viewer_node) struct PauseStatus {
    // 窗口当前是否处于暂停中，渲染与统计路径均可读取。
    on: AtomicBool,
    // 串行校验控制流代次及窗口就绪状态。
    reader: Mutex<ReaderStatus>,
}

#[derive(Default)]
// 每次换控制读任务都分配新代次，防止旧任务迟到的消息改变新连接。
struct ReaderStatus {
    // 当前被允许更新暂停状态的读任务编号。
    generation: u64,
    // 本轮是否已允许对外报告连接可用。
    ready: bool,
}

impl PauseStatus {
    // 按调用方指定的内存顺序读取暂停标记，不获取读任务状态锁。
    pub(in crate::viewer_node) fn load(&self, order: Ordering) -> bool {
        self.on.load(order)
    }

    // 建立新的读取代次，清除就绪及暂停标志，返回后续调用 set 必须携带的编号。
    pub(in crate::viewer_node) fn begin_reader(&self) -> u64 {
        let mut reader = self.reader.lock().unwrap();
        reader.generation += 1;
        reader.ready = false;
        self.on.store(false, Ordering::SeqCst);
        reader.generation
    }

    // 立即使旧编号失效，在同一临界区用 emit 上报正在连接，避免迟到的恢复覆盖重连提示。
    pub(in crate::viewer_node) fn begin_reconnect(&self, emit: impl FnOnce(&'static str)) {
        let mut reader = self.reader.lock().unwrap();
        reader.generation += 1;
        reader.ready = false;
        self.on.store(false, Ordering::SeqCst);
        emit("connecting");
    }

    // 只有当前 reader 首次切换到 on 指定的状态才通知；握手结束前不会提前上报恢复。
    pub(in crate::viewer_node) fn set(&self, reader: u64, on: bool, emit: impl FnOnce(&'static str)) {
        let current = self.reader.lock().unwrap();
        if current.generation != reader || self.on.swap(on, Ordering::SeqCst) == on { return; }
        // 握手期间的恢复不能让 SDK 提前进入已连接状态，窗口就绪后统一上报。
        if !on && !current.ready { return; }
        emit(if on { "paused" } else { "resumed" });
    }

    // 标记本轮已就绪，若正暂停则保留暂停提示，待主机恢复画面后再通知。
    pub(in crate::viewer_node) fn report_connected(&self, emit: impl FnOnce(&'static str)) {
        let mut reader = self.reader.lock().unwrap();
        reader.ready = true;
        if !self.load(Ordering::SeqCst) {
            emit("connected");
        }
    }
}

/// 根据主机提示码返回工具栏标题与说明行；没有对应提示时返回 None。
pub(in crate::viewer_node) fn hint_text(what: u8) -> Option<(&'static str, Vec<(String, String)>)> {
    use crate::proto::{
        HINT_ELEVATED, HINT_LOCKED, HINT_MAC_PERMISSION, HINT_NO_DISPLAY, HINT_NO_SAS, HINT_RDP, HINT_UAC,
    };
    let row = |k: &str, v: &str| (k.to_string(), v.to_string());
    Some(match what {
        HINT_RDP => (
            tr("对方正被 Windows 远程桌面 (RDP) 占用", "Remote PC is in a Windows Remote Desktop (RDP) session"),
            vec![
                row(
                    tr("原因", "Reason"),
                    tr(
                        "Windows RDP 会将图形桌面从控制台移走，无法直接采集画面",
                        "Windows RDP detaches the console graphics session, preventing screen capture",
                    ),
                ),
                row(
                    tr("恢复", "Resume"),
                    tr(
                        "断开 Windows 远程桌面 (RDP) 后，画面会自动恢复",
                        "Disconnect the Windows RDP session and the display will return automatically",
                    ),
                ),
            ],
        ),
        HINT_MAC_PERMISSION => (
            tr("对方的 Mac 还没允许录制屏幕", "The remote Mac has not allowed screen recording yet"),
            vec![
                row(
                    tr("对方操作", "On the Mac"),
                    tr(
                        "系统设置 › 隐私与安全性 › 录屏与系统录音，打开 Remote Control，再重新打开它",
                        "System Settings › Privacy & Security › Screen & System Audio Recording: turn on Remote Control, then reopen it",
                    ),
                ),
                row(
                    tr("键鼠", "Input"),
                    tr("同一页的「辅助功能」也要打开 Remote Control", "Also turn it on under Accessibility on the same page"),
                ),
            ],
        ),
        HINT_NO_DISPLAY => (
            tr("对方没有可用的屏幕", "No display available on remote PC"),
            vec![
                row(
                    tr("原因", "Reason"),
                    tr("屏幕未开启、显示器未连接或笔记本合上了盖子", "Display is off/disconnected, or laptop lid is closed"),
                ),
                row(
                    tr("画面", "Display"),
                    tr("唤醒屏幕、接上显示器或打开盖子后自动回来", "Will return automatically when a display becomes active"),
                ),
            ],
        ),
        HINT_UAC => (
            tr(
                "对方屏幕上有管理员确认，请对方在自己电脑上核对并操作",
                "UAC prompt on remote PC — ask them to review and respond on their screen",
            ),
            vec![
                row(
                    tr("画面", "Display"),
                    tr("对方处理完后自动回来", "Will return automatically once handled"),
                ),
                row(
                    tr("以后", "Tip"),
                    tr(
                        "对方装上后台服务，就能远程点管理员确认",
                        "Install the background service on remote PC to interact with UAC",
                    ),
                ),
            ],
        ),
        HINT_LOCKED => (
            tr("对方已锁屏或正在显示屏保", "Remote screen is locked or showing a screensaver"),
            vec![row(
                tr("恢复", "Resume"),
                tr(
                    "请对方在自己的电脑上退出屏保；如系统提示，请先解锁",
                    "Ask someone at the remote computer to dismiss the screensaver or unlock the screen if prompted",
                ),
            )],
        ),
        HINT_NO_SAS => (
            tr("Ctrl+Alt+Del 没发过去", "Could not send Ctrl+Alt+Del"),
            vec![row(
                tr("原因", "Reason"),
                tr(
                    "对方未安装或未运行 Windows 后台服务，无法远程发送 Ctrl+Alt+Del",
                    "Windows background service is not installed or not running on the remote PC",
                ),
            )],
        ),
        HINT_ELEVATED => (
            tr("当前焦点为管理员窗口，无法远程操作", "Focused window requires administrator privileges"),
            vec![
                row(
                    tr("原因", "Reason"),
                    tr(
                        "被控端未安装后台服务，Windows 拦截了向管理员窗口的键鼠输入",
                        "Remote PC has no background service, so Windows blocks input to elevated windows",
                    ),
                ),
                row(
                    tr("解决", "Fix"),
                    tr(
                        "在被控端安装后台服务，或切换回普通窗口即可恢复控制",
                        "Install the background service on the remote PC, or switch back to a normal window",
                    ),
                ),
            ],
        ),
        _ => return None,
    })
}

/// 主机批准、暂停、画面提示及脚本截图均属于当前窗口。
#[derive(Default)]
// 画面相关的异步通知。控制读任务写入，窗口、渲染与统计任务按需读取。
pub(in crate::viewer_node) struct PresentationState {
    // 下一次保存画面时使用的本机路径，由渲染端消费。
    pub shot: Mutex<Option<PathBuf>>,
    // 远端是否正在等待用户确认，影响握手等待上限。
    pub waiting: AtomicBool,
    // 带读任务代次校验的暂停状态。
    pub paused: PauseStatus,
    // 主机当前提示码，用来判断是否可以等待真实视频。
    pub hint: AtomicU8,
    // 最近一次安全注意序列失败的时刻，提示可自动过期。
    pub no_sas: Mutex<Option<Instant>>,
}
