use crate::viewer_node::{AtomicBool, Connection, Duration, Instant, Mutex, Ordering, watch};

/// 线路由连接管理器独占。统计与首帧只读取已确认的连接快照。
// 观察已发布的传输和心跳，不持有可更换的网络端点。
pub(in crate::viewer_node) struct ConnectionStatus {
    // 只读观察端，读取者不能借此替换管理器的活动连接。
    current: watch::Receiver<Connection>,
    // 恢复期间抑制正常心跳及部分统计。
    pub reconnecting: AtomicBool,
    // 最近一次收到主机活动的本地时间。
    last_heard: Mutex<Instant>,
    // 本地因静默主动关流时置位，用于决定能否重拨。
    pub silent: AtomicBool,
}

impl ConnectionStatus {
    // 用首个连接的观察端创建状态，从当前时刻开始计算主机静默时间。
    pub(in crate::viewer_node) fn new(current: watch::Receiver<Connection>) -> Self {
        Self {
            current,
            reconnecting: AtomicBool::new(false),
            last_heard: Mutex::new(Instant::now()),
            silent: AtomicBool::new(false),
        }
    }
    // 复制最近一次发布的连接句柄，返回前释放 watch 借用，不阻塞后续发布。
    pub(in crate::viewer_node) fn current(&self) -> Connection {
        self.current.borrow().clone()
    }

    // 收到主机消息时刷新本地活动时间，发出 Ping 本身不代表对端存活。
    pub(in crate::viewer_node) fn note_activity(&self) {
        *self.last_heard.lock().unwrap() = Instant::now();
    }

    // 返回距上次活动的单调时长，供连接管理器与静默上限比较。
    pub(in crate::viewer_node) fn quiet_for(&self) -> Duration {
        self.last_heard.lock().unwrap().elapsed()
    }

    // 先重置活动时间和静默原因，再解除重连标志，避免刚接入就触发超时。
    pub(in crate::viewer_node) fn resume(&self) {
        self.note_activity();
        self.silent.store(false, Ordering::SeqCst);
        self.reconnecting.store(false, Ordering::SeqCst);
    }
}
