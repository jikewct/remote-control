use crate::viewer_node::{Arc, AtomicBool, Instant, Msg, Ordering, StampedMsg, mpsc};

/// 所有副本共用发送队列和计时起点。输入在入队时打时间戳，避免网络写入阻塞掩盖事件的实际年龄。
#[derive(Clone)]
pub struct CtrlTx {
    // 携带可选输入时间戳的控制队列发送端。
    tx: mpsc::UnboundedSender<StampedMsg>,
    // 本地单调时钟起点，不依赖主机与查看器的系统时间同步。
    epoch: Instant,
    // 滚动方向可在运行中改变，所有发送端都读取最新值。
    invert_scroll: Arc<AtomicBool>,
    // 只读权限在公共入队出口统一执行。
    pub(in crate::viewer_node) view_only: bool,
}

impl CtrlTx {
    #[cfg(test)]
    // 测试用构造函数。使用给定队列和时钟，默认允许输入且不反转滚轮。
    pub fn new(tx: mpsc::UnboundedSender<StampedMsg>, epoch: Instant) -> Self {
        Self::with_scroll(tx, epoch, Arc::new(AtomicBool::new(false)), false)
    }

    // 将队列、时钟、滚动偏好及权限绑定到同一发送端；不启动写任务。
    pub(in crate::viewer_node) fn with_scroll(tx: mpsc::UnboundedSender<StampedMsg>, epoch: Instant, invert_scroll: Arc<AtomicBool>, view_only: bool) -> Self {
        Self { tx, epoch, invert_scroll, view_only }
    }

    // 返回自输入队列初始化以来经过的毫秒数。
    pub fn elapsed_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    // 接收一条窗口消息，应用滚动方向并为输入打时间戳；队列断开时返回未发送的消息。
    pub fn send(&self, mut msg: Msg) -> std::result::Result<(), mpsc::error::SendError<StampedMsg>> {
        if let Msg::Wheel { delta, .. } = &mut msg
            && self.invert_scroll.load(Ordering::Relaxed)
        {
            // 饱和取负避免最小有符号整数取反时溢出。
            *delta = delta.saturating_neg();
        }
        let tick_ms = is_input_msg(&msg).then(|| self.epoch.elapsed().as_millis() as u32);
        self.enqueue(StampedMsg { msg, tick_ms })
    }

    /// 发送不带采集时间的工具栏消息，仍然经过只读检查。
    pub fn send_plain(&self, msg: Msg) -> std::result::Result<(), mpsc::error::SendError<StampedMsg>> {
        self.enqueue(StampedMsg::plain(msg))
    }

    // 窗口、工具栏和脚本共享此出口。只读会话只放行观看所需的消息，
    // 丢弃越权消息时保持转发任务运行，后续画质、选屏和关键帧请求仍能送达。
    // 返回成功表示已完成本地处理，包括按权限忽略；不表示对端已收到。
    fn enqueue(&self, stamped: StampedMsg) -> std::result::Result<(), mpsc::error::SendError<StampedMsg>> {
        if self.view_only && !matches!(stamped.msg,
            Msg::Ping { .. } | Msg::Pong { .. } | Msg::NeedKey { .. } | Msg::SetCodec { .. }
            | Msg::Quality(_) | Msg::Throttle { .. } | Msg::Audio(_) | Msg::SelectMonitor { .. }
        ) {
            return Ok(());
        }
        self.tx.send(stamped)
    }
}

/// 主机的 InputGuard 使用同一类输入边界。锁定键状态与普通键鼠输入采用相同的时间戳策略。
fn is_input_msg(m: &Msg) -> bool {
    rc_viewer::control::is_common_input(m) || matches!(m, Msg::LockKeys { .. })
}
