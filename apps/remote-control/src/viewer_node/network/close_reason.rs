use super::*;

// 将退出意图转换成 QUIC 应用关闭码及线上的原因字节，只给主动退出使用用户关闭码。
pub(in crate::viewer_node) fn viewer_close(voluntary: bool) -> (u32, &'static [u8]) {
    if voluntary { (net::CLOSE_USER_EXIT, b"window closed") } else { (0, b"viewer stopped") }
}

#[test]
// 验证后台失败与主动关窗使用不同关闭码。
fn only_voluntary_window_close_signals_user_exit() {
    assert_eq!(viewer_close(true).0, net::CLOSE_USER_EXIT);
    assert_ne!(viewer_close(false).0, net::CLOSE_USER_EXIT);
}

// 返回按当前语言选择的主机无响应提示。
pub(in crate::viewer_node) fn silent_text() -> &'static str {
    tr("对方没有回应，连接已断开", "Remote PC stopped responding; disconnected")
}

// 根据关闭码选择本地提示，必要时结合协议约定的采集失败原因生成说明。
fn peer_close_text(code: u64, reason: &[u8]) -> String {
    if code == u64::from(crate::proto::CLOSE_CAPTURE_FAILED) {
        return rc_viewer::session::capture_failure_text(close_text(code as u32), reason);
    }
    close_text(code as u32).into()
}

/// 将连接错误映射为可显示的断开原因；无需提示的本地关闭允许返回 None。
pub(in crate::viewer_node) fn why_closed(e: &iroh::endpoint::ConnectionError) -> Option<String> {
    use iroh::endpoint::ConnectionError;
    if let Some(failure) = private_capture_failure(e) {
        return Some(failure.text().into());
    }
    Some(match e {
        ConnectionError::LocallyClosed => return None,
        ConnectionError::ApplicationClosed(c) => peer_close_text(c.error_code.into_inner(), c.reason.as_ref()),
        ConnectionError::TimedOut => silent_text().into(),
        _ => tr("连接已断开", "Disconnected").into(),
    })
}

/// 将关闭原因转换成拒绝说明；本地关闭返回 None。隐私失败时可附带已经清洗的补充信息。
pub(in crate::viewer_node) fn refusal(reason: ConnectionError, privacy_error: Option<&str>) -> Option<String> {
    if let Some(failure) = private_capture_failure(&reason) {
        return Some(failure.text().into());
    }
    Some(match reason {
        ConnectionError::LocallyClosed => return None,
        ConnectionError::ApplicationClosed(c) => {
            let code = c.error_code.into_inner();
            let why = peer_close_text(code, c.reason.as_ref());
            if code == u64::from(crate::proto::CLOSE_DISPLAY_UNAVAILABLE)
                && let Some(detail) = privacy_error.map(str::trim).filter(|s| !s.is_empty())
            {
                // 父进程按行解析状态，附加说明不能引入新行或额外字段。
                format!("{why}: {}", detail.replace(['\r', '\n', '\t'], " "))
            } else {
                why
            }
        }
        ConnectionError::TimedOut => silent_text().to_string(),
        e => format!("{}{e}", tr("连接断开：", "Disconnected: ")),
    })
}
// 判断提示是否会阻塞画面。普通状态和权限提升提示不触发占位显示。
pub(in crate::viewer_node) fn is_blocking_hint(hint: u8) -> bool {
    !matches!(hint, crate::proto::HINT_NONE | crate::proto::HINT_ELEVATED)
}

// 检查当前连接的关闭原因是否明确要求服务交接，不把一般丢包当成交接。
pub(in crate::viewer_node) fn is_handoff_close(conn: &Connection) -> bool {
    classify_close(conn.close_reason().as_ref()) == CloseAction::Retry(CoreRejoin::Handoff)
}

// 给协议关闭码短暂到达时间，返回明确的布局、授权或终止原因；无明确拒绝时返回 None。
pub(in crate::viewer_node) async fn check_terminal_refusal(conn: &Connection) -> Option<ConnectionError> {
    if conn.close_reason().is_none() {
        let _ = tokio::time::timeout(Duration::from_millis(300), conn.closed()).await;
    }
    conn.close_reason()
        .filter(|reason| matches!(classify_close(Some(reason)), CloseAction::LayoutBusy | CloseAction::PrivacyRebind | CloseAction::End(Some(1..))))
}

#[derive(Debug, PartialEq, Eq)]
// 终止重连后给窗口的指令，两个分支都携带用户可读原因。
pub(in crate::viewer_node) enum ReconnectRefusal {
    // 分屏目标不可用时立即退出，避免保留无效窗口。
    CloseImmediately(String),
    // 其余拒绝先展示原因，再关闭窗口。
    NotifyAndClose(String),
}

// 根据是否分屏、关闭原因和隐私错误决定立即退出还是保留短暂提示。
pub(in crate::viewer_node) fn reconnect_refusal_action(detached: bool, reason: &ConnectionError, privacy_err: Option<&str>) -> ReconnectRefusal {
    let why = refusal(reason.clone(), privacy_err).unwrap_or_else(|| tr("对方结束了会话", "Session ended by remote PC").to_owned());
    if detached && (terminal_close_code(reason) == Some(crate::proto::CLOSE_DISPLAY_UNAVAILABLE) || private_capture_failure(reason).is_some()) {
        ReconnectRefusal::CloseImmediately(why)
    } else {
        ReconnectRefusal::NotifyAndClose(why)
    }
}

/// 自动重新加入的原因；用户主动切线由单独事件处理。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::viewer_node) enum Rejoin {
    /// 主机切换到后台服务，允许重新建立连接。
    Handoff,
    /// 等父窗口再次授权后再恢复本屏画面。
    Privacy,
    /// 非预期断线或主机长时间静默。
    Lost,
}

/// 仅识别需要刷新私有显示授权的协议关闭原因。
pub(in crate::viewer_node) fn privacy_rebind(reason: &ConnectionError) -> bool {
    classify_close(Some(reason)) == CloseAction::PrivacyRebind
}

// 显示布局或驱动可能在父窗口列表不变时自行恢复。
// 同一授权允许额外重试两次，之后等待父窗口发布新版本。
// 按授权版本 attempt 统计布局繁忙次数，必要时更新已消费版本 bound；返回真表示已按授权规则处理。
pub(in crate::viewer_node) fn park_refused_scope(reason: &ConnectionError, attempt: u64, bound: &mut u64, retries: &mut (u64, u8)) -> bool {
    match classify_close(Some(reason)) {
        CloseAction::LayoutBusy => {
            if retries.0 != attempt {
                *retries = (attempt, 0);
            }
            // 同一版本允许额外重试两次，耗尽后等待父窗口发布更高版本，避免无限重拨。
            if retries.1 < 2 {
                retries.1 += 1;
            } else {
                *bound = attempt;
            }
            true
        }
        CloseAction::PrivacyRebind => {
            *bound = attempt;
            true
        }
        CloseAction::End(Some(code)) if code == u64::from(crate::proto::CLOSE_DISPLAY_UNAVAILABLE) => {
            *bound = attempt;
            true
        }
        _ => false,
    }
}

// 将关闭原因及本地静默标志映射到可恢复原因；正常关闭和明确拒绝不重拨。
pub(in crate::viewer_node) fn rejoin_for(reason: &ConnectionError, silent: bool) -> Option<Rejoin> {
    match classify_close(Some(reason)) {
        CloseAction::Retry(CoreRejoin::Lost) => Some(Rejoin::Lost),
        CloseAction::Retry(CoreRejoin::Handoff) => Some(Rejoin::Handoff),
        CloseAction::End(None) if silent && matches!(reason, ConnectionError::LocallyClosed) => Some(Rejoin::Lost),
        _ => None,
    }
}

/// 仅区分协议明确报告的私有分屏采集故障。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::viewer_node) enum PrivateCaptureFailure {
    // 目标屏幕暂时无法启动采集。
    Unavailable,
    // 已经建立的采集过程中断。
    Interrupted,
}

impl PrivateCaptureFailure {
    // 返回与采集故障阶段对应的本地化提示。
    pub(in crate::viewer_node) fn text(self) -> &'static str {
        match self {
            Self::Unavailable => tr(
                "已找到指定的虚拟屏，但被控端未能开始抓取这块屏的画面",
                "The requested virtual display was found, but the host could not start capturing it",
            ),
            Self::Interrupted => tr("被控端对这块虚拟屏的画面采集已中断", "The host stopped capturing the requested virtual display"),
        }
    }
}

// 先校验应用关闭码，再匹配约定的原因字节；未知原因返回 None，交给通用路径处理。
pub(in crate::viewer_node) fn private_capture_failure(reason: &ConnectionError) -> Option<PrivateCaptureFailure> {
    match (classify_close(Some(reason)), reason) {
        (CloseAction::End(Some(code)), ConnectionError::ApplicationClosed(c)) if code == u64::from(crate::proto::CLOSE_CAPTURE_FAILED) => {
            match c.reason.as_ref() {
                crate::host::POPOUT_CAPTURE_UNAVAILABLE => Some(PrivateCaptureFailure::Unavailable),
                crate::host::POPOUT_CAPTURE_INTERRUPTED => Some(PrivateCaptureFailure::Interrupted),
                _ => None,
            }
        }
        _ => None,
    }
}
