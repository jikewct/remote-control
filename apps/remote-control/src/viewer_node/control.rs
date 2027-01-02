use super::*;
use super::connect::watch_public_pause;
use super::stats::hint_text;
pub(super) use rc_viewer::control::encode_stamped_batch;

/// 按稳定标识在最新显示器列表中查找固定目标，屏幕次序变化不影响结果。
fn still_there(list: &[crate::proto::MonitorDesc], pinned: &str) -> bool {
    list.iter().any(|m| m.id == pinned)
}

#[cfg(win_mac_desktop)]
// 针对当前控制连接协调锁屏、解锁能力和提示到达顺序，避免重复触发自动解锁。
struct AutoUnlock {
    // 可使用的设备偏好索引，无输入权限时不提供。
    device: Option<String>,
    // 连接已完成绑定，允许发送交互请求。
    connected: bool,
    // 主机最近一次报告的锁屏状态。
    locked: bool,
    // 主机当前是否允许远程解锁。
    can_unlock: bool,
    // 本次锁屏期间是否已尝试自动发送，解锁后重置。
    sent: bool,
}

#[cfg(win_mac_desktop)]
impl AutoUnlock {
    // 用可选设备索引初始化状态，在连接与锁屏报告到达前不发送任何消息。
    fn new(device: Option<String>) -> Self {
        Self { device, connected: false, locked: false, can_unlock: false, sent: false }
    }

    // 综合 hint、锁屏状态和权限决定是否需要在主窗口提示，自动发送通过 ctrl 完成。
    fn maybe_prompt(&mut self, hint: u8, ctrl: &CtrlTx) {
        if self.connected
            && self.locked
            && self.can_unlock
            && !self.try_send(ctrl)
            && !window::detached()
            && hint == crate::proto::HINT_LOCKED
        {
            window::open_unlock_dialog();
        }
    }

    // 收到新的桌面提示后重新判断，处理提示晚于锁屏报告的情况。
    fn on_hint(&mut self, hint: u8, ctrl: &CtrlTx) {
        self.maybe_prompt(hint, ctrl);
    }

    // 更新主机锁定与解锁能力；退出锁屏时清除本次尝试记录，允许下一次锁屏重新判断。
    fn on_lock_state(&mut self, locked: bool, can_unlock: bool, hint: u8, ctrl: &CtrlTx) {
        self.locked = locked;
        self.can_unlock = can_unlock;
        if !locked || !can_unlock {
            if !locked {
                self.sent = false;
            }
            return;
        }
        self.maybe_prompt(hint, ctrl);
    }

    // 写流已就绪，按当前 hint 补处理握手期间先到的锁屏状态。
    fn connected(&mut self, hint: u8, ctrl: &CtrlTx) {
        self.connected = true;
        self.maybe_prompt(hint, ctrl);
    }

    // 将主机返回的成功标志和原因码交给本地解锁窗口。
    fn on_unlock_result(&self, ok: bool, reason: u8) {
        window::on_unlock_result(ok, reason);
    }

    // 返回是否已尝试自动解锁，不代表主机认证成功；不允许自动发送时保留手动提示路径。
    fn try_send(&mut self, ctrl: &CtrlTx) -> bool {
        if self.sent || window::detached() {
            return self.sent;
        }
        let Some(dev_id) = self.device.as_deref() else { return false };
        match crate::unlock_vault::decrypt(dev_id) {
            Some((mut secret, meta)) => {
                let sent = if meta.auto {
                    self.sent = true;
                    log!("remote host is locked; sending auto-unlock credential (is_pin={})", meta.is_pin);
                    let _ = ctrl.send(Msg::Unlock {
                        // 将凭据的所有权移交给消息，日志只记录凭据类型，不输出内容。
                        secret: std::mem::take(&mut secret),
                        is_pin: meta.is_pin,
                        auto: true,
                    });
                    true
                } else {
                    log!("remote host is locked; skipping auto-unlock (auto=false in vault)");
                    false
                };
                crate::unlock_vault::wipe_string(&mut secret);
                sent
            }
            None => {
                log!("remote host is locked; no saved unlock credential for this device");
                false
            }
        }
    }
}

// 显示器列表可能先于本轮控制写流的选定到达。
// 暂存本轮连接的分辨率、缩放偏好和解锁状态，避免在控制写流绑定前发送请求。
pub(super) struct DpiRestore {
    // 待发送的桌面尺寸请求，消费后不因重复 Info 再次发送。
    desktop_resolution: Option<(u16, u16)>,
    // 未知、支持和不支持三种状态，未知时等待主机声明。
    resolution_supported: Option<bool>,
    // 控制流已经绑定后才允许写入。
    resolution_connected: bool,
    // 按设备查找保存的显示器缩放偏好。
    device: Option<String>,
    // 已处理过的显示器标识，避免重复覆盖用户刚调整的值。
    seen: HashSet<String>,
    // 激活前保存最近列表，激活时取走并处理一次。
    early: Option<Vec<MonitorDesc>>,
    #[cfg(win_mac_desktop)]
    // 桌面平台使用同一连接的锁屏状态协调自动解锁。
    unlock: AutoUnlock,
}

impl DpiRestore {
    // 连接就绪且知道远端能力时才消费一次性尺寸；不支持时给出本地提示。
    fn request_desktop_resolution(&mut self, ctrl: &CtrlTx) {
        if !self.resolution_connected { return; }
        let Some(supported) = self.resolution_supported else { return };
        let Some((width, height)) = self.desktop_resolution.take() else { return };
        if supported {
            let _ = ctrl.send(Msg::SetDesktopResolution { width, height });
        } else {
            window::set_vdisplay_error(tr("远端不支持调整桌面分辨率，保留原设置。", "The host cannot change its desktop resolution; keeping its current mode.").into());
        }
    }

    // 返回借自 list 的首次有效显示报告；尚未激活时只暂存副本，暂不返回任何屏幕。
    fn first_reports<'a>(&mut self, list: &'a [MonitorDesc]) -> Vec<&'a MonitorDesc> {
        if self.device.is_none() { return Vec::new(); }
        if let Some(early) = &mut self.early {
            list.clone_into(early);
            return Vec::new();
        }
        list.iter().filter(|m| m.dpi_percent != 0 && !m.id.is_empty()
            && !self.seen.contains(&m.id) && self.seen.insert(m.id.clone())).collect()
    }

    // 根据新出现的显示器重新读取设备偏好，只发送与当前值不同且屏幕支持的缩放比例。
    fn observe(&mut self, list: &[MonitorDesc], ctrl: &CtrlTx) {
        let new = self.first_reports(list);
        if new.is_empty() { return; }
        // 屏幕出现前，其他窗口可能已修改或清除偏好，因此此处重新读取。
        let pref = crate::quality::vdisp_pref(self.device.as_deref().unwrap());
        if !pref.remember_monitor_dpi { return; }
        for m in new {
            if let Some(&dpi) = pref.monitor_dpi.get(&m.id)
                && dpi != m.dpi_percent && window::supports_dpi(m, dpi)
            {
                let _ = ctrl.send(Msg::SetMonitorDpi { monitor_id: m.id.clone(), dpi_percent: dpi });
            }
        }
    }

    // 标记写流已绑定，补发尺寸和早期显示配置，并结合 hint 检查是否需要解锁。
    pub(super) fn connected(&mut self, ctrl: &CtrlTx, #[cfg_attr(not(win_mac_desktop), allow(unused_variables))] hint: u8) {
        self.resolution_connected = true;
        self.request_desktop_resolution(ctrl);
        if let Some(early) = self.early.take() { self.observe(&early, ctrl); }
        #[cfg(win_mac_desktop)]
        self.unlock.connected(hint, ctrl);
    }
}


// 将 recv 的控制读取和可选暂停探测加入 tasks，由 rt 驱动；sh 与 frames 关联当前窗口。
// clip 暂存剪贴板，info_tx 通知握手，pause_route 控制探路，input 限制交互；返回本轮锁键能力和显示恢复状态。
pub(super) fn spawn_ctrl_read(
    tasks: &mut tokio::task::JoinSet<()>,
    rt: &tokio::runtime::Handle,
    sh: Arc<Shared>,
    frames: Arc<FrameQueue>,
    mut recv: RecvStream,
    clip: Option<Arc<crate::clipsync::PendingClip>>,
    info_tx: mpsc::UnboundedSender<(u32, u32, String)>,
    pause_route: Option<(Endpoint, Connection)>,
    input: bool,
) -> (watch::Receiver<u8>, Arc<Mutex<DpiRestore>>) {
    let device = input.then(crate::quality::current_device_id).flatten();
    let dpi = Arc::new(Mutex::new(DpiRestore {
        desktop_resolution: sh.context.desktop_resolution,
        resolution_supported: None,
        resolution_connected: false,
        #[cfg(win_mac_desktop)]
        unlock: AutoUnlock::new(device.clone()),
        device,
        seen: HashSet::new(),
        early: Some(Vec::new()),
    }));
    let reader_dpi = dpi.clone();
    // 每一轮读取独享确认通道，尚未激活的候选不能更新当前写流的锁键权限。
    let (ack, lock_keys) = watch::channel(0);
    let mouse_stream = window::game_mouse::begin_hint_stream();
    let reader = sh.presentation.paused.begin_reader();
    let notify_pause = pause_route.map(|(ep, conn)| {
        let (tx, rx) = tokio::sync::watch::channel((false, 0));
        tasks.spawn_on(crate::session_log::task(watch_public_pause(ep, conn, rx, sh.context.node_request.clone(), sh.context.trace.clone())), rt);
        tx
    });
    tasks.spawn_on(crate::session_log::task(async move {
        sh.context.trace.record(|| tracing::debug!(target: "task", "Control reader started"));
        let mut missing_pin = None;
        while let Ok(m) = read_msg(&mut recv).await {
            sh.connection.note_activity();
            // 更换桌面重新采集时，尺寸可能不变，但旧的指针位置已经失效。
            // 只有主机报告可见的本地指针位置才算移动；响应本机输入而隐藏叠加光标时，
            // 不能重置点击去重所依赖的位置记录。
            #[cfg(windows)]
            if matches!(m, Msg::Info { .. } | Msg::Desktop { .. } | Msg::CursorPos { visible: true, .. }) {
                window::invalidate_absolute_position();
            }
            match m {
                Msg::LockKeysReady { supported } if input => { ack.send_replace(supported); }
                // 画面参数可能因编码或分辨率变化反复到达，首次握手和后续窗口刷新共用该消息。
                Msg::Info { width, height, encoder, streaming: s } => {
                    sh.presentation.waiting.store(false, Ordering::SeqCst);
                    {
                        let mut dpi = reader_dpi.lock().unwrap();
                        dpi.resolution_supported = Some(s.desktop_resolution_supported);
                        dpi.request_desktop_resolution(&sh.controls.ctrl);
                    }
                    let _ = sh.metrics.startup.info.set(Instant::now());
                    local().popouts.store(s.detached_display_supported, Ordering::Release);
                    local().private_switch.store(s.private_primary_switch, Ordering::Release);
                    log!(
                        "host streams {width}x{height} at up to {} fps and {:.1} Mbps, {}",
                        s.fps,
                        s.max_kbps as f64 / 1000.0,
                        if s.yuv444 { "4:4:4" } else if s.can444 { "4:2:0 (4:4:4 on offer)" } else { "4:2:0" }
                    );
                    sh.context.trace.record(|| tracing::debug!(target: "stream", source = "host", width, height, fps_limit = s.fps,
                        max_kbps = s.max_kbps, yuv444 = s.yuv444, can444 = s.can444, encoder = encoder.as_str(), "Host stream parameters updated"));
                    crate::quality::set_streaming((width as u32, height as u32), s);
                    let _ = info_tx.send((width as u32, height as u32, encoder));
                }
                // 主机统计与本地渲染统计分别记录，统计循环再按时间窗口汇总。
                Msg::Stats(s) => {
                    *sh.metrics.host.lock().unwrap() = Some(s);
                }
                // 主机等待本地用户批准，延长握手等待时间，同时抑制重复状态通知。
                Msg::Waiting => {
                    sh.context.trace.record(|| tracing::info!(target: "session", "Waiting for host approval"));
                    if sh.presentation.waiting.swap(true, Ordering::SeqCst) { continue; }
                    sh.metrics.startup.saw_waiting.store(true, Ordering::Relaxed);
                    log!("the host asks its user");
                    status("waiting");
                }
                // 为每次进入暂停分配轮次，引导公网探测任务停止旧一轮、开始新一轮。
                Msg::Paused { on } => {
                    sh.context.trace.record(|| tracing::info!(target: "session", paused = on, "Host pause state changed"));
                    if on {
                        sh.metrics.startup.saw_paused.store(true, Ordering::Relaxed);
                    }
                    if let Some(tx) = &notify_pause {
                        tx.send_if_modified(|(old, n)| {
                            if *old == on { return false; }
                            *old = on;
                            if on { *n = n.wrapping_add(1); }
                            true
                        });
                    }
                    sh.presentation.paused.set(reader, on, |line| {
                        log!("picture {}", if on { "paused by the host: only a public relay between us" } else { "goes on" });
                        status(line);
                    });
                }
                // 安全注意序列发送失败仅短暂提示，不覆盖当前影响画面可用性的主要提示。
                Msg::Hint { what } if what == crate::proto::HINT_NO_SAS => {
                    log!("the host could not press Ctrl+Alt+Del (no service there)");
                    *sh.presentation.no_sas.lock().unwrap() = Some(Instant::now());
                }
                Msg::Hint { what } => {
                    log!("host hint: {}", hint_text(what).map_or("picture back", |t| t.0));
                    sh.presentation.hint.store(what, Ordering::SeqCst);
                    window::set_no_display(what == crate::proto::HINT_NO_DISPLAY);
                    #[cfg(win_mac_desktop)]
                    if what == crate::proto::HINT_LOCKED {
                        reader_dpi.lock().unwrap().unlock.on_hint(what, &sh.controls.ctrl);
                    }
                }
                // 原样回传的本地时间戳用来测量控制链路往返时间，无需两机时钟同步。
                Msg::Pong { t_us } => {
                    sh.metrics.input_rtt.lock().unwrap().push(now_us().saturating_sub(t_us) as f64 / 1000.0)
                }
                Msg::ProbeReply { x, y } => sh.metrics.probe.lock().unwrap().push((x, y)),
                Msg::Desktop { name } => log!("host desktop: {name}"),
                // 先检查隐私允许范围和固定屏幕是否存在，再更新可选列表及坐标映射。
                Msg::Monitors { list, current } => {
                    // 旧版主机可能在切换中发来过渡列表，应在更新菜单、保存偏好或关闭分屏前过滤。
                    // Mac 的隐私遮罩覆盖物理屏幕，因此仍然应接受真实显示器列表。
                    if !crate::monitors::roster_allowed(window::privacy_physical(), &list) { continue; }
                    sh.context.trace.record(|| tracing::debug!(target: "display", count = list.len(), current, "Host displays updated"));
                    let names: Vec<String> = list
                        .iter()
                        .map(|m| format!("{} {}x{} at ({}, {})", m.name, m.width, m.height, m.x, m.y))
                        .collect();
                    log!("host displays: {} (streaming {})", names.join("; "), current as u32 + 1);
                    match window::pinned_display() {
                        Some(pin) if !still_there(&list, &pin) => {
                            #[cfg(windows)]
                            window::invalidate_absolute_position();
                            // 只有主机能区分拓扑暂变和屏幕删除；先暂停画面，不能凭一次缺失直接关窗。
                            if missing_pin.is_none() && local().picture_epoch.load(Ordering::Acquire) & 1 == 0 {
                                popout_picture_wait(true);
                                frames.wake();
                                missing_pin = Some(local().picture_epoch.load(Ordering::Acquire));
                            }
                            log!("display {pin} is unavailable; waiting for the host to rebind or close");
                            toolbar::update(toolbar::Tone::Fair,
                                tr("窗口已暂停，等待此屏可用", "Window paused until this display is available").into(), vec![], true);
                        }
                        pin => {
                            if pin.as_deref().is_some_and(|id| list.get(current as usize).is_some_and(|m| m.id == id))
                                && !sh.connection.reconnecting.load(Ordering::Acquire)
                                && missing_pin.take() == Some(local().picture_epoch.load(Ordering::Acquire))
                            {
                                #[cfg(windows)]
                                window::invalidate_absolute_position();
                                popout_picture_wait(false);
                                frames.wake();
                            }
                            reader_dpi.lock().unwrap().observe(&list, &sh.controls.ctrl);
                            window::set_monitors(current as usize, &list);
                        }
                    }
                    publish_popout_scope(false);
                }
                // 光标形状和位置分开传输，形状消息可引用此前缓存的光标。
                m @ (Msg::CursorShape { .. } | Msg::CursorUse { .. } | Msg::CursorHidden) => window::remote_cursor(m),
                Msg::CursorPos { visible, x, y } => {
                    window::set_host_cursor(if visible { Some((x, y)) } else { None });
                }
                Msg::RelativeMouse { active } => {
                    window::game_mouse::remote_hint(mouse_stream, active);
                }
                Msg::VirtualDisplayDriverStatus { status, error } => {
                    window::set_vdriver_status(status, error);
                }
                // 按手柄槽位把主机反馈传回本机，未连接手柄时无需启动新设备。
                Msg::GamepadRumble { slot, large_motor, small_motor } => {
                    if let Some(gp) = sh.controls.gamepad.lock().unwrap().as_ref() {
                        gp.rumble(slot, large_motor, small_motor);
                    }
                }
                Msg::GamepadDriverStatus { status, error } => {
                    sh.controls.gamepad_ready.store(true, Ordering::Release);
                    match status {
                        crate::proto::GDRIVER_NOT_INSTALLED => {
                            log!("gamepad: host ViGEmBus driver not installed ({error})");
                        }
                        crate::proto::GDRIVER_INSTALLING => {
                            log!("gamepad: host is installing ViGEmBus driver");
                        }
                        crate::proto::GDRIVER_INSTALLED => {
                            log!("gamepad: host ViGEmBus driver installed and ready");
                        }
                        crate::proto::GDRIVER_FAILED => {
                            log!("gamepad: host ViGEmBus driver install failed: {error}");
                        }
                        other => {
                            log!("gamepad: host driver status {other}: {error}");
                        }
                    }
                }
                // 这里收到的是远端处理结果，和本地成功写入分辨率请求是两件事。
                Msg::DesktopResolutionResult { width, height, error } => {
                    sh.context.trace.record(|| if error.is_empty() { tracing::info!(target: "display", width, height, "Desktop resolution applied") } else { tracing::warn!(target: "display", width, height, "Desktop resolution change failed") });
                    if error.is_empty() {
                        log!("desktop resolution applied: {width}x{height}");
                    } else {
                        log!("desktop resolution failed: {error}");
                        window::set_vdisplay_error(format!("{}: {error}", tr("桌面分辨率调整失败", "Desktop resolution change failed")));
                    }
                }
                Msg::VirtualDisplayError { message } => {
                    log!("virtual display error: {message}");
                    window::set_vdisplay_error(message);
                }
                Msg::VdisplayMemory(event) if !window::detached() => {
                    window::on_vdisplay_memory(event);
                }
                // 主机更新隐私能力后，重新判断分屏授权以及是否可同步断开锁屏选项。
                Msg::PrivacyScreenState { on, error, allowed, physical } => {
                    if !on { clear_private_popout(); }
                    if !error.is_empty() {
                        log!("privacy screen error: {error}");
                    } else {
                        log!("privacy screen: {} (allowed={allowed}, physical={physical})", if on { "on" } else { "off" });
                    }
                    window::set_privacy_screen(on, error, allowed, physical);
                    publish_popout_scope(true);
                    if allowed && !window::detached() {
                        let _ = sh.controls.ctrl.send(Msg::SetLockOnDisconnect {
                            on: crate::quality::lock_on_disconnect(),
                        });
                    }
                }
                // 通知只描述可取的剪贴板内容，实际数据由单向流分发。
                Msg::ClipOffer { seq, .. } => {
                    if let Some(c) = &clip {
                        c.offer(seq);
                    }
                }
                Msg::HostAudioState { volume, muted } if !window::detached() => {
                    crate::audio::config::on_host_audio_state(volume, muted);
                }
                Msg::Windows { list } => {
                    window::set_remote_windows(list);
                }
                // 主机锁屏状态和桌面提示可能乱序到达，交由当前连接的状态对象统一判断。
                Msg::LockState { locked, can_unlock } => {
                    window::set_remote_lock_state(locked, can_unlock);
                    toolbar::refresh();
                    log!("remote lock state: locked={locked} can_unlock={can_unlock}");
                    #[cfg(win_mac_desktop)]
                    reader_dpi.lock().unwrap().unlock.on_lock_state(
                        locked,
                        can_unlock,
                        sh.presentation.hint.load(Ordering::Acquire),
                        &sh.controls.ctrl,
                    );
                }
                Msg::UnlockResult { ok, reason } => {
                    if ok {
                        log!("remote unlock succeeded (reason={reason})");
                    } else {
                        log!("remote unlock failed (reason={reason})");
                    }
                    #[cfg(win_mac_desktop)]
                    reader_dpi.lock().unwrap().unlock.on_unlock_result(ok, reason);
                    #[cfg(linux_desktop)]
                    window::on_unlock_result(ok, reason);
                }
                _ => {}
            }
        }
    }), rt);
    (lock_keys, dpi)
}


// 原地压缩可合并的输入。滚轮仅合并同向且数值可安全相加的事件。
pub(super) fn coalesce_ctrl(batch: &mut Vec<StampedMsg>) {
    use rc_viewer::control::{InputCoalescer, WheelPolicy};
    InputCoalescer(WheelPolicy::SameDirectionChecked).compact(batch);
}

// 换流时只延续可重复应用的配置。旧输入、解锁、剪贴板通知、屏幕操作等不得跨连接重放。
// 本轮绑定前生成的分辨率和 DPI 设置也会经过这里，关键帧请求走连接专属队列。
// 排空 ctrl_rx 并重建 kept，只保留白名单内可在新连接重复应用的设置。
pub(super) fn drain_stale_inputs_for_reconnect(
    ctrl_rx: &mut mpsc::UnboundedReceiver<StampedMsg>,
    kept: &mut Vec<StampedMsg>,
) {
    kept.clear();
    while let Ok(item) = ctrl_rx.try_recv() {
        if matches!(item.msg,
            Msg::Quality(_) | Msg::Audio(_) | Msg::Throttle { .. } | Msg::SetCodec { .. }
            | Msg::SetDesktopResolution { .. } | Msg::SetMonitorDpi { .. } | Msg::SetLockOnDisconnect { .. }
        ) {
            kept.push(item);
        }
    }
}
