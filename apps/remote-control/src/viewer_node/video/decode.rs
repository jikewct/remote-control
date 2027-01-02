use super::{RenderState, maybe_request_key, render_error, normalize_hevc_caps, note_first_present, require_h264, send_rx_event, with_current_picture};
use crate::viewer_node::{
    Arc, CAN_HEVC, CAN_HEVC444, CLOSED_NOTICE, Codec, Decoder, Delivered, Duration, FrameQueue, Gpu, HWND, Instant, Msg,
    Mutex, Ordering, Picture, Presenter, Result, anyhow, closed_status, is_minimized, local, log, mf,
    tr, watch, window,
};
use windows::Win32::{Foundation::LUID, Graphics::Dxgi::{CreateDXGIFactory1, IDXGIFactory1}};

const ALL_HEVC: u8 = CAN_HEVC | CAN_HEVC444;

#[derive(Clone)]
// Windows 适配器选择缓存，只保存重新定位设备的线索，不把渲染线程的图形上下文交给调用方。
pub(crate) struct AdapterHint {
    // 用于判断缓存对应的适配器枚举是否仍然有效。
    factory: IDXGIFactory1,
    // 在同一系统中定位适配器的本地唯一标识。
    luid: LUID,
    // 上次探测得到的 HEVC 能力，复用前仍需验证设备有效性。
    caps: u8,
}
// 多个调用方可共享提示；缓存为空或过期时走完整枚举。
pub(crate) type ViewerGpuCache = Arc<Mutex<Option<AdapterHint>>>;

// 将选中的 GPU 和它实际支持的能力一起传递，避免换设备后沿用旧掩码。
struct SelectedGpu {
    // 当前线程使用的图形设备。
    gpu: Gpu,
    // 在调用方能力上限内可用的解码能力。
    caps: u8,
}

/// 惰性遍历候选，达到 ceiling 即停止，避免唤醒其他 GPU；同等能力保留先枚举者，无候选时返回 None。
fn best_gpu<T>(candidates: impl Iterator<Item = (T, u8)>, ceiling: u8) -> Option<(T, u8)> {
    let mut best = None;
    for (gpu, raw) in candidates {
        let caps = normalize_hevc_caps(raw & ceiling);
        if best.as_ref().is_none_or(|&(_, previous)| caps > previous) {
            best = Some((gpu, caps));
            if caps == ceiling { break; }
        }
    }
    best
}

// limit 限制编码能力，cache 提供可选的适配器提示，exclude 排除失败设备。返回选中设备或软件设备创建错误。
fn select_gpu(limit: Option<u8>, cache: Option<&ViewerGpuCache>, exclude: &[LUID]) -> Result<SelectedGpu> {
    let ceiling = normalize_hevc_caps(limit.unwrap_or(ALL_HEVC));
    // 只有没有能力限制且没有排除设备时才复用全局最优适配器。
    // 降低上限可能让多个适配器得分相同，此时应按 DXGI 枚举顺序重新选择。
    let cache = cache.filter(|_| ceiling == ALL_HEVC && exclude.is_empty());
    let hint = cache.and_then(|c| c.lock().unwrap().clone());
    // 只有枚举仍有效且能按 LUID 重新打开时才复用；否则清空提示后重新选择。
    if let Some(hint) = hint && unsafe { hint.factory.IsCurrent().as_bool() }
        && let Ok(gpu) = Gpu::by_luid(&hint.factory, hint.luid)
    {
        return Ok(SelectedGpu { gpu, caps: hint.caps });
    }
    if let Some(cache) = cache { *cache.lock().unwrap() = None; }
    if let Ok(factory) = unsafe { CreateDXGIFactory1::<IDXGIFactory1>() } {
        // 逐个尝试硬件设备，跳过排除列表和初始化失败项，不让单张显卡的故障阻止其他候选。
        let candidates = Gpu::hardware_adapters(&factory).filter(|(id, _)| !exclude.contains(id)).filter_map(|(_, a)| {
            let gpu = Gpu::new(a).map_err(|e| log!("viewer adapter unavailable: {e:#}")).ok()?;
            let bits = if ceiling == 0 { 0 } else { Decoder::probe_hevc_caps(&gpu.device).unwrap_or(0) };
            gpu.device_removed_reason().is_none().then_some((gpu, bits))
        });
        if let Some((gpu, caps)) = best_gpu(candidates, ceiling) {
            if let Some(cache) = cache && caps != 0 {
                *cache.lock().unwrap() = Some(AdapterHint { factory, luid: gpu.luid, caps });
            }
            return Ok(SelectedGpu { gpu, caps });
        }
    }
    // 硬件候选均不可用时改用 WARP，此处不对主机宣称硬件 HEVC 能力。
    Ok(SelectedGpu { gpu: Gpu::warp()?, caps: 0 })
}

// 在当前线程初始化媒体环境并预热 cache，只保留适配器提示，返回探测是否成功。
pub(crate) fn warm_gpu_cache(cache: &ViewerGpuCache) -> Result<()> {
    mf::init_thread()?;
    select_gpu(None, Some(cache), &[]).map(drop)
}

// 用 available 收紧已有 HEVC 位，保留输入等无关能力；不重新打开本次会话已禁用的格式。
fn tighten_caps(caps: &watch::Sender<u8>, available: u8) {
    caps.send_if_modified(|bits| {
        let next = (*bits & !ALL_HEVC) | normalize_hevc_caps(*bits & available);
        if next == *bits { false } else { *bits = next; true }
    });
}


#[cfg(windows)]
// 窗口在呈现期间可能关闭，这种情况与需要恢复的 GPU 错误分开处理。
enum Show {
    // 本次图像已提交显示，可以更新首帧与呈现统计。
    Shown,
    // 暂未显示，可保留最近画面稍后再试。
    Skipped,
    // 目标窗口已销毁，渲染循环应结束。
    Closed,
}

#[cfg(windows)]
// 批量解码后保留的最新画面，连同该帧的计时信息交给呈现阶段。
struct DecodedFrame {
    // 解码器输出的图像资源。
    pic: Picture,
    // 对应视频尺寸，不等于本地窗口客户区大小。
    size: (u32, u32),
    // 本机收齐该帧的时刻，用于计算接收到显示的耗时。
    complete_at: Instant,
    // 发送方写入的主机处理时长，单位为微秒。
    host_us: u32,
    // 用于关联解码与呈现跟踪点的帧编号。
    frame: u32,
}

#[cfg(windows)]
/// 使用 pres 和 gpu 提交图像 p 与尺寸 size。若调用失败，通过 hwnd 区分正常关窗与真正的呈现错误。
fn show(pres: &mut Presenter, gpu: &Gpu, p: &Picture, size: (u32, u32), hwnd: HWND) -> Result<Show> {
    match pres.present(gpu, p, size) {
        Ok(Some(())) => Ok(Show::Shown),
        Ok(None) => Ok(Show::Skipped),
        Err(_) if !unsafe { windows::Win32::UI::WindowsAndMessaging::IsWindow(Some(hwnd)) }.as_bool() => Ok(Show::Closed),
        Err(e) => Err(e),
    }
}

#[cfg(windows)]
const MAX_DECODER_INIT_FAILS: u32 = 10;
#[cfg(windows)]
const MAX_HW_DECODE_FAILS: u32 = 5;

#[cfg(windows)]
#[derive(Default)]
// 在渲染循环各批次之间保留恢复策略，将解码器失败与图形设备失效分开计数。
struct DecodeState {
    // 后续优先使用软件解码，避免重复进入失败的硬解路径。
    prefer_software: bool,
    // 已拒绝 4:4:4，丢弃网络中迟到的旧格式帧。
    reject_444: bool,
    // 重建图形设备时直接选用软件光栅化。
    use_warp: bool,
    // 下一轮清除与新格式不兼容的旧画面。
    discard_picture: bool,
    // 连续硬件解码失败次数，成功产出图像后清零。
    hw_decode_fails: u32,
    // 连续创建解码器失败次数，用于限制重试。
    init_fails: u32,
    // 硬件设备丢失次数，决定是否继续使用同一适配器。
    hw_device_losses: u32,
    // 当前呈现资源不能继续复用，回到循环顶部重建。
    needs_rebuild: bool,
    // 下一次重建时跳过当前适配器，防止反复选择不兼容设备。
    exclude_current_adapter: bool,
}

#[cfg(windows)]
impl DecodeState {
    // 根据 gpu 状态和底层错误选择收紧 caps 或安排重建；无法恢复时将原错误交给会话关闭路径。
    fn present_failed(&mut self, gpu: &Gpu, err: anyhow::Error, caps: &watch::Sender<u8>) -> Result<()> {
        use windows::Win32::{Foundation::{E_NOINTERFACE, E_NOTIMPL},
            Graphics::Dxgi::{DXGI_ERROR_DEVICE_HUNG, DXGI_ERROR_DEVICE_REMOVED, DXGI_ERROR_DEVICE_RESET, DXGI_ERROR_UNSUPPORTED}};
        let hr = err.downcast_ref::<windows::core::Error>().map(|e| e.code());
        if !matches!(hr, Some(DXGI_ERROR_DEVICE_REMOVED | DXGI_ERROR_DEVICE_RESET | DXGI_ERROR_DEVICE_HUNG))
            && gpu.device_removed_reason().is_none()
        {
            // 缺少 AYUV 支持时先回退采样格式，不必立即放弃整个硬件设备。
            if err.is::<crate::decode::AyuvUnavailable>() {
                self.downgrade(caps, true);
                return Ok(());
            }
            if gpu.is_warp || !matches!(hr, Some(DXGI_ERROR_UNSUPPORTED | E_NOINTERFACE | E_NOTIMPL)) {
                return Err(err);
            }
            self.exclude_current_adapter = true;
        }
        log!("presentation failed ({err:#}); rebuilding renderer (WARP: {})", self.use_warp);
        self.needs_rebuild = true;
        Ok(())
    }

    // 只有成功解出图像才重置连续失败计数，不撤销此前已经协商的编码降级。
    fn note_decode_ok(&mut self) {
        self.init_fails = 0;
        self.hw_decode_fails = 0;
    }

    /// 若仅 4:4:4 失败则保留 HEVC 4:2:0，否则切换到软件 H.264；通过 caps 通知连接管理器。
    fn downgrade(&mut self, caps: &watch::Sender<u8>, failed_hevc444: bool) {
        self.hw_decode_fails = 0;
        if failed_hevc444 {
            self.discard_picture = true;
            if !self.reject_444 { log!("decoder fallback: requesting HEVC 4:2:0"); }
            self.reject_444 = true;
            tighten_caps(caps, CAN_HEVC);
        } else {
            self.prefer_software = true;
            require_h264(caps);
            log!("decoder fallback: switching to software H.264");
        }
    }

    // 记录一次解码错误并按阈值降级，返回本次是否触发降级；软件模式不再累计硬件错误。
    fn note_decode_err(&mut self, caps: &watch::Sender<u8>, hevc444: bool) -> bool {
        if self.prefer_software {
            return false;
        }
        self.hw_decode_fails += 1;
        if self.hw_decode_fails >= MAX_HW_DECODE_FAILS {
            self.downgrade(caps, hevc444);
            true
        } else {
            false
        }
    }
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
// 消费 batch，按帧格式维护 dec，并用 gpu、pres 管理解码相关资源；last_size 用于识别尺寸变化。
// sh 提供能力及统计，last_key_req 限制关键帧请求，state 保存恢复决定。只返回最新解码图像，无可用画面时返回 None。
fn decode_batch(
    batch: &mut Vec<Delivered>,
    sh: &RenderState,
    gpu: &Gpu,
    pres: &mut Option<Presenter>,
    dec: &mut Option<(Decoder, (u32, u32), Codec, bool)>,
    last_size: Option<(u32, u32)>,
    last_key_req: &mut Option<Instant>,
    state: &mut DecodeState,
) -> Option<DecodedFrame> {
    // 批次按解码顺序排空；若含关键帧，它位于批次开头。
    let mut newest = None;
    for f in batch.drain(..) {
        let size = (f.header.width as u32, f.header.height as u32);
        // 编码切换不能撤回传输中的旧数据包；旧格式关键帧也不能重新启用已禁用的解码器。
        if f.header.hevc && (*sh.controls.caps.borrow() & CAN_HEVC == 0 || (f.header.yuv444 && state.reject_444)) {
            if f.header.key {
                send_rx_event(sh, rc_viewer::video_rx::RxEvent::RestartEpoch(Some(f.epoch)));
            }
            continue;
        }
        let codec = if f.header.hevc { Codec::Hevc } else { Codec::H264 };
        // 分辨率、编码或采样格式任一变化都要重建解码器。增量帧缺少引用，必须等关键帧再初始化。
        if dec.as_ref().is_none_or(|d| d.1 != size || d.2 != codec || d.3 != f.header.yuv444) {
            if !f.header.key {
                maybe_request_key(sh, last_key_req, Instant::now());
                continue;
            }
            if let Some(reason) = gpu.device_removed_reason() {
                log!("GPU device lost before decoder init ({reason}); rebuilding renderer");
                state.needs_rebuild = true;
                break;
            }
            *dec = None;
            if let Some(p) = pres.as_mut() {
                p.clear_cache();
            }
            // 先按已选恢复策略创建解码器，再区分硬件不可用与输入格式不受支持。
            let created = if state.prefer_software {
                Decoder::new_software(gpu, size.0, size.1, codec)
            } else {
                match Decoder::for_stream(&gpu.device, size.0, size.1, codec, f.header.hevc && f.header.yuv444) {
                    Ok(d) => Ok(d),
                    Err(hw_err) => {
                        if let Some(reason) = gpu.device_removed_reason() {
                            log!("decoder init ({}x{} {codec:?}) failed on lost device ({reason}): {hw_err:#}; rebuilding renderer", size.0, size.1);
                            state.needs_rebuild = true;
                            break;
                        }
                        log!(
                            "hardware decoder init ({}x{} {codec:?}) failed: {hw_err:#}",
                            size.0,
                            size.1
                        );
                        let is_444 = f.header.hevc && f.header.yuv444;
                        state.downgrade(&sh.controls.caps, is_444);
                        if f.header.hevc {
                            // 从 4:4:4 降级会设置 discard_picture，清除缓存画面后统一请求一次关键帧。
                            // 此处只为 4:2:0 的降级重启接收，避免重复请求。
                            if !is_444 {
                                send_rx_event(sh, rc_viewer::video_rx::RxEvent::RestartEpoch(Some(f.epoch)));
                            }
                            break;
                        }
                        Decoder::new_software(gpu, size.0, size.1, Codec::H264)
                            .map_err(|e| e.context(format!("hardware: {hw_err:#}; software")))
                    }
                }
            };
            // 只有创建成功才发布流尺寸；失败分支负责计数、重建或请求关键帧。
            match created {
                Ok(d) => {
                    state.init_fails = 0;
                    *dec = Some((d, size, codec, f.header.yuv444));
                    if last_size.is_some_and(|l| l != size) {
                        log!("stream now {}x{}", size.0, size.1);
                    }
                    window::set_stream(size);
                }
                Err(e) => {
                    state.init_fails += 1;
                    log!("decoder init ({}x{} {codec:?}, attempt {}/{}): {e:#}", size.0, size.1, state.init_fails, MAX_DECODER_INIT_FAILS);
                    sh.metrics.render.lock().unwrap().errors += 1;
                    if gpu.device_removed_reason().is_some() {
                        state.needs_rebuild = true;
                        break;
                    }
                    if state.init_fails >= MAX_DECODER_INIT_FAILS {
                        break;
                    }
                    // 有明确代次时只重启该代接收，避免迟到错误冲掉更新的视频流。
                    if f.header.key && f.epoch > 0 {
                        *last_key_req = Some(Instant::now());
                        send_rx_event(sh, rc_viewer::video_rx::RxEvent::RestartEpoch(Some(f.epoch)));
                    } else {
                        maybe_request_key(sh, last_key_req, Instant::now());
                    }
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                }
            }
        }
        let t0 = Instant::now();
        let r = dec.as_mut().expect("created above").0.decode(&f.data);
        // 成功提交压缩数据不一定立即产出图像，只有拿到 Picture 才可更新最新帧与成功统计。
        match r {
            Ok(Some(pic)) => {
                state.note_decode_ok();
                crate::trace::mark(f.frame, "decoded", None);
                let mut rs = sh.metrics.render.lock().unwrap();
                rs.decoded += 1;
                rs.decode_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
                newest = Some(DecodedFrame { pic, size, complete_at: f.complete_at, host_us: f.header.host_us, frame: f.frame });
            }
            Ok(None) => {}
            Err(e) => {
                log!("decode: {e:#}");
                sh.metrics.render.lock().unwrap().errors += 1;
                *dec = None;
                if let Some(p) = pres.as_mut() {
                    p.clear_cache();
                }
                if gpu.device_removed_reason().is_some() {
                    state.needs_rebuild = true;
                    break;
                }
                // AYUV 不可用可直接判定为格式问题，普通瞬时失败则走连续错误阈值。
                if e.is::<crate::decode::AyuvUnavailable>() {
                    state.downgrade(&sh.controls.caps, true);
                    break;
                }
                if state.note_decode_err(&sh.controls.caps, f.header.hevc && f.header.yuv444) && state.discard_picture {
                    break;
                }
                if f.header.key && f.epoch > 0 {
                    *last_key_req = Some(Instant::now());
                    send_rx_event(sh, rc_viewer::video_rx::RxEvent::RestartEpoch(Some(f.epoch)));
                } else {
                    maybe_request_key(sh, last_key_req, Instant::now());
                }
            }
        }
    }
    newest
}

#[cfg(windows)]
// 为 hwnd 创建设备和 Presenter，优先尝试预选 initial；受 warp_only、ceiling 及 exclude 约束。
// 失败的硬件会加入排除列表，软件设备也失败时才向上层返回错误。
fn build_renderer(hwnd: HWND, warp_only: bool, mut initial: Option<SelectedGpu>, ceiling: u8, exclude: &mut Vec<LUID>) -> Result<(SelectedGpu, Presenter)> {
    loop {
        let selected = if warp_only {
            SelectedGpu { gpu: Gpu::warp()?, caps: 0 }
        } else if let Some(selected) = initial.take() {
            selected
        } else {
            select_gpu(Some(ceiling), None, exclude)?
        };
        let gpu = &selected.gpu;
        let result = match gpu.device_removed_reason() {
            Some(e) => Err(e.into()),
            None => Presenter::new(gpu, hwnd),
        };
        match result {
            Ok(p) => return Ok((selected, p)),
            Err(e) if gpu.is_warp => return Err(e),
            Err(e) => {
                log!("renderer unavailable on {} ({e:#}); selecting another adapter", gpu.name);
                exclude.push(gpu.luid);
            }
        }
    }
}

/// 拨号期间就启动渲染线程。GPU、D3D 上下文和交换链始终留在同一线程，
/// 握手只取能力位，收到主机的画面信息后再通过 attach 交付帧队列。
// 跨越首拨和握手的渲染准备对象。同步方接收能力，随后一次性交付会话与帧队列。
pub(in crate::viewer_node) struct PreparedRenderer {
    // 明确只用 H.264 时握手不必等待 HEVC 探测。
    h264_only: bool,
    // 工作线程向调用方发送能力探测结果，区别于最终渲染是否成功。
    probed: std::sync::mpsc::Receiver<Result<u8>>,
    // 交付已完成握手的共享状态和帧队列，提前释放则取消启动。
    start: std::sync::mpsc::Sender<(RenderState, Arc<FrameQueue>)>,
    // 渲染线程的等待句柄，接入后由会话负责回收。
    worker: std::thread::JoinHandle<()>,
}

impl PreparedRenderer {
    // 给定窗口、可选能力上限及缓存，在独立原生线程准备图形资源；返回准备句柄，不等待首帧。
    pub fn start(window: window::ViewerWindowHandle, hint: Option<u8>, cache: Option<ViewerGpuCache>) -> Result<Self> {
        let (caps, probed) = std::sync::mpsc::channel();
        let (start, wait) = std::sync::mpsc::channel::<(RenderState, Arc<FrameQueue>)>();
        let worker = std::thread::Builder::new().name("viewer-render".into()).spawn(crate::session_log::worker(move || {
            let selected = mf::init_thread().map_err(anyhow::Error::from).and_then(|()| select_gpu(hint, cache.as_ref(), &[]));
            let ceiling = selected.as_ref().map_or(0, |s| s.caps);
            // 先报告能力，让 Hello 无需等待着色器编译或窗口创建。
            let _ = caps.send(selected.as_ref().map(|s| s.caps).map_err(|e| anyhow!("{e:#}")));
            crate::torgb::precompile();
            // 能力先交给首拨线程，着色器预编译与网络握手可重叠。
            let mut excluded = Vec::new();
            let renderer = window.ready().and_then(|()| build_renderer(window.picture(), false, selected.ok(), ceiling, &mut excluded));
            // 若拨号或握手失败，发送端会随准备资源一起释放，此线程直接结束。
            let Ok((sh, frames)) = wait.recv() else { return };
            let result = renderer.and_then(|(selected, presenter)| render_ready(&sh, frames, window.picture(), selected, presenter, excluded));
            if let Err(e) = result { render_error(&sh, e); }
        }))?;
        Ok(Self { h264_only: hint.is_some_and(|c| normalize_hevc_caps(c) == 0), probed, start, worker })
    }

    // 返回探测结果和调用方实际额外等待时长；已就绪时不把并行探测时间计入等待。
    pub fn caps(&mut self) -> (Result<u8>, Duration) {
        if self.h264_only { return (Ok(0), Duration::ZERO); }
        match self.probed.try_recv() {
            Ok(caps) => (caps, Duration::ZERO),
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                let t = Instant::now();
                let caps = self.probed.recv().unwrap_or_else(|_| Err(anyhow!("HEVC probe stopped")));
                (caps, t.elapsed())
            }
            Err(_) => (Err(anyhow!("HEVC probe stopped")), Duration::ZERO),
        }
    }

    // 消费准备对象并发送 sh 和 frames；工作线程已退出则返回错误，否则移交线程句柄。
    pub fn attach(self, sh: RenderState, frames: Arc<FrameQueue>) -> Result<std::thread::JoinHandle<()>> {
        self.start.send((sh, frames)).map_err(|_| anyhow!("render worker stopped"))?;
        Ok(self.worker)
    }
}

// 渲染主循环。消费预选设备、呈现器和排除列表，从 frames 取帧并向 sh 发布统计。
// 正常关窗或队列关闭时结束；无法恢复的图形错误交给外层统一提示并停止会话。
fn render_ready(sh: &RenderState, frames: Arc<FrameQueue>, hwnd: HWND, selected: SelectedGpu, presenter: Presenter, mut excluded: Vec<LUID>) -> Result<()> {
    tighten_caps(&sh.controls.caps, selected.caps);
    let mut gpu = selected.gpu;
    let mut pres = Some(presenter);
    log!("decoding on {}", gpu.name);
    let mut dstate = DecodeState { reject_444: *sh.controls.caps.borrow() & CAN_HEVC444 == 0, ..Default::default() };
    if gpu.is_warp {
        require_h264(&sh.controls.caps);
        dstate.prefer_software = true;
        dstate.use_warp = true;
    }
    let mut dec: Option<(Decoder, (u32, u32), Codec, bool)> = None;
    let mut last: Option<(Picture, (u32, u32))> = None;
    let mut last_shown: Option<Instant> = None;
    let mut last_key_req: Option<Instant> = None;
    let mut pending_present = false;
    const MINIMIZE_THROTTLE_AFTER: Duration = Duration::from_secs(2);
    const MINIMIZE_THROTTLE_FPS: u8 = 5;
    let mut was_minimized = false;
    let mut minimized_since: Option<Instant> = None;
    let mut throttled = false;
    let mut was_reconnecting = false;
    let detached = window::detached();
    let current_epoch = || if detached { local().picture_epoch.load(Ordering::Acquire) } else { 0 };
    let mut epoch = 0;
    let mut blank_pending = false;
    let mut batch = Vec::new();
    let mut more = Vec::new();
    while !sh.lifecycle.is_stopping() {
        // 降级可能改变像素格式，先清除不再兼容的图像，再处理下一批输入。
        if std::mem::take(&mut dstate.discard_picture) {
            dec = None;
            last = None;
            pending_present = false;
            *sh.metrics.last_picture.lock().unwrap() = None;
            pres.as_mut().expect("present above").clear_cache();
            last_key_req = None;
            maybe_request_key(sh, &mut last_key_req, Instant::now());
        }
        let now = current_epoch();
        // 授权版本改变后，缓存图像、解码参考帧和待呈现标记都必须按新版本重新判断。
        if epoch != now {
            epoch = now;
            dec = None;
            last = None;
            pending_present = false;
            last_shown = None;
            *sh.metrics.last_picture.lock().unwrap() = None;
            if let Some(p) = pres.as_mut() {
                p.clear_cache();
            }
            blank_pending = true;
            if epoch & 1 == 0 {
                last_key_req = None;
                maybe_request_key(sh, &mut last_key_req, Instant::now());
            }
        }
        // 统一在循环边界重建图形资源，避免在解码错误分支里继续使用失效的交换链。
        if dstate.needs_rebuild {
            dec = None;
            last = None;
            pending_present = false;
            dstate.needs_rebuild = false;
            let exclude_now = std::mem::take(&mut dstate.exclude_current_adapter);
            if !gpu.is_warp {
                dstate.hw_device_losses += 1;
                if exclude_now || dstate.hw_device_losses >= 2 {
                    excluded.push(gpu.luid);
                    dstate.hw_device_losses = 0;
                }
            }
            // 同一个 HWND 同时只能拥有一条翻转模型交换链，重建前先释放旧实例。
            drop(pres.take());
            let ceiling = normalize_hevc_caps(*sh.controls.caps.borrow());
            let (next, presenter) = build_renderer(hwnd, dstate.use_warp, None, ceiling, &mut excluded)?;
            tighten_caps(&sh.controls.caps, next.caps);
            dstate.reject_444 |= next.caps & CAN_HEVC444 == 0;
            gpu = next.gpu;
            pres = Some(presenter);
            dstate.use_warp = gpu.is_warp;
            dstate.prefer_software |= gpu.is_warp;
            if dstate.prefer_software { require_h264(&sh.controls.caps); }
            maybe_request_key(sh, &mut last_key_req, Instant::now());
            continue;
        }
        // 限制连续初始化失败次数。若软件路径也无法启动，停止重试并向用户报告错误。
        if dstate.init_fails >= MAX_DECODER_INIT_FAILS {
            if !dstate.use_warp {
                log!("decoder failed {MAX_DECODER_INIT_FAILS} times; retrying with WARP + software decoding");
                dstate.prefer_software = true;
                dstate.use_warp = true;
                dstate.init_fails = 0;
                dstate.needs_rebuild = true;
                continue;
            }
            let why = tr(
                "本机视频解码失败，请更新显卡驱动后重试",
                "Video decoding failed on this PC; please update your graphics driver",
            );
            log!("fatal: decoder failed {MAX_DECODER_INIT_FAILS} times even on WARP; closing session");
            closed_status(why.to_owned());
            crate::toolbar::closed(why);
            sh.lifecycle.request_stop();
            std::thread::sleep(CLOSED_NOTICE);
            window::close();
            break;
        }
        // 等待清屏时先处理空画面，避免隐私切换后重绘上一代内容。
        if blank_pending {
            match pres.as_mut().expect("present above").blank(&gpu) {
                Ok(shown) => blank_pending = !shown,
                Err(e) => {
                    dstate.present_failed(&gpu, e, &sh.controls.caps)?;
                    continue;
                }
            }
        }
        // 截图与实际显示一样需要在最后读取像素时校验授权。
        if let Some((p, s)) = &last
            && let Some(path) = sh.presentation.shot.lock().unwrap().take()
        {
            let _ = with_current_picture(detached, epoch, || {
                let r = crate::snapshot::save_bmp(&gpu, p, *s, &path);
                log!("shot {}: {r:?}", path.display());
            });
        }
        let reconnecting = sh.connection.reconnecting.load(Ordering::Relaxed);
        let minimized = is_minimized(hwnd);
        let restored = was_minimized && !minimized && last.is_some();
        if restored {
            pending_present = true;
        }
        was_minimized = minimized;
        // 最小化一段时间后再降低远端帧率，避免短暂切换窗口也触发频繁配置更新。
        if minimized {
            // 最小化期间没有可见呈现，不应将这段时间算作画面卡顿。
            last_shown = None;
            let since = *minimized_since.get_or_insert_with(Instant::now);
            if !throttled && since.elapsed() >= MINIMIZE_THROTTLE_AFTER {
                throttled = true;
                let _ = sh.controls.ctrl.send(Msg::Throttle { fps: MINIMIZE_THROTTLE_FPS });
            } else if throttled && was_reconnecting && !reconnecting {
                let _ = sh.controls.ctrl.send(Msg::Throttle { fps: MINIMIZE_THROTTLE_FPS });
            }
        } else {
            minimized_since = None;
            if throttled {
                throttled = false;
                let _ = sh.controls.ctrl.send(Msg::Throttle { fps: 0 });
            }
        }
        was_reconnecting = reconnecting;
        // 根据最小化、恢复和待重绘状态选择等待上限，空闲时由帧队列主动唤醒。
        let wait = if minimized && !throttled {
            minimized_since
                .map_or(Duration::from_millis(200), |s| {
                    MINIMIZE_THROTTLE_AFTER
                        .saturating_sub(s.elapsed())
                        .min(Duration::from_millis(200))
                })
        } else if minimized || throttled {
            Duration::from_millis(200)
        } else if restored && pending_present {
            Duration::ZERO
        } else if pending_present || blank_pending {
            Duration::from_millis(50)
        } else {
            Duration::from_secs(60)
        };
        // 队列关闭是退出信号；正常唤醒即使没有新帧，也可能需要处理窗口重绘。
        if !frames.take_wait_into(wait, &mut batch) {
            break;
        }
        // 等待期间父窗口可能更新授权，解码前再次比对代次并跳过已撤销画面。
        if epoch & 1 != 0 || current_epoch() != epoch {
            continue;
        }

        let mut newest = None;
        if !batch.is_empty() {
            newest = decode_batch(
                &mut batch,
                sh,
                &gpu,
                &mut pres,
                &mut dec,
                last.as_ref().map(|l| l.1),
                &mut last_key_req,
                &mut dstate,
            );
            if dstate.needs_rebuild || dstate.discard_picture || dstate.init_fails >= MAX_DECODER_INIT_FAILS {
                continue;
            }
        }

        let mut shown = false;
        // 本轮只呈现最新可用图像；最小化或交换链尚未就绪时保留该图像，稍后重绘。
        if let Some(mut f) = newest {
            if minimized {
                last = Some((f.pic, f.size));
                pending_present = true;
                continue;
            }
            if !pres.as_mut().expect("present above").wait_ready(100) {
                last = Some((f.pic, f.size));
                pending_present = true;
                continue;
            }
            // 等待交换链时可能又收到一批数据。立即取走并解码，减少展示已过时画面的延迟。
            if frames.take_wait_into(Duration::ZERO, &mut more)
                && !more.is_empty()
                && let Some(n) = decode_batch(
                    &mut more,
                    sh,
                    &gpu,
                    &mut pres,
                    &mut dec,
                    last.as_ref().map(|l| l.1),
                    &mut last_key_req,
                    &mut dstate,
                )
            {
                f = n;
            }
            if dstate.needs_rebuild || dstate.discard_picture || dstate.init_fails >= MAX_DECODER_INIT_FAILS {
                continue;
            }
            // 在真正提交前最后核验权限，防止授权在解码完成与呈现之间发生变化。
            let Some(result) = with_current_picture(detached, epoch, || {
                show(pres.as_mut().expect("present above"), &gpu, &f.pic, f.size, hwnd)
            }) else { continue };
            match result {
                Ok(Show::Shown) => {
                    dstate.hw_device_losses = 0;
                    blank_pending = false;
                    shown = true;
                    pending_present = false;
                    crate::trace::mark(f.frame, "shown", None);
                    let mut rs = sh.metrics.render.lock().unwrap();
                    rs.presented += 1;
                    rs.local_ms.push(f.complete_at.elapsed().as_secs_f64() * 1000.0);
                    rs.host_ms.push(f.host_us as f64 / 1000.0);
                    // 只用两次实际显示之间的间隔统计卡顿，不能以解码成功替代显示完成。
                    if let Some(t) = last_shown {
                        rs.max_gap_ms = rs.max_gap_ms.max(t.elapsed().as_secs_f64() * 1000.0);
                    }
                    last_shown = Some(Instant::now());
                    *sh.metrics.last_picture.lock().unwrap() = last_shown;
                }
                Ok(Show::Skipped) => {
                    pending_present = true;
                }
                Ok(Show::Closed) => break,
                Err(e) => {
                    sh.metrics.render.lock().unwrap().errors += 1;
                    dstate.present_failed(&gpu, e, &sh.controls.caps)?;
                    continue;
                }
            }
            last = Some((f.pic, f.size));
        } else if !minimized
            && let Some((p, s)) = &last
            && (pending_present || pres.as_ref().is_some_and(Presenter::resized) || window::take_host_cursor_dirty())
        {
            // 调整窗口大小或更新光标时可能复用旧图像，重绘同样不能绕过授权检查。
            let Some(result) = with_current_picture(detached, epoch, || {
                show(pres.as_mut().expect("present above"), &gpu, p, *s, hwnd)
            }) else { continue };
            match result {
                Ok(Show::Shown) => {
                    dstate.hw_device_losses = 0;
                    blank_pending = false;
                    shown = true;
                    if pending_present {
                        sh.metrics.render.lock().unwrap().presented += 1;
                    }
                    pending_present = false;
                }
                Ok(Show::Skipped) => {
                    pending_present = true;
                }
                Ok(Show::Closed) => break,
                Err(e) => {
                    dstate.present_failed(&gpu, e, &sh.controls.caps)?;
                }
            }
        }
        note_first_present(shown, &sh.metrics.first_present, || {
            window::mark_frame_shown();
            sh.on_first_frame(frames.first_idr_at());
        });
    }
    Ok(())
}
