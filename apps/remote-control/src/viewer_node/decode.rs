use super::*;
use windows::Win32::{Foundation::LUID, Graphics::Dxgi::{CreateDXGIFactory1, IDXGIFactory1}};

const ALL_HEVC: u8 = CAN_HEVC | CAN_HEVC444;

#[derive(Clone)]
pub(crate) struct AdapterHint {
    factory: IDXGIFactory1,
    luid: LUID,
    caps: u8,
}
pub(crate) type ViewerGpuCache = Arc<Mutex<Option<AdapterHint>>>;

struct SelectedGpu {
    gpu: Gpu,
    caps: u8,
}

/// Candidate construction is lazy: don't wake another GPU after reaching the ceiling.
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

fn select_gpu(limit: Option<u8>, cache: Option<&ViewerGpuCache>, exclude: &[LUID]) -> Result<SelectedGpu> {
    let ceiling = normalize_hevc_caps(limit.unwrap_or(ALL_HEVC));
    // Only an uncapped lobby launch can reuse the globally best adapter: a
    // lower ceiling can change which DXGI-first candidate wins a tie.
    let cache = cache.filter(|_| ceiling == ALL_HEVC && exclude.is_empty());
    let hint = cache.and_then(|c| c.lock().unwrap().clone());
    if let Some(hint) = hint && unsafe { hint.factory.IsCurrent().as_bool() }
        && let Ok(gpu) = Gpu::by_luid(&hint.factory, hint.luid)
    {
        return Ok(SelectedGpu { gpu, caps: hint.caps });
    }
    if let Some(cache) = cache { *cache.lock().unwrap() = None; }
    if let Ok(factory) = unsafe { CreateDXGIFactory1::<IDXGIFactory1>() } {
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
    Ok(SelectedGpu { gpu: Gpu::warp()?, caps: 0 })
}

pub(crate) fn warm_gpu_cache(cache: &ViewerGpuCache) -> Result<()> {
    mf::init_thread()?;
    select_gpu(None, Some(cache), &[]).map(drop)
}

fn tighten_caps(caps: &watch::Sender<u8>, available: u8) {
    caps.send_if_modified(|bits| {
        let next = (*bits & !ALL_HEVC) | normalize_hevc_caps(*bits & available);
        if next == *bits { false } else { *bits = next; true }
    });
}


#[cfg(windows)]
enum Show {
    Shown,
    Skipped,
    Closed,
}

#[cfg(windows)]
struct DecodedFrame {
    pic: Picture,
    size: (u32, u32),
    complete_at: Instant,
    host_us: u32,
    frame: u32,
}

#[cfg(windows)]
/// Presents; `Show::Closed` when the window is already gone (closing), which is not an error.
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
struct DecodeState {
    prefer_software: bool,
    reject_444: bool,
    use_warp: bool,
    discard_picture: bool,
    hw_decode_fails: u32,
    init_fails: u32,
    hw_device_losses: u32,
    needs_rebuild: bool,
    exclude_current_adapter: bool,
}

#[cfg(windows)]
impl DecodeState {
    fn present_failed(&mut self, gpu: &Gpu, err: anyhow::Error, caps: &watch::Sender<u8>) -> Result<()> {
        use windows::Win32::{Foundation::{E_NOINTERFACE, E_NOTIMPL},
            Graphics::Dxgi::{DXGI_ERROR_DEVICE_HUNG, DXGI_ERROR_DEVICE_REMOVED, DXGI_ERROR_DEVICE_RESET, DXGI_ERROR_UNSUPPORTED}};
        let hr = err.downcast_ref::<windows::core::Error>().map(|e| e.code());
        if !matches!(hr, Some(DXGI_ERROR_DEVICE_REMOVED | DXGI_ERROR_DEVICE_RESET | DXGI_ERROR_DEVICE_HUNG))
            && gpu.device_removed_reason().is_none()
        {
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

    fn note_decode_ok(&mut self) {
        self.init_fails = 0;
        self.hw_decode_fails = 0;
    }

    /// Retain hardware HEVC 4:2:0 when only the 4:4:4 profile failed.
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
fn decode_batch(
    batch: &mut Vec<Delivered>,
    sh: &Shared,
    gpu: &Gpu,
    pres: &mut Option<Presenter>,
    dec: &mut Option<(Decoder, (u32, u32), Codec, bool)>,
    last_size: Option<(u32, u32)>,
    last_key_req: &mut Option<Instant>,
    state: &mut DecodeState,
) -> Option<DecodedFrame> {
    // FrameQueue::take_wait_into drains a whole batch; a keyframe, if present, is first.
    let mut newest = None;
    for f in batch.drain(..) {
        let size = (f.header.width as u32, f.header.height as u32);
        // Datagrams from the previous codec may arrive after SetCodec.
        if f.header.hevc && (*sh.controls.caps.borrow() & CAN_HEVC == 0 || (f.header.yuv444 && state.reject_444)) {
            if f.header.key {
                send_rx_event(sh, rc_viewer::video_rx::RxEvent::RestartEpoch(Some(f.epoch)));
            }
            continue;
        }
        let codec = if f.header.hevc { Codec::Hevc } else { Codec::H264 };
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
                            // 4:4:4 downgrade sets `discard_picture = true`, which requests a single
                            // keyframe after clearing the cached picture; only 4:2:0 restarts here.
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
pub(super) struct PreparedRenderer {
    h264_only: bool,
    probed: std::sync::mpsc::Receiver<Result<u8>>,
    start: std::sync::mpsc::Sender<(Arc<Shared>, Arc<FrameQueue>)>,
    worker: std::thread::JoinHandle<()>,
}

impl PreparedRenderer {
    pub fn start(window: window::ViewerWindowHandle, hint: Option<u8>, cache: Option<ViewerGpuCache>) -> Result<Self> {
        let (caps, probed) = std::sync::mpsc::channel();
        let (start, wait) = std::sync::mpsc::channel::<(Arc<Shared>, Arc<FrameQueue>)>();
        let worker = std::thread::Builder::new().name("viewer-render".into()).spawn(crate::session_log::worker(move || {
            let selected = mf::init_thread().map_err(anyhow::Error::from).and_then(|()| select_gpu(hint, cache.as_ref(), &[]));
            let ceiling = selected.as_ref().map_or(0, |s| s.caps);
            // 先报告能力，让 Hello 无需等待着色器编译或窗口创建。
            let _ = caps.send(selected.as_ref().map(|s| s.caps).map_err(|e| anyhow!("{e:#}")));
            crate::torgb::precompile();
            let mut excluded = Vec::new();
            let renderer = window.ready().and_then(|()| build_renderer(window.picture(), false, selected.ok(), ceiling, &mut excluded));
            // 若拨号或握手失败，发送端会随准备资源一起释放，此线程直接结束。
            let Ok((sh, frames)) = wait.recv() else { return };
            let result = renderer.and_then(|(selected, presenter)| render_ready(&sh, frames, window.picture(), selected, presenter, excluded));
            if let Err(e) = result { super::session::render_error(&sh, e); }
        }))?;
        Ok(Self { h264_only: hint.is_some_and(|c| normalize_hevc_caps(c) == 0), probed, start, worker })
    }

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

    pub fn attach(self, sh: Arc<Shared>, frames: Arc<FrameQueue>) -> Result<std::thread::JoinHandle<()>> {
        self.start.send((sh, frames)).map_err(|_| anyhow!("render worker stopped"))?;
        Ok(self.worker)
    }
}

fn render_ready(sh: &Shared, frames: Arc<FrameQueue>, hwnd: HWND, selected: SelectedGpu, presenter: Presenter, mut excluded: Vec<LUID>) -> Result<()> {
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
            // DXGI allows only one flip-model swap chain per HWND.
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
        if blank_pending {
            match pres.as_mut().expect("present above").blank(&gpu) {
                Ok(shown) => blank_pending = !shown,
                Err(e) => {
                    dstate.present_failed(&gpu, e, &sh.controls.caps)?;
                    continue;
                }
            }
        }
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
        if minimized {
            // Time spent minimized is no gap in the picture.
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
        if !frames.take_wait_into(wait, &mut batch) {
            break;
        }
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
            // Swapchain is ready now; drain any newer frames that arrived during the wait.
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
