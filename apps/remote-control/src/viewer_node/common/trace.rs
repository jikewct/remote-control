//! Viewer 连接生命周期日志。每次打开窗口建立一个独立的订阅器和写入队列。
//! 仅在发送本模块的事件时切换订阅器，不接管进程全局日志，也不捕获底层协议报文。

use super::{ViewerClosed, ViewerOptions};
use anyhow::Result;
use iroh::EndpointId;
#[cfg(windows)]
use windows::Win32::Foundation::HWND;
use chrono::{DateTime, Local};
use std::panic::Location;
use std::{
    fmt,
    fs::{self, File},
    io::{self, Write as _},
    path::{Path, PathBuf},
    sync::{Arc, atomic::{AtomicUsize, Ordering}},
    time::{Duration, Instant},
};
use tracing::level_filters::LevelFilter;
use tracing::{
    Dispatch, Event, Span, Subscriber,
    field::{Field, Visit},
};
use tracing_appender::non_blocking::{NonBlockingBuilder, WorkerGuard};
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields, format::Writer};
use tracing_subscriber::registry::LookupSpan;

// 文件名只使用安全的 ASCII 字符。原始设备名保留在文件头中，控制字符不能另起一行。
// 清洗设备名并拼接设备码、端点短标识和本地时间，返回不包含目录的文件名。
fn file_name(name: &str, code: &str, short_id: &str, at: DateTime<Local>) -> String {
    let cleaned: String =
        name.chars().take(64).map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') { c } else { '_' }).collect();
    let cleaned = cleaned.trim_matches('_');
    let label = if cleaned.is_empty() { "unknown" } else { cleaned };
    format!("{label}_{code}_{short_id}_{}.log", at.format("%Y%m%d_%H%M%S_%3f"))
}

// create_new 保证多个进程同毫秒连接同一设备时不会截断已有日志。
// 时钟精度不足或文件系统异常时限制重试次数，不能让日志阻塞拨号。
// 在 dir 独占创建日志，返回打开的文件、实际路径及命名时刻；不可恢复的文件系统错误直接上抛。
fn create_session_file(dir: &Path, name: &str, code: &str, id: &str) -> io::Result<(File, PathBuf, DateTime<Local>)> {
    fs::create_dir_all(dir)?;
    for attempt in 0..16 {
        let at = Local::now();
        let mut options = File::options();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // Unix 上限制日志文件只允许当前用户读写。
            options.mode(0o600);
        }
        let path = dir.join(file_name(name, code, id, at));
        match options.open(&path) {
            Ok(file) => return Ok((file, path, at)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempt < 15 => std::thread::sleep(Duration::from_millis(1)),
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

// tracing 把消息和业务字段分别交给 Visit，先收集再排版，避免依赖字段声明顺序。
#[derive(Default)]
// 将 tracing 事件拆成摘要、附加字段与可选的原调用位置，供统一格式化。
struct TextEvent {
    // 事件的主要可读内容。
    message: String,
    // 按访问顺序收集的附加键值。
    fields: Vec<String>,
    // 公共错误记录函数传入的真实业务调用位置。
    caller: Option<String>,
}

impl Visit for TextEvent {
    // 按 field 名称区分摘要、位置与其他字段，并移除调试值中的换行。
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let value = format!("{value:?}").replace(['\n', '\r'], " ");
        match field.name() {
            "message" => self.message = value,
            "viewer_caller" => self.caller = Some(value),
            name => self.fields.push(format!("{name}={value}")),
        }
    }

    // 清洗字符串中的控制字符，含空格或引号时保留转义边界，再复用字段分类。
    fn record_str(&mut self, field: &Field, value: &str) {
        let value = value.replace(['\r', '\n', '\t'], " ");
        if value.contains([' ', '"']) {
            self.record_debug(field, &value);
        } else {
            self.record_debug(field, &format_args!("{value}"));
        }
    }
}

// 编译路径可能以工作区、子模块或绝对目录开头。只展示最后一个 src 下的路径。
// 统一 Windows 和 Unix 路径分隔符，返回相对源文件及行号，避免暴露完整本地目录。
pub(crate) fn source_at(file: &str, line: u32) -> String {
    let path = file.replace('\\', "/");
    let relative = path
        .rsplit_once("/src/")
        .map(|(_, tail)| tail)
        .or_else(|| path.strip_prefix("src/"))
        .unwrap_or_else(|| path.rsplit('/').next().unwrap_or("?"));
    format!("{relative}:{line}")
}

// 日志级别按显式参数、可解析环境值、默认 DEBUG 的顺序选择。
fn log_level(requested: Option<LevelFilter>, env: Option<&str>) -> LevelFilter {
    requested.or_else(|| env.and_then(|v| v.parse().ok())).unwrap_or(LevelFilter::DEBUG)
}

// 每个查看器会话独立使用的日志格式，不修改 Runtime 的全局订阅器。
struct ViewerFormat;

impl<S, N> FormatEvent<S, N> for ViewerFormat
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    // 从 event 提取时间、级别、来源和业务字段，写入 writer 并返回格式化结果。
    fn format_event(&self, _: &FmtContext<'_, S, N>, mut writer: Writer<'_>, event: &Event<'_>) -> fmt::Result {
        let mut text = TextEvent::default();
        event.record(&mut text);
        let meta = event.metadata();
        let location = text.caller.unwrap_or_else(|| source_at(meta.file().unwrap_or("?"), meta.line().unwrap_or(0)));
        let summary = format!("[{}] {}", meta.target(), text.message);
        writeln!(writer, "{} {:<5} {summary:<56} {location}", Local::now().format("%H:%M:%S%.3f"), meta.level())?;
        if !text.fields.is_empty() {
            // 一个事件只占一行摘要和一行参数，长行由查看器按窗口宽度软换行。
            writeln!(writer, "    {}", text.fields.join(" "))?;
        }
        Ok(())
    }
}

// 一次会话共享的日志目标与计数。后台任务可以复制其引用，但不拥有排空队列的守卫。
struct Session {
    // 供打开日志和复制路径使用的实际文件位置。
    path: PathBuf,
    // 写入前判断是否需要构造诊断字段。
    level: LevelFilter,
    // 仅供当前会话使用的事件分发器。
    dispatch: Dispatch,
    // 将多线程产生的事件关联到同一个查看器会话。
    span: Span,
    // 成功恢复的次数，不统计失败尝试。
    reconnects: AtomicUsize,
}

// 显式把同一份上下文传给首拨任务、渲染线程和重连任务。它们可以跨线程运行，
// 不依赖某个线程当前绑定的窗口，也不需要在 await 期间持有 Span 的进入守卫。
#[derive(Clone, Default)]
// 可克隆的日志访问入口；内部为空时允许业务代码照常执行，不要求文件一定可写。
pub(crate) struct ViewerTrace(Option<Arc<Session>>);

impl ViewerTrace {
    // 按目录、设备信息、入口来源与级别建立日志。返回可共享的记录句柄和必须由外层保留的写线程守卫。
    fn open(
        dir: &Path,
        name: &str,
        code: Option<&str>,
        id: EndpointId,
        source: &str,
        level: LevelFilter,
    ) -> io::Result<(Self, WorkerGuard)> {
        // 设备码按字符串检查长度和数字，避免转换整数时丢失前导零。原生 CLI 可以没有账号设备码。
        let code = code.filter(|s| s.len() == 10 && s.bytes().all(|b| b.is_ascii_digit())).unwrap_or("unknown");
        // 文件头允许显示原语言名称，去掉控制字符防止伪造额外日志行。文件名另由 file_name 清洗。
        let name: String = name.trim().chars().filter(|c| !c.is_control()).take(128).collect();
        let name = if name.is_empty() { "unknown" } else { &name };
        let short_id = id.fmt_short().to_string();
        // 使用成功创建文件时的时间写入文件头，同毫秒冲突重试后仍能对上文件名。
        let (file, path, at) = create_session_file(dir, name, code, &short_id)?;
        // 每个窗口独立一条有界写入队列。队列积压时可能丢失日志，不能用日志条数代替视频计数器。
        let (mut writer, guard) = NonBlockingBuilder::default().buffered_lines_limit(512).thread_name("viewer-log").finish(file);
        let header = format!(
            "============================================================\nDevice name   {name}\nDevice code   {code}\nDevice ID     {id}\nStarted at    {}\nSource        {source}\nLog level     {}\nPlatform      {}\nProcess ID    {}\nVersion       {}\n============================================================\n\n",
            at.format("%Y-%m-%d %H:%M:%S%.3f %:z"),
            level.to_string().to_uppercase(),
            std::env::consts::OS,
            std::process::id(),
            env!("CARGO_PKG_VERSION")
        );
        // 先排入文件头，再创建事件订阅器，保证第一条连接事件前已有完整设备信息。
        writer.write_all(header.as_bytes())?;
        let subscriber =
            tracing_subscriber::fmt().with_max_level(level).with_ansi(false).event_format(ViewerFormat).with_writer(writer).finish();
        // 只创建本会话的分发器，不能安装为全局默认值，否则会影响 Runtime 和其他窗口。
        let dispatch = Dispatch::new(subscriber);
        let span = tracing::dispatcher::with_default(&dispatch, || tracing::info_span!("viewer", device = %short_id));
        Ok((Self(Some(Arc::new(Session { path, level, dispatch, span, reconnects: AtomicUsize::new(0) }))), guard))
    }

    // 返回借自当前日志会话的路径；日志关闭或创建失败时为空。
    pub(crate) fn path(&self) -> Option<&Path> {
        self.0.as_ref().map(|s| s.path.as_path())
    }

    // 只复制当前会话创建的文件路径。CLI 可以使用相对目录，粘贴到其他应用前先展开为绝对路径。
    // 将绝对路径交给平台注入的 write_text 回调；复制失败只记警告，不向窗口线程传播错误。
    pub(in crate::viewer_node) fn copy_path_with(&self, write_text: impl FnOnce(String) -> anyhow::Result<()>) {
        let Some(path) = self.path() else { return };
        let result = std::path::absolute(path)
            .map_err(anyhow::Error::from)
            .and_then(|path| write_text(path.to_string_lossy().into_owned()));
        if result.is_err() {
            self.record(|| tracing::warn!(target: "ui", "Failed to copy session log path"));
        }
    }

    // 判断当前日志是否接收给定级别，供高频路径提前跳过不必要的数据收集。
    pub(crate) fn enabled(&self, level: tracing::Level) -> bool {
        self.0.as_ref().is_some_and(|s| s.level >= level)
    }

    // 只在日志开启时调用 event，在同步作用域内绑定本会话订阅器及跨度。
    pub(crate) fn record(&self, event: impl FnOnce()) {
        if let Some(session) = &self.0 {
            // 切换范围只覆盖一次同步事件。退出闭包时恢复调用线程原有的订阅器。
            tracing::dispatcher::with_default(&session.dispatch, || session.span.in_scope(event));
        }
    }

    // 记录本次恢复的 elapsed 和 path 并增加成功计数，同一连接内的自动选路不走这里。
    pub(in crate::viewer_node) fn reconnected(&self, elapsed: Duration, path: &str) {
        if let Some(session) = &self.0 {
            // 仅在新连接已恢复后累加。失败尝试、首拨重试和同一连接的路径迁移都不计入。
            session.reconnects.fetch_add(1, Ordering::Relaxed);
            self.record(|| tracing::info!(target: "reconnect", path, elapsed_ms = elapsed.as_millis(), "Reconnected"));
        }
    }

    // 不把任意错误字符串写入日志。IPC 回复、底层 URL 或命令行可能包含密钥、证明或令牌。
    #[track_caller]
    // 用 stage、调用位置及安全的错误类别记录失败，不输出任意底层错误全文。
    pub(crate) fn failure(&self, stage: &'static str, error: &anyhow::Error) {
        let caller = Location::caller();
        self.record(|| {
            // 窗口关闭也会让等待中的任务返回错误。与下方结束事件采用同一个取消判据。
            if error.is::<ViewerClosed>() {
                tracing::info!(target: "session", viewer_caller = %source_at(caller.file(), caller.line()), stage, "Connection cancelled because the window closed");
            } else if let Some(err) = error.downcast_ref::<io::Error>() {
                tracing::error!(target: "session", viewer_caller = %source_at(caller.file(), caller.line()), stage, io_kind = ?err.kind(), "Connection failed");
            } else {
                tracing::error!(target: "session", viewer_caller = %source_at(caller.file(), caller.line()), stage, "Connection failed");
            }
        });
    }
}

/// 同步入口独占日志队列。结束汇总写入后再排空队列，错误返回也恢复诊断输出。
// 每次运行只有一个日志所有者，后台线程持有的 ViewerTrace 不负责结束会话。
pub(in crate::viewer_node) struct ViewerLog {
    // 传给各业务对象的可克隆记录入口。
    pub(in crate::viewer_node) trace: ViewerTrace,
    // 用于结束时计算会话总时长。
    started: Instant,
    // 进入 Viewer 前的标准错误输出策略，结束时原样恢复。
    previous_stderr: bool,
    // 保持后台写入线程存活，释放时排空队列。
    worker: Option<WorkerGuard>,
}

impl ViewerLog {
    // 读取 options 及环境配置，初始化本次日志；关闭日志或创建失败时仍返回可正常析构的对象。
    pub(in crate::viewer_node) fn start(options: &ViewerOptions) -> Self {
        let started = Instant::now();
        let previous_stderr = crate::stats::LOG_STDERR.swap(true, Ordering::Relaxed);
        let level = log_level(options.viewer_log, std::env::var("RC_VIEWER_LOG").ok().as_deref());
        let mut log = Self { trace: ViewerTrace::default(), started, previous_stderr, worker: None };
        if level == LevelFilter::OFF {
            return log;
        }
        let dir = options.key.with_file_name("logs").join("viewer");
        let source = if options.popout_pipe { "popout" } else { "runtime" };
        match ViewerTrace::open(&dir, options.name.as_deref().unwrap_or_default(), options.device_code.as_deref(),
            options.endpoint_id, source, level) {
            Ok((trace, worker)) => {
                log.trace = trace;
                log.worker = Some(worker);
                log.trace.record(|| tracing::info!(target: "session", "Connecting"));
            }
            Err(e) => eprintln!("viewer session log unavailable: {}", e.kind()),
        }
        log
    }

    // 消费日志所有者，根据入口 result 输出结束摘要，并区分主动取消与真正错误。
    pub(in crate::viewer_node) fn finish(self, result: &Result<()>) {
        let trace = &self.trace;
        let duration_ms = self.started.elapsed().as_millis();
        let reconnect_count = trace.0.as_ref().map_or(0, |s| s.reconnects.load(Ordering::Relaxed));
        trace.record(|| {
            // 这里判断的是入口返回值。运行期拒绝若已由窗口处理，仍需向前查找具体断开事件。
            if result.as_ref().is_err_and(|e| !e.is::<ViewerClosed>()) {
                tracing::error!(target: "session", duration_ms, reconnect_count, "Session ended with an error");
            } else {
                tracing::info!(target: "session", duration_ms, reconnect_count, "Session ended");
            }
        });
    }
}

impl Drop for ViewerLog {
    // 先等待后台写入排空，再恢复原诊断输出设置，覆盖提前返回路径。
    fn drop(&mut self) {
        drop(self.worker.take());
        crate::stats::LOG_STDERR.store(self.previous_stderr, Ordering::Relaxed);
    }
}

// 从当前画质会话取日志句柄；没有启用文件日志时返回空句柄。
pub(crate) fn session_trace() -> ViewerTrace {
    crate::quality::current().trace.get().cloned().unwrap_or_default()
}

// 仅判断本次会话是否有日志路径，不打开文件。
pub(crate) fn has_session_log() -> bool {
    session_trace().path().is_some()
}

// 只打开当前窗口创建的文件。不能按设备名查找最新文件，同设备的多个分屏可能同时写日志。
// 在后台调用本机查看器打开当前日志；无法启动时记警告，不中断远程会话。
pub(crate) fn open_session_log() {
    let trace = session_trace();
    let Some(path) = trace.path().map(PathBuf::from) else { return };
    std::thread::spawn(move || {
        #[cfg(target_os = "macos")]
        let result = std::process::Command::new("/usr/bin/open").arg("-t").arg(path).status();
        #[cfg(windows)]
        let result = std::process::Command::new("notepad.exe")
            .arg(path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
        #[cfg(target_os = "linux")]
        let result = std::process::Command::new("xdg-open").arg(path).status();
        // Windows 记事本可以在会话结束后继续运行，不能等待它退出或继承查看器的管道。
        #[cfg(windows)]
        let failed = result.is_err();
        #[cfg(not(windows))]
        let failed = !result.is_ok_and(|status| status.success());
        if failed {
            trace.record(|| tracing::warn!(target: "ui", "Failed to open session log"));
        }
    });
}

// 使用查看器本机的剪贴板。Windows 写入剪贴板时需要指定所属窗口。
// 把日志路径交给平台剪贴板，Windows 的 owner 是剪贴板所有者窗口。
pub(crate) fn copy_session_log_path(#[cfg(windows)] owner: HWND) {
    #[cfg(windows)]
    session_trace().copy_path_with(|text| crate::clipboard::set_text(owner, text));
    #[cfg(not(windows))]
    session_trace().copy_path_with(crate::clipboard::set_text);
}
