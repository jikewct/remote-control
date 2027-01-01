//! Viewer 连接生命周期日志。每次打开窗口建立一个独立的订阅器和写入队列。
//! 仅在发送本模块的事件时切换订阅器，不接管进程全局日志，也不捕获底层协议报文。

use super::*;
use chrono::{DateTime, Local};
use std::panic::Location;
use std::{
    fmt::{self, Write as _},
    fs::{self, File},
    io::{self, Write as _},
    path::Path,
    sync::atomic::AtomicUsize,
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
fn file_name(name: &str, code: &str, short_id: &str, at: DateTime<Local>) -> String {
    let cleaned: String =
        name.chars().take(64).map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') { c } else { '_' }).collect();
    let cleaned = cleaned.trim_matches('_');
    let label = if cleaned.is_empty() { "unknown" } else { cleaned };
    format!("{label}_{code}_{short_id}_{}.log", at.format("%Y%m%d_%H%M%S_%3f"))
}

// create_new 保证多个进程同毫秒连接同一设备时不会截断已有日志。
// 时钟精度不足或文件系统异常时限制重试次数，不能让日志阻塞拨号。
fn create_session_file(dir: &Path, name: &str, code: &str, id: &str) -> io::Result<(File, PathBuf, DateTime<Local>)> {
    fs::create_dir_all(dir)?;
    for attempt in 0..16 {
        let at = Local::now();
        let mut options = File::options();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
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
struct TextEvent {
    message: String,
    fields: Vec<String>,
    caller: Option<String>,
}

impl Visit for TextEvent {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let value = format!("{value:?}").replace(['\n', '\r'], " ");
        match field.name() {
            "message" => self.message = value,
            "viewer_caller" => self.caller = Some(value),
            name => self.fields.push(format!("{name}={value}")),
        }
    }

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
pub(crate) fn source_at(file: &str, line: u32) -> String {
    let path = file.replace('\\', "/");
    let relative = path
        .rsplit_once("/src/")
        .map(|(_, tail)| tail)
        .or_else(|| path.strip_prefix("src/"))
        .unwrap_or_else(|| path.rsplit('/').next().unwrap_or("?"));
    format!("{relative}:{line}")
}

fn log_level(requested: Option<LevelFilter>, env: Option<&str>) -> LevelFilter {
    requested.or_else(|| env.and_then(|v| v.parse().ok())).unwrap_or(LevelFilter::DEBUG)
}

struct ViewerFormat;

impl<S, N> FormatEvent<S, N> for ViewerFormat
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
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

struct Session {
    path: PathBuf,
    level: LevelFilter,
    dispatch: Dispatch,
    span: Span,
    reconnects: AtomicUsize,
}

// 显式把同一份上下文传给首拨任务、渲染线程和重连任务。它们可以跨线程运行，
// 不依赖某个线程当前绑定的窗口，也不需要在 await 期间持有 Span 的进入守卫。
#[derive(Clone, Default)]
pub(crate) struct ViewerTrace(Option<Arc<Session>>);

impl ViewerTrace {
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

    pub(crate) fn path(&self) -> Option<&Path> {
        self.0.as_ref().map(|s| s.path.as_path())
    }

    // 只复制当前会话创建的文件路径。CLI 可以使用相对目录，粘贴到其他应用前先展开为绝对路径。
    pub(super) fn copy_path_with(&self, write_text: impl FnOnce(String) -> anyhow::Result<()>) {
        let Some(path) = self.path() else { return };
        let result = std::path::absolute(path)
            .map_err(anyhow::Error::from)
            .and_then(|path| write_text(path.to_string_lossy().into_owned()));
        if result.is_err() {
            self.record(|| tracing::warn!(target: "ui", "Failed to copy session log path"));
        }
    }

    pub(crate) fn enabled(&self, level: tracing::Level) -> bool {
        self.0.as_ref().is_some_and(|s| s.level >= level)
    }

    pub(crate) fn record(&self, event: impl FnOnce()) {
        if let Some(session) = &self.0 {
            // 切换范围只覆盖一次同步事件。退出闭包时恢复调用线程原有的订阅器。
            tracing::dispatcher::with_default(&session.dispatch, || session.span.in_scope(event));
        }
    }

    pub(super) fn reconnected(&self, elapsed: Duration, path: &str) {
        if let Some(session) = &self.0 {
            // 仅在新连接已恢复后累加。失败尝试、首拨重试和同一连接的路径迁移都不计入。
            session.reconnects.fetch_add(1, Ordering::Relaxed);
            self.record(|| tracing::info!(target: "reconnect", path, elapsed_ms = elapsed.as_millis(), "Reconnected"));
        }
    }

    // 不把任意错误字符串写入日志。IPC 回复、底层 URL 或命令行可能包含密钥、证明或令牌。
    #[track_caller]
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
pub(super) struct ViewerLog {
    pub(super) trace: ViewerTrace,
    started: Instant,
    previous_stderr: bool,
    worker: Option<WorkerGuard>,
}

impl ViewerLog {
    pub(super) fn start(options: &ViewerOptions) -> Self {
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

    pub(super) fn finish(self, result: &Result<()>) {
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
    fn drop(&mut self) {
        drop(self.worker.take());
        crate::stats::LOG_STDERR.store(self.previous_stderr, Ordering::Relaxed);
    }
}
