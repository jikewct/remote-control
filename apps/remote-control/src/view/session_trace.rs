//! Viewer 连接生命周期日志。每次打开窗口建立一个独立的订阅器和写入队列。
//! 仅在发送本模块的事件时切换订阅器，不接管进程全局日志，也不捕获底层协议报文。

use super::*;
use chrono::{DateTime, Local};
use std::{
    fmt::{self, Write as _},
    fs::{self, File},
    io::{self, Write as _},
    path::Path,
    sync::atomic::AtomicUsize,
};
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
fn create_session_file(dir: &Path, name: &str, code: &str, id: &str) -> io::Result<(File, DateTime<Local>)> {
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
        match options.open(dir.join(file_name(name, code, id, at))) {
            Ok(file) => return Ok((file, at)),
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
    fields: String,
}

impl Visit for TextEvent {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        } else {
            if !self.fields.is_empty() {
                self.fields.push(' ');
            }
            let _ = write!(self.fields, "{}={value:?}", field.name());
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.record_debug(field, &format_args!("{}", value.replace(['\r', '\n'], " ")));
    }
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
        writeln!(writer, "{} {:<5} [{}] {}", Local::now().format("%H:%M:%S%.3f"), meta.level(), meta.target(), text.message)?;
        if !text.fields.is_empty() {
            writeln!(writer, "    {}", text.fields)?;
        }
        Ok(())
    }
}

struct Session {
    dispatch: Dispatch,
    span: Span,
    reconnects: AtomicUsize,
}

// 显式把同一份上下文传给首拨任务、渲染线程和重连任务。它们可以跨线程运行，
// 不依赖某个线程当前绑定的窗口，也不需要在 await 期间持有 Span 的进入守卫。
#[derive(Clone, Default)]
pub(crate) struct ViewerTrace(Option<Arc<Session>>);

impl ViewerTrace {
    fn open(dir: &Path, name: &str, code: Option<&str>, id: EndpointId, source: &str) -> io::Result<(Self, WorkerGuard)> {
        let code = code.filter(|s| s.len() == 10 && s.bytes().all(|b| b.is_ascii_digit())).unwrap_or("unknown");
        let name: String = name.trim().chars().filter(|c| !c.is_control()).take(128).collect();
        let name = if name.is_empty() { "unknown" } else { &name };
        let short_id = id.fmt_short().to_string();
        let (file, at) = create_session_file(dir, name, code, &short_id)?;
        let (mut writer, guard) = NonBlockingBuilder::default().buffered_lines_limit(512).thread_name("viewer-log").finish(file);
        let header = format!(
            "============================================================\nDevice name   {name}\nDevice code   {code}\nDevice ID     {id}\nStarted at    {}\nSource        {source}\n============================================================\n\n",
            at.format("%Y-%m-%d %H:%M:%S%.3f %:z")
        );
        writer.write_all(header.as_bytes())?;
        let level = std::env::var("RC_VIEWER_LOG").ok().and_then(|v| v.parse().ok()).unwrap_or(tracing::level_filters::LevelFilter::INFO);
        let subscriber =
            tracing_subscriber::fmt().with_max_level(level).with_ansi(false).event_format(ViewerFormat).with_writer(writer).finish();
        let dispatch = Dispatch::new(subscriber);
        let span = tracing::dispatcher::with_default(&dispatch, || tracing::info_span!("viewer", device = %short_id));
        Ok((Self(Some(Arc::new(Session { dispatch, span, reconnects: AtomicUsize::new(0) }))), guard))
    }

    pub(crate) fn record(&self, event: impl FnOnce()) {
        if let Some(session) = &self.0 {
            tracing::dispatcher::with_default(&session.dispatch, || session.span.in_scope(event));
        }
    }

    pub(super) fn reconnected(&self, elapsed: Duration, path: &str) {
        if let Some(session) = &self.0 {
            session.reconnects.fetch_add(1, Ordering::Relaxed);
            self.record(|| tracing::info!(target: "reconnect", path, elapsed_ms = elapsed.as_millis(), "Reconnected"));
        }
    }

    // 不把任意错误字符串写入日志。IPC 回复、底层 URL 或命令行可能包含密钥、证明或令牌。
    pub(crate) fn failure(&self, stage: &'static str, error: &anyhow::Error) {
        self.record(|| {
            if error.to_string() == "viewer closed" {
                tracing::info!(target: "session", stage, "Connection cancelled because the window closed");
            } else if let Some(err) = error.downcast_ref::<io::Error>() {
                tracing::error!(target: "session", stage, io_kind = ?err.kind(), "Connection failed");
            } else {
                tracing::error!(target: "session", stage, "Connection failed");
            }
        });
    }

    // 外层同步入口持有 WorkerGuard，正常退出、提前返回和失败都会在此排空队列。
    // 日志无法创建时保持原有连接行为，只向 stderr 发出一次提示。
    pub(crate) fn run(
        key: &Path,
        name: &str,
        code: Option<&str>,
        id: EndpointId,
        source: &str,
        run: impl FnOnce(Self) -> Result<()>,
    ) -> Result<()> {
        let started = Instant::now();
        let dir = key.with_file_name("logs").join("viewer");
        let (trace, _guard) = match Self::open(&dir, name, code, id, source) {
            Ok(output) => output,
            Err(e) => {
                eprintln!("viewer session log unavailable: {}", e.kind());
                return run(Self::default());
            }
        };
        trace.record(|| tracing::info!(target: "session", "Connecting"));
        let result = run(trace.clone());
        let duration_ms = started.elapsed().as_millis();
        let reconnect_count = trace.0.as_ref().map_or(0, |s| s.reconnects.load(Ordering::Relaxed));
        trace.record(|| {
            if result.as_ref().is_err_and(|e| e.to_string() != "viewer closed") {
                tracing::error!(target: "session", duration_ms, reconnect_count, "Session ended with an error");
            } else {
                tracing::info!(target: "session", duration_ms, reconnect_count, "Session ended");
            }
        });
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_sessions_keep_separate_files_and_flush_on_error() {
        let id = SecretKey::generate().public();
        let dir = std::env::temp_dir().join(format!("viewer-trace-{id}"));
        let key = dir.join("device.key");
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            for label in ["alpha", "beta"] {
                let barrier = &barrier;
                let key = &key;
                scope.spawn(move || {
                    let result = ViewerTrace::run(key, "home-win", Some("0123456789"), id, "cli", |trace| {
                        barrier.wait();
                        trace.record(|| tracing::info!(target: "dial", label, "Starting initial dial"));
                        let worker = trace.clone();
                        std::thread::spawn(move || worker.reconnected(Duration::from_millis(12), label)).join().unwrap();
                        let error = anyhow!("sensitive proof");
                        trace.failure("handshake", &error);
                        Err(error)
                    });
                    assert!(result.is_err());
                });
            }
        });
        let files = fs::read_dir(dir.join("logs/viewer")).unwrap().collect::<io::Result<Vec<_>>>().unwrap();
        assert_eq!(files.len(), 2);
        let prefix = format!("home-win_0123456789_{}_", id.fmt_short());
        for entry in files {
            let filename = entry.file_name().into_string().unwrap();
            let date = filename.strip_prefix(&prefix).unwrap().strip_suffix(".log").unwrap();
            chrono::NaiveDateTime::parse_from_str(date, "%Y%m%d_%H%M%S_%3f").unwrap();
            let log = fs::read_to_string(entry.path()).unwrap();
            assert!(log.contains("[dial] Starting initial dial\n    label="), "{log}");
            assert!(log.contains("label=alpha") ^ log.contains("label=beta"));
            assert_eq!(log.contains("label=alpha"), log.contains("path=alpha"));
            assert!(log.contains("stage=handshake") && log.contains("reconnect_count=1"));
            assert!(!log.contains("sensitive"));
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unsafe_names_and_unavailable_directory_do_not_break_connection() {
        let id = SecretKey::generate().public();
        let dir = std::env::temp_dir().join(format!("viewer-trace-{id}"));
        let key = dir.join("device.key");
        ViewerTrace::run(&key, "../中文\n", Some("../invalid"), id, "cli", |_| Ok(())).unwrap();
        let file = fs::read_dir(dir.join("logs/viewer")).unwrap().next().unwrap().unwrap();
        assert!(file.file_name().to_str().unwrap().starts_with("unknown_unknown_"));
        assert!(fs::read_to_string(file.path()).unwrap().contains("中文"));
        fs::write(&key, "file").unwrap();
        let result = ViewerTrace::run(&key.join("key"), "", None, id, "cli", |_| Err(anyhow!("original result")));
        assert_eq!(result.unwrap_err().to_string(), "original result");
        fs::remove_dir_all(dir).unwrap();
    }
}
