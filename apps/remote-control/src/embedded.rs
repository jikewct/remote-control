//! Scoped CLI adapters for applications with their own identity and local IPC.

use anyhow::{Result, bail};
use std::{
    cell::RefCell,
    path::{Path, PathBuf},
    sync::Arc,
};

pub use crate::term::{ExecCliOpts, ShellKind};
pub use iroh::EndpointId;

pub type NodeRequest = Arc<dyn Fn(&str) -> Result<String> + Send + Sync>;

struct Context {
    key: PathBuf,
    request: NodeRequest,
}

// The synchronous CLI polls its root future on the calling thread.
thread_local! {
    static COMMAND: RefCell<Option<Context>> = const { RefCell::new(None) };
}

fn scoped<T>(key: &Path, request: NodeRequest, action: impl FnOnce() -> T) -> T {
    struct Restore(Option<Context>);
    impl Drop for Restore {
        fn drop(&mut self) {
            COMMAND.with_borrow_mut(|context| *context = self.0.take());
        }
    }
    let _restore = Restore(COMMAND.replace(Some(Context {
        key: key.to_owned(),
        request,
    })));
    action()
}

pub(crate) fn active() -> bool {
    COMMAND.with_borrow(|context| context.is_some())
}

pub(crate) fn init_language() {
    let key = COMMAND
        .with_borrow(|context| context.as_ref().map(|c| c.key.clone()))
        .unwrap_or_else(crate::net::default_key_path);
    crate::i18n::init_from_key(&key);
}

pub(crate) fn ask(request: &str) -> Option<Result<String>> {
    let call = COMMAND.with_borrow(|context| context.as_ref().map(|c| c.request.clone()))?;
    Some(
        call(request).and_then(|reply| match reply.split_once('\t') {
            Some(("ok", rest)) => Ok(rest.to_owned()),
            Some((_, error)) => bail!("{error}"),
            None => bail!("unexpected local node reply"),
        }),
    )
}

/// Runs outside a Tokio runtime; the existing CLI owns its runtime and stdio.
pub fn exec(
    key: &Path,
    request: NodeRequest,
    device: &str,
    command: &str,
    options: ExecCliOpts,
) -> Result<i32> {
    scoped(key, request, || {
        crate::term::exec_with_opts(device, command, options)
    })
}

/// Uses the caller's terminal and returns errors without waiting for Enter.
pub fn shell(key: &Path, request: NodeRequest, device: &str) -> Result<i32> {
    scoped(key, request, || crate::term::shell(device))
}
