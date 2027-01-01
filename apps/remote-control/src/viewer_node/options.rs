use clap::Parser;
use iroh::EndpointId;
use std::{net::SocketAddr, path::PathBuf};

/// Runtime 已解析设备码并处理父进程托管，Viewer 只接收端点和会话选项。
#[derive(Parser)]
#[command(name = "view")]
pub struct ViewerOptions {
    pub endpoint_id: EndpointId,
    #[arg(long)]
    pub key: PathBuf,
    #[arg(long)]
    pub name: Option<String>,
    /// 仅用于日志，保留前导零。
    #[arg(long)]
    pub device_code: Option<String>,
    #[arg(long)]
    pub viewer_log: Option<tracing::level_filters::LevelFilter>,
    #[arg(long)]
    pub addr: Vec<SocketAddr>,
    #[arg(long)]
    pub no_public: bool,
    #[arg(long)]
    pub view_only: bool,
    #[arg(long)]
    pub display: Option<String>,
    #[arg(long, value_parser = ["1280x720", "1600x900", "1920x1080", "2560x1440", "3840x2160"], conflicts_with = "view_only")]
    pub desktop_resolution: Option<String>,
    #[arg(long)]
    pub fps: Option<u8>,
    #[arg(long)]
    pub mbps: Option<f64>,
    #[arg(long)]
    pub seconds: Option<u64>,
    #[arg(long)]
    pub csv: Option<PathBuf>,
    #[arg(long)]
    pub script: Option<PathBuf>,
    #[arg(long, hide = true, requires = "display")]
    pub parent: Option<isize>,
    #[arg(long, hide = true, requires = "display")]
    pub private_display: bool,
    #[arg(long, hide = true, requires = "parent")]
    pub popout_pipe: bool,
}

impl ViewerOptions {
    /// 托管窗口的 stdin 留给父进程退出监听，不能同时接收分屏授权。
    pub fn uses_stdin(&self) -> bool {
        self.private_display || self.popout_pipe
    }
}
