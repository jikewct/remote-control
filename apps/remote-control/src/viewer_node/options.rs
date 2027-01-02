use clap::Parser;
use iroh::EndpointId;
use std::{net::SocketAddr, path::PathBuf};

/// Runtime 已解析设备码并处理父进程托管，Viewer 只接收端点和会话选项。
#[derive(Parser)]
#[command(name = "view")]
// 这里定义的是内部参数。字段说明使用普通注释，避免改变命令行帮助中的公开文案。
pub struct ViewerOptions {
    // 远端设备的完整端点标识，设备码已由上层解析。
    pub endpoint_id: EndpointId,
    // 本地设备身份文件，同时作为查找同目录配置的基准。
    #[arg(long)]
    pub key: PathBuf,
    // 窗口及日志使用的可选设备名称，不参与身份认证。
    #[arg(long)]
    pub name: Option<String>,
    /// 仅用于日志，保留前导零。
    #[arg(long)]
    pub device_code: Option<String>,
    // 本次 Viewer 的日志级别，缺省时由日志模块决定。
    #[arg(long)]
    pub viewer_log: Option<tracing::level_filters::LevelFilter>,
    // 用户显式提供的直连候选，每次刷新 Host 计划时都会重新合并。
    #[arg(long)]
    pub addr: Vec<SocketAddr>,
    // 禁止公共中转，即使 Host 允许也不能放宽。
    #[arg(long)]
    pub no_public: bool,
    // 只允许观看及必要的会话控制，不向远端注入键鼠。
    #[arg(long)]
    pub view_only: bool,
    // 指定远端显示器的稳定标识；有值时进入分离窗口模式。
    #[arg(long)]
    pub display: Option<String>,
    // 临时调整远端桌面尺寸，与只读选项互斥；不同于本地窗口大小。
    #[arg(long, value_parser = ["1280x720", "1600x900", "1920x1080", "2560x1440", "3840x2160"], conflicts_with = "view_only")]
    pub desktop_resolution: Option<String>,
    // 覆盖本次启动的目标帧率，单位为帧每秒。
    #[arg(long)]
    pub fps: Option<u8>,
    // 覆盖本次启动的目标码率，单位为兆比特每秒。
    #[arg(long)]
    pub mbps: Option<f64>,
    // 统计循环据此决定何时自动关窗，未指定时不按时长退出。
    #[arg(long)]
    pub seconds: Option<u64>,
    // 可选的逐秒统计输出文件。
    #[arg(long)]
    pub csv: Option<PathBuf>,
    // 运行期间轮询的验证脚本路径，只处理新增命令。
    #[arg(long)]
    pub script: Option<PathBuf>,
    // 分屏关联的父窗口标识，不能脱离目标显示器单独指定。
    #[arg(long, hide = true, requires = "display")]
    pub parent: Option<isize>,
    // 标记需要私有显示授权的子窗口。
    #[arg(long, hide = true, requires = "display")]
    pub private_display: bool,
    // 启用父子窗口授权管道，要求已指定父窗口。
    #[arg(long, hide = true, requires = "parent")]
    pub popout_pipe: bool,
}

impl ViewerOptions {
    /// 托管窗口的 stdin 留给父进程退出监听，不能同时接收分屏授权。
    // 返回分屏协议是否占用标准输入，供 Runtime 检查托管模式冲突。
    pub fn uses_stdin(&self) -> bool {
        self.private_display || self.popout_pipe
    }
}
