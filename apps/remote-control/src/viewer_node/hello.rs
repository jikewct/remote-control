//! 首次握手和重连共用同一套显示器选择与 Hello 消息构造规则。

use super::{Connection, Instant, Msg, RecvStream, Result, SendStream, local, tr, window};

/// 根据设备记忆和只读权限生成显示请求；重连标志由调用方决定，分屏固定目标优先。
pub(super) fn hello_vdisplay(device: &str, read_only: bool, rejoin: bool) -> crate::proto::VdisplayHello {
    let mut hello = crate::quality::build_vdisp_hello(device, read_only);
    hello.rejoin = rejoin;
    if let Some(display) = window::pinned_display() {
        hello.last_display_id = display;
    }
    hello
}

// 组合能力位、设备证明、画质、目标屏幕和待恢复屏幕，返回尚未写入网络的握手消息。
pub(super) fn desktop_hello(
    caps: u8,
    proof: String,
    quality: crate::proto::Quality,
    vdisplay: crate::proto::VdisplayHello,
    restore_vdisplays: Vec<crate::proto::VdisplaySpec>,
) -> Msg {
    // 私有分屏优先携带授权。普通窗口只有声明虚拟屏记忆能力时才发送恢复列表。
    match local().child_grant.lock().unwrap().as_ref() {
        Some(grant) => Msg::PrivateHello { caps, proof, quality, vdisplay, grant: grant.clone() },
        None if caps & crate::proto::CAN_VDISPLAY_MEMORY != 0 => {
            Msg::HelloWithVdisplayMemory { caps, proof, quality, vdisplay, restore_vdisplays }
        }
        None => Msg::Hello { caps, proof, quality, vdisplay },
    }
}

// 成功时交还双向控制流的写端、读端和 Hello 写完的时刻；失败返回本地化说明。
pub(super) type HelloStreams = Result<(SendStream, RecvStream, Instant), String>;

// 在 conn 上开流并发送 hello，primary 决定是否紧接着发送音频偏好；此处不等待主机批准。
pub(super) async fn send_hello(conn: &Connection, hello: Msg, primary: bool) -> HelloStreams {
    // Hello 和后续输入共用这一条双向流。先取得读写两端，握手成功后分别交给读任务和写任务。
    let (mut send, recv) =
        conn.open_bi().await.map_err(|e| format!("{}: {e:#}", tr("打开控制通道失败", "Failed to open control channel")))?;
    let send_err = |e| format!("{}: {e:#}", tr("发送连接请求失败", "Failed to send connection request"));
    send.write_all(&hello.encode()).await.map_err(send_err)?;
    // 时间戳只覆盖 Hello 写入，不等主机回复，也不包含后续音频配置的写入时间。
    let sent = Instant::now();
    if primary {
        // 只有主窗口发送音频偏好，避免分屏窗口反复改变同一台主机的音频设置。
        send.write_all(&Msg::Audio(crate::audio::config::choice()).encode()).await.map_err(send_err)?;
    }
    Ok((send, recv, sent))
}
