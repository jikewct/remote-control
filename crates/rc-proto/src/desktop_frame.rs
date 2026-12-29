//! 本机 SYSTEM helper 的 v2 截图响应：固定头部加紧密排列的顶向下 BGRA8 像素。
//! 此帧只经本机管道传输，不是 Host 到 Viewer 的视频协议。
use anyhow::{Result, bail, ensure};

pub const HEADER_LEN: usize = 24;
pub const MAX_PIXELS: usize = 16_777_216;
const MAX_ERROR_BYTES: usize = 4096;
const MAGIC: &[u8; 4] = b"ADBG";
pub const VERSION: u16 = 2;

pub fn pixel_bytes(width: u32, height: u32) -> Result<usize> {
    let pixels = u64::from(width) * u64::from(height);
    ensure!(width > 0 && height > 0 && width <= 16384 && height <= 16384 && pixels <= MAX_PIXELS as u64, "invalid desktop frame size");
    Ok(pixels as usize * 4)
}

/// 由调用方请求的尺寸决定响应上限，不能信任对端头部来分配任意大小内存。
pub fn reply_limit(width: u32, height: u32) -> Result<usize> {
    Ok(HEADER_LEN + pixel_bytes(width, height)?.max(MAX_ERROR_BYTES))
}

fn header(kind: u16, width: u32, height: u32, stride: u32, length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + length);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.extend_from_slice(&kind.to_le_bytes());
    for value in [width, height, stride, length as u32] {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out
}

pub fn encode_frame(width: u32, height: u32, pixels: &[u8]) -> Result<Vec<u8>> {
    ensure!(pixels.len() == pixel_bytes(width, height)?, "invalid desktop pixel length");
    let mut out = header(0, width, height, width * 4, pixels.len());
    out.extend_from_slice(pixels);
    // GDI 的第四个字节未定义，v2 要求每个像素完全不透明。
    for pixel in out[HEADER_LEN..].chunks_exact_mut(4) {
        pixel[3] = 255;
    }
    Ok(out)
}

pub fn encode_error(error: &str) -> Vec<u8> {
    let mut length = error.len().min(MAX_ERROR_BYTES);
    while !error.is_char_boundary(length) {
        length -= 1;
    }
    let mut out = header(1, 0, 0, 0, length);
    out.extend_from_slice(&error.as_bytes()[..length]);
    out
}

/// 保留管道接收缓冲区，上传 GPU 时借用其中的像素，不再复制整帧。
pub struct Frame(Vec<u8>);
impl Frame {
    pub fn decode(wire: Vec<u8>, width: u32, height: u32) -> Result<Self> {
        let expected = pixel_bytes(width, height)?;
        ensure!(wire.len() >= HEADER_LEN, "truncated desktop frame header");
        ensure!(&wire[..4] == MAGIC && u16::from_le_bytes(wire[4..6].try_into()?) == VERSION, "unsupported desktop frame protocol");
        let kind = u16::from_le_bytes(wire[6..8].try_into()?);
        let value = |offset| u32::from_le_bytes(wire[offset..offset + 4].try_into().unwrap());
        let (actual_width, actual_height, stride, length) = (value(8), value(12), value(16), value(20) as usize);
        ensure!(wire.len() - HEADER_LEN == length, "invalid desktop frame payload length");
        match kind {
            0 => ensure!(
                actual_width == width && actual_height == height && stride == width * 4 && length == expected,
                "desktop frame dimensions or stride mismatch"
            ),
            1 => {
                ensure!(actual_width == 0 && actual_height == 0 && stride == 0 && length <= MAX_ERROR_BYTES, "invalid desktop capture error");
                bail!("desktop capture: {}", std::str::from_utf8(&wire[HEADER_LEN..])?);
            }
            _ => bail!("unknown desktop frame kind"),
        }
        Ok(Self(wire))
    }

    /// GPU 上传后交还整帧缓冲区，供下一次管道读取复用。
    pub fn into_buffer(self) -> Vec<u8> {
        self.0
    }

    pub fn pixels(&self) -> &[u8] {
        &self.0[HEADER_LEN..]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_pixels_roundtrip_without_utf8_or_channel_conversion() {
        let pixels = [0, 255, 128, 255, 19, 0, 200, 255];
        let wire = encode_frame(2, 1, &[0, 255, 128, 0, 19, 0, 200, 17]).unwrap();
        assert_eq!(&wire[..HEADER_LEN], &[65, 68, 66, 71, 2, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 8, 0, 0, 0, 8, 0, 0, 0]);
        let buffer_ptr = wire.as_ptr();
        let frame = Frame::decode(wire, 2, 1).unwrap();
        assert_eq!(frame.pixels(), pixels);
        assert_eq!(frame.into_buffer().as_ptr(), buffer_ptr);
        assert_eq!(reply_limit(1920, 1080).unwrap(), HEADER_LEN + 8_294_400);
        assert!(reply_limit(4096, 2160).unwrap() > 32 * 1024 * 1024);
    }

    #[test]
    fn shared_service_fixture_matches_the_binary_encoder_and_decoder() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!("../../../docs/protocols/desktop-service/v2.json")).unwrap();
        let bytes = |key: &str| fixture[key].as_array().unwrap().iter().map(|n| n.as_u64().unwrap() as u8).collect::<Vec<_>>();
        let (width, height) = (fixture["width"].as_u64().unwrap() as u32, fixture["height"].as_u64().unwrap() as u32);
        let pixels = bytes("pixels");
        let wire = bytes("reply_bytes");
        assert_eq!(encode_frame(width, height, &pixels).unwrap(), wire);
        assert_eq!(Frame::decode(wire, width, height).unwrap().pixels(), pixels);
    }

    #[test]
    fn rejects_bad_headers_sizes_stride_and_truncated_or_extra_payloads() {
        let good = encode_frame(2, 1, &[0; 8]).unwrap();
        for n in 0..good.len() {
            assert!(Frame::decode(good[..n].to_vec(), 2, 1).is_err());
        }
        for offset in [0, 4, 6, 8, 12, 16, 20] {
            let mut bad = good.clone();
            bad[offset] ^= 0x80;
            assert!(Frame::decode(bad, 2, 1).is_err());
        }
        let mut extra = good.clone();
        extra.push(0);
        assert!(Frame::decode(extra, 2, 1).is_err());
        assert!(Frame::decode(good, 1, 2).is_err());
        assert!(pixel_bytes(0, 1).is_err());
        assert!(pixel_bytes(16384, 16384).is_err());
        assert!(pixel_bytes(u32::MAX, u32::MAX).is_err());
        assert!(encode_frame(2, 1, &[0; 7]).is_err());
    }

    #[test]
    fn errors_are_bounded_utf8_and_never_treated_as_pixels() {
        let wire = encode_error(&"权限不足".repeat(1000));
        assert!(wire.len() <= HEADER_LEN + MAX_ERROR_BYTES);
        let error = Frame::decode(wire, 2, 1).err().unwrap().to_string();
        assert!(error.starts_with("desktop capture: 权限不足"));
        assert!(Frame::decode(b"{\"error\":\"old JSON protocol\"}".to_vec(), 2, 1).is_err());
    }
}
