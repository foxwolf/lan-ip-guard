use crate::iface::NetInterface;

/// 二层收发后端。超时返回 `Ok(None)`，便于停止时尽快退出。
pub trait L2Io: Send {
    fn recv(&mut self, buf: &mut [u8], timeout_ms: i32) -> Result<Option<usize>, String>;
    fn send(&mut self, frame: &[u8]) -> Result<(), String>;
}

pub fn open_l2(iface: &NetInterface) -> Result<Box<dyn L2Io>, String> {
    #[cfg(unix)]
    {
        let io = super::l2_linux::LinuxL2::open(iface)?;
        Ok(Box::new(io))
    }
    #[cfg(windows)]
    {
        let io = super::l2_windows::WindowsL2::open(iface)?;
        Ok(Box::new(io))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = iface;
        Err("当前平台不支持随机 MAC 模式。".into())
    }
}
