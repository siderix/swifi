// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD
//! Direct `/dev/mem` AXI-Lite MMIO, Coherent ZOCL/CMA 64-bit `ps_dma` (`0xA012_0000`) &
//! `wan_dma` (`0xA013_0000`) Standalone Router HAL, and `axi_iic:2.1` ClockMatrix Driver.
//!
//! On Zynq UltraScale+ RFSoC 4x2, `ps_dma` (`HP0`) and `wan_dma` (`HP1`) access DDR4 over
//! non-coherent AXI HP ports. [`DmaBuffer`] therefore allocates **physically contiguous,
//! cache-coherent CMA** via `/dev/udmabuf*` (`O_SYNC`), Xilinx XRT ZOCL (`/dev/dri/renderD128`
//! with `DRM_IOCTL_ZOCL_SYNC_BO`), or `/dev/dma_heap/*` (`DMA_BUF_IOCTL_SYNC`), and refuses
//! to silently fall back to non-contiguous multi-page anonymous memory.

use crate::abi::*;
use crate::hw::rfdc::RfdcController;
use crate::hw::tap::{TapDevice, WAN_FRAME};
use crate::mac::fastpath::L4Head;
use crate::mac::timing::{TX_RECORD_SLOW_US, TX_RECORD_WAIT_BOUND_US};
use crate::hw::{
    command_bytes, command_header, rx_event_reuse, ClockMatrixStatus, ClockSyncStatus, DataPlane,
    EthCsr, HwCtrlPatch, MmioSnapshot, RadioHal, RfdcDiag, RfdcLinkPatch, Mm2sEnd, RxEvent,
    TxParams, TxPathStatus, WanStats,
};
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::path::Path;
use std::ptr::{self, NonNull};
use std::sync::atomic::{fence, AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const DMA_PS_BUF_BYTES: usize = 73_728; // 18 contiguous pages >= 32 B hdr + 65,532 B v11 Link 0 PSDU
const DMA_WAN_BUF_BYTES: usize = 16384; // 4 contiguous pages >= 9216 B jumbo Eth frame

// ---------------------------------------------------------------------------
// Xilinx XRT ZOCL (`/dev/dri/renderD128`) & Linux DMA-Heap UAPI Ioctl Layouts
// ---------------------------------------------------------------------------
// Linux `_IOC(dir, type, nr, size)` constants matching <drm/drm.h> & zynq_ioctl.h:
const DRM_IOCTL_ZOCL_CREATE_BO: libc::c_ulong = 0xC010_6440; // _IOWR('d', 0x40, 16)
const DRM_IOCTL_ZOCL_MAP_BO: libc::c_ulong = 0xC010_6443; // _IOWR('d', 0x43, 16)
const DRM_IOCTL_ZOCL_SYNC_BO: libc::c_ulong = 0xC018_6444; // _IOWR('d', 0x44, 24)
const DRM_IOCTL_ZOCL_INFO_BO: libc::c_ulong = 0xC018_6445; // _IOWR('d', 0x45, 24)
const DRM_IOCTL_GEM_CLOSE: libc::c_ulong = 0x4008_6409; // _IOW('d', 0x09, 8)
const DRM_ZOCL_SYNC_BO_TO_DEVICE: u32 = 0;
const DRM_ZOCL_SYNC_BO_FROM_DEVICE: u32 = 1;

#[repr(C)]
struct DrmZoclCreateBo {
    size: u64,
    handle: u32,
    flags: u32, // 0 = DRM_ZOCL_BO_FLAGS_CMA (contiguous, write-combine/uncached)
}

#[repr(C)]
struct DrmZoclMapBo {
    handle: u32,
    pad: u32,
    offset: u64,
}

#[repr(C)]
struct DrmZoclSyncBo {
    handle: u32,
    dir: u32,
    offset: u64,
    size: u64,
}

#[repr(C)]
struct DrmZoclInfoBo {
    handle: u32,
    flags: u32,
    size: u64,
    paddr: u64,
}

#[repr(C)]
struct DrmGemClose {
    handle: u32,
    pad: u32,
}

const DMA_HEAP_IOCTL_ALLOC: libc::c_ulong = 0xC018_4800; // _IOWR('H', 0x00, 24)
const DMA_BUF_IOCTL_SYNC: libc::c_ulong = 0x4008_6200; // _IOW('b', 0x00, 8)
const DMA_BUF_SYNC_READ: u64 = 1 << 0;
const DMA_BUF_SYNC_WRITE: u64 = 1 << 1;
const DMA_BUF_SYNC_START: u64 = 0 << 2;
const DMA_BUF_SYNC_END: u64 = 1 << 2;

#[repr(C)]
struct DmaHeapAllocationData {
    len: u64,
    fd: u32,
    fd_flags: u32,
    heap_flags: u64,
}

#[inline(always)]
fn dma_barrier() {
    fence(Ordering::SeqCst);
    #[cfg(target_arch = "aarch64")]
    unsafe {
        std::arch::asm!("dsb sy", options(nostack, preserves_flags));
    }
}

// ---------------------------------------------------------------------------
// Safe Volatile `/dev/mem` MMIO Region
// ---------------------------------------------------------------------------
pub struct MmioRegion {
    ptr: NonNull<u8>,
    len: usize,
}

unsafe impl Send for MmioRegion {}

impl MmioRegion {
    pub fn open(phys_base: u64, len: usize) -> Result<Self, String> {
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_SYNC)
            .open("/dev/mem")
            .map_err(|e| format!("open /dev/mem for 0x{phys_base:08X}: {e}"))?;
        let raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                f.as_raw_fd(),
                phys_base as libc::off_t,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(format!(
                "mmap 0x{phys_base:08X} ({len} B) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let ptr = NonNull::new(raw as *mut u8).ok_or("null mmap pointer")?;
        Ok(Self { ptr, len })
    }

    #[inline]
    pub fn read32(&self, byte_offset: usize) -> u32 {
        assert!(byte_offset + 4 <= self.len && (byte_offset & 3) == 0);
        unsafe { ptr::read_volatile(self.ptr.as_ptr().add(byte_offset) as *const u32) }
    }

    #[inline]
    pub fn write32(&self, byte_offset: usize, val: u32) {
        assert!(byte_offset + 4 <= self.len && (byte_offset & 3) == 0);
        unsafe { ptr::write_volatile(self.ptr.as_ptr().add(byte_offset) as *mut u32, val) }
    }
}

impl Drop for MmioRegion {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.ptr.as_ptr() as *mut libc::c_void, self.len);
        }
    }
}

// ---------------------------------------------------------------------------
// Physically Contiguous, Cache-Coherent DMA Buffer
// ---------------------------------------------------------------------------
enum DmaBacking {
    /// `/dev/udmabuf*` opened with `O_SYNC` (non-cacheable contiguous CMA).
    Udmabuf { _fd: File },
    /// Xilinx XRT ZOCL (`/dev/dri/renderD128`) CMA Buffer Object with kernel sync ioctl.
    Zocl { fd: File, handle: u32 },
    /// Linux 5.15 `/dev/dma_heap/*` CMA dmabuf with `DMA_BUF_IOCTL_SYNC`.
    DmaHeap { dmabuf_fd: File },
}

pub struct DmaBuffer {
    ptr: NonNull<u8>,
    len: usize,
    phys_addr: u64,
    backing: DmaBacking,
}

unsafe impl Send for DmaBuffer {}

fn cache_bytes(bytes: usize) -> usize {
    bytes.next_multiple_of(64)
}

impl DmaBuffer {
    /// Allocate a physically contiguous, DMA-coherent buffer for `ps_dma` / `wan_dma`:
    /// 1. `/dev/udmabuf*` (`O_SYNC` uncached CMA)
    /// 2. Xilinx XRT ZOCL `/dev/dri/renderD128` (`DRM_IOCTL_ZOCL_CREATE_BO` CMA + `SYNC_BO`)
    /// 3. Linux `/dev/dma_heap/{linux,cma,reserved}` (`DMA_HEAP_IOCTL_ALLOC` + `DMA_BUF_IOCTL_SYNC`)
    pub fn allocate(size: usize, udmabuf_index: Option<usize>) -> Result<Self, String> {
        let aligned = (size + 4095) & !4095;
        if let Some(idx) = udmabuf_index {
            if let Ok(buf) = Self::open_udmabuf(idx, aligned) {
                return Ok(buf);
            }
        } else {
            for idx in 0..8 {
                if let Ok(buf) = Self::open_udmabuf(idx, aligned) {
                    return Ok(buf);
                }
            }
        }

        if let Ok(buf) = Self::alloc_zocl(aligned) {
            return Ok(buf);
        }

        for heap in [
            "/dev/dma_heap/linux,cma",
            "/dev/dma_heap/reserved",
            "/dev/dma_heap/cma",
        ] {
            if let Ok(buf) = Self::alloc_dma_heap(heap, aligned) {
                return Ok(buf);
            }
        }

        // Refuse unsafe non-coherent anonymous / HugeTLB mappings on non-coherent AXI HP ports.
        Err(format!(
            "cannot allocate {aligned} B coherent CMA buffer: none of /dev/udmabuf*, /dev/dri/renderD128 (ZOCL), or /dev/dma_heap/* succeeded"
        ))
    }

    fn open_udmabuf(index: usize, need_len: usize) -> Result<Self, String> {
        let name = format!("udmabuf{index}");
        let dev_path = format!("/dev/{name}");
        if !Path::new(&dev_path).exists() {
            return Err(format!("{dev_path} not found"));
        }
        let pa_txt = fs::read_to_string(format!("/sys/class/u-dma-buf/{name}/phys_addr"))
            .map_err(|e| e.to_string())?;
        let phys_addr = u64::from_str_radix(pa_txt.trim().trim_start_matches("0x"), 16)
            .map_err(|e| e.to_string())?;
        let sz_txt = fs::read_to_string(format!("/sys/class/u-dma-buf/{name}/size"))
            .map_err(|e| e.to_string())?;
        let avail: usize = sz_txt.trim().parse().map_err(|_| "bad udmabuf size")?;
        if avail < need_len {
            return Err(format!("{name} size {avail} < {need_len}"));
        }
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_SYNC)
            .open(&dev_path)
            .map_err(|e| e.to_string())?;
        let raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                need_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                f.as_raw_fd(),
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(format!("mmap {dev_path} failed"));
        }
        let ptr = NonNull::new(raw as *mut u8).ok_or("null udmabuf ptr")?;
        Ok(Self {
            ptr,
            len: need_len,
            phys_addr,
            backing: DmaBacking::Udmabuf { _fd: f },
        })
    }

    fn alloc_zocl(aligned: usize) -> Result<Self, String> {
        let dev = "/dev/dri/renderD128";
        if !Path::new(dev).exists() {
            return Err("ZOCL /dev/dri/renderD128 absent".into());
        }
        let fd = OpenOptions::new()
            .read(true)
            .write(true)
            .open(dev)
            .map_err(|e| format!("open {dev}: {e}"))?;

        let mut create = DrmZoclCreateBo {
            size: aligned as u64,
            handle: 0,
            flags: 0, // contiguous uncached CMA
        };
        let rc = unsafe { libc::ioctl(fd.as_raw_fd(), DRM_IOCTL_ZOCL_CREATE_BO as _, &mut create) };
        if rc < 0 {
            return Err(format!("ZOCL CREATE_BO failed: {}", std::io::Error::last_os_error()));
        }

        let mut info = DrmZoclInfoBo {
            handle: create.handle,
            flags: 0,
            size: 0,
            paddr: 0,
        };
        if unsafe { libc::ioctl(fd.as_raw_fd(), DRM_IOCTL_ZOCL_INFO_BO as _, &mut info) } < 0
            || info.paddr == 0
        {
            let mut cl = DrmGemClose { handle: create.handle, pad: 0 };
            unsafe { libc::ioctl(fd.as_raw_fd(), DRM_IOCTL_GEM_CLOSE as _, &mut cl); }
            return Err(format!("ZOCL INFO_BO failed: {}", std::io::Error::last_os_error()));
        }

        let mut map = DrmZoclMapBo {
            handle: create.handle,
            pad: 0,
            offset: 0,
        };
        if unsafe { libc::ioctl(fd.as_raw_fd(), DRM_IOCTL_ZOCL_MAP_BO as _, &mut map) } < 0 {
            let mut cl = DrmGemClose { handle: create.handle, pad: 0 };
            unsafe { libc::ioctl(fd.as_raw_fd(), DRM_IOCTL_GEM_CLOSE as _, &mut cl); }
            return Err(format!("ZOCL MAP_BO failed: {}", std::io::Error::last_os_error()));
        }

        let raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                aligned,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                map.offset as libc::off_t,
            )
        };
        if raw == libc::MAP_FAILED {
            let mut cl = DrmGemClose { handle: create.handle, pad: 0 };
            unsafe { libc::ioctl(fd.as_raw_fd(), DRM_IOCTL_GEM_CLOSE as _, &mut cl); }
            return Err(format!("ZOCL mmap failed: {}", std::io::Error::last_os_error()));
        }
        unsafe { ptr::write_bytes(raw as *mut u8, 0, aligned); }
        let ptr = NonNull::new(raw as *mut u8).ok_or("null ZOCL ptr")?;
        let buf = Self {
            ptr,
            len: aligned,
            phys_addr: info.paddr,
            backing: DmaBacking::Zocl {
                fd,
                handle: create.handle,
            },
        };
        buf.sync_for_device(aligned)?;
        Ok(buf)
    }

    fn alloc_dma_heap(heap_path: &str, aligned: usize) -> Result<Self, String> {
        if !Path::new(heap_path).exists() {
            return Err(format!("{heap_path} absent"));
        }
        let hfd = OpenOptions::new()
            .read(true)
            .write(true)
            .open(heap_path)
            .map_err(|e| format!("open {heap_path}: {e}"))?;
        let mut req = DmaHeapAllocationData {
            len: aligned as u64,
            fd: 0,
            fd_flags: (libc::O_RDWR | libc::O_CLOEXEC) as u32,
            heap_flags: 0,
        };
        if unsafe { libc::ioctl(hfd.as_raw_fd(), DMA_HEAP_IOCTL_ALLOC as _, &mut req) } < 0 {
            return Err(format!("DMA_HEAP_IOCTL_ALLOC failed: {}", std::io::Error::last_os_error()));
        }
        let dmabuf_fd = unsafe { File::from_raw_fd(req.fd as RawFd) };
        let raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                aligned,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                dmabuf_fd.as_raw_fd(),
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(format!("dmabuf mmap failed: {}", std::io::Error::last_os_error()));
        }
        let mut buf = Self {
            ptr: NonNull::new(raw.cast()).ok_or("null dmabuf ptr")?,
            len: aligned,
            phys_addr: 0,
            backing: DmaBacking::DmaHeap { dmabuf_fd },
        };
        buf.begin_cpu_write()?;
        buf.as_mut_slice().fill(0);
        buf.sync_for_device(aligned)?;
        buf.phys_addr = verify_contiguous_phys(raw as usize, aligned)?;
        Ok(buf)
    }

    pub fn phys_addr(&self) -> u64 {
        self.phys_addr
    }

    pub fn backend_name(&self) -> &'static str {
        match self.backing {
            DmaBacking::Udmabuf { .. } => "udmabuf-osync",
            DmaBacking::Zocl { .. } => "zocl-cma",
            DmaBacking::DmaHeap { .. } => "dma-heap-cma",
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }

    fn heap_sync(&self, flags: u64) -> Result<(), String> {
        if let DmaBacking::DmaHeap { dmabuf_fd } = &self.backing {
            loop {
                if unsafe { libc::ioctl(dmabuf_fd.as_raw_fd(), DMA_BUF_IOCTL_SYNC as _, &flags) } == 0 {
                    break;
                }
                let e = std::io::Error::last_os_error();
                if !matches!(e.raw_os_error(), Some(libc::EAGAIN | libc::EINTR)) {
                    return Err(format!("DMA_BUF_IOCTL_SYNC flags={flags}: {e}"));
                }
            }
        }
        Ok(())
    }

    fn sync_range(&self, bytes: usize, dir: u32) -> Result<(), String> {
        assert!(bytes <= self.len);
        let n = cache_bytes(bytes);
        dma_barrier();
        match &self.backing {
            DmaBacking::Zocl { fd, handle } if n != 0 => {
                let mut s = DrmZoclSyncBo { handle: *handle, dir, offset: 0, size: n as u64 };
                if unsafe { libc::ioctl(fd.as_raw_fd(), DRM_IOCTL_ZOCL_SYNC_BO as _, &mut s) } < 0 {
                    return Err(format!("ZOCL SYNC_BO dir={dir}: {}", std::io::Error::last_os_error()));
                }
            }
            // The Linux CMA heap syncs mapped attachments. Direct physical-address
            // DMA has none. Clean to PoC on TX and invalidate clean, read-only RX
            // lines after completion. Initial zeroing was cleaned before first arm.
            #[cfg(target_arch = "aarch64")]
            DmaBacking::DmaHeap { .. } => unsafe {
                for off in (0..n).step_by(64) {
                    std::arch::asm!("dc civac, {}", in(reg) self.ptr.as_ptr().add(off), options(nostack));
                }
            },
            _ => {}
        }
        dma_barrier();
        Ok(())
    }

    pub fn begin_cpu_write(&self) -> Result<(), String> {
        self.heap_sync(DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE)
    }

    pub fn sync_for_device(&self, bytes: usize) -> Result<(), String> {
        self.sync_range(bytes, DRM_ZOCL_SYNC_BO_TO_DEVICE)?;
        self.heap_sync(DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE)
    }

    pub fn sync_for_cpu(&self, bytes: usize) -> Result<(), String> {
        self.heap_sync(DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ)?;
        self.sync_range(bytes, DRM_ZOCL_SYNC_BO_FROM_DEVICE)
    }

    /// RX never dirties cache lines. Only a matching READ end belongs here.
    pub fn end_cpu_read(&self) -> Result<(), String> {
        self.heap_sync(DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ)?;
        dma_barrier();
        Ok(())
    }
}

impl Drop for DmaBuffer {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.ptr.as_ptr() as *mut libc::c_void, self.len);
        }
        if let DmaBacking::Zocl { ref fd, handle } = self.backing {
            let mut cl = DrmGemClose { handle, pad: 0 };
            unsafe { libc::ioctl(fd.as_raw_fd(), DRM_IOCTL_GEM_CLOSE as _, &mut cl); }
        }
    }
}

fn verify_contiguous_phys(va: usize, len: usize) -> Result<u64, String> {
    use std::io::{Read, Seek, SeekFrom};
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    let n_pages = (len + page_size - 1) / page_size;
    let vpn0 = va / page_size;
    let mut f = fs::File::open("/proc/self/pagemap").map_err(|e| format!("pagemap: {e}"))?;
    f.seek(SeekFrom::Start((vpn0 * 8) as u64))
        .map_err(|e| e.to_string())?;
    let mut pfns = Vec::with_capacity(n_pages);
    for _ in 0..n_pages {
        let mut buf = [0u8; 8];
        f.read_exact(&mut buf).map_err(|e| e.to_string())?;
        let entry = u64::from_le_bytes(buf);
        if (entry & (1u64 << 63)) == 0 {
            return Err("DMA page not present".into());
        }
        pfns.push(entry & ((1u64 << 55) - 1));
    }
    check_pfns_contiguous(&pfns)?;
    Ok(pfns[0] * (page_size as u64) + (va % page_size) as u64)
}

pub fn check_pfns_contiguous(pfns: &[u64]) -> Result<(), String> {
    if pfns.is_empty() || pfns[0] == 0 {
        return Err("empty or zero PFN".into());
    }
    for i in 1..pfns.len() {
        if pfns[i] != pfns[0] + i as u64 {
            return Err(format!(
                "DMA pages are NOT physically contiguous at page {i}: PFN 0x{:X} != 0x{:X}",
                pfns[i],
                pfns[0] + i as u64
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Xilinx `axi_dma:7.1` Direct Register Mode Engine (PG021)
// ---------------------------------------------------------------------------
pub struct AxiDma {
    regs: MmioRegion,
}

struct PendingTx {
    start: Instant,
    slow_sr: Option<u32>,
}

impl PendingTx {
    fn new() -> Self {
        Self { start: Instant::now(), slow_sr: None }
    }

    fn observe(&mut self, sr: u32, slow_us: u64, bound_us: u64) -> Option<Mm2sEnd> {
        if sr & DMA_SR_ERR_MASK != 0 { return Some(Mm2sEnd::ErrorBit(sr)); }
        if sr & DMA_SR_IDLE != 0 { return Some(Mm2sEnd::Idle); }
        let us = self.start.elapsed().as_micros() as u64;
        if us > bound_us { return Some(Mm2sEnd::PastBound(sr)); }
        if us > slow_us { self.slow_sr.get_or_insert(sr); }
        None
    }
}

impl AxiDma {
    pub fn open(phys_base: u64) -> Result<Self, String> {
        let regs = MmioRegion::open(phys_base, MMIO_SPAN)?;
        let dma = Self { regs };
        dma.reset_and_start()?;
        Ok(dma)
    }

    pub fn reset_and_start(&self) -> Result<(), String> {
        self.regs.write32(DMA_MM2S_DMACR, DMA_CR_RESET);
        self.regs.write32(DMA_S2MM_DMACR, DMA_CR_RESET);
        let t0 = Instant::now();
        while (self.regs.read32(DMA_MM2S_DMACR) & DMA_CR_RESET) != 0
            || (self.regs.read32(DMA_S2MM_DMACR) & DMA_CR_RESET) != 0
        {
            if t0.elapsed() > Duration::from_millis(50) {
                return Err("AXI DMA reset timeout".into());
            }
        }
        self.regs.write32(DMA_MM2S_DMACR, DMA_CR_RS);
        self.regs.write32(DMA_S2MM_DMACR, DMA_CR_RS);
        Ok(())
    }

    pub fn mm2s_kick(&self, phys_addr: u64, length: u32) -> Result<(), String> {
        if length == 0 {
            return Err("zero-length MM2S transfer".into());
        }
        self.regs.write32(DMA_MM2S_DMASR, DMA_SR_IOC_IRQ | DMA_SR_ERR_MASK);
        self.regs.write32(DMA_MM2S_SA, (phys_addr & 0xFFFF_FFFF) as u32);
        self.regs.write32(DMA_MM2S_SA_MSB, (phys_addr >> 32) as u32);
        dma_barrier();
        self.regs.write32(DMA_MM2S_LENGTH, length);
        Ok(())
    }

    pub fn mm2s_poll_idle(&self) -> Result<bool, String> {
        let sr = self.regs.read32(DMA_MM2S_DMASR);
        if (sr & DMA_SR_ERR_MASK) != 0 {
            return Err(format!("AXI DMA MM2S error SR=0x{sr:08X}"));
        }
        Ok((sr & DMA_SR_IDLE) != 0)
    }

    /// Wait for one record's transfer: the status word if it was still running at `slow_us`, and
    /// how it ended. A transfer is never cut before `bound_us` unless an error bit is set.
    pub fn mm2s_wait_record(&self, slow_us: u64, bound_us: u64) -> (Option<u32>, Mm2sEnd) {
        let mut tx = PendingTx::new();
        loop {
            if let Some(end) = tx.observe(self.regs.read32(DMA_MM2S_DMASR), slow_us, bound_us) {
                return (tx.slow_sr, end);
            }
            std::hint::spin_loop();
        }
    }

    pub fn mm2s_wait_idle(&self, timeout_us: u64) -> Result<(), String> {
        let deadline = Duration::from_micros(timeout_us.max(1000));
        let t0 = Instant::now();
        loop {
            let sr = self.regs.read32(DMA_MM2S_DMASR);
            if (sr & DMA_SR_ERR_MASK) != 0 {
                return Err(format!("AXI DMA MM2S error SR=0x{sr:08X}"));
            }
            if (sr & DMA_SR_IDLE) != 0 {
                return Ok(());
            }
            if t0.elapsed() > deadline {
                return Err(format!("AXI DMA MM2S timeout SR=0x{sr:08X}"));
            }
            std::hint::spin_loop();
        }
    }

    pub fn s2mm_arm(&self, phys_addr: u64, max_len: u32) {
        self.regs.write32(DMA_S2MM_DMASR, DMA_SR_IOC_IRQ | DMA_SR_ERR_MASK);
        self.regs.write32(DMA_S2MM_DA, (phys_addr & 0xFFFF_FFFF) as u32);
        self.regs.write32(DMA_S2MM_DA_MSB, (phys_addr >> 32) as u32);
        dma_barrier();
        self.regs.write32(DMA_S2MM_LENGTH, max_len);
    }

    pub fn s2mm_poll(&self) -> Result<Option<usize>, String> {
        let sr = self.regs.read32(DMA_S2MM_DMASR);
        if (sr & DMA_SR_ERR_MASK) != 0 {
            return Err(format!("AXI DMA S2MM error SR=0x{sr:08X}"));
        }
        if (sr & DMA_SR_IDLE) == 0 {
            return Ok(None);
        }
        let rx_len = self.regs.read32(DMA_S2MM_LENGTH) as usize;
        self.regs.write32(DMA_S2MM_DMASR, DMA_SR_IOC_IRQ);
        Ok(Some(rx_len))
    }
}

// ---------------------------------------------------------------------------
// Polled Xilinx `axi_iic:2.1` (PG090) & Renesas 8A34001 ClockMatrix DCO Codec
// ---------------------------------------------------------------------------
pub fn encode_dpll_wr_freq(ppb: f64, reserved_byte5: u8) -> Result<[u8; 6], String> {
    if !ppb.is_finite() || ppb.abs() > CLOCKMATRIX_MAX_ADJ_PPB {
        return Err(format!(
            "ClockMatrix DCO {ppb} ppb out of +/-{CLOCKMATRIX_MAX_ADJ_PPB} range"
        ));
    }
    let scale = (1u64 << 53) as f64 / 1e9;
    let raw_i = (ppb * scale).round() as i64;
    let min_i = -(1i64 << 41);
    let max_i = (1i64 << 41) - 1;
    let clamped = raw_i.clamp(min_i, max_i);
    let mask42 = (1u64 << 42) - 1;
    let u = (clamped as u64) & mask42;
    Ok([
        (u & 0xFF) as u8,
        ((u >> 8) & 0xFF) as u8,
        ((u >> 16) & 0xFF) as u8,
        ((u >> 24) & 0xFF) as u8,
        ((u >> 32) & 0xFF) as u8,
        (((u >> 40) & 0x03) as u8) | (reserved_byte5 & 0xFC),
    ])
}

pub fn decode_dpll_wr_freq(raw: &[u8; 6]) -> f64 {
    let mut u = 0u64;
    for (i, &b) in raw.iter().enumerate() {
        let masked = if i == 5 { b & 0x03 } else { b };
        u |= (masked as u64) << (8 * i);
    }
    let signed = if (u & (1u64 << 41)) != 0 {
        (u as i64) - (1i64 << 42)
    } else {
        u as i64
    };
    (signed as f64) * (1e9 / ((1u64 << 53) as f64))
}

pub struct AxiIicClockMatrix {
    mmio: MmioRegion,
    pub address: u8,
}

impl AxiIicClockMatrix {
    pub fn open(address: u8) -> Result<Self, String> {
        let mmio = MmioRegion::open(BASE_CLOCKMATRIX_IIC, MMIO_SPAN)?;
        let dev = Self { mmio, address };
        dev.reset();
        Ok(dev)
    }

    pub fn reset(&self) {
        self.mmio.write32(IIC_SOFTR, 0x0A);
        self.mmio.write32(IIC_RX_PIRQ, 0x0F);
        self.mmio.write32(IIC_CR, IIC_CR_TXFIFO_RST);
        self.mmio.write32(IIC_CR, IIC_CR_EN);
        let isr = self.mmio.read32(IIC_ISR);
        if isr != 0 {
            self.mmio.write32(IIC_ISR, isr);
        }
    }

    fn wait_sr(&self, mask: u32, want: u32, check_err: bool) -> Result<(), String> {
        let t0 = Instant::now();
        loop {
            if check_err && (self.mmio.read32(IIC_ISR) & IIC_ISR_ERR) != 0 {
                return Err(format!("AXI IIC error ISR=0x{:08X}", self.mmio.read32(IIC_ISR)));
            }
            if (self.mmio.read32(IIC_SR) & mask) == want {
                return Ok(());
            }
            if t0.elapsed() > Duration::from_millis(200) {
                return Err("AXI IIC timeout".into());
            }
        }
    }

    pub fn write_raw(&self, payload: &[u8]) -> Result<(), String> {
        self.wait_sr(IIC_SR_BB, 0, false)?;
        let isr = self.mmio.read32(IIC_ISR);
        if isr != 0 {
            self.mmio.write32(IIC_ISR, isr);
        }
        self.mmio.write32(IIC_TX_FIFO, IIC_TX_START | (u32::from(self.address) << 1));
        for (i, &b) in payload.iter().enumerate() {
            self.wait_sr(IIC_SR_TX_FULL, 0, true)?;
            let flags = if i + 1 == payload.len() { IIC_TX_STOP } else { 0 };
            self.mmio.write32(IIC_TX_FIFO, flags | u32::from(b));
        }
        self.wait_sr(IIC_SR_TX_EMPTY | IIC_SR_BB, IIC_SR_TX_EMPTY, true)
    }

    pub fn read_raw(&self, offset: u8, count: u8) -> Result<Vec<u8>, String> {
        self.wait_sr(IIC_SR_BB, 0, false)?;
        let isr = self.mmio.read32(IIC_ISR);
        if isr != 0 {
            self.mmio.write32(IIC_ISR, isr);
        }
        self.mmio.write32(IIC_TX_FIFO, IIC_TX_START | (u32::from(self.address) << 1));
        self.mmio.write32(IIC_TX_FIFO, u32::from(offset));
        self.mmio.write32(IIC_TX_FIFO, IIC_TX_START | (u32::from(self.address) << 1) | 1);
        self.mmio.write32(IIC_TX_FIFO, IIC_TX_STOP | u32::from(count));
        let mut out = Vec::with_capacity(count as usize);
        for _ in 0..count {
            self.wait_sr(IIC_SR_RX_EMPTY, 0, true)?;
            out.push((self.mmio.read32(IIC_RX_FIFO) & 0xFF) as u8);
        }
        self.wait_sr(IIC_SR_BB, 0, true)?;
        Ok(out)
    }

    pub fn select_page(&self, addr: u16) -> Result<(), String> {
        self.write_raw(&[0xFC, 0x00, (addr >> 8) as u8, 0x10, 0x20])
    }

    pub fn read_reg(&self, addr: u16, count: u8) -> Result<Vec<u8>, String> {
        self.select_page(addr)?;
        self.read_raw((addr & 0xFF) as u8, count)
    }

    pub fn write_reg(&self, addr: u16, data: &[u8]) -> Result<(), String> {
        self.select_page(addr)?;
        let mut buf = Vec::with_capacity(1 + data.len());
        buf.push((addr & 0xFF) as u8);
        buf.extend_from_slice(data);
        self.write_raw(&buf)
    }

    pub fn probe_status(&self, dpll: u8) -> ClockMatrixStatus {
        let mut st = ClockMatrixStatus {
            detected: false,
            address: self.address,
            dpll,
            ..Default::default()
        };
        let fw = match self.read_reg(0xC024, 3) {
            Ok(v) => v,
            Err(e) => {
                self.reset();
                st.error = Some(e);
                return st;
            }
        };
        let prod = match self.read_reg(0xC032, 2) {
            Ok(v) => v,
            Err(e) => {
                self.reset();
                st.error = Some(e);
                return st;
            }
        };
        let prod_id = u16::from_le_bytes([prod[0], prod[1]]);
        if prod_id == 0x0000 || prod_id == 0xFFFF {
            st.error = Some(format!("unexpected product ID 0x{prod_id:04X}"));
            return st;
        }
        st.detected = true;
        st.product_id = Some(format!("0x{prod_id:04X}"));
        st.firmware = Some(format!("{}.{}.{}", fw[0], fw[1], fw[2]));
        let dco_addr = CLOCKMATRIX_DCO_ADDR_BASE.wrapping_add(8u16 * u16::from(dpll.min(7)));
        if let Ok(raw) = self.read_reg(dco_addr, 6) {
            if let Ok(arr) = <[u8; 6]>::try_from(raw.as_slice()) {
                st.dco_ppb = Some(decode_dpll_wr_freq(&arr));
            }
        }
        st
    }

    pub fn set_dco_ppb(&self, dpll: u8, ppb: f64) -> Result<ClockMatrixStatus, String> {
        let dco_addr = CLOCKMATRIX_DCO_ADDR_BASE.wrapping_add(8u16 * u16::from(dpll.min(7)));
        let before = self.read_reg(dco_addr, 6)?;
        let encoded = encode_dpll_wr_freq(ppb, before[5])?;
        self.write_reg(dco_addr, &encoded)?;
        Ok(self.probe_status(dpll))
    }
}

// ---------------------------------------------------------------------------
// RFSoC 4x2 PL MMIO Control Bank (`0xA004_0000` .. `0xA011_0000`)
// ---------------------------------------------------------------------------
pub struct PlControlBank {
    pub phy_gpio: MmioRegion,
    pub tx_gpio: MmioRegion,
    pub rx_gpio: MmioRegion,
    pub ap_cfg: MmioRegion,
    pub pps_gpio: MmioRegion,
    pub eth_csr: MmioRegion,
    pub tx1_gpio: MmioRegion,
    pub rx1_gpio: MmioRegion,
    pub mlo_cfg: MmioRegion,
    pub crypto_fifo: Option<MmioRegion>,
    last_crypto_status: CryptoStatusDecoded,
    /// ABI rev >= 2: `(phy_status2_gpio, rx_cfg_gpio)`; never mapped on an older radio.
    pub rev2: Option<(MmioRegion, MmioRegion)>,
    pub rfdc_ctrl: RfdcController,
    pub rfdc_diag: RfdcDiag,
    pub link0_enabled: bool,
    pub link1_enabled: bool,
    pub bssid: [u8; 6],
    pub cca_l0: u16,
    pub cca_l1: u16,
    pub sifs_us: f64,
    pub tdd_en: bool,
    pub dsss_1m_rx_enabled: bool,
    pub ctrl_gpio_val: u32,
    pub mlo_cfg_val: u32,
    pub crypto_v11: bool,
    pub fastpath_v11: bool,
    pub psdu_64k: bool,
    pub crypto_pn_sn: bool,
    pub rx_verified: bool,
    pub rx_mark_ignores_busy: bool,
    pub phy_abi_rev: u8,
    pub clock_source: String,
    pub bitfile: String,
}

impl PlControlBank {
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        bssid: [u8; 6],
        link0_enabled: bool,
        link1_enabled: bool,
        mlo_mode_hw: u8,
        npca_en: bool,
        cca_l0: u16,
        cca_l1: u16,
        sifs_us: f64,
        tdd_en: bool,
        csma_en: bool,
        csma_cw_exp: u8,
        csi_en: bool,
        hw_dedup: bool,
        obss_pd_en: bool,
        tx_pwr_backoff_db: u8,
        ll_preempt: bool,
        dsss_1m_rx_enabled: bool,
        bss_color: u8,
        clock_source: String,
        bitfile: String,
        rev2_blocks: bool,
        rfdc_diag: RfdcDiag,
    ) -> Result<Self, String> {
        let phy_gpio = MmioRegion::open(BASE_PHY_GPIO, MMIO_SPAN)?;
        let tx_gpio = MmioRegion::open(BASE_TX_GPIO, MMIO_SPAN)?;
        let rx_gpio = MmioRegion::open(BASE_RX_GPIO, MMIO_SPAN)?;
        let ap_cfg = MmioRegion::open(BASE_AP_CFG, MMIO_SPAN)?;
        let pps_gpio = MmioRegion::open(BASE_PPS_GPIO, MMIO_SPAN)?;
        let eth_csr = MmioRegion::open(BASE_ETH_CSR, MMIO_SPAN)?;
        let tx1_gpio = MmioRegion::open(BASE_TX1_GPIO, MMIO_SPAN)?;
        let rx1_gpio = MmioRegion::open(BASE_RX1_GPIO, MMIO_SPAN)?;
        let mlo_cfg = MmioRegion::open(BASE_MLO_CFG, MMIO_SPAN)?;
        let crypto_fifo = MmioRegion::open(BASE_CRYPTO, MMIO_SPAN).ok();

        if let Some(ref cf) = crypto_fifo {
            cf.write32(FIFO_TDFR, 0xA5);
            cf.write32(FIFO_RDFR, 0xA5);
            cf.write32(FIFO_ISR, 0xFFFF_FFFF);
        }

        // Symmetrically gate Link 0 and Link 1 TX/RX radio paths at boot (0x0 = stopped + FIR reset)
        if link0_enabled {
            for &val in &[0x0u32, 0x2, 0x3] {
                tx_gpio.write32(GPIO_DATA, val);
                rx_gpio.write32(GPIO_DATA, val);
            }
        } else {
            tx_gpio.write32(GPIO_DATA, 0x0);
            rx_gpio.write32(GPIO_DATA, 0x0);
        }
        if link1_enabled {
            for &val in &[0x0u32, 0x2, 0x3] {
                tx1_gpio.write32(GPIO_DATA, val);
                rx1_gpio.write32(GPIO_DATA, val);
            }
        } else {
            tx1_gpio.write32(GPIO_DATA, 0x0);
            rx1_gpio.write32(GPIO_DATA, 0x0);
        }

        // Standalone RFSoC 4x2 v7+/v10: ps_dma/wan_dma hardwired;
        // mlo_cfg[13]=DSSS_DIS, [26]=L0_DIS, [27]=L1_DIS, [30:28]=SIFS_L1_TRIM
        let mut mlo_cfg_val = Wifi8MloMeta::pack(
            mlo_mode_hw & 0x3,
            ll_preempt,
            obss_pd_en,
            0x0F,
            tx_pwr_backoff_db,
            0,
            npca_en,
            bss_color,
            !hw_dedup,
            csma_en,
            csi_en,
            csma_cw_exp,
            true, // standalone_dma = 1
        )
        .0;
        if !dsss_1m_rx_enabled {
            mlo_cfg_val |= MLO_CFG_DSSS_DIS;
        }
        if !link0_enabled {
            mlo_cfg_val |= MLO_CFG_L0_DIS;
        }
        if !link1_enabled {
            mlo_cfg_val |= MLO_CFG_L1_DIS;
        }
        let ctrl_gpio_val = pack_ctrl_gpio(
            true,
            true,
            true,
            tdd_en,
            true, // eth_100g_en = 1 -> routes RX/CSI through ps_dma S2MM
            cca_l1,
            false,
            false,
            false,
            sifs_us,
            false,
            false,
        );
        let mac_lo = u32::from_le_bytes([bssid[0], bssid[1], bssid[2], bssid[3]]);
        let mac_hi = u16::from_le_bytes([bssid[4], bssid[5]]);
        ap_cfg.write32(GPIO_DATA, mac_lo);
        ap_cfg.write32(GPIO2_DATA, (u32::from(cca_l0) << 16) | u32::from(mac_hi));
        mlo_cfg.write32(GPIO_DATA, mlo_cfg_val);
        phy_gpio.write32(GPIO_DATA, ctrl_gpio_val);
        let phy_st_init = unpack_phy_status(phy_gpio.read32(GPIO2_DATA));
        let crypto_v11 = phy_st_init.crypto_v11;
        let fastpath_v11 = phy_st_init.fastpath_v11;
        let psdu_64k = phy_st_init.psdu_64k;
        let crypto_pn_sn = phy_st_init.crypto_pn_sn;
        let rx_verified = phy_st_init.rx_verified;
        let rx_mark_ignores_busy = phy_st_init.rx_mark_ignores_busy;
        let phy_abi_rev = phy_st_init.phy_abi_rev;
        // A block is touched only when the bitstream's own address map has it (a revision alone
        // does not say which blocks a build decodes).
        let rev2 = if phy_abi_rev >= 2 && rev2_blocks {
            Some((
                MmioRegion::open(phy2::BASE_PHY_STATUS2_GPIO, MMIO_SPAN)?,
                MmioRegion::open(phy2::BASE_RX_CFG_GPIO, MMIO_SPAN)?,
            ))
        } else {
            None
        };
        if phy_abi_rev >= 2 && !rev2_blocks {
            eprintln!("[swifi] WARN: ABI rev {phy_abi_rev} but the bitstream's address map lacks the revision-2 blocks: they are not used");
        }
        eprintln!(
            "[swifi] PL phy_status ABI rev={} · crypto_v11={} · fastpath_v11={} · psdu_64k={} · crypto_pn_sn={} · rx_verified={} · rx_mark_ignores_busy={}",
            phy_abi_rev, crypto_v11, fastpath_v11, psdu_64k, crypto_pn_sn, rx_verified, rx_mark_ignores_busy
        );

        Ok(Self {
            phy_gpio,
            tx_gpio,
            rx_gpio,
            ap_cfg,
            pps_gpio,
            eth_csr,
            tx1_gpio,
            rx1_gpio,
            mlo_cfg,
            crypto_fifo,
            last_crypto_status: CryptoStatusDecoded::default(),
            rev2,
            rfdc_ctrl: RfdcController::new(bitfile.clone()),
            rfdc_diag,
            link0_enabled,
            link1_enabled,
            bssid,
            cca_l0,
            cca_l1,
            sifs_us,
            tdd_en,
            dsss_1m_rx_enabled,
            ctrl_gpio_val,
            mlo_cfg_val,
            crypto_v11,
            fastpath_v11,
            psdu_64k,
            crypto_pn_sn,
            rx_verified,
            rx_mark_ignores_busy,
            phy_abi_rev,
            clock_source,
            bitfile,
        })
    }

    pub fn read_eth_csr(&self) -> EthCsr {
        EthCsr {
            link_up: (self.eth_csr.read32(0x00) & 1) != 0,
            rx_frames: self.eth_csr.read32(0x04),
            rx_drops: self.eth_csr.read32(0x08),
            tx_frames: self.eth_csr.read32(0x0C),
        }
    }

    pub fn snapshot(&self, has_ps_dma: bool, has_wan_dma: bool) -> MmioSnapshot {
        let phy_st = self.phy_gpio.read32(GPIO2_DATA);
        let mlo_st = self.mlo_cfg.read32(GPIO2_DATA);
        let ap_lo = self.ap_cfg.read32(GPIO_DATA);
        let ap_hi = self.ap_cfg.read32(GPIO2_DATA);
        let pps = unpack_pps_status(self.pps_gpio.read32(GPIO_DATA), self.pps_gpio.read32(GPIO2_DATA));
        MmioSnapshot {
            reachable: true,
            source: "local-mmio".into(),
            phy_ctrl: Some(format!("0x{:08X}", self.ctrl_gpio_val)),
            phy_status: Some(format!("0x{phy_st:08X}")),
            phy_status_decoded: Some(unpack_phy_status(phy_st)),
            ap_cfg_lo: Some(format!("0x{ap_lo:08X}")),
            ap_cfg_hi: Some(format!("0x{ap_hi:08X}")),
            mlo_cfg: Some(format!("0x{:08X}", self.mlo_cfg_val)),
            mlo_status: Some(format!("0x{mlo_st:08X}")),
            mlo_status_decoded: Some(unpack_mlo_status(mlo_st)),
            eth_csr: self.read_eth_csr(),
            // Snapshots (including metrics) must never consume another poller's samples.
            crypto_status: self.last_crypto_status,
            pps_status: pps,
            tx0_gpio: Some(format!("0x{:08X}", self.tx_gpio.read32(GPIO_DATA))),
            rx0_gpio: Some(format!("0x{:08X}", self.rx_gpio.read32(GPIO_DATA))),
            tx1_gpio: Some(format!("0x{:08X}", self.tx1_gpio.read32(GPIO_DATA))),
            rx1_gpio: Some(format!("0x{:08X}", self.rx1_gpio.read32(GPIO_DATA))),
            link0_enabled: self.link0_enabled,
            link1_enabled: self.link1_enabled,
            mlo_mode_hw: (self.mlo_cfg_val & 0x3) as u8,
            bss_color: ((self.mlo_cfg_val >> 20) & 0x3F) as u8,
            npca_en: ((self.mlo_cfg_val >> 14) & 1) != 0,
            rfdc: self.rfdc_diag.clone(),
            cca_l0: self.cca_l0,
            cca_l1: self.cca_l1,
            sifs_us: self.sifs_us,
            sifs_l1_trim_half_us: unpack_sifs_l1_trim_bits(self.mlo_cfg_val),
            effective_sifs_l0_us: effective_sifs_us(self.sifs_us, unpack_sifs_l1_trim_bits(self.mlo_cfg_val)).0,
            effective_sifs_l1_us: effective_sifs_us(self.sifs_us, unpack_sifs_l1_trim_bits(self.mlo_cfg_val)).1,
            tdd_switch: self.tdd_en,
            dedup_en: (self.mlo_cfg_val & MLO_CFG_DEDUP_DIS) == 0,
            standalone_dma: (self.mlo_cfg_val & MLO_CFG_STANDALONE_DMA) != 0,
            has_ps_dma,
            has_wan_dma,
            csma_en: (self.mlo_cfg_val & MLO_CFG_CSMA_EN) != 0,
            csma_cw_exp: ((self.mlo_cfg_val >> MLO_CFG_CSMA_CW_SHIFT) & 0x7) as u8,
            csi_en: (self.mlo_cfg_val & MLO_CFG_CSI_EN) != 0,
            obss_pd_en: ((self.mlo_cfg_val >> 3) & 1) != 0,
            tx_pwr_backoff_db: ((self.mlo_cfg_val >> 8) & 0xF) as u8,
            ll_preempt: ((self.mlo_cfg_val >> 2) & 1) != 0,
            dsss_1m_rx_enabled: (self.mlo_cfg_val & MLO_CFG_DSSS_DIS) == 0,
            clock_source: self.clock_source.clone(),
            bitfile: self.bitfile.clone(),
        }
    }

    pub fn update_ctrl(&mut self, p: &HwCtrlPatch) {
        // Coordinated PL link disable/enable quiesce (`P0-3b`):
        // - On disable: assert `MLO_CFG_L0_DIS`/`MLO_CFG_L1_DIS` FIRST so PL mutes new TX/RX/HW-ACK/BA
        //   triggers, wait 200 us for any in-flight PL strobe/AXI beat to drain, THEN gate `tx/rx_gpio = 0x0`.
        // - On enable: bring `tx/rx_gpio` up (`0x0 -> 0x2 -> 0x3`) FIRST while still muted, THEN clear
        //   `MLO_CFG_L0_DIS`/`MLO_CFG_L1_DIS` in the final `mlo_cfg` write below.
        let disabling_l0 = p.link0_enabled == Some(false) && self.link0_enabled;
        let disabling_l1 = p.link1_enabled == Some(false) && self.link1_enabled;
        if disabling_l0 || disabling_l1 {
            if disabling_l0 {
                self.link0_enabled = false;
                self.mlo_cfg_val |= MLO_CFG_L0_DIS;
            }
            if disabling_l1 {
                self.link1_enabled = false;
                self.mlo_cfg_val |= MLO_CFG_L1_DIS;
            }
            self.mlo_cfg.write32(GPIO_DATA, self.mlo_cfg_val);
            std::thread::sleep(Duration::from_micros(200));
            if disabling_l0 {
                self.tx_gpio.write32(GPIO_DATA, 0x0);
                self.rx_gpio.write32(GPIO_DATA, 0x0);
            }
            if disabling_l1 {
                self.tx1_gpio.write32(GPIO_DATA, 0x0);
                self.rx1_gpio.write32(GPIO_DATA, 0x0);
            }
        }
        if let Some(en) = p.link0_enabled {
            self.link0_enabled = en;
            if en {
                for &v in &[0x0u32, 0x2, 0x3] {
                    self.tx_gpio.write32(GPIO_DATA, v);
                    self.rx_gpio.write32(GPIO_DATA, v);
                }
            } else if !disabling_l0 {
                self.tx_gpio.write32(GPIO_DATA, 0x0);
                self.rx_gpio.write32(GPIO_DATA, 0x0);
            }
        }
        if let Some(en) = p.link1_enabled {
            self.link1_enabled = en;
            if en {
                for &v in &[0x0u32, 0x2, 0x3] {
                    self.tx1_gpio.write32(GPIO_DATA, v);
                    self.rx1_gpio.write32(GPIO_DATA, v);
                }
            } else if !disabling_l1 {
                self.tx1_gpio.write32(GPIO_DATA, 0x0);
                self.rx1_gpio.write32(GPIO_DATA, 0x0);
            }
        }
        if let Some(v) = p.cca_l0 {
            self.cca_l0 = v;
            let mac_hi = u16::from_le_bytes([self.bssid[4], self.bssid[5]]);
            self.ap_cfg.write32(GPIO2_DATA, (u32::from(self.cca_l0) << 16) | u32::from(mac_hi));
        }
        if let Some(v) = p.cca_l1 { self.cca_l1 = v; }
        if let Some(v) = p.sifs_us { self.sifs_us = v.clamp(0.0, 31.5); }
        if let Some(v) = p.tdd_en { self.tdd_en = v; }
        if let Some(v) = p.dsss_1m_rx_enabled { self.dsss_1m_rx_enabled = v; }

        let mut mlo = self.mlo_cfg_val | MLO_CFG_STANDALONE_DMA;
        mlo = if self.link0_enabled { mlo & !MLO_CFG_L0_DIS } else { mlo | MLO_CFG_L0_DIS };
        mlo = if self.link1_enabled { mlo & !MLO_CFG_L1_DIS } else { mlo | MLO_CFG_L1_DIS };
        if let Some(trim) = p.sifs_l1_trim_half_us {
            mlo = (mlo & !MLO_CFG_SIFS_L1_TRIM_MASK) | pack_sifs_l1_trim_bits(trim);
        }
        if let Some(v) = p.mlo_mode {
            mlo = (mlo & !0x3) | u32::from(v & 0x3);
        }
        if let Some(v) = p.bss_color {
            mlo = (mlo & !(0x3F << 20)) | (u32::from(v & 0x3F) << 20);
        }
        if let Some(v) = p.npca_en {
            mlo = if v { mlo | (1 << 14) } else { mlo & !(1 << 14) };
        }
        if let Some(v) = p.dsss_1m_rx_enabled {
            self.dsss_1m_rx_enabled = v;
            mlo = if v { mlo & !MLO_CFG_DSSS_DIS } else { mlo | MLO_CFG_DSSS_DIS };
        }
        if let Some(v) = p.hw_dedup { mlo = if v { mlo & !MLO_CFG_DEDUP_DIS } else { mlo | MLO_CFG_DEDUP_DIS }; }
        if let Some(v) = p.csma_en { mlo = if v { mlo | MLO_CFG_CSMA_EN } else { mlo & !MLO_CFG_CSMA_EN }; }
        if let Some(v) = p.csma_cw_exp {
            mlo = (mlo & !MLO_CFG_CSMA_CW_MASK) | (u32::from(v.min(7)) << MLO_CFG_CSMA_CW_SHIFT);
        }
        if let Some(v) = p.csi_en { mlo = if v { mlo | MLO_CFG_CSI_EN } else { mlo & !MLO_CFG_CSI_EN }; }
        if let Some(v) = p.obss_pd_en { mlo = if v { mlo | (1 << 3) } else { mlo & !(1 << 3) }; }
        if let Some(v) = p.tx_pwr_backoff_db {
            mlo = (mlo & !(0xF << 8)) | (u32::from(v.min(15)) << 8);
        }
        if let Some(v) = p.ll_preempt { mlo = if v { mlo | (1 << 2) } else { mlo & !(1 << 2) }; }
        if mlo != self.mlo_cfg_val {
            self.mlo_cfg_val = mlo;
            self.mlo_cfg.write32(GPIO_DATA, self.mlo_cfg_val);
        }
        let dedup_bit = (self.ctrl_gpio_val & CTRL_DEDUP_FLUSH) != 0;
        let keep_abort = p.keep_abort.unwrap_or((self.ctrl_gpio_val & CTRL_KEEP_ABORT) != 0);
        self.ctrl_gpio_val = pack_ctrl_gpio(
            true, true, true, self.tdd_en, true, self.cca_l1, keep_abort, false, false,
            self.sifs_us, dedup_bit, false,
        );
        self.phy_gpio.write32(GPIO_DATA, self.ctrl_gpio_val);
    }

    pub fn record_rfdc_diag(&mut self, link_id: u8, p: &RfdcLinkPatch) {
        let lid = if link_id == 1 { 1 } else { 0 };
        if let Some(v) = p.vop_ua {
            if lid == 1 { self.rfdc_diag.vop_l1 = Some(v); } else { self.rfdc_diag.vop_l0 = Some(v); }
        }
        if let Some(g) = p.qmc_gain {
            if lid == 1 { self.rfdc_diag.qmc_l1 = Some(g); } else { self.rfdc_diag.qmc_l0 = Some(g); }
        }
        if let Some(d) = p.dsa_db {
            if lid == 1 { self.rfdc_diag.dsa_l1 = Some(d); } else { self.rfdc_diag.dsa_l0 = Some(d); }
        }
        if lid == 0 {
            if let Some(ch) = p.primary_ch { self.rfdc_diag.primary_ch = ch; }
            if let Some(cc) = p.center_ch { self.rfdc_diag.center_ch = cc; }
            if let Some(bw) = p.bw_mhz { self.rfdc_diag.bw_mhz = bw; }
        }
    }

    pub fn update_rfdc(&mut self, link_id: u8, p: &RfdcLinkPatch) -> Result<RfdcDiag, String> {
        let lid = if link_id == 1 { 1 } else { 0 };
        if let Some(v) = p.vop_ua {
            if v > MAX_RFDC_VOP_UA {
                return Err(format!("RFDC VOP {v} exceeds {MAX_RFDC_VOP_UA}"));
            }
        }
        if let Some(g) = p.qmc_gain {
            if !(0.0..=2.0).contains(&g) {
                return Err(format!("RFDC QMC gain {g} out of range 0..2"));
            }
        }
        if let Some(d) = p.dsa_db {
            if !(0.0..=27.0).contains(&d) {
                return Err(format!("RFDC DSA {d} out of range 0..27"));
            }
        }
        self.rfdc_ctrl.tune_link(lid, p.clone())?;
        self.record_rfdc_diag(lid, p);
        Ok(self.rfdc_diag.clone())
    }

    pub fn flush_dedup(&mut self) {
        self.ctrl_gpio_val ^= CTRL_DEDUP_FLUSH;
        self.phy_gpio.write32(GPIO_DATA, self.ctrl_gpio_val);
    }

    pub fn soft_reset(&mut self, target: &str) -> Result<serde_json::Value, String> {
        let t = target.trim().to_ascii_lowercase();
        let mut actions = Vec::new();
        match t.as_str() {
            "rx0" | "all" if self.link0_enabled => {
                for &v in &[0x0u32, 0x2, 0x3] {
                    self.rx_gpio.write32(GPIO_DATA, v);
                    thread::sleep(Duration::from_millis(2));
                }
                actions.push("rx0_gpio_rearmed");
            }
            _ => {}
        }
        if (t == "rx1" || t == "all") && self.link1_enabled {
            for &v in &[0x0u32, 0x2, 0x3] {
                self.rx1_gpio.write32(GPIO_DATA, v);
                thread::sleep(Duration::from_millis(2));
            }
            actions.push("rx1_gpio_rearmed");
        }
        if t == "eth_tx" || t == "all" {
            self.phy_gpio.write32(GPIO_DATA, self.ctrl_gpio_val | CTRL_ETH_TX_RESET);
            thread::sleep(Duration::from_millis(2));
            self.phy_gpio.write32(GPIO_DATA, self.ctrl_gpio_val & !CTRL_ETH_TX_RESET);
            actions.push("eth_tx_reset_pulsed");
        }
        if t == "dedup_flush" || t == "all" {
            self.flush_dedup();
            actions.push("dedup_flushed");
        }
        if actions.is_empty() {
            return Err(format!("unknown soft_reset target: {target}"));
        }
        Ok(serde_json::json!({"ok": true, "target": t, "actions": actions}))
    }
}

// ---------------------------------------------------------------------------
// `Wan100gBridge`: Background `wan_dma` (`0xA013_0000`) <-> Linux `wan100g` TAP
// ---------------------------------------------------------------------------
struct WanCounters {
    tx_frames: AtomicU64,
    rx_frames: AtomicU64,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    tx_drops: AtomicU64,
    rx_drops: AtomicU64,
}

/// Zero-pad short IEEE 802.3 Ethernet frames (e.g., 42 B ARP) to the 60-byte
/// minimum payload size (64 B on wire after CMAC appends 4 B FCS) before `wan_dma` MM2S.
#[inline]
pub fn pad_eth_min_frame(src: &[u8], dst: &mut [u8]) -> usize {
    let wire_len = src.len().max(60).min(dst.len());
    let copy_n = src.len().min(wire_len);
    dst[..copy_n].copy_from_slice(&src[..copy_n]);
    if wire_len > copy_n {
        dst[copy_n..wire_len].fill(0);
    }
    wire_len
}

/// In-place zero-pad for zero-copy TAP reads directly into a DMA TX buffer.
#[inline]
pub fn pad_eth_min_frame_in_place(buf: &mut [u8], len: usize) -> usize {
    let wire_len = len.max(60).min(buf.len());
    if wire_len > len {
        buf[len..wire_len].fill(0);
    }
    wire_len
}

pub struct Wan100gBridge {
    pub iface: String,
    stop: Arc<AtomicBool>,
    counters: Arc<WanCounters>,
    /// Headers of the TCP / UDP packets moved, `(to_wan, header)`: the fast path learns
    /// connections from them. Bounded; the bridge never waits for the reader.
    heads: Receiver<(bool, L4Head)>,
    thread: Option<JoinHandle<()>>,
}

impl Wan100gBridge {
    pub fn start(iface: &str) -> Result<Self, String> {
        let tap = TapDevice::open_wan(iface)?;
        let dma = AxiDma::open(BASE_WAN_DMA)?;
        // Double-buffered (ping-pong) CMA pools overlap DMA transfers with TAP syscalls
        // and eliminate the intermediate `tap_pkt` copy.
        let mut tx_bufs = [
            DmaBuffer::allocate(DMA_WAN_BUF_BYTES, Some(2))?,
            DmaBuffer::allocate(DMA_WAN_BUF_BYTES, Some(5))?,
        ];
        let rx_bufs = [
            DmaBuffer::allocate(DMA_WAN_BUF_BYTES, Some(3))?,
            DmaBuffer::allocate(DMA_WAN_BUF_BYTES, Some(6))?,
        ];
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let counters = Arc::new(WanCounters {
            tx_frames: AtomicU64::new(0),
            rx_frames: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            tx_drops: AtomicU64::new(0),
            rx_drops: AtomicU64::new(0),
        });
        let cnt_c = Arc::clone(&counters);
        // !HEURISTIC!: 1024 headers cover several ms at line rate between two main-loop passes.
        let (heads_tx, heads) = sync_channel::<(bool, L4Head)>(1024);
        dma.s2mm_arm(rx_bufs[0].phys_addr(), WAN_FRAME as u32);

        let handle = thread::Builder::new()
            .name(format!("swifi-{iface}"))
            .spawn(move || {
                let mut tx_cur = 0usize;
                let mut tx_in_flight = false;
                let mut rx_cur = 0usize;
                let mut idle_spins: u32 = 0;

                let recover_dma = |dma: &AxiDma, rx_bufs: &[DmaBuffer; 2], rx_cur: usize, tx_in_flight: &mut bool| {
                    *tx_in_flight = false;
                    let _ = dma.reset_and_start();
                    dma.s2mm_arm(rx_bufs[rx_cur].phys_addr(), WAN_FRAME as u32);
                };

                while !stop_c.load(Ordering::Relaxed) {
                    let mut activity = false;
                    // Drain up to 64 Ethernet frames from Linux `wan100g` TAP -> `wan_dma` MM2S
                    // using zero-copy reads into ping-pong DMA buffers overlapped with prior MM2S.
                    for _ in 0..64 {
                        if tx_bufs[tx_cur].begin_cpu_write().is_err() {
                            cnt_c.tx_drops.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                        let read_res = tap.read_wan(tx_bufs[tx_cur].as_mut_slice());
                        match read_res {
                            Ok(Some(n)) => {
                                if let Some(h) = L4Head::parse(&tx_bufs[tx_cur].as_slice()[..n]) {
                                    let _ = heads_tx.try_send((true, h));
                                }
                                let wire_len =
                                    pad_eth_min_frame_in_place(tx_bufs[tx_cur].as_mut_slice(), n);
                                let sync_ok = tx_bufs[tx_cur].sync_for_device(wire_len);
                                if tx_in_flight {
                                    if dma.mm2s_wait_idle(5000).is_err() {
                                        cnt_c.tx_drops.fetch_add(1, Ordering::Relaxed);
                                        recover_dma(&dma, &rx_bufs, rx_cur, &mut tx_in_flight);
                                        activity = true;
                                        continue;
                                    }
                                    tx_in_flight = false;
                                }
                                let kick_res = sync_ok.and_then(|()| {
                                    dma.mm2s_kick(tx_bufs[tx_cur].phys_addr(), wire_len as u32)
                                });
                                if kick_res.is_ok() {
                                    tx_in_flight = true;
                                    tx_cur ^= 1;
                                    cnt_c.tx_frames.fetch_add(1, Ordering::Relaxed);
                                    cnt_c.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                                } else {
                                    cnt_c.tx_drops.fetch_add(1, Ordering::Relaxed);
                                    recover_dma(&dma, &rx_bufs, rx_cur, &mut tx_in_flight);
                                }
                                activity = true;
                            }
                            _ => {
                                if read_res.is_err() { cnt_c.tx_drops.fetch_add(1, Ordering::Relaxed); }
                                tx_bufs[tx_cur].sync_for_device(0).expect("WAN TX ownership");
                                // Complete any pending overlapped MM2S cleanly when TAP queue empties
                                if tx_in_flight {
                                    match dma.mm2s_poll_idle() {
                                        Ok(true) => tx_in_flight = false,
                                        Ok(false) => {}
                                        Err(_) => {
                                            cnt_c.tx_drops.fetch_add(1, Ordering::Relaxed);
                                            recover_dma(&dma, &rx_bufs, rx_cur, &mut tx_in_flight);
                                        }
                                    }
                                }
                                break;
                            }
                        }
                    }

                    // Poll up to 64 completed Ethernet frames from `wan_dma` S2MM -> `wan100g` TAP,
                    // re-arming the alternate ping-pong S2MM buffer BEFORE `tap.write_nonblock()`.
                    for _ in 0..64 {
                        match dma.s2mm_poll() {
                            Ok(Some(rx_n)) => {
                                let done = rx_cur;
                                let next = rx_cur ^ 1;
                                dma.s2mm_arm(rx_bufs[next].phys_addr(), WAN_FRAME as u32);
                                rx_cur = next;

                                let n = rx_n.min(WAN_FRAME);
                                if rx_bufs[done].sync_for_cpu(n).is_ok() {
                                    if (14..=WAN_FRAME).contains(&rx_n) {
                                        if let Some(h) = L4Head::parse(&rx_bufs[done].as_slice()[..n]) {
                                            let _ = heads_tx.try_send((false, h));
                                        }
                                        if tap.write_nonblock(&rx_bufs[done].as_slice()[..n]) == Ok(n) {
                                            cnt_c.rx_frames.fetch_add(1, Ordering::Relaxed);
                                            cnt_c.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                                        } else {
                                            cnt_c.rx_drops.fetch_add(1, Ordering::Relaxed);
                                        }
                                        activity = true;
                                    }
                                    rx_bufs[done].end_cpu_read().expect("WAN RX ownership");
                                } else {
                                    cnt_c.rx_drops.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            Ok(None) => break,
                            Err(_) => {
                                recover_dma(&dma, &rx_bufs, rx_cur, &mut tx_in_flight);
                                break;
                            }
                        }
                    }
                    if activity {
                        idle_spins = 0;
                    } else if idle_spins < 200 {
                        // !HEURISTIC!: Brief spin avoids 250 us sleep stalls during TCP ACK/burst
                        // micro-gaps on 100GbE WAN while keeping idle CPU usage minimal.
                        idle_spins += 1;
                        std::hint::spin_loop();
                    } else {
                        thread::sleep(Duration::from_micros(20));
                    }
                }
                if tx_in_flight {
                    let _ = dma.mm2s_wait_idle(5000);
                }
                dma.reset_and_start().expect("WAN DMA shutdown");
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            iface: iface.to_string(),
            stop,
            counters,
            heads,
            thread: Some(handle),
        })
    }

    pub fn stats(&self, link_up: bool) -> WanStats {
        WanStats {
            iface: self.iface.clone(),
            active: !self.stop.load(Ordering::Relaxed),
            link_up,
            native_rust_dma: true,
            fastpath_c: true,
            tx_frames: self.counters.tx_frames.load(Ordering::Relaxed),
            rx_frames: self.counters.rx_frames.load(Ordering::Relaxed),
            tx_bytes: self.counters.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.counters.rx_bytes.load(Ordering::Relaxed),
            tx_drops: self.counters.tx_drops.load(Ordering::Relaxed),
            rx_drops: self.counters.rx_drops.load(Ordering::Relaxed),
        }
    }
}

impl Drop for Wan100gBridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

// ---------------------------------------------------------------------------
// StandaloneDmaHal (`ps_dma` @ 0xA012_0000 + `wan_dma` @ 0xA013_0000)
// ---------------------------------------------------------------------------
pub struct StandaloneDmaHal {
    pub ctrl: PlControlBank,
    dma: AxiDma,
    tx_bufs: [DmaBuffer; 2],
    tx_next: usize,
    pending_tx: Option<PendingTx>,
    rx_bufs: [DmaBuffer; 2],
    rx_cur: usize,
    wan_bridge: Option<Wan100gBridge>,
    src_mac: [u8; 6],
    seq: u16,
    tx_path: TxPathStatus,
}

impl StandaloneDmaHal {
    pub fn open(
        ctrl: PlControlBank,
        wan_iface: Option<&str>,
        require_wan_bridge: bool,
    ) -> Result<Self, String> {
        let dma = AxiDma::open(BASE_PS_DMA)?;
        let tx_bufs = [
            DmaBuffer::allocate(DMA_PS_BUF_BYTES, Some(0))?,
            DmaBuffer::allocate(DMA_PS_BUF_BYTES, Some(7))?,
        ];
        let rx_bufs = [
            DmaBuffer::allocate(DMA_PS_BUF_BYTES, Some(1))?,
            DmaBuffer::allocate(DMA_PS_BUF_BYTES, Some(4))?,
        ];
        eprintln!(
            "[swifi] ps_dma CMA allocated ({}, tx=0x{:X}/0x{:X}, rx0=0x{:X}, rx1=0x{:X})",
            tx_bufs[0].backend_name(),
            tx_bufs[0].phys_addr(), tx_bufs[1].phys_addr(),
            rx_bufs[0].phys_addr(),
            rx_bufs[1].phys_addr()
        );
        let wan_bridge = match wan_iface {
            Some(ifc) if !ifc.is_empty() => match Wan100gBridge::start(ifc) {
                Ok(b) => Some(b),
                Err(e) if require_wan_bridge => {
                    return Err(format!("100GbE WAN bridge ({ifc}) startup failed: {e}"));
                }
                Err(e) => {
                    eprintln!("[swifi] warn: optional standby 100GbE bridge ({ifc}) unavailable: {e}");
                    None
                }
            },
            _ if require_wan_bridge => {
                return Err("wan_port='100g' selected but wan_100g_iface is empty".into());
            }
            _ => None,
        };
        dma.s2mm_arm(rx_bufs[0].phys_addr(), DMA_PS_BUF_BYTES as u32);
        let src_mac = ctrl.bssid;
        Ok(Self {
            ctrl,
            dma,
            tx_bufs,
            tx_next: 0,
            pending_tx: None,
            rx_bufs,
            rx_cur: 0,
            wan_bridge,
            src_mac,
            seq: 0,
            tx_path: TxPathStatus::default(),
        })
    }

    fn recover_dma(&mut self) {
        self.dma.reset_and_start().expect("PS DMA reset before buffer reuse");
        self.pending_tx = None;
        self.dma
            .s2mm_arm(self.rx_bufs[self.rx_cur].phys_addr(), DMA_PS_BUF_BYTES as u32);
    }

    /// Zero-allocation `0x8958` TX directly into the coherent CMA TX buffer.
    fn send_0x8958_parts(&mut self, hdr: &EthMloHeader, payload: &[u8]) -> Result<(), String> {
        let buf = &mut self.tx_bufs[self.tx_next];
        buf.begin_cpu_write()?;
        let packed = hdr.pack_frame_into(payload, buf.as_mut_slice());
        buf.sync_for_device(packed.as_ref().copied().unwrap_or(0))?;
        let n = packed?;
        let addr = buf.phys_addr();
        self.finish_tx(true)?;
        self.dma.mm2s_kick(addr, n as u32)?;
        self.pending_tx = Some(PendingTx::new());
        self.tx_next ^= 1;
        // Control callers rely on key/slot installation having completed.
        if hdr.direction != ETH_DIR_TX { self.finish_tx(true)?; }
        Ok(())
    }

    fn finish_tx(&mut self, wait: bool) -> Result<(), String> {
        let Some(tx) = &mut self.pending_tx else { return Ok(()) };
        let end = loop {
            let sr = self.dma.regs.read32(DMA_MM2S_DMASR);
            if let Some(end) = tx.observe(sr, TX_RECORD_SLOW_US, TX_RECORD_WAIT_BOUND_US) {
                break end;
            }
            if !wait { return Ok(()); }
            std::hint::spin_loop();
        };
        let slow_sr = tx.slow_sr;
        self.pending_tx = None;
        let reset = self.tx_path.record(slow_sr, end);
        if slow_sr.is_some() || reset {
            eprintln!("[swifi] record path: {}", self.tx_path.last_event.as_deref().unwrap_or(""));
        }
        if !reset {
            return Ok(());
        }
        self.recover_dma();
        Err(self.tx_path.last_event.clone().unwrap_or_default())
    }

    fn send_command(&mut self, dir: u8, word0: u32, words: &[u32]) -> Result<(), String> {
        let hdr = command_header(self.src_mac, self.seq, dir, word0, words);
        self.seq = self.seq.wrapping_add(1);
        self.send_0x8958_parts(&hdr, &command_bytes(words))
    }
}

impl Drop for StandaloneDmaHal {
    fn drop(&mut self) {
        let _ = self.finish_tx(true);
        // Retire the armed S2MM before the mappings go away.
        self.dma.reset_and_start().expect("PS DMA shutdown");
    }
}

impl DataPlane for StandaloneDmaHal {
    fn tx_frame(&mut self, payload: &[u8], params: &TxParams) -> Result<(), String> {
        let link_id = ((params.mlo_meta >> 12) & 0x3) as u8;
        if (link_id == 0 && !self.ctrl.link0_enabled) || (link_id == 1 && !self.ctrl.link1_enabled) {
            return Err(format!("link {link_id} is disabled"));
        }
        let psdu_len = payload.len() + params.psdu_extra_bytes + if params.append_fcs { 4 } else { 0 };
        let pl_cap = if link_id == 0 && self.ctrl.psdu_64k {
            MAX_PL_PSDU_BYTES_64K
        } else {
            MAX_PL_PSDU_BYTES
        };
        let c = Wifi8Ctrl::try_pack_cap(
            psdu_len, params.fmt, params.rate_idx, params.gi_idx, params.ldpc2x,
            params.bss_color, true, params.append_fcs, params.scram_seed, 0, params.bw,
            false, 0, params.sta_id, pl_cap,
        )?;
        let pay_u16 = u16::try_from(payload.len())
            .map_err(|_| format!("fronthaul payload {} B exceeds u16::MAX", payload.len()))?;
        let hdr = EthMloHeader {
            dst_mac: BROADCAST_MAC,
            src_mac: self.src_mac,
            version: ETH_MLO_VERSION,
            direction: ETH_DIR_TX,
            link_id,
            word0: c.word0,
            word1: c.word1,
            mlo_meta: params.mlo_meta,
            payload_len: pay_u16,
            frame_seq: self.seq,
        };
        self.seq = self.seq.wrapping_add(1);
        self.send_0x8958_parts(&hdr, payload)
    }

    fn poll_rx(&mut self) -> Option<RxEvent> {
        self.poll_rx_reuse(&mut Vec::new())
    }

    fn poll_rx_reuse(&mut self, scratch: &mut Vec<u8>) -> Option<RxEvent> {
        // Account even the final data transfer without blocking BA reception.
        let _ = self.finish_tx(false);
        for _ in 0..32 {
            match self.dma.s2mm_poll() {
                Ok(Some(rx_n)) => {
                    let done = self.rx_cur;
                    let next = self.rx_cur ^ 1;
                    // Re-arm alternate ping-pong S2MM buffer immediately BEFORE parsing `done`
                    self.dma
                        .s2mm_arm(self.rx_bufs[next].phys_addr(), DMA_PS_BUF_BYTES as u32);
                    self.rx_cur = next;

                    let n = rx_n.min(DMA_PS_BUF_BYTES);
                    if self.rx_bufs[done].sync_for_cpu(n).is_err() {
                        continue;
                    }
                    let ev = rx_event_reuse(&self.rx_bufs[done].as_slice()[..n], scratch);
                    self.rx_bufs[done].end_cpu_read().expect("PS RX ownership");
                    if let Some(e) = ev {
                        return Some(e);
                    }
                }
                Ok(None) => return None,
                Err(_) => {
                    self.recover_dma();
                    return None;
                }
            }
        }
        None
    }

    fn has_hw_crypto(&self) -> bool {
        true
    }

    fn has_hw_crypto_v11(&self) -> bool {
        self.ctrl.crypto_v11
    }

    fn has_hw_fastpath(&self) -> bool {
        self.ctrl.fastpath_v11
    }

    fn has_psdu_64k(&self) -> bool {
        self.ctrl.psdu_64k
    }

    fn has_crypto_pn_sn(&self) -> bool {
        self.ctrl.crypto_pn_sn
    }

    fn has_rx_verified(&self) -> bool {
        self.ctrl.rx_verified
    }

    fn has_rx_mark_ignores_busy(&self) -> bool {
        self.ctrl.rx_mark_ignores_busy
    }

    fn install_crypto_key(
        &mut self,
        cipher_id: u8,
        key_id: u8,
        tk: &[u8],
        tx_pn: u64,
        reset_pn: bool,
        rx_strip_fcs: bool,
    ) -> Result<Vec<u32>, String> {
        let words = pack_crypto_key_cmd(cipher_id, key_id, tk, tx_pn, reset_pn, rx_strip_fcs);
        self.send_command(ETH_DIR_CRYPTO_CMD, words[0], &words)?;
        Ok(words)
    }

    fn install_crypto_key_v11(
        &mut self,
        cmd: &CryptoKeyCmdV11,
        tk: &[u8],
    ) -> Result<Vec<u32>, String> {
        if !self.ctrl.crypto_v11 {
            return Err("PL bitstream lacks PHY_CAP_CRYPTO_V11 (phy_status[8]=0)".into());
        }
        assert!(cmd.protected_net.is_none() || self.ctrl.crypto_pn_sn, "NET_CFG needs PHY_CAP_CRYPTO_PN_SN");
        let words = pack_crypto_key_cmd_v11(cmd, tk);
        self.send_command(ETH_DIR_CRYPTO_CMD, words[0], &words)?;
        Ok(words)
    }

    fn send_fastpath_cmd(&mut self, word0: u32, words: &[u32]) -> Result<(), String> {
        if !self.ctrl.fastpath_v11 {
            return Err("PL bitstream lacks PHY_CAP_FASTPATH_V11 (phy_status[9]=0)".into());
        }
        self.send_command(ETH_DIR_FASTPATH_CMD, word0, words)
    }
}

impl RadioHal for StandaloneDmaHal {
    fn topology_mode(&self) -> &'static str {
        "router"
    }

    fn next_crypto_status(&mut self) -> Option<CryptoStatusDecoded> {
        let cf = self.ctrl.crypto_fifo.as_ref()?;
        if cf.read32(FIFO_RDFO) == 0 {
            return None;
        }
        let _ = cf.read32(FIFO_RLR);
        let sample = unpack_crypto_status(cf.read32(FIFO_RDFD), self.ctrl.crypto_pn_sn);
        self.ctrl.last_crypto_status = sample;
        Some(sample)
    }

    fn read_mmio_snapshot(&mut self) -> MmioSnapshot {
        self.ctrl.snapshot(true, self.wan_bridge.is_some())
    }

    fn update_ctrl(&mut self, patch: &HwCtrlPatch) -> Result<MmioSnapshot, String> {
        self.ctrl.update_ctrl(patch);
        Ok(self.read_mmio_snapshot())
    }

    fn update_rfdc(&mut self, link_id: u8, patch: &RfdcLinkPatch) -> Result<RfdcDiag, String> {
        self.ctrl.update_rfdc(link_id, patch)
    }

    fn rfdc_controller(&self) -> Option<RfdcController> {
        Some(self.ctrl.rfdc_ctrl.clone())
    }

    fn record_rfdc_diag(&mut self, link_id: u8, patch: &RfdcLinkPatch) {
        self.ctrl.record_rfdc_diag(link_id, patch);
    }

    fn soft_reset(&mut self, target: &str) -> Result<serde_json::Value, String> {
        self.ctrl.soft_reset(target)
    }

    fn flush_dedup(&mut self) {
        self.ctrl.flush_dedup();
    }

    fn tx_path_status(&self) -> TxPathStatus {
        self.tx_path.clone()
    }

    fn phy_abi_rev(&self) -> Option<u8> {
        Some(self.ctrl.phy_abi_rev)
    }

    fn read_phy_status2(&mut self) -> Option<(u32, u32)> {
        let (st, _) = self.ctrl.rev2.as_ref()?;
        Some((st.read32(phy2::GPIO_CH1_DATA as usize), st.read32(phy2::GPIO_CH2_DATA as usize)))
    }

    fn write_rx_carrier_cfg(&mut self, w: u32) -> bool {
        let Some((_, cfg)) = self.ctrl.rev2.as_ref() else { return false };
        cfg.write32(phy2::GPIO_CH1_DATA as usize, w);
        true
    }

    fn read_idle(&mut self) -> Option<Result<[u32; 10], String>> {
        let (_, cfg) = self.ctrl.rev2.as_ref()?;
        // One item per 3.2 us block: read until all ten are seen (about 32 us).
        let mut items = [None; 10];
        let t0 = Instant::now();
        while items.iter().any(Option::is_none) {
            if t0.elapsed() > Duration::from_millis(10) {
                let missing: Vec<usize> = (0..10).filter(|&i| items[i].is_none()).collect();
                return Some(Err(format!("idle readout: items {missing:?} not presented within 10 ms")));
            }
            let w = cfg.read32(phy2::GPIO_CH2_DATA as usize);
            if let Some(slot) = items.get_mut(usize::from(phy2::idle_item(w))) {
                *slot = Some(w);
            }
        }
        let v = self.ctrl.ctrl_gpio_val;
        self.ctrl.phy_gpio.write32(GPIO_DATA, v | phy2::CTRL_ENERGY_MIN_RESTART_BIT);
        self.ctrl.phy_gpio.write32(GPIO_DATA, v);
        Some(Ok(items.map(Option::unwrap)))
    }

    fn read_live_subch_busy(&mut self) -> (u8, u8) {
        // Single-register AXI-Lite MMIO read of `mlo_status_out` (`0xA011_0008`, bits [3:0] = subch_busy_l0).
        let w = self.ctrl.mlo_cfg.read32(GPIO2_DATA);
        ((w & 0xF) as u8, 0)
    }

    fn wan_stats(&mut self) -> Option<WanStats> {
        let link_up = self.ctrl.read_eth_csr().link_up;
        self.wan_bridge.as_ref().map(|w| w.stats(link_up))
    }

    fn wan_heads(&mut self, out: &mut Vec<(bool, L4Head)>) -> bool {
        let Some(b) = self.wan_bridge.as_ref() else { return false };
        out.extend(b.heads.try_iter());
        true
    }

    fn read_clock_sync(&mut self) -> ClockSyncStatus {
        let pps = unpack_pps_status(self.ctrl.pps_gpio.read32(GPIO_DATA), self.ctrl.pps_gpio.read32(GPIO2_DATA));
        let (pll1, pll2, r147, note) = match self.ctrl.rfdc_ctrl.sync_lmk_clock(None) {
            Ok(v) => v,
            Err(e) => (None, None, None, Some(e)),
        };
        let cm = match AxiIicClockMatrix::open(CLOCKMATRIX_DEFAULT_ADDR) {
            Ok(dev) => dev.probe_status(1),
            Err(e) => ClockMatrixStatus {
                detected: false,
                address: CLOCKMATRIX_DEFAULT_ADDR,
                dpll: 1,
                error: Some(e),
                ..Default::default()
            },
        };
        ClockSyncStatus {
            clock_source: self.ctrl.clock_source.clone(),
            lmk_pll1_locked: pll1,
            lmk_pll2_locked: pll2,
            lmk_reg_0147: r147,
            lmk_note: note,
            pps,
            clockmatrix: cm,
        }
    }

    fn apply_clock_sync(
        &mut self,
        clock_source: Option<&str>,
        dpll: u8,
        cm_dco_ppb: Option<f64>,
    ) -> Result<ClockSyncStatus, String> {
        let (pll1, pll2, r147, note) = if let Some(src) = clock_source {
            let res = self.ctrl.rfdc_ctrl.sync_lmk_clock(Some(src))?;
            self.ctrl.clock_source = src.to_string();
            res
        } else {
            self.ctrl.rfdc_ctrl.sync_lmk_clock(None).unwrap_or((None, None, None, None))
        };
        let cm = if let Some(ppb) = cm_dco_ppb {
            let dev = AxiIicClockMatrix::open(CLOCKMATRIX_DEFAULT_ADDR)?;
            dev.set_dco_ppb(dpll, ppb)?
        } else {
            match AxiIicClockMatrix::open(CLOCKMATRIX_DEFAULT_ADDR) {
                Ok(dev) => dev.probe_status(dpll),
                Err(e) => ClockMatrixStatus {
                    detected: false,
                    address: CLOCKMATRIX_DEFAULT_ADDR,
                    dpll,
                    error: Some(e),
                    ..Default::default()
                },
            }
        };
        let pps = unpack_pps_status(self.ctrl.pps_gpio.read32(GPIO_DATA), self.ctrl.pps_gpio.read32(GPIO2_DATA));
        Ok(ClockSyncStatus {
            clock_source: self.ctrl.clock_source.clone(),
            lmk_pll1_locked: pll1,
            lmk_pll2_locked: pll2,
            lmk_reg_0147: r147,
            lmk_note: note,
            pps,
            clockmatrix: cm,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    #[test]
    fn clockmatrix_dco_ppb_roundtrip() {
        let enc = encode_dpll_wr_freq(125.5, 0xA4).unwrap();
        assert_eq!(enc[5] & 0xFC, 0xA4);
        let dec = decode_dpll_wr_freq(&enc);
        assert!((dec - 125.5).abs() < 1e-4, "dec={dec}");
        let neg = encode_dpll_wr_freq(-12_345.25, 0x00).unwrap();
        assert!((decode_dpll_wr_freq(&neg) + 12_345.25).abs() < 1e-4);
        assert!(encode_dpll_wr_freq(30_000.0, 0).is_err());
    }

    #[test]
    fn dma_ioctl_struct_layouts_and_pfn_contiguity_guard() {
        assert_eq!(size_of::<DrmZoclCreateBo>(), 16);
        assert_eq!(size_of::<DrmZoclMapBo>(), 16);
        assert_eq!(size_of::<DrmZoclSyncBo>(), 24);
        assert_eq!(size_of::<DrmZoclInfoBo>(), 24);
        assert_eq!(size_of::<DrmGemClose>(), 8);
        assert_eq!(size_of::<DmaHeapAllocationData>(), 24);
        assert!(check_pfns_contiguous(&[0x100, 0x101, 0x102, 0x103]).is_ok());
        assert!(check_pfns_contiguous(&[0x100, 0x101, 0x105, 0x106]).is_err());
        assert!(check_pfns_contiguous(&[]).is_err());
    }

    #[test]
    fn wan_dma_short_eth_frame_pads_to_60_bytes() {
        let arp = vec![0xAAu8; 42];
        let mut out = vec![0xFFu8; 128];
        let n = pad_eth_min_frame(&arp, &mut out);
        assert_eq!(n, 60);
        assert!(out[..42].iter().all(|&b| b == 0xAA));
        assert!(out[42..60].iter().all(|&b| b == 0x00));

        let jumbo = vec![0x55u8; 100];
        let n2 = pad_eth_min_frame(&jumbo, &mut out);
        assert_eq!(n2, 100);
        assert!(out[..100].iter().all(|&b| b == 0x55));
    }
}


#[test]
fn dma_cache_sync_range() {
    for (n, rounded) in [(0,0), (32,64), (64,64), (65,128), (1514,1536), (DMA_PS_BUF_BYTES-1,DMA_PS_BUF_BYTES)] {
        assert_eq!(cache_bytes(n), rounded);
    }
}


#[test]
fn pending_dma_observes_completion_error_and_timeout_from_kick() {
    let mut tx = PendingTx::new();
    assert_eq!(tx.observe(0, u64::MAX, u64::MAX), None);
    tx.start -= Duration::from_secs(1);
    assert_eq!(tx.observe(0, 1, u64::MAX), None);
    assert_eq!(tx.slow_sr, Some(0));
    assert_eq!(tx.observe(DMA_SR_IDLE, 1, 2), Some(Mm2sEnd::Idle));
    assert_eq!(tx.observe(0, 1, 2), Some(Mm2sEnd::PastBound(0)));
    let err = DMA_SR_ERR_MASK | DMA_SR_IDLE;
    assert_eq!(tx.observe(err, 1, 2), Some(Mm2sEnd::ErrorBit(err)));
}
