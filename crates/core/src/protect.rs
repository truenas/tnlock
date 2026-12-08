// SPDX-License-Identifier: LGPL-3.0-or-later
//! Write protection of the region with protection keys (S10.8). A process
//! that turns it on takes one key and tags each region it maps with it. A
//! thread may then write a region only inside a window, which every C call
//! that touches the region opens, and may read it at any time. A stray
//! write from server code faults before it lands.
//!
//! Only x86-64 has it. Elsewhere, and under Miri, the key is never taken,
//! so every window is closed and nothing is tagged.

use std::sync::atomic::{AtomicBool, AtomicI32, Ordering::Relaxed};

/// Whether this build can take a key at all.
const SUPPORTED: bool = cfg!(all(target_arch = "x86_64", not(miri)));

/// The process's key, or -1 while protection is off. It is taken once,
/// before the process maps its first region, and never freed, because
/// pkey_free leaves other threads' rights for the key as they were. A
/// thread reaches a tagged region only through an attach or a context
/// handed to it, and either orders this store before its loads.
static KEY: AtomicI32 = AtomicI32::new(-1);

/// Set when the config asked for protection, rather than leaving it at the
/// default. Only then does a region that cannot be tagged get a warning.
static ASKED: AtomicBool = AtomicBool::new(false);

/// Set once a region could not be tagged, so that the warning comes once.
static TAG_FAILED: AtomicBool = AtomicBool::new(false);

/// The bits of PKRU that turn off all access to the pages of `key`, and
/// writes to them.
pub fn bits(key: i32) -> (u32, u32) {
    let access_off = 1u32 << (2 * key as u32);
    (access_off, access_off << 1)
}

/// A thread's rights inside a call, where it may read and write the
/// region. The bits of other keys stay as they are.
pub fn inside(rights: u32, key: i32) -> u32 {
    let (access_off, write_off) = bits(key);
    rights & !(access_off | write_off)
}

/// A thread's rights outside a call, where it may read the region but not
/// write it (S10.8). The bits of other keys stay as they are.
pub fn outside(rights: u32, key: i32) -> u32 {
    let (access_off, write_off) = bits(key);
    (rights & !access_off) | write_off
}

/// The right to write the region, from a C call's start to its return. It
/// keeps no state, since the key never changes once taken. With protection
/// off it costs a load and a branch at each end.
pub struct Window(());

impl Window {
    #[inline(always)]
    pub fn open() -> Window {
        if taken().is_some() {
            writes_on();
        }
        Window(())
    }

    /// Takes the right to write away while server code runs inside the
    /// call, as a listing's callback does, until the result drops.
    #[inline]
    pub fn suspend(&self) -> Suspended {
        if taken().is_some() {
            writes_off();
        }
        Suspended(())
    }
}

impl Drop for Window {
    #[inline(always)]
    fn drop(&mut self) {
        if taken().is_some() {
            writes_off();
        }
    }
}

/// A window's right to write, taken away until this drops.
pub struct Suspended(());

impl Drop for Suspended {
    #[inline]
    fn drop(&mut self) {
        if taken().is_some() {
            writes_on();
        }
    }
}

/// Gives this thread the right to write the key's pages. Like writes_off,
/// it reads the rights it changes rather than restoring saved ones, so a
/// nested call and a server's own keys come out as they were.
#[inline(never)]
fn writes_on() {
    let key = KEY.load(Relaxed);
    keys::wrpkru(inside(keys::rdpkru(), key));
}

/// Takes the right to write the key's pages away from this thread.
#[inline(never)]
fn writes_off() {
    let key = KEY.load(Relaxed);
    keys::wrpkru(outside(keys::rdpkru(), key));
}

/// Makes sure this thread may read the region, for a call that only reads
/// and opens no window, such as tnl_io_check's fast path. A thread that has
/// made no call since the key was taken may have no access to it, and a
/// signal handler starts with none. Writes stay off.
#[inline(always)]
pub fn allow_reads() {
    if let Some(key) = taken() {
        reads(key);
    }
}

#[inline(never)]
fn reads(key: i32) {
    let rights = keys::rdpkru();
    if rights & bits(key).0 != 0 {
        keys::wrpkru(outside(rights, key));
    }
}

/// Turns protection on for this process (S10.8). Regions mapped from then
/// on are tagged, and windows change rights. It must come before the
/// process maps its first region, and its caller makes sure it runs once.
/// `asked` says that the config asked for protection, so that a region
/// that cannot be tagged is reported. When the process cannot have
/// protection, the reason comes back and nothing changes.
pub fn enable(asked: bool) -> Result<(), &'static str> {
    ASKED.store(asked, Relaxed);
    if taken().is_some() {
        return Ok(());
    }
    let key = keys::take()?;
    KEY.store(key, Relaxed);
    Ok(())
}

/// The process's key, or None while protection is off.
#[inline(always)]
pub fn taken() -> Option<i32> {
    if !SUPPORTED {
        return None;
    }
    let key = KEY.load(Relaxed);
    (key >= 0).then_some(key)
}

/// Tags the region at `base` with the process's key, once it is mapped,
/// locked, and built or checked. A region that cannot be tagged stays
/// mapped without protection. The process says so once if its config
/// asked for protection.
pub fn tag(base: *mut u8, len: usize) {
    let Some(key) = taken() else {
        return;
    };
    if let Err(err) = keys::tag(base, len, key) {
        if ASKED.load(Relaxed) && !TAG_FAILED.swap(true, Relaxed) {
            crate::sys::warn(format_args!(
                "tnlock: a region could not be write protected ({}); this process \
                 maps it without protection",
                std::io::Error::from_raw_os_error(err)
            ));
        }
    }
}

#[cfg(all(target_arch = "x86_64", not(miri)))]
mod keys {
    /// pkey_alloc's right that turns off writes (Linux's
    /// asm-generic/mman-common.h).
    const PKEY_DISABLE_WRITE: libc::c_ulong = 0x2;

    /// This thread's rights, PKRU. Only a process that took a key runs it,
    /// since it faults where the kernel has not turned keys on.
    #[inline(always)]
    pub fn rdpkru() -> u32 {
        let rights: u32;
        // RDPKRU needs ECX 0, and clears EDX.
        unsafe {
            std::arch::asm!(
                "rdpkru",
                in("ecx") 0,
                out("eax") rights,
                out("edx") _,
                options(nomem, nostack, preserves_flags),
            )
        };
        rights
    }

    /// Sets this thread's rights. It is not `nomem`, so the compiler moves
    /// no load or store of the region across it.
    #[inline(always)]
    pub fn wrpkru(rights: u32) {
        // WRPKRU needs ECX and EDX 0.
        unsafe {
            std::arch::asm!(
                "wrpkru",
                in("eax") rights,
                in("ecx") 0,
                in("edx") 0,
                options(nostack, preserves_flags),
            )
        };
    }

    /// Takes a free key. The calling thread may read its pages but not
    /// write them.
    pub fn take() -> Result<i32, &'static str> {
        let key = unsafe { libc::syscall(libc::SYS_pkey_alloc, 0, PKEY_DISABLE_WRITE) };
        if key >= 0 {
            return Ok(key as i32);
        }
        let err = crate::sys::errno();
        // pkey_alloc gives ENOSPC both when every key is taken and when the
        // CPU or the kernel has none. OSPKE, bit 4 of ECX in CPUID leaf 7, is
        // set once the kernel has turned keys on.
        let os_has_keys = std::arch::x86_64::__get_cpuid_max(0).0 >= 7
            && std::arch::x86_64::__cpuid_count(7, 0).ecx & 1 << 4 != 0;
        if err == libc::ENOSPC && os_has_keys {
            Err("no protection key is free")
        } else {
            Err("this CPU or kernel has no protection keys")
        }
    }

    pub fn tag(base: *mut u8, len: usize, key: i32) -> Result<(), i32> {
        let prot = libc::PROT_READ | libc::PROT_WRITE;
        if unsafe { libc::syscall(libc::SYS_pkey_mprotect, base, len, prot, key) } != 0 {
            return Err(crate::sys::errno());
        }
        Ok(())
    }
}

#[cfg(not(all(target_arch = "x86_64", not(miri))))]
mod keys {
    pub fn rdpkru() -> u32 {
        0
    }

    pub fn wrpkru(_rights: u32) {}

    pub fn take() -> Result<i32, &'static str> {
        Err("tnlock has no protection keys on this architecture")
    }

    pub fn tag(_base: *mut u8, _len: usize, _key: i32) -> Result<(), i32> {
        Err(libc::ENOSYS)
    }
}
