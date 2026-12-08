// SPDX-License-Identifier: LGPL-3.0-or-later
//! Counts state by dataset. The counts for each fsid with state come from
//! a walk of the listings. Nothing on any call's path counts them. An
//! fsid's dataset is the source of the mount whose statfs gives that fsid.
//! That is a ZFS dataset, or dataset@snap for a mounted snapshot. Its
//! mount point comes with it.
//!
//! The mounts come from listmount and statmount, and statfs of their mount
//! points gives the fsids. A fanotify group tells tnlockd which mounts
//! came or went, and statmount looks up only those again (MountEvents). A
//! move lists the whole table again. Each mount is probed once, the first
//! time a path reaches it, and keeps the fsid it gave while it is in the
//! table. When an fsid's last mount goes, it is noted for tnlockd to revoke
//! its state (watch.rs). Only mounts of local types are looked at, and
//! only where the kernel's walk of the path to them passes through local
//! mounts alone (probe_order). The probe walks the path one name at a
//! time, and crosses only into the mounts that the table puts on it
//! (probe). So a mount that the table does not show yet takes it nowhere.
//! A statfs or a lookup on NFS, SMB, FUSE, 9p or Ceph can hang, and so can
//! a lookup in an autofs mount that no daemon answers. Every name and fsid
//! pair found is kept for the life of the process, so a dataset gone from
//! the table is still known by name.

use crate::api::Ctx;
use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStringExt;
use tnl_core::abi::*;
use truenas_ros::errno::Errno;
use truenas_ros::mount::{listmount, statmount, Statmount, StatmountMask, LSMT_ROOT};
pub use truenas_ros::sync_fs::fanotify::EventMask;
use truenas_ros::sync_fs::fanotify::{Fanotify, Info, InitFlags, MarkFlags};
use truenas_ros::sync_fs::OFlag;

/// A mount, as statmount gives it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mount {
    /// The unique mount id, which the kernel gives no other mount while it
    /// runs. It names the mount across listings and events.
    pub id: u64,
    pub parent: u64,
    /// The directory of its filesystem that the mount shows. It is "/"
    /// unless the mount is a bind mount of part of one.
    pub root: String,
    pub point: Vec<u8>,
    /// The type, with a FUSE subtype after a dot (fuse.sshfs).
    pub fstype: String,
    /// The source, which for ZFS is the dataset. A mount made without one
    /// has none, and a kernel before 6.14 gives none.
    pub source: Option<Vec<u8>>,
}

/// Types whose statfs and lookups answer from local state. This is an
/// allowlist. A type not named here is never touched, whether it is a
/// network type or one this list does not know yet.
const LOCAL: &[&str] = &[
    "zfs", "tmpfs", "ramfs", "devtmpfs", "rootfs", "overlay", "ext2", "ext3", "ext4", "xfs",
    "btrfs", "bcachefs", "f2fs", "vfat", "exfat", "ntfs3", "squashfs", "erofs", "iso9660", "udf",
];

pub fn is_local(fstype: &str) -> bool {
    LOCAL.contains(&fstype)
}

/// The statmount fields that a Mount holds. A kernel before 6.14 ignores
/// the subtype and the source, and gives the rest.
const FIELDS: StatmountMask = StatmountMask::MNT_BASIC
    .union(StatmountMask::MNT_ROOT)
    .union(StatmountMask::MNT_POINT)
    .union(StatmountMask::FS_TYPE)
    .union(StatmountMask::FS_SUBTYPE)
    .union(StatmountMask::SB_SOURCE);

/// Where Names finds mounts: the kernel, or a test's made-up ones.
pub trait Table {
    /// The ids of the mounts that the process's root reaches.
    fn ids(&mut self) -> std::io::Result<Vec<u64>>;
    /// Mount `id` as it is now, or None once it has left the table.
    fn stat(&mut self, id: u64) -> std::io::Result<Option<Mount>>;
}

/// The process's own mounts, from listmount and statmount.
pub struct Kernel;

impl Table for Kernel {
    fn ids(&mut self) -> std::io::Result<Vec<u64>> {
        Ok(listmount(LSMT_ROOT, false)?)
    }

    fn stat(&mut self, id: u64) -> std::io::Result<Option<Mount>> {
        match statmount(id, FIELDS) {
            Ok(found) => Ok(mount_of(found)),
            Err(Errno::ENOENT) => Ok(None),
            Err(err) => Err(err.into()),
        }
    }
}

/// The Mount of a statmount reply. A mount that the process's root does
/// not reach has no mount point, and is not in the process's table.
///
/// truenas_ros decodes the root, the type and the source as UTF-8, with a
/// replacement character for bytes that are not. The root is compared only
/// with "/", and the type only with the local types, and a replaced byte
/// matches neither. A ZFS dataset's name is ASCII, so its source comes
/// whole. Two other sources that differ only in such bytes become one name,
/// which stands for the fsids of both, as a name that several tmpfs mounts
/// share does. The mount point is opened and compared, so it comes as the
/// kernel's bytes.
fn mount_of(found: Statmount) -> Option<Mount> {
    let fstype = found.fs_type.unwrap_or_default();
    Some(Mount {
        id: found.mnt_id?,
        parent: found.mnt_parent_id?,
        root: found.mnt_root.unwrap_or_default(),
        point: found.mnt_point?.into_os_string().into_vec(),
        fstype: match found.fs_subtype {
            Some(subtype) => format!("{}.{}", fstype, subtype),
            None => fstype,
        },
        source: found.sb_source.map(String::into_bytes),
    })
}

/// The mounts whose fsid may be asked of statfs, as indexes into `mounts`
/// in the order to ask them. Whole filesystems (root "/") come before bind
/// mounts of their parts, so a bind mount never names a dataset that has a
/// mount of its own. A mount qualifies if the kernel's walk of the path to
/// its point ends in it and passes through mounts of local types alone.
pub fn probe_order<M: Borrow<Mount>>(mounts: &[M]) -> Vec<usize> {
    reach(mounts).order
}

/// The mounts that a walk reaches in a table, and whether the table places
/// a mount outside its parent's point.
struct Reach {
    order: Vec<usize>,
    /// A rename above two mounts moves both, and gives no event. A table
    /// that has looked one of them up again since has the new point for it
    /// and the old one for the other, until a listing.
    misplaced: bool,
}

/// The mounts that the kernel's walk of the path to their point ends in.
/// The walk starts in the mount at "/", and follows no mount stacked on
/// "/". At each directory below, it enters the mount there of the mount it
/// is in, and then each mount stacked on that one. Since Linux 4.11 a
/// directory of a mount has one mount on it at most. So the walk to M's
/// point stays on M's chain of parents if and only if, for each link from P
/// to C on it, no mount but C has parent P and a point among the
/// directories from P's point to C's, both included. It ends in M if
/// nothing is stacked on M. Mount ids say nothing here, since a mount moved
/// onto a directory above a newer one hides it.
fn reach<M: Borrow<Mount>>(mounts: &[M]) -> Reach {
    let mounts: Vec<&Mount> = mounts.iter().map(Borrow::borrow).collect();
    let index: HashMap<u64, usize> =
        mounts.iter().enumerate().map(|(i, mount)| (mount.id, i)).collect();
    // The mount with each parent and point, or None where the table has
    // several, as it can while events are unread.
    let mut at: HashMap<(u64, &[u8]), Option<u64>> = HashMap::with_capacity(mounts.len());
    for mount in &mounts {
        at.entry((mount.parent, mount.point.as_slice()))
            .and_modify(|one| *one = None)
            .or_insert(Some(mount.id));
    }
    // Whether a mount other than `child` has parent `parent` at `point`.
    let other_at = |parent: u64, point: &[u8], child: Option<u64>| {
        at.get(&(parent, point)).is_some_and(|&one| one.is_none() || one != child)
    };
    // Whether the walk to each mount's point enters it, before it follows a
    // mount stacked on it. Each link is checked once, from the top down.
    let mut enters: Vec<Option<bool>> = vec![None; mounts.len()];
    let mut misplaced = false;
    let mut climbed = Vec::new();
    for start in 0..mounts.len() {
        let mut current = start;
        let mut entered = loop {
            if let Some(known) = enters[current] {
                break known;
            }
            climbed.push(current);
            match index.get(&mounts[current].parent) {
                // Parent links form a tree. The bound only guards against a
                // table that lies.
                Some(&parent) if parent != current => {
                    if climbed.len() > mounts.len() {
                        break false;
                    }
                    current = parent;
                }
                // The walk starts in the mount at "/", whose parent the root
                // does not reach. Any other mount without its parent is under
                // one not looked up yet, which may be of any type.
                _ => {
                    climbed.pop();
                    let top = mounts[current].point == b"/";
                    enters[current] = Some(top);
                    break top;
                }
            }
        };
        while let Some(child) = climbed.pop() {
            let mount = mounts[child];
            let parent = mounts[index[&mount.parent]];
            entered = entered
                && is_local(&parent.fstype)
                && mount.point != b"/"
                && match directories(&parent.point, &mount.point) {
                    Some(mut passed) => {
                        !passed.any(|point| other_at(parent.id, point, Some(mount.id)))
                    }
                    None => {
                        misplaced = true;
                        false
                    }
                };
            enters[child] = Some(entered);
        }
    }
    let mut order: Vec<usize> = (0..mounts.len())
        .filter(|&i| {
            let mount = mounts[i];
            // The walk to "/" ends in the mount at "/" itself.
            let stacked = mount.point != b"/" && other_at(mount.id, &mount.point, None);
            enters[i] == Some(true) && is_local(&mount.fstype) && !stacked
        })
        .collect();
    order.sort_by_key(|&i| mounts[i].root != "/");
    Reach { order, misplaced }
}

/// The directories where a walk from a mount at point `from` to point `to`
/// looks for mounts, from `from` to `to` with both included. A walk looks
/// for none at "/". None if `to` is not at or below `from`.
fn directories<'a>(from: &[u8], to: &'a [u8]) -> Option<impl Iterator<Item = &'a [u8]>> {
    let below =
        to.starts_with(from) && (to.len() == from.len() || from == b"/" || to[from.len()] == b'/');
    if !below {
        return None;
    }
    let ends = (from.len()..to.len()).filter(|&end| to[end] == b'/').chain([to.len()]);
    Some(ends.map(|end| &to[..end]).filter(|point| !point.is_empty() && *point != b"/"))
}

/// statfs's f_fsid as one value, with val[0] low and val[1] high (S2.1).
pub fn fsid_of(fs_stat: &libc::statfs) -> u64 {
    let halves: [u32; 2] = unsafe { std::mem::transmute(fs_stat.f_fsid) };
    halves[0] as u64 | (halves[1] as u64) << 32
}

/// A probe's walk that did not end in the mount as the table has it. A name
/// on the way was a mount or a symbolic link that the table does not show,
/// a crossing landed in another mount, or a call failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unreached;

/// The fsid of the filesystem at the last mount of `chain`, which holds the
/// mounts from the mount at "/" down to it. The walk starts at "/" and
/// opens one name of the mount point at a time. It crosses into a mount
/// only at the point of a mount on the chain, and statx must then show the
/// mount that the chain has on top there. So it looks names up only in the
/// chain's mounts, which probe_order found local. It never looks one up on
/// NFS or in an autofs mount, where a lookup can wait for an answer that
/// never comes. Ok(None) is a mount whose statfs gave no fsid.
pub fn probe(chain: &[&Mount]) -> Result<Option<u64>, Unreached> {
    let (Some(first), Some(mount)) = (chain.first(), chain.last()) else {
        return Err(Unreached);
    };
    let names = names_of(&mount.point);
    // The mount that each crossing must land in, by the count of names
    // walked. It is the last of the chain's mounts at that point, the top of
    // a stack there.
    let mut landing = vec![None; names.len() + 1];
    for link in chain {
        let link_names = names_of(&link.point);
        if !names.starts_with(&link_names) {
            return Err(Unreached);
        }
        landing[link_names.len()] = Some(link.id);
    }
    // open() of "/" gives the process's root, and follows no mount stacked
    // on it.
    if landing[0] != Some(first.id) {
        return Err(Unreached);
    }
    let root = unsafe { libc::open(c"/".as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if root < 0 {
        return Err(Unreached);
    }
    let mut dir = unsafe { OwnedFd::from_raw_fd(root) };
    if mount_id(&dir) != Some(first.id) {
        return Err(Unreached);
    }
    for (walked, name) in names.iter().enumerate() {
        let crossing = landing[walked + 1];
        dir = step(&dir, name, crossing.is_some())?;
        if crossing.is_some() && mount_id(&dir) != crossing {
            return Err(Unreached);
        }
    }
    let mut fs_stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(dir.as_raw_fd(), &mut fs_stat) } != 0 {
        return Ok(None);
    }
    Ok(Some(fsid_of(&fs_stat)).filter(|&fsid| fsid != 0))
}

/// The names in mount point `point`.
fn names_of(point: &[u8]) -> Vec<&[u8]> {
    point.split(|&byte| byte == b'/').filter(|name| !name.is_empty()).collect()
}

/// Opens `name` in directory `dir` as an O_PATH descriptor. openat2 follows
/// no symbolic link, and crosses into no mount unless `cross` says to. At
/// a mount, RESOLVE_NO_XDEV fails with EXDEV and triggers nothing. Without
/// O_NOFOLLOW, a symbolic link fails with ELOOP rather than giving a
/// descriptor of the link. O_DIRECTORY would make a crossing trigger an
/// automount, such as a direct autofs mount.
fn step(dir: &OwnedFd, name: &[u8], cross: bool) -> Result<OwnedFd, Unreached> {
    if name == b"." || name == b".." {
        return Err(Unreached);
    }
    let name = std::ffi::CString::new(name).map_err(|_| Unreached)?;
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_NO_SYMLINKS
        | libc::RESOLVE_NO_MAGICLINKS
        | if cross { 0 } else { libc::RESOLVE_NO_XDEV };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.as_raw_fd(),
            name.as_ptr(),
            &how as *const libc::open_how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        return Err(Unreached);
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// The unique mount id of the mount that `fd` is in. AT_STATX_DONT_SYNC
/// keeps a network filesystem from asking its server.
fn mount_id(fd: &OwnedFd) -> Option<u64> {
    let mut file_stat: libc::statx = unsafe { std::mem::zeroed() };
    let wanted = libc::STATX_MNT_ID_UNIQUE;
    let flags = libc::AT_EMPTY_PATH | libc::AT_STATX_DONT_SYNC;
    let status =
        unsafe { libc::statx(fd.as_raw_fd(), c"".as_ptr(), flags, wanted, &mut file_stat) };
    (status == 0 && file_stat.stx_mask & wanted != 0).then_some(file_stat.stx_mnt_id)
}

pub type Prober = Box<dyn FnMut(&[&Mount]) -> Result<Option<u64>, Unreached>>;

/// Names of fsids, from the mount table. Events name the mounts that came
/// or went (attached, detached), and changed() asks for a listing of the
/// whole table. update() takes them in, probes each mount not probed
/// before, and notes the fsids that no mount gives now.
pub struct Names {
    table: Box<dyn Table>,
    probe: Prober,
    /// Whether the table is listed whole before the next answer.
    stale: bool,
    /// The mounts that events named since the last update. True means to
    /// look the mount up again, and false that it left the table.
    named: BTreeMap<u64, bool>,
    /// The table, by unique mount id, which is the order the mounts were
    /// made in.
    mounts: BTreeMap<u64, Mount>,
    /// What each mount gave when probed. A mount not probed yet has no
    /// entry.
    probed: HashMap<u64, Option<u64>>,
    /// The mount that names each fsid now. A whole filesystem's mount wins
    /// over a bind mount.
    now: HashMap<u64, u64>,
    /// The name each fsid last had.
    last: HashMap<u64, Vec<u8>>,
    /// Every pair of name and fsid ever found.
    pairs: BTreeSet<(Vec<u8>, u64)>,
    /// fsids whose last mount went since the last take_gone(), with their names.
    gone: BTreeMap<u64, Vec<u8>>,
    /// The names that fsids() last found on no mount after a listing. They
    /// are kept until the next mount event or listing (fsids).
    missed: HashSet<Vec<u8>>,
}

impl Default for Names {
    fn default() -> Self {
        Self::new()
    }
}

impl Names {
    /// Uses the process's own mounts and the real statfs.
    pub fn new() -> Names {
        Names::with(Box::new(Kernel), Box::new(probe))
    }

    pub fn with(table: Box<dyn Table>, probe: Prober) -> Names {
        Names {
            table,
            probe,
            stale: true,
            named: BTreeMap::new(),
            mounts: BTreeMap::new(),
            probed: HashMap::new(),
            now: HashMap::new(),
            last: HashMap::new(),
            pairs: BTreeSet::new(),
            gone: BTreeMap::new(),
            missed: HashSet::new(),
        }
    }

    /// Notes a change that names no mount, so the table is listed whole
    /// before the next answer.
    pub fn changed(&mut self) {
        self.stale = true;
        self.missed.clear();
    }

    /// Notes that mount `id` came, so statmount looks it up.
    pub fn attached(&mut self, id: u64) {
        self.named.insert(id, true);
        self.missed.clear();
    }

    /// Notes that mount `id` left the table. A mount that left never comes
    /// back with the same id, so it needs no statmount.
    pub fn detached(&mut self, id: u64) {
        self.named.insert(id, false);
        self.missed.clear();
    }

    /// Takes in the changes noted, probes the mounts not probed before, and
    /// notes the fsids whose last mount went (take_gone).
    pub fn update(&mut self) {
        if !self.stale {
            if self.named.is_empty() {
                return;
            }
            // A statmount that fails for another reason than the mount's
            // end leaves the table unknown, so it is listed whole.
            self.stale = !self.look_up_named();
        }
        if self.stale && !self.list() {
            return;
        }
        // settle left a first probe to a listing, because statmount failed
        // or showed a mount that is not as the table has it, a mount was
        // outside its parent's point, or a walk did not reach its mount. A
        // walk that fails again after the listing waits for the next change,
        // so a failure that a listing does not cure, such as a directory
        // that this process may not search, costs no listing at each answer.
        let unreached = self.settle();
        if (self.stale || unreached) && self.list() {
            self.settle();
        }
    }

    /// Looks up the mounts that events named again, and drops those that
    /// left. If a statmount fails, it changes nothing and returns false.
    fn look_up_named(&mut self) -> bool {
        let mut found = Vec::with_capacity(self.named.len());
        for (&id, &attached) in &self.named {
            let mount = if attached {
                match self.table.stat(id) {
                    Ok(mount) => mount,
                    Err(_) => return false,
                }
            } else {
                None
            };
            found.push((id, mount));
        }
        self.named.clear();
        for (id, mount) in found {
            self.put(id, mount);
        }
        true
    }

    /// Lists the table whole. If the listing fails or finds no mounts, it
    /// changes nothing and returns false, and the next update lists again.
    /// Every mount namespace has a root mount, so a listing without mounts
    /// went wrong, and taking it would mark every fsid gone.
    fn list(&mut self) -> bool {
        let Ok(ids) = self.table.ids() else {
            return false;
        };
        let mut listed = BTreeMap::new();
        for id in ids {
            match self.table.stat(id) {
                Ok(Some(mount)) => {
                    listed.insert(id, mount);
                }
                // The mount went after the listing.
                Ok(None) => {}
                Err(_) => return false,
            }
        }
        if listed.is_empty() {
            return false;
        }
        let left: Vec<u64> =
            self.mounts.keys().filter(|id| !listed.contains_key(id)).copied().collect();
        for id in left {
            self.put(id, None);
        }
        for (id, mount) in listed {
            self.put(id, Some(mount));
        }
        self.stale = false;
        self.named.clear();
        self.missed.clear();
        true
    }

    /// Puts mount `id` in the table as `mount`, or takes it out for None. A
    /// mount shows one filesystem for its whole life, so the fsid it gave
    /// stays its own when it moves, even where no path reaches it to probe
    /// it again. A probe that found no fsid is tried again once the mount
    /// changes.
    fn put(&mut self, id: u64, mount: Option<Mount>) {
        if self.mounts.get(&id) == mount.as_ref() {
            return;
        }
        match mount {
            Some(mount) => {
                if self.probed.get(&id) == Some(&None) {
                    self.probed.remove(&id);
                }
                self.mounts.insert(id, mount);
            }
            None => {
                self.probed.remove(&id);
                self.mounts.remove(&id);
            }
        }
    }

    /// Probes the mounts that a path reaches and that were not probed
    /// before. Then it finds the mount that names each fsid, and the fsids
    /// whose last mount went. It returns whether a walk did not reach its
    /// mount.
    fn settle(&mut self) -> bool {
        let mounts: Vec<&Mount> = self.mounts.values().collect();
        let reach = reach(&mounts);
        // The table's points are out of date, so the chains of mounts that
        // the walks follow may be.
        self.stale |= reach.misplaced;
        let order: Vec<u64> = reach.order.into_iter().map(|i| mounts[i].id).collect();
        let mut unreached = false;
        for &id in &order {
            if !self.probed.contains_key(&id) {
                unreached |= self.probe_first(id);
            }
        }
        // A mount is gone when it leaves the table. A mount covered since,
        // or one behind a mount of a type not looked at, keeps the fsid it
        // gave. Mounts that a path reaches name an fsid first, with whole
        // filesystems before bind mounts. Covered mounts come after. A mount
        // first seen covered was never probed, so its fsid is unknown until
        // a path reaches it.
        let reached: HashSet<u64> = order.iter().copied().collect();
        let rest = self.mounts.keys().copied().filter(|id| !reached.contains(id));
        let mut now = HashMap::new();
        let mut named = HashSet::new();
        for id in order.iter().copied().chain(rest) {
            let Some(&Some(fsid)) = self.probed.get(&id) else {
                continue;
            };
            now.entry(fsid).or_insert(id);
            if let Some(source) = &self.mounts[&id].source {
                self.pairs.insert((source.clone(), fsid));
                if named.insert(fsid) {
                    self.last.insert(fsid, source.clone());
                }
            }
        }
        for fsid in self.now.keys().filter(|fsid| !now.contains_key(fsid)) {
            self.gone.insert(*fsid, self.last.get(fsid).cloned().unwrap_or_default());
        }
        // An fsid that came back is not gone.
        self.gone.retain(|fsid, _| !now.contains_key(fsid));
        self.now = now;
        unreached
    }

    /// Probes mount `id` for the first time, if statmount shows it as the
    /// table has it. A rename of a directory above a mount point moves the
    /// mount, and gives no mount event and no POLLPRI, so the table may hold
    /// an old point. A mount may also have moved since, behind a type not
    /// looked at, with its event still to come. Either way the probe waits
    /// for a listing of the whole table (update). So does a walk that met a
    /// mount whose event is unread, or a symbolic link put in after a
    /// rename, which no rule over the table can see. Such a walk records
    /// nothing, and it returns true, so the mount is probed again after the
    /// listing.
    fn probe_first(&mut self, id: u64) -> bool {
        match self.table.stat(id) {
            Ok(Some(mount)) if self.mounts.get(&id) == Some(&mount) => {
                match (self.probe)(&chain(&self.mounts, id)) {
                    Ok(fsid) => {
                        self.probed.insert(id, fsid);
                    }
                    Err(Unreached) => return true,
                }
            }
            // The mount went, and the change that says so is still to come.
            Ok(None) => {}
            _ => self.stale = true,
        }
        false
    }

    /// The fsids whose last mount went since the last call, with the names
    /// they had.
    pub fn take_gone(&mut self) -> BTreeMap<u64, Vec<u8>> {
        std::mem::take(&mut self.gone)
    }

    /// Whether a mount gives `fsid` now.
    pub fn mounted(&mut self, fsid: u64) -> bool {
        self.update();
        self.now.contains_key(&fsid)
    }

    /// The dataset and mount point of `fsid`. The point is None when the
    /// fsid is not mounted now. The result is None if no mount with a
    /// source ever gave the fsid. A mount without a source still counts
    /// for mounted() and take_gone(), so its unmount is seen.
    pub fn name(&mut self, fsid: u64) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
        self.update();
        let name = self.last.get(&fsid)?.clone();
        Some((name, self.point(fsid)))
    }

    /// The mount point of the mount that names `fsid`, as statmount gives it
    /// now. A rename of a directory above a mount point moves the mount, and
    /// gives no mount event and no POLLPRI, so the table may hold an old one.
    fn point(&mut self, fsid: u64) -> Option<Vec<u8>> {
        loop {
            let id = *self.now.get(&fsid)?;
            match self.table.stat(id) {
                Ok(Some(mount)) => return Some(mount.point),
                Err(_) => return self.mounts.get(&id).map(|mount| mount.point.clone()),
                // The mount went since the last update. Another mount may
                // still give the fsid.
                Ok(None) => {
                    self.detached(id);
                    self.update();
                    if self.now.get(&fsid) == Some(&id) {
                        return None;
                    }
                }
            }
        }
    }

    /// The fsids of dataset `name`. These are the fsids of its mounts now,
    /// bind mounts included. If it has none because it was unmounted
    /// since, they are those it had while this process looked. An fsid
    /// mounted now under another name is left out, since the dataset was
    /// renamed.
    pub fn fsids(&mut self, name: &[u8]) -> Vec<u64> {
        // A rename that keeps a dataset mounted gives no mount event, so the
        // table may still give a mount its old name. The mounts that have
        // `name` there are looked up again. If none has it still, a listing
        // of the whole table finds a dataset renamed to it. A name that the
        // listing finds on no mount is remembered, so asking for it again
        // costs no listing until the next mount event or listing. This
        // lookup is no mount event, so it goes past attached().
        for mount in self.mounts.values() {
            if mount.source.as_deref() == Some(name) {
                self.named.insert(mount.id, true);
            }
        }
        self.update();
        let mut found = self.fsids_mounted(name);
        if found.is_empty() && !self.missed.contains(name) {
            self.changed();
            self.update();
            found = self.fsids_mounted(name);
            // A listing that failed leaves the table stale, and proves nothing.
            if found.is_empty() && !self.stale {
                self.missed.insert(name.to_vec());
            }
        }
        if found.is_empty() {
            found = self
                .pairs
                .iter()
                .filter(|(n, f)| n == name && !self.now.contains_key(f))
                .map(|&(_, f)| f)
                .collect();
        }
        found.into_iter().collect()
    }

    /// The fsids that the mounts with source `name` gave.
    fn fsids_mounted(&self, name: &[u8]) -> BTreeSet<u64> {
        self.mounts
            .values()
            .filter(|mount| mount.source.as_deref() == Some(name))
            .filter_map(|mount| self.probed.get(&mount.id).copied().flatten())
            .collect()
    }
}

/// The mounts from the top of `mounts` down to mount `id`, by their
/// parents.
fn chain(mounts: &BTreeMap<u64, Mount>, id: u64) -> Vec<&Mount> {
    let mut chain: Vec<&Mount> = mounts.get(&id).into_iter().collect();
    while let Some(&mount) = chain.last() {
        match mounts.get(&mount.parent) {
            Some(parent) if parent.id != mount.id && chain.len() <= mounts.len() => {
                chain.push(parent)
            }
            _ => break,
        }
    }
    chain.reverse();
    chain
}

/// The bytes of mount events that one call of MountEvents::read takes. An
/// event is 40 bytes, so a burst of mounts takes several turns of
/// tnlockd's loop, which serves its clients between them.
const EVENTS_READ: usize = 16384;

/// How tnlockd learns that its mount table changed. A fanotify group
/// reports each mount that comes, moves or goes in tnlockd's mount
/// namespace. Where the kernel or tnlockd's privileges refuse the group,
/// POLLPRI on /proc/self/mountinfo says only that the table changed, and
/// it is listed whole.
pub enum MountEvents {
    Fanotify(Fanotify),
    Mountinfo(std::fs::File),
}

impl MountEvents {
    /// The fanotify group, or the POLLPRI watch with the reason the group
    /// was refused.
    pub fn open() -> std::io::Result<(MountEvents, Option<String>)> {
        match fanotify_group() {
            Ok(group) => Ok((MountEvents::Fanotify(group), None)),
            Err(refusal) => {
                let table = std::fs::File::open("/proc/self/mountinfo")?;
                Ok((MountEvents::Mountinfo(table), Some(refusal)))
            }
        }
    }

    /// The descriptor to poll, and the events to poll it for.
    pub fn poll_for(&self) -> (RawFd, libc::c_short) {
        match self {
            MountEvents::Fanotify(group) => (group.as_fd().as_raw_fd(), libc::POLLIN),
            MountEvents::Mountinfo(table) => (table.as_raw_fd(), libc::POLLPRI),
        }
    }

    /// Tells `names` what changed, once poll finds the descriptor ready.
    /// The group does not block, so a read with nothing queued returns at
    /// once.
    pub fn read(&self, names: &mut Names) {
        let MountEvents::Fanotify(group) = self else {
            names.changed();
            return;
        };
        let mut buf = vec![0u8; EVENTS_READ];
        let events = match group.read(&mut buf) {
            Ok(events) => events,
            Err(Errno::EAGAIN) => return,
            Err(_) => {
                names.changed();
                return;
            }
        };
        for read in events {
            // An event that cannot be read could name any mount.
            let Ok(read) = read else {
                names.changed();
                continue;
            };
            let mounts = read.event.infos().filter_map(|info| match info {
                Ok(Info::Mount(id)) => Some(id),
                _ => None,
            });
            MountEvents::take(names, read.event.mask(), mounts);
        }
    }

    /// Tells `names` what one event says, from its mask and the mounts its
    /// records name. Tests give it events that a group gives only under
    /// load, such as a lost event.
    pub fn take(names: &mut Names, mask: EventMask, mounts: impl Iterator<Item = u64>) {
        // The group lost events, which could name any mount.
        if mask.contains(EventMask::Q_OVERFLOW) {
            names.changed();
        }
        for id in mounts {
            // A move comes with both bits, and only for the mount that
            // moved. The mounts below it move with it, so the table is
            // listed whole.
            if mask.contains(EventMask::MNT_ATTACH | EventMask::MNT_DETACH) {
                names.changed();
            } else if mask.contains(EventMask::MNT_ATTACH) {
                names.attached(id);
            } else if mask.contains(EventMask::MNT_DETACH) {
                names.detached(id);
            }
        }
    }
}

/// A fanotify group that reports the mounts that come, move and go in
/// this process's mount namespace, or why it was refused. Marking a mount
/// namespace needs CAP_SYS_ADMIN, and older kernels have no mount events.
fn fanotify_group() -> Result<Fanotify, String> {
    let refused = |what: &str, err: Errno| format!("{}: {}", what, std::io::Error::from(err));
    let group = Fanotify::init(InitFlags::REPORT_MNT | InitFlags::NONBLOCK, OFlag::O_RDONLY)
        .map_err(|err| refused("fanotify_init", err))?;
    let namespace = std::fs::File::open("/proc/self/ns/mnt")
        .map_err(|err| format!("/proc/self/ns/mnt: {}", err))?;
    let both = EventMask::MNT_ATTACH | EventMask::MNT_DETACH;
    group
        .mark(MarkFlags::ADD | MarkFlags::MNTNS, both, &namespace)
        .map_err(|err| refused("fanotify_mark of the mount namespace", err))?;
    Ok(group)
}

/// The counts for one fsid. They cover files with state, live opens,
/// orphans, grants by kind, byte-range locks and grants in a break.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub files: u64,
    pub opens: u64,
    pub orphans: u64,
    pub leases: u64,
    pub oplocks: u64,
    pub delegations: u64,
    pub locks: u64,
    pub breaks: u64,
}

/// A walk of every file with state that sums the counts by fsid. It goes a
/// slice at a time, so tnlockd's loop runs between slices.
pub struct Tally {
    cur: Cursor,
    pub by: BTreeMap<u64, Counts>,
}

impl Default for Tally {
    fn default() -> Self {
        Self::new()
    }
}

impl Tally {
    pub fn new() -> Tally {
        Tally { cur: Cursor::default(), by: BTreeMap::new() }
    }

    /// Walks on for up to `files` files. It returns Ok(true) once the walk
    /// is done.
    pub fn step(&mut self, ctx: &Ctx, files: usize) -> Result<bool, i32> {
        let (by, mut walked) = (&mut self.by, 0);
        let status = ctx.forall(LIST_GRANTS, &mut self.cur, &mut |listing| {
            let counts = by.entry(listing.file.fsid).or_default();
            counts.files += 1;
            counts.opens += listing.info.opens.saturating_sub(listing.info.orphans) as u64;
            counts.orphans += listing.info.orphans as u64;
            counts.locks += listing.info.locks as u64;
            let grants = if listing.grants.is_null() {
                &[][..]
            } else {
                unsafe { std::slice::from_raw_parts(listing.grants, listing.info.grants as usize) }
            };
            for grant in grants {
                match (grant.flags & GI_DELEG != 0, grant.flags & GI_OPLOCK != 0) {
                    (true, _) => counts.delegations += 1,
                    (_, true) => counts.oplocks += 1,
                    _ => counts.leases += 1,
                }
                counts.breaks += (grant.flags & GI_BREAKING != 0) as u64;
            }
            walked += 1;
            (walked >= files) as i32
        });
        match status {
            0 => Ok(true),
            1 => Ok(false),
            err => Err(err),
        }
    }
}

/// The hex digits of a whole fsid, which is a u64.
pub const FSID_DIGITS: usize = 16;

/// An fsid as tnlockctl takes it, which is 1 to 16 hex digits with an
/// optional 0x.
pub fn fsid_parse(text: &str) -> Option<u64> {
    let digits = text.strip_prefix("0x").unwrap_or(text);
    if digits.is_empty() || digits.len() > FSID_DIGITS {
        return None;
    }
    u64::from_str_radix(digits, 16).ok()
}

pub fn fsid_str(fsid: u64) -> String {
    format!("{:016x}", fsid)
}
