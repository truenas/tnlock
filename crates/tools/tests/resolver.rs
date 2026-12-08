// SPDX-License-Identifier: LGPL-3.0-or-later
//! Tests of the resolver that names fsids, on made-up mounts, where it
//! never touches a network mount. It learns of each change both from
//! events that name mounts and from listings of the whole table. The tests
//! cover mounts over mounts, stacks of mounts, moves, renames, mounts under
//! one not looked up yet, mounts without a source and bytes that are not
//! UTF-8. An empty or failed listing, or one whose statmount fails part
//! way, keeps the last table, and lost events list it whole. A model of
//! the kernel's walk checks the mounts that probe_order offers, also where
//! a mount on a directory above another hides it. Walks that miss their
//! mount, and tables with a mount outside its parent's point, wait for a
//! listing. datasets.rs has the tests against the real table.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use tnl_tools::datasets::{self, EventMask, Mount, MountEvents, Names, Table, Unreached};

/// Made-up mount `id` under `parent`, at `point`, of type `fstype` from
/// `source`. It shows the whole filesystem.
fn record(id: u64, parent: u64, point: &str, fstype: &str, source: &str) -> Mount {
    Mount {
        id,
        parent,
        root: "/".into(),
        point: point.into(),
        fstype: fstype.into(),
        source: Some(source.into()),
    }
}

/// Network mounts, a dataset under NFS, one covered by NFS, a tmpfs with a
/// space in its names, a bind mount of part of tank/ds made before tank/ds's
/// own mount, FUSE, proc and a mounted snapshot.
fn table() -> Vec<Mount> {
    let mut bind = record(13, 1, "/mnt/bind", "zfs", "tank/ds");
    bind.root = "/sub".into();
    vec![
        record(1, 0, "/", "zfs", "tank/root"),
        record(2, 1, "/mnt/nfs", "nfs", "srv:/x"),
        record(3, 1, "/mnt/nfs4", "nfs4", "srv:/y"),
        record(4, 1, "/mnt/cifs", "cifs", "//srv/s"),
        record(5, 1, "/mnt/smb3", "smb3", "//srv/t"),
        record(6, 1, "/mnt/sshfs", "fuse.sshfs", "u@h:/"),
        record(7, 1, "/mnt/9p", "9p", "share"),
        record(8, 1, "/mnt/ceph", "ceph", "mon:/"),
        record(9, 2, "/mnt/nfs/inner", "zfs", "tank/under-nfs"),
        record(10, 1, "/mnt/local", "zfs", "tank/covered"),
        record(11, 10, "/mnt/local", "nfs", "srv:/over"),
        record(12, 1, "/mnt/with space", "tmpfs", "tmp fs"),
        bind,
        record(14, 1, "/mnt/ds", "zfs", "tank/ds"),
        record(15, 1, "/mnt/fuse", "fuse", "fusefoo"),
        record(16, 1, "/proc", "proc", "proc"),
        // ZFS mounts a snapshot inside its dataset's mount.
        record(17, 14, "/mnt/ds/.zfs/snapshot/s1", "zfs", "tank/ds@s1"),
    ]
}

/// The made-up mounts behind a Names. While `mounts` is None, every listing
/// and statmount fails.
#[derive(Default)]
struct Made {
    mounts: Option<Vec<Mount>>,
    /// Ids that the listing gives for mounts that go before their statmount.
    went: Vec<u64>,
    /// The statmount of each listing, counting from one, that fails while
    /// the ones before it answer.
    fail_at: Option<u32>,
    /// The statmounts since the last listing began.
    stats: u32,
    /// The listings asked for so far.
    listings: usize,
}

#[derive(Clone, Default)]
struct Fake(Rc<RefCell<Made>>);

fn failed() -> std::io::Error {
    std::io::Error::from_raw_os_error(libc::EIO)
}

impl Table for Fake {
    fn ids(&mut self) -> std::io::Result<Vec<u64>> {
        let mut made = self.0.borrow_mut();
        made.listings += 1;
        made.stats = 0;
        let mounts = made.mounts.as_ref().ok_or_else(failed)?;
        Ok(mounts.iter().map(|mount| mount.id).chain(made.went.iter().copied()).collect())
    }

    fn stat(&mut self, id: u64) -> std::io::Result<Option<Mount>> {
        let mut made = self.0.borrow_mut();
        made.stats += 1;
        if made.fail_at == Some(made.stats) {
            return Err(failed());
        }
        let mounts = made.mounts.as_ref().ok_or_else(failed)?;
        Ok(mounts.iter().find(|mount| mount.id == id).cloned())
    }
}

/// How Names learns of a change: from events that name each mount that
/// came, moved or went, or from a listing of the whole table, as after
/// POLLPRI or lost events.
#[derive(Clone, Copy, Debug)]
enum Learn {
    Events,
    Listing,
}

const BOTH: [Learn; 2] = [Learn::Events, Learn::Listing];

impl Fake {
    fn new(mounts: Vec<Mount>) -> Fake {
        Fake(Rc::new(RefCell::new(Made { mounts: Some(mounts), ..Made::default() })))
    }

    fn set(&self, mounts: Option<Vec<Mount>>) {
        self.0.borrow_mut().mounts = mounts;
    }

    /// Fails statmount `at` of every listing from now on, counting from
    /// one, or none for None.
    fn fail_stat_at(&self, at: Option<u32>) {
        self.0.borrow_mut().fail_at = at;
    }

    fn listings(&self) -> usize {
        self.0.borrow().listings
    }

    /// Makes the table `mounts`, tells `names` of it the way `learn` says,
    /// and gives the fsids it found gone.
    fn change(&self, names: &mut Names, mounts: &[Mount], learn: Learn) -> BTreeMap<u64, Vec<u8>> {
        let before = self.0.borrow_mut().mounts.replace(mounts.to_vec()).unwrap_or_default();
        match learn {
            Learn::Listing => names.changed(),
            Learn::Events => {
                for old in before.iter().filter(|old| !mounts.iter().any(|m| m.id == old.id)) {
                    names.detached(old.id);
                }
                for new in mounts.iter().filter(|new| !before.contains(new)) {
                    names.attached(new.id);
                }
            }
        }
        names.update();
        names.take_gone()
    }
}

/// A resolver over `fake` whose probe gives the mount id plus 100 and
/// records what it probed. The bind mount 13 gives its filesystem's fsid,
/// which is 114.
fn names_over(fake: &Fake, probed: Rc<RefCell<Vec<u64>>>) -> Names {
    Names::with(
        Box::new(fake.clone()),
        Box::new(move |chain: &[&Mount]| {
            let mount = chain[chain.len() - 1];
            probed.borrow_mut().push(mount.id);
            Ok(Some(if mount.id == 13 { 114 } else { mount.id + 100 }))
        }),
    )
}

#[test]
fn the_resolver_skips_network_types() {
    let fake = Fake::new(table());
    // The listing also gives a mount that goes before its statmount.
    fake.0.borrow_mut().went.push(18);
    let probed = Rc::new(RefCell::new(Vec::new()));
    let mut names = names_over(&fake, probed.clone());
    // Asking for an fsid that no mount has probes every mount that may be
    // probed.
    assert_eq!(names.name(0xdead), None);
    // Whole filesystems come first in the order they were made, and then
    // the bind mount. A network type, a mount under one, a mount that is
    // mounted over and proc are never probed.
    assert_eq!(*probed.borrow(), vec![1, 12, 14, 17, 13]);
    // Each mount is probed once.
    assert_eq!(names.name(0xbeef), None);
    assert_eq!(probed.borrow().len(), 5);
    for mount in table() {
        if !datasets::is_local(&mount.fstype) {
            assert!(!probed.borrow().contains(&mount.id), "{} probed", mount.fstype);
        }
    }
}

#[test]
fn names_prefer_whole_mounts_and_outlive_them() {
    for learn in BOTH {
        let fake = Fake::new(table());
        let mut names = names_over(&fake, Default::default());
        assert_eq!(names.name(101), Some((b"tank/root".to_vec(), Some(b"/".to_vec()))));
        // statmount gives a space as it is, with no escape.
        let spaced = Some((b"tmp fs".to_vec(), Some(b"/mnt/with space".to_vec())));
        assert_eq!(names.name(112), spaced);
        // The bind mount of part of tank/ds names nothing, because tank/ds's
        // own mount does.
        assert_eq!(names.name(114), Some((b"tank/ds".to_vec(), Some(b"/mnt/ds".to_vec()))));
        // A mounted snapshot is a dataset of its own.
        assert_eq!(
            names.name(117),
            Some((b"tank/ds@s1".to_vec(), Some(b"/mnt/ds/.zfs/snapshot/s1".to_vec())))
        );
        assert_eq!(names.fsids(b"tank/ds"), vec![114]);
        assert_eq!(names.fsids(b"tank/nothing"), Vec::<u64>::new());
        // An unmounted dataset is known by the name it had, with no mount
        // point.
        let mut mounts = table();
        mounts.retain(|mount| !mount.source.as_ref().unwrap().starts_with(b"tank/ds"));
        let gone = fake.change(&mut names, &mounts, learn);
        assert_eq!(gone.into_keys().collect::<Vec<_>>(), vec![114, 117], "{:?}", learn);
        assert_eq!(names.name(114), Some((b"tank/ds".to_vec(), None)));
        assert_eq!(names.fsids(b"tank/ds"), vec![114]);
        assert_eq!(names.fsids(b"tank/ds@s1"), vec![117]);
        // A new dataset of the name gives its own fsid, not the old one.
        mounts.push(record(18, 1, "/mnt/ds", "zfs", "tank/ds"));
        fake.change(&mut names, &mounts, learn);
        assert_eq!(names.fsids(b"tank/ds"), vec![118], "{:?}", learn);
    }
}

// ---- mounts over mounts, and renames

/// A pool at /mnt/tank with a dataset and its child, and another pool's
/// dataset at /mnt/m/x. Each mount gives its id plus 100 as its fsid.
fn nested() -> Vec<Mount> {
    vec![
        record(1, 0, "/", "zfs", "tank/root"),
        record(2, 1, "/mnt/tank", "zfs", "tank"),
        record(3, 2, "/mnt/tank/a", "zfs", "tank/a"),
        record(4, 3, "/mnt/tank/a/b", "zfs", "tank/a/b"),
        record(5, 1, "/mnt/m", "zfs", "mpool"),
        record(6, 5, "/mnt/m/x", "zfs", "mpool/x"),
    ]
}

#[test]
fn a_mount_over_a_dataset_is_no_unmount() {
    for learn in BOTH {
        let fake = Fake::new(nested());
        let mut names = names_over(&fake, Default::default());
        names.update();
        assert!(names.take_gone().is_empty());
        // With a tmpfs over a dataset's mount point, the dataset and its
        // child are still mounted.
        let mut mounts = nested();
        mounts.push(record(7, 3, "/mnt/tank/a", "tmpfs", "cover"));
        assert!(fake.change(&mut names, &mounts, learn).is_empty());
        assert!(names.mounted(103) && names.mounted(104));
        // The same holds for a tmpfs over the pool's root and every dataset
        // of the pool below it.
        mounts.push(record(8, 2, "/mnt/tank", "tmpfs", "cover"));
        assert!(fake.change(&mut names, &mounts, learn).is_empty());
        // The same holds for a type that is not local over a parent, such
        // as autofs over /mnt/m.
        mounts.push(record(9, 5, "/mnt/m", "autofs", "systemd-1"));
        assert!(fake.change(&mut names, &mounts, learn).is_empty());
        assert_eq!(names.name(106), Some((b"mpool/x".to_vec(), Some(b"/mnt/m/x".to_vec()))));
        assert_eq!(names.fsids(b"tank/a/b"), vec![104]);
        // A covered dataset that leaves the table is unmounted.
        mounts.retain(|mount| mount.id != 4);
        let gone = fake.change(&mut names, &mounts, learn);
        assert_eq!(gone.into_keys().collect::<Vec<_>>(), vec![104], "{:?}", learn);
    }
}

#[test]
fn a_mount_first_seen_covered_is_probed_once_uncovered() {
    for learn in BOTH {
        let mut mounts = vec![
            record(1, 0, "/", "zfs", "tank/root"),
            record(3, 1, "/mnt/d", "zfs", "tank/d"),
            record(4, 3, "/mnt/d", "tmpfs", "cover"),
        ];
        let fake = Fake::new(mounts.clone());
        let probed = Rc::new(RefCell::new(Vec::new()));
        let mut names = names_over(&fake, probed.clone());
        // Its path leads to the cover, so it gets no probe and no name.
        assert_eq!(names.name(103), None);
        assert!(!probed.borrow().contains(&3));
        // The cover is what the path reaches, so it is probed and named.
        assert_eq!(names.name(104), Some((b"cover".to_vec(), Some(b"/mnt/d".to_vec()))));
        // The cover's fsid goes with it, and the mount below is probed.
        mounts.pop();
        let gone = fake.change(&mut names, &mounts, learn);
        assert_eq!(gone.into_keys().collect::<Vec<_>>(), vec![104], "{:?}", learn);
        let uncovered = Some((b"tank/d".to_vec(), Some(b"/mnt/d".to_vec())));
        assert_eq!(names.name(103), uncovered, "{:?}", learn);
    }
}

/// On a stack of mounts at one point, a path to the point leads to the top
/// one, so only that one is probed. Each mount in the middle sits over the
/// one below it and under the one above it, and the walk tells the two
/// apart.
#[test]
fn only_the_top_of_a_stack_of_mounts_is_probed() {
    for learn in BOTH {
        let mut mounts = vec![
            record(1, 0, "/", "zfs", "tank/root"),
            record(3, 1, "/mnt/d", "zfs", "tank/d"),
            record(4, 3, "/mnt/d", "zfs", "tank/mid"),
            record(5, 4, "/mnt/d", "zfs", "tank/top"),
        ];
        let fake = Fake::new(mounts.clone());
        let probed = Rc::new(RefCell::new(Vec::new()));
        let mut names = names_over(&fake, probed.clone());
        assert_eq!(names.name(105), Some((b"tank/top".to_vec(), Some(b"/mnt/d".to_vec()))));
        assert_eq!(*probed.borrow(), vec![1, 5], "{:?}", learn);
        assert_eq!((names.name(104), names.name(103)), (None, None), "{:?}", learn);
        // Each mount that leaves the stack uncovers the one below it, and
        // that one alone.
        mounts.pop();
        let gone = fake.change(&mut names, &mounts, learn);
        assert_eq!(gone.into_keys().collect::<Vec<_>>(), vec![105], "{:?}", learn);
        assert_eq!(names.name(104), Some((b"tank/mid".to_vec(), Some(b"/mnt/d".to_vec()))));
        assert_eq!(names.name(103), None, "{:?}", learn);
        mounts.pop();
        let gone = fake.change(&mut names, &mounts, learn);
        assert_eq!(gone.into_keys().collect::<Vec<_>>(), vec![104], "{:?}", learn);
        assert_eq!(names.name(103), Some((b"tank/d".to_vec(), Some(b"/mnt/d".to_vec()))));
    }
}

/// `mount --bind P P` stacks a mount on P, and a path to P leads to it.
/// The mounts made below P since are in the stacked mount, and a path
/// reaches them too.
#[test]
fn a_mount_stacked_on_another_and_the_mounts_in_it_are_probed() {
    let mounts = [
        record(1, 0, "/", "zfs", "tank/root"),
        record(2, 1, "/mnt/p", "zfs", "tank/p"),
        record(3, 2, "/mnt/p", "zfs", "tank/p"),
        record(4, 3, "/mnt/p/child", "zfs", "tank/p/child"),
    ];
    let offered: Vec<u64> =
        datasets::probe_order(&mounts).into_iter().map(|i| mounts[i].id).collect();
    assert_eq!(offered, vec![1, 3, 4]);
}

/// A mount shows one filesystem for its whole life. A covered mount that
/// moves with its parent keeps the fsid it gave, though no path reaches it
/// to probe it again.
#[test]
fn a_covered_mount_that_moves_keeps_its_fsid() {
    for learn in BOTH {
        let mut mounts = vec![
            record(1, 0, "/", "zfs", "tank/root"),
            record(2, 1, "/mnt/p", "tmpfs", "parent"),
            record(3, 2, "/mnt/p/d", "zfs", "tank/d"),
        ];
        let fake = Fake::new(mounts.clone());
        let mut names = names_over(&fake, Default::default());
        assert_eq!(names.name(103), Some((b"tank/d".to_vec(), Some(b"/mnt/p/d".to_vec()))));
        mounts.push(record(4, 3, "/mnt/p/d", "tmpfs", "cover"));
        assert!(fake.change(&mut names, &mounts, learn).is_empty());
        // mount --move /mnt/p /mnt/q, which moves the mounts below it.
        for mount in &mut mounts[1..] {
            mount.point = [b"/mnt/q", &mount.point[b"/mnt/p".len()..]].concat();
        }
        let gone = fake.change(&mut names, &mounts, learn);
        assert!(gone.is_empty(), "{:?}: the covered dataset was marked gone", learn);
        assert_eq!(names.name(103), Some((b"tank/d".to_vec(), Some(b"/mnt/q/d".to_vec()))));
    }
}

#[test]
fn an_old_name_after_a_rename_is_not_the_live_dataset() {
    for learn in BOTH {
        let pool = record(1, 0, "/", "zfs", "tank");
        let fake = Fake::new(vec![pool.clone(), record(2, 1, "/mnt/old", "zfs", "tank/old")]);
        // The dataset keeps its fsid, 120, across zfs rename.
        let mut names = Names::with(
            Box::new(fake.clone()),
            Box::new(|chain: &[&Mount]| {
                Ok(Some(if chain[chain.len() - 1].id == 1 { 101 } else { 120 }))
            }),
        );
        assert_eq!(names.fsids(b"tank/old"), vec![120]);
        let renamed = [pool.clone(), record(3, 1, "/mnt/new", "zfs", "tank/new")];
        fake.change(&mut names, &renamed, learn);
        assert_eq!(names.fsids(b"tank/new"), vec![120]);
        assert_eq!(
            names.fsids(b"tank/old"),
            Vec::<u64>::new(),
            "the old name reaches the dataset mounted as tank/new"
        );
        // Once unmounted, either name finds what it had.
        fake.change(&mut names, &[pool], learn);
        assert_eq!(names.fsids(b"tank/old"), vec![120], "{:?}", learn);
    }
}

/// A rename that keeps the dataset mounted gives no mount event. A lookup
/// by the new name lists the table again, and finds it.
#[test]
fn a_dataset_renamed_in_place_is_found_by_its_new_name() {
    let pool = record(1, 0, "/", "zfs", "tank");
    let fake = Fake::new(vec![pool.clone(), record(2, 1, "/mnt/ds", "zfs", "tank/old")]);
    let mut names = names_over(&fake, Default::default());
    assert_eq!(names.fsids(b"tank/old"), vec![102]);
    fake.set(Some(vec![pool, record(2, 1, "/mnt/ds", "zfs", "tank/new")]));
    assert_eq!(names.fsids(b"tank/new"), vec![102]);
    assert_eq!(names.fsids(b"tank/old"), Vec::<u64>::new());
    assert_eq!(names.name(102), Some((b"tank/new".to_vec(), Some(b"/mnt/ds".to_vec()))));
}

/// A rename that keeps a dataset mounted gives no mount event, so the
/// table still gives its mount the old name. A dataset mounted under that
/// name later is the only one the name reaches.
#[test]
fn a_name_left_by_a_rename_in_place_reaches_only_the_new_dataset() {
    let pool = record(1, 0, "/", "zfs", "tank");
    let fake = Fake::new(vec![pool.clone(), record(2, 1, "/mnt/a", "zfs", "tank/a")]);
    let mut names = names_over(&fake, Default::default());
    assert_eq!(names.fsids(b"tank/a"), vec![102]);
    // zfs rename -u tank/a tank/b, and a new tank/a mounted at /mnt/new.
    let renamed = record(2, 1, "/mnt/a", "zfs", "tank/b");
    fake.set(Some(vec![pool, renamed, record(3, 1, "/mnt/new", "zfs", "tank/a")]));
    names.attached(3);
    assert_eq!(names.fsids(b"tank/a"), vec![103], "the old name reaches the renamed dataset");
    assert_eq!(names.fsids(b"tank/b"), vec![102]);
}

/// A name that a listing found on no mount costs no other listing until a
/// mount event. A dataset renamed to it in place since is found after the
/// next mount event.
#[test]
fn a_name_on_no_mount_costs_one_listing_until_a_mount_event() {
    let fake = Fake::new(nested());
    let mut names = names_over(&fake, Default::default());
    names.update();
    let before = fake.listings();
    for _ in 0..3 {
        assert_eq!(names.fsids(b"tank/new"), Vec::<u64>::new());
    }
    assert_eq!(fake.listings(), before + 1, "each lookup of a name on no mount listed the table");
    // zfs rename -u tank/a tank/new, with no event, and then a mount event.
    let mut mounts = nested();
    mounts[2].source = Some(b"tank/new".to_vec());
    mounts.push(record(7, 1, "/mnt/seven", "zfs", "tank/seven"));
    fake.set(Some(mounts));
    names.attached(7);
    assert_eq!(names.fsids(b"tank/new"), vec![103]);
}

/// `mounts` after mv /mnt /srv, which moves every mount below /mnt.
fn renamed_mnt(mut mounts: Vec<Mount>) -> Vec<Mount> {
    for mount in &mut mounts {
        if let Some(rest) = mount.point.strip_prefix(b"/mnt/") {
            mount.point = [b"/srv/", rest].concat();
        }
    }
    mounts
}

/// A rename of a directory above a mount point moves the mount, and gives
/// no mount event and no POLLPRI. So the point of a mount comes from
/// statmount, not from the table.
#[test]
fn a_mount_point_comes_from_the_mount_not_the_table() {
    let fake = Fake::new(nested());
    let mut names = names_over(&fake, Default::default());
    names.update();
    let at = |point: &[u8]| Some((b"tank".to_vec(), Some(point.to_vec())));
    assert_eq!(names.name(102), at(b"/mnt/tank"));
    fake.set(Some(renamed_mnt(nested())));
    assert_eq!(names.name(102), at(b"/srv/tank"), "name() gave the table's old point");
    // A pool unmounted since the last update is not mounted.
    let mut unmounted = renamed_mnt(nested());
    unmounted.retain(|mount| ![2, 3, 4].contains(&mount.id));
    fake.set(Some(unmounted));
    assert_eq!(names.name(102), Some((b"tank".to_vec(), None)));
}

/// A resolver over `fake` whose probe gives the mount id plus 100 only at
/// the point where `fake` has the mount now. A walk to another point ends
/// in another mount or in none.
fn names_probing_where_mounts_are(fake: &Fake) -> Names {
    let now = fake.clone();
    Names::with(
        Box::new(fake.clone()),
        Box::new(move |chain: &[&Mount]| {
            let mount = chain[chain.len() - 1];
            let made = now.0.borrow();
            let mut mounts = made.mounts.iter().flatten();
            let current = mounts.find(|found| found.id == mount.id).ok_or(Unreached)?;
            (current.point == mount.point).then_some(Some(mount.id + 100)).ok_or(Unreached)
        }),
    )
}

/// A mount first probed after a rename of a directory above it, which gave
/// no event, is probed at the point it has now.
#[test]
fn a_mount_first_probed_after_a_rename_above_it_is_probed_where_it_is() {
    let mut mounts = nested();
    mounts.push(record(7, 3, "/mnt/tank/a", "tmpfs", "cover"));
    let fake = Fake::new(mounts.clone());
    let mut names = names_probing_where_mounts_are(&fake);
    names.update();
    assert!(!names.mounted(103), "a covered mount was probed");
    // mv /mnt /srv, and then the cover goes, which an event says.
    mounts.pop();
    fake.set(Some(renamed_mnt(mounts)));
    names.detached(7);
    assert_eq!(names.name(103), Some((b"tank/a".to_vec(), Some(b"/srv/tank/a".to_vec()))));
}

/// A mount that moved before its first probe, with its event still to
/// come, may lie behind a type not looked at. It is probed only once a
/// listing has placed it.
#[test]
fn a_mount_that_moved_is_not_probed_before_a_listing_places_it() {
    let mut mounts = nested();
    mounts.push(record(7, 3, "/mnt/tank/a", "tmpfs", "cover"));
    mounts.push(record(8, 1, "/mnt/nfs", "nfs", "srv:/x"));
    let fake = Fake::new(mounts.clone());
    let probed = Rc::new(RefCell::new(Vec::new()));
    let mut names = names_over(&fake, probed.clone());
    names.update();
    // The cover goes, which an event says, and then tank/a/b moves under
    // NFS, whose event has not come yet.
    mounts.retain(|mount| mount.id != 7);
    mounts[3] = record(4, 8, "/mnt/nfs/b", "zfs", "tank/a/b");
    fake.set(Some(mounts));
    names.detached(7);
    names.update();
    assert!(!probed.borrow().contains(&4), "a mount that moved was probed before a listing");
}

// ---- mounts the table does not know, and mounts without a source

#[test]
fn a_mount_under_one_not_looked_up_yet_is_not_probed() {
    for learn in BOTH {
        let fake = Fake::new(nested());
        let probed = Rc::new(RefCell::new(Vec::new()));
        let mut names = names_over(&fake, probed.clone());
        // Mount 9 is under mount 8, which may be of any type until it is
        // looked up.
        let mut mounts = nested();
        mounts.push(record(9, 8, "/mnt/q/z", "zfs", "tank/z"));
        fake.change(&mut names, &mounts, learn);
        assert!(!probed.borrow().contains(&9), "{:?}", learn);
        mounts.push(record(8, 1, "/mnt/q", "zfs", "tank/q"));
        fake.change(&mut names, &mounts, learn);
        assert_eq!(names.name(109), Some((b"tank/z".to_vec(), Some(b"/mnt/q/z".to_vec()))));
    }
}

/// A mount without a source names no dataset. A kernel before 6.14 gives
/// no source for any mount.
#[test]
fn a_mount_without_a_source_names_nothing_and_its_unmount_is_seen() {
    for learn in BOTH {
        let fake = Fake::new(nested());
        let mut names = names_over(&fake, Default::default());
        let mut mounts = nested();
        let mut bare = record(7, 1, "/mnt/bare", "tmpfs", "");
        bare.source = None;
        mounts.push(bare);
        assert!(fake.change(&mut names, &mounts, learn).is_empty());
        assert!(names.mounted(107));
        assert_eq!(names.name(107), None);
        mounts.pop();
        let gone = fake.change(&mut names, &mounts, learn);
        assert_eq!(gone, BTreeMap::from([(107, Vec::new())]), "{:?}", learn);
    }
}

// ---- bytes that are not UTF-8, and listings that go wrong

#[test]
fn bytes_that_are_not_utf8_keep_every_mount() {
    for learn in BOTH {
        let fake = Fake::new(nested());
        let probed = Rc::new(RefCell::new(Vec::new()));
        let mut names = names_over(&fake, probed.clone());
        names.update();
        assert!(names.take_gone().is_empty());
        // A mount point comes as the kernel's bytes. truenas_ros puts a
        // replacement character in a source or a FUSE subtype for bytes
        // that are not UTF-8.
        let mut mounts = nested();
        let mut cafe = record(7, 2, "", "tmpfs", "caf\u{fffd}");
        cafe.point = b"/mnt/tank/caf\xe9".to_vec();
        mounts.push(cafe);
        mounts.push(record(8, 1, "/mnt/fuse", "fuse.\u{fffd}", "odd"));
        mounts.push(record(9, 8, "/mnt/fuse/inner", "zfs", "tank/under-fuse"));
        let gone = fake.change(&mut names, &mounts, learn);
        assert!(gone.is_empty(), "{:?} marked gone", gone.keys());
        assert!(names.mounted(104));
        let cafe = "caf\u{fffd}".as_bytes();
        let named = Some((cafe.to_vec(), Some(b"/mnt/tank/caf\xe9".to_vec())));
        assert_eq!(names.name(107), named);
        assert_eq!(names.fsids(cafe), vec![107]);
        // The FUSE mount stays in the table, so the mount below it is not
        // probed.
        let reached = probed.borrow().iter().any(|&id| id == 8 || id == 9);
        assert!(!reached, "probed {:?}", probed.borrow());
    }
}

/// Lists nested() and then meets `bad`, which must change nothing. The
/// table stays stale, so the next update lists again without a change
/// noted.
fn a_bad_listing_keeps_the_last_table(bad: Option<Vec<Mount>>, what: &str) {
    let fake = Fake::new(nested());
    let mut names = names_over(&fake, Default::default());
    names.update();
    assert!(names.take_gone().is_empty());
    fake.set(bad);
    names.changed();
    names.update();
    let gone = names.take_gone();
    assert!(gone.is_empty(), "{} marked {:?} gone", what, gone.keys());
    assert!(names.mounted(104), "{} unmounted tank/a/b", what);
    let mut without_child = nested();
    without_child.retain(|mount| mount.id != 4);
    fake.set(Some(without_child));
    names.update();
    assert_eq!(
        names.take_gone().into_keys().collect::<Vec<_>>(),
        vec![104],
        "the update after {} did not list again",
        what
    );
}

#[test]
fn an_empty_listing_keeps_the_last_table() {
    // Every mount namespace has a root mount, so an empty table is a
    // listing that went wrong.
    a_bad_listing_keeps_the_last_table(Some(Vec::new()), "an empty listing");
}

#[test]
fn a_failed_listing_keeps_the_last_table() {
    a_bad_listing_keeps_the_last_table(None, "a failed listing");
}

/// A listing whose statmount fails part way changes nothing, wherever it
/// fails. Keeping the mounts read before the failure would mark the rest
/// gone, and revoke their datasets. Once every statmount answers, the next
/// update lists again and takes in the change.
#[test]
fn a_listing_whose_statmount_fails_part_way_keeps_the_last_table() {
    let mut without_child = nested();
    without_child.retain(|mount| mount.id != 4);
    for at in 1..=without_child.len() as u32 {
        let fake = Fake::new(nested());
        let mut names = names_over(&fake, Default::default());
        names.update();
        fake.set(Some(without_child.clone()));
        fake.fail_stat_at(Some(at));
        names.changed();
        names.update();
        let gone = names.take_gone();
        assert!(gone.is_empty(), "statmount {} failed, and {:?} went", at, gone.keys());
        assert!(names.mounted(104), "statmount {} failed, and tank/a/b went", at);
        fake.fail_stat_at(None);
        names.update();
        let gone = names.take_gone();
        assert_eq!(gone.into_keys().collect::<Vec<_>>(), vec![104], "after statmount {}", at);
    }
}

/// A group that lost events says so with an event that names no mount, so
/// the table is listed whole. A test cannot make the kernel lose events
/// without more mounts than fs.fanotify.max_queued_events holds, so the
/// event is given as the kernel gives it.
#[test]
fn lost_mount_events_list_the_whole_table() {
    let fake = Fake::new(nested());
    let mut names = names_over(&fake, Default::default());
    names.update();
    let mut mounts = nested();
    mounts.retain(|mount| mount.id != 4);
    mounts.push(record(7, 1, "/mnt/seven", "zfs", "tank/seven"));
    fake.set(Some(mounts));
    MountEvents::take(&mut names, EventMask::Q_OVERFLOW, std::iter::empty());
    names.update();
    assert_eq!(names.take_gone().into_keys().collect::<Vec<_>>(), vec![104]);
    assert!(names.mounted(107), "a mount whose event was lost is not in the table");
}

/// A statmount that fails leaves the mount it named unknown. Nothing
/// changes until a listing of the whole table succeeds, which also finds
/// a mount that no event named.
#[test]
fn a_failed_statmount_waits_for_a_listing() {
    let fake = Fake::new(nested());
    let mut names = names_over(&fake, Default::default());
    names.update();
    fake.set(None);
    names.attached(7);
    names.detached(4);
    names.update();
    assert!(names.take_gone().is_empty());
    assert!(names.mounted(104));
    let mut mounts = nested();
    mounts.retain(|mount| mount.id != 4);
    mounts.push(record(7, 1, "/mnt/seven", "zfs", "tank/seven"));
    mounts.push(record(8, 1, "/mnt/eight", "zfs", "tank/eight"));
    fake.set(Some(mounts));
    names.update();
    assert_eq!(names.take_gone().into_keys().collect::<Vec<_>>(), vec![104]);
    assert!(names.mounted(107) && names.mounted(108));
}

// ---- mounts on a directory above a mount, and the kernel's walk

/// The mounts that the kernel's walk of the path to `point` enters, from
/// the mount at "/" on. At each directory below "/", it enters the mount
/// there of the mount it is in, and then each mount stacked on that one. A
/// walk from "/" enters no mount stacked on "/" itself.
fn walk(mounts: &[Mount], point: &[u8]) -> Vec<u64> {
    let has_parent =
        |mount: &Mount| mounts.iter().any(|other| other.id == mount.parent && other.id != mount.id);
    let top = mounts.iter().find(|mount| mount.point == b"/" && !has_parent(mount)).unwrap();
    let mut entered = vec![top.id];
    let ends = (1..point.len()).filter(|&end| point[end] == b'/');
    for end in ends.chain((point != b"/").then_some(point.len())) {
        let directory = &point[..end];
        loop {
            let current = entered[entered.len() - 1];
            let Some(next) = mounts.iter().find(|mount| {
                mount.parent == current && mount.id != current && mount.point == directory
            }) else {
                break;
            };
            entered.push(next.id);
            assert!(entered.len() <= mounts.len(), "the mounts at {:?} loop", directory);
        }
    }
    entered
}

/// A resolver over `fake` whose probe walks the path to a mount's point as
/// the kernel walks it through `fake`'s mounts now, and adds each mount it
/// enters to `entered`. It gives the mount id plus 100 if the walk ends in
/// the mount probed.
fn names_walking(fake: &Fake, entered: Rc<RefCell<Vec<u64>>>) -> Names {
    let now = fake.clone();
    Names::with(
        Box::new(fake.clone()),
        Box::new(move |chain: &[&Mount]| {
            let mount = chain[chain.len() - 1];
            let made = now.0.borrow();
            let walked = walk(made.mounts.as_ref().ok_or(Unreached)?, &mount.point);
            entered.borrow_mut().extend(&walked);
            (walked.last() == Some(&mount.id)).then_some(Some(mount.id + 100)).ok_or(Unreached)
        }),
    )
}

/// A pool whose dataset at /mnt/tank/a/b/c was mounted before anything was
/// mounted on a directory above it.
fn pool_with_c() -> Vec<Mount> {
    vec![
        record(1, 0, "/", "zfs", "boot"),
        record(2, 1, "/mnt/tank", "zfs", "tank"),
        record(3, 2, "/mnt/tank/a/b/c", "zfs", "tank/c"),
    ]
}

/// NFS mounted on /mnt/tank/a/b hides the dataset at /mnt/tank/a/b/c. A
/// walk of the path to the dataset, or to a tmpfs over it, would look the
/// rest of the path up on the NFS server, which can hang. So would a walk
/// through a tmpfs on /mnt/tank/a with NFS mounted in it.
#[test]
fn no_probe_walks_into_a_network_mount_on_a_directory_above_a_mount() {
    let nfs = |parent| record(4, parent, "/mnt/tank/a/b", "nfs", "srv:/x");
    let cover = record(5, 3, "/mnt/tank/a/b/c", "tmpfs", "cover");
    let over_a = record(6, 2, "/mnt/tank/a", "tmpfs", "over a");
    let tables = [
        [pool_with_c(), vec![nfs(2)]].concat(),
        [pool_with_c(), vec![cover.clone(), nfs(2)]].concat(),
        [pool_with_c(), vec![over_a, nfs(6)]].concat(),
    ];
    for mounts in tables {
        let fake = Fake::new(mounts.clone());
        let entered = Rc::new(RefCell::new(Vec::new()));
        let mut names = names_walking(&fake, entered.clone());
        assert_eq!(names.name(103), None);
        let ids: Vec<u64> = mounts.iter().map(|mount| mount.id).collect();
        assert!(!entered.borrow().contains(&4), "a probe walked into NFS among {:?}", ids);
    }
    // The cover goes after NFS came, which leaves the dataset on top of its
    // point and still under NFS.
    for learn in BOTH {
        let mut mounts = [pool_with_c(), vec![cover.clone()]].concat();
        let fake = Fake::new(mounts.clone());
        let entered = Rc::new(RefCell::new(Vec::new()));
        let mut names = names_walking(&fake, entered.clone());
        let covering = Some((b"cover".to_vec(), Some(b"/mnt/tank/a/b/c".to_vec())));
        assert_eq!(names.name(105), covering);
        mounts.push(nfs(2));
        assert!(fake.change(&mut names, &mounts, learn).is_empty());
        mounts.retain(|mount| mount.id != 5);
        let gone = fake.change(&mut names, &mounts, learn);
        assert_eq!(gone.into_keys().collect::<Vec<_>>(), vec![105], "{:?}", learn);
        assert_eq!(names.name(103), None);
        assert!(!entered.borrow().contains(&4), "{:?}: a probe walked into NFS", learn);
    }
}

/// A tmpfs mounted on /mnt/tank/a hides the dataset at /mnt/tank/a/b/c, and
/// a walk of the path to the dataset ends in the tmpfs. So the dataset is
/// probed once the tmpfs goes, and not before.
#[test]
fn a_mount_hidden_by_a_mount_above_it_is_probed_once_uncovered() {
    for learn in BOTH {
        let mut mounts = pool_with_c();
        mounts.push(record(4, 2, "/mnt/tank/a", "tmpfs", "over a"));
        let fake = Fake::new(mounts.clone());
        let mut names = names_walking(&fake, Default::default());
        assert_eq!(names.name(103), None);
        assert_eq!(names.name(104), Some((b"over a".to_vec(), Some(b"/mnt/tank/a".to_vec()))));
        mounts.pop();
        let gone = fake.change(&mut names, &mounts, learn);
        assert_eq!(gone.into_keys().collect::<Vec<_>>(), vec![104], "{:?}", learn);
        let uncovered = Some((b"tank/c".to_vec(), Some(b"/mnt/tank/a/b/c".to_vec())));
        assert_eq!(names.name(103), uncovered, "{:?}", learn);
    }
}

/// probe_order offers the mounts that a walk of the path to their point
/// reaches through mounts of local types alone, and no others.
#[test]
fn probe_order_offers_the_mounts_that_a_walk_reaches() {
    let boot = || record(1, 0, "/", "zfs", "boot");
    let tables = [
        ("table", table()),
        ("nested", nested()),
        // mount --rbind /mnt/p /mnt/p stacks a copy of p and of the mount in
        // it, and r is mounted in the copy after it.
        (
            "rbind P P",
            vec![
                boot(),
                record(2, 1, "/mnt/p", "zfs", "tank/p"),
                record(3, 2, "/mnt/p/q", "zfs", "tank/p/q"),
                record(4, 2, "/mnt/p", "zfs", "tank/p"),
                record(5, 4, "/mnt/p/q", "zfs", "tank/p/q"),
                record(6, 5, "/mnt/p/q/r", "zfs", "tank/p/q/r"),
            ],
        ),
        // x, mounted on /mnt/x after y on /mnt/x/y, hides y. z is mounted in
        // x, where a walk reaches it.
        (
            "hidden",
            vec![
                boot(),
                record(2, 1, "/mnt/x/y", "tmpfs", "y"),
                record(3, 1, "/mnt/x", "tmpfs", "x"),
                record(4, 3, "/mnt/x/y/z", "zfs", "tank/z"),
            ],
        ),
        // A mount moved onto /mnt/a/b hides one mounted at /mnt/a/b/c before
        // the move, though it was made first.
        (
            "moved",
            vec![
                boot(),
                record(2, 1, "/mnt/a/b", "tmpfs", "moved"),
                record(3, 1, "/mnt/a/b/c", "zfs", "tank/c"),
            ],
        ),
        // A walk from "/" enters no mount stacked on "/".
        (
            "stacked on /",
            vec![
                boot(),
                record(2, 1, "/", "tmpfs", "over root"),
                record(3, 2, "/mnt/in", "zfs", "tank/in"),
                record(4, 1, "/mnt/x", "zfs", "tank/x"),
            ],
        ),
        (
            "nfs above",
            [pool_with_c(), vec![record(4, 2, "/mnt/tank/a/b", "nfs", "srv:/x")]].concat(),
        ),
        (
            "nfs in a tmpfs above",
            [
                pool_with_c(),
                vec![
                    record(4, 2, "/mnt/tank/a", "tmpfs", "over a"),
                    record(5, 4, "/mnt/tank/a/b", "nfs", "srv:/x"),
                ],
            ]
            .concat(),
        ),
    ];
    let mut wrong = Vec::new();
    for (what, mounts) in tables {
        let local = |id: &u64| mounts.iter().any(|m| m.id == *id && datasets::is_local(&m.fstype));
        let mut reached: Vec<u64> = mounts
            .iter()
            .filter(|mount| {
                let walked = walk(&mounts, &mount.point);
                walked.last() == Some(&mount.id) && walked.iter().all(local)
            })
            .map(|mount| mount.id)
            .collect();
        let mut offered: Vec<u64> =
            datasets::probe_order(&mounts).into_iter().map(|i| mounts[i].id).collect();
        reached.sort();
        offered.sort();
        if offered != reached {
            wrong.push(format!("{}: offered {:?}, a walk reaches {:?}", what, offered, reached));
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// A walk that does not reach its mount, as when it meets a mount whose
/// event is unread, records nothing. The table is listed whole, and the
/// mount is probed again after the listing. A walk that fails again after
/// it waits for the next change, so a failure that a listing does not cure
/// costs no listing at each answer.
#[test]
fn a_walk_that_misses_its_mount_is_tried_again_after_a_listing() {
    let fake = Fake::new(nested());
    // How many walks of each mount fail from now on.
    let misses = Rc::new(RefCell::new(BTreeMap::from([(4, 1)])));
    let left = misses.clone();
    let mut names = Names::with(
        Box::new(fake.clone()),
        Box::new(move |chain: &[&Mount]| {
            let mount = chain[chain.len() - 1];
            match left.borrow_mut().get_mut(&mount.id) {
                Some(count) if *count > 0 => {
                    *count -= 1;
                    Err(Unreached)
                }
                _ => Ok(Some(mount.id + 100)),
            }
        }),
    );
    let tank_a_b = Some((b"tank/a/b".to_vec(), Some(b"/mnt/tank/a/b".to_vec())));
    assert_eq!(names.name(104), tank_a_b);
    assert_eq!(fake.listings(), 2);
    let mut mounts = nested();
    mounts.push(record(7, 1, "/mnt/seven", "zfs", "tank/seven"));
    misses.borrow_mut().insert(7, u32::MAX);
    fake.change(&mut names, &mounts, Learn::Events);
    assert_eq!(fake.listings(), 3);
    for _ in 0..3 {
        assert_eq!(names.name(107), None);
    }
    assert_eq!(fake.listings(), 3, "a walk that keeps failing listed the table at each answer");
    misses.borrow_mut().insert(7, 0);
    mounts.push(record(8, 1, "/mnt/eight", "zfs", "tank/eight"));
    fake.change(&mut names, &mounts, Learn::Events);
    let seven = Some((b"tank/seven".to_vec(), Some(b"/mnt/seven".to_vec())));
    assert_eq!(names.name(107), seven);
    assert_eq!(fake.listings(), 3);
}

/// A rename above two mounts moves both, and gives no event. A table that
/// has looked one of them up again since has the new point for it and the
/// old one for the other, and a walk along that chain would go astray. So
/// the table is listed whole before the probe, which is given every mount
/// of its chain where it is now.
#[test]
fn a_mount_outside_its_parents_point_is_probed_after_a_listing() {
    let mut mounts = nested();
    mounts.push(record(7, 4, "/mnt/tank/a/b", "tmpfs", "cover"));
    let fake = Fake::new(mounts.clone());
    let now = fake.clone();
    let astray = Rc::new(RefCell::new(Vec::new()));
    let record_astray = astray.clone();
    let mut names = Names::with(
        Box::new(fake.clone()),
        Box::new(move |chain: &[&Mount]| {
            let made = now.0.borrow();
            let current = made.mounts.as_ref().unwrap();
            for link in chain {
                if !current.iter().any(|mount| mount.id == link.id && mount.point == link.point) {
                    record_astray.borrow_mut().push(link.id);
                    return Err(Unreached);
                }
            }
            Ok(Some(chain[chain.len() - 1].id + 100))
        }),
    );
    names.update();
    // mv /mnt /srv, and then the cover over tank/a/b goes, which an event
    // says. A lookup by name looks tank/a up again, which gives its new
    // point, and finds its fsid without a listing.
    mounts.pop();
    fake.set(Some(renamed_mnt(mounts)));
    names.detached(7);
    assert_eq!(names.fsids(b"tank/a"), vec![103]);
    let tank_a_b = Some((b"tank/a/b".to_vec(), Some(b"/srv/tank/a/b".to_vec())));
    assert_eq!(names.name(104), tank_a_b);
    assert!(astray.borrow().is_empty(), "walks along chains with old points: {:?}", astray);
}
