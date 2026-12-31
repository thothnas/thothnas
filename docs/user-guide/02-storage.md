# 2. Storage

This chapter is about the disks themselves: getting a new disk ready, combining
disks so one can fail without losing anything, encrypting a disk, and using
other computers' shares as if they were local folders.

## A few words first

- A **disk** (or *drive*) is the hardware. Linux names them `sda`, `sdb`... or
  `nvme0n1` for NVMe SSDs. On the example NAS they're `vda`, `vdb`... These
  names can change between restarts, so ThothNAS remembers disks by a fixed ID
  where it matters.
- A **partition** is a slice of a disk, such as `sda1`. A disk for data usually
  has just one, or none at all.
- A **filesystem** is the way files are organized on a disk or partition. A new
  disk has none: you *format* it to make one. **ext4** is the safe all-round
  choice. **XFS** suits very large files. **btrfs** and **ZFS** add snapshots and
  checks that spot damaged files.
- **Mounting** makes a filesystem appear as a folder, such as `/srv/data`.
  Everything you save in that folder goes onto that disk. The folder is called
  the **mount point**.
- **Redundancy** means keeping each piece of data on more than one disk, so
  losing a disk loses nothing. RAID 1, ZFS mirrors and SnapRAID all give you
  this. It is **not** a backup: deleting a file deletes it from every disk at
  once. See [Backup](04-backup.md).

> **Careful:** Formatting, wiping or adding a disk to RAID, LVM or ZFS **erases
> everything on it**. ThothNAS asks before it does, and never offers the disk
> Linux is running from. Check the size and model of the disk before you
> confirm.

## Which should I use?

| You have | A good choice |
|---|---|
| One data disk | Format it **ext4** and mount it (below) |
| Two disks of the same size, and want one to be able to fail | A **RAID 1** mirror, or a **ZFS** mirror |
| Three or more disks | **ZFS** (raidz) or **RAID 5/6** |
| Disks of different sizes, mostly films and photos that rarely change | **MergerFS** to join them into one folder, plus **SnapRAID** for protection |
| A disk with private papers | **Encryption** under the filesystem |

## Disks

*Storage › Disks* is about the disks themselves: how they are, when they sleep
and how fast they are. What's on them is on [Filesystems](#filesystems).

### Overview

Every disk with its size, health, temperature, connection and controller. A link
running slower than the disk can go is marked: it usually means a bad cable or a
slow port. Sleeping disks aren't woken: they show the health they reported last.

![The disks and their health](images/disks.png)

**Health** says:

- **OK**: the disk reports no problem.
- **Wearing out**: it still works, but it has sectors it couldn't read or had to
  replace, or an SSD has used up most of its life. Check that your backups work,
  and plan to replace it. A number that keeps rising is a bad sign.
- **Failing**: the disk itself says it's about to fail. Back up what's on it now
  and replace it.
- **unknown**: the disk doesn't report its health (many USB sticks and SD cards),
  or it has been asleep since ThothNAS started.

**Details** opens the disk's **SMART** report: its own record of errors,
temperature and hours of use, and its past self-tests. **Run short test** (a
couple of minutes) or **Run long test** (hours on a big disk; the report says how
long) has the disk test itself now, on top of the tests the **smart** feature
schedules. The disk stays usable meanwhile. Open it again to see how far it got
and, once it ends, the result; **Stop test** cancels it.

Health needs the **smart** feature (see
[Notifications](08-system.md#notifications)). With it, the NAS also checks the
disks by itself and warns you.

### Power

The **Power** tab (the **spindown** feature) lets hard disks go to sleep when
nothing uses them. A sleeping disk is quiet, stays cooler and uses a few
watts less. The tab lists the SATA, SAS and USB disks. NVMe drives and SD
cards look after their own power, so they aren't listed.

Click **Edit** next to a disk and choose:

- **Put to sleep after**: how long the disk may go without being read or
  written before it sleeps. *Never* keeps it awake.
- **Power level (APM)**: how hard the disk itself tries to save power. Levels
  below 128 also let it sleep by itself. Leave it as it is unless you have a
  reason to change it.
- **Noise level (AAM)**: quieter, slower seeks or louder, faster ones. Most newer
  disks ignore it.
- **Write cache**: on is faster. Without a UPS, a power cut can lose what was
  still in the disk's cache.

ThothNAS gives the disk these settings, and gives them again when the disk is
plugged in again or the NAS wakes from sleep, since disks forget them when they
lose power. It also watches each disk without waking it, and puts it to sleep
itself when it has been idle for its time. Some disks (WD Red, for example)
ignore their own timer, and this makes them sleep too.

The **Now** column shows whether each disk is asleep, or how long until it
sleeps. **Sleep now** puts a disk to sleep straight away. **Remove**
removes a disk's settings. The disk then keeps what it has until it next loses
power.

If a disk never goes to sleep, something keeps using it: Docker apps or
virtual machines with data on it, a media server scanning its library,
computers browsing a share, or ZFS with `atime=on`. Keep app data on an SSD
and use the hard disks for files. A sleeping disk takes 5 to 15 seconds to
wake, and waking it many times a day wears it, so choose a longer time (an hour
or more) for disks used every few minutes.

### Speed

The **Speed** tab (the **diskbench** feature) measures how fast disks read and
write. Use it to compare disks, to check a new disk or cable, or to see
what a RAID, pool or cache setting changes.

![Disk speed results](images/diskbench.png)

- **A folder** tests the disks under that folder, with their filesystem, RAID or
  pool, the way your files see them. It writes a test file there (choose its
  size; there must be that much free space) and removes it afterwards.
- **A whole disk** tests the disk itself. It only reads, so it's safe on a disk
  that has data on it.

Four tests run in turn: **sequential** read and write in large pieces (like
copying videos), and **random 4K** read and write in small pieces in random
places (like apps, databases and folders of many small files). Sequential
results are in MB/s. Random results are in IOPS (requests per second), and
higher is better for both.

Every result is kept in the table, so you can compare. A result marked
*includes memory cache* came from a filesystem that can't bypass the memory
cache (ZFS before 2.3, or a folder in the write cache), so it's higher than
the disks alone. Other work on the NAS at the same time lowers the results.
Running write tests often adds a little wear to SSDs, so don't run them in a
loop.

## Filesystems

*Storage › Filesystems* is always there; it needs no feature. It has three tabs.
Pools and snapshots are on their own pages: [Btrfs](#btrfs) and [ZFS](#zfs).

### Block Devices

Every disk and partition in the machine, with its size, filesystem, where it's
mounted and its model.

![Block devices](images/filesystems.png)

**Erase…** on each row opens a menu with three ways to empty a disk. Each one
shows the disk's size and model and what's on it now, and works only once you
type the disk's name, so you can't erase the wrong one by a slip:

- **Format…** makes a new, empty filesystem on it.
- **Clear signatures…** removes the marks that say what was on the disk (old
  filesystems, RAID or ZFS labels), so it shows as empty. It's quick and doesn't
  overwrite your files, but they're no longer found.
- **Secure wipe…** overwrites the disk, for when you give it away or throw it out.
  This can take hours on a big disk.

The **⋯** menu after it has:

- **Check FS** checks the filesystem for errors and repairs them. It has to be
  unmounted first.
- **Disk health (SMART)** opens the disk's health report on the [Disks](#disks) page.

Greyed-out buttons mean the disk is in use, for example by the running system,
and can't be changed.

### Preparing a new disk

1. Find the new disk on **Block Devices**. It shows a size and model but no
   filesystem.
2. Click **Erase…** on it, then **Format…**. Choose **ext4** unless you have a
   reason not to, and give it a label, such as `data`. Check that it's the right
   disk, type its name and click **Format**.

   ![The Format dialog](images/dlg-format.png)

3. Open the **Mounts** tab and click **Mount**.

   ![The Mount dialog](images/dlg-mount.png)

   - **Device**: click **Find** and pick the disk you just formatted. Leave
     *Use a /dev/disk/by-id name* ticked, so the right disk is found after a
     restart.
   - **Mountpoint**: a folder under `/srv`, such as `/srv/data`. ThothNAS
     creates it.
   - Leave **Also mount at boot** ticked, so it's mounted again after every
     restart (ThothNAS adds it to `/etc/fstab`).
4. Click **Mount**. The disk is now in use, at `/srv/data`.

> **Tip:** Keep data under `/srv` (for example `/srv/data`, `/srv/media`). Share
> links and some other pages only offer folders under `/srv`, `/mnt`, `/media`,
> `/home` and `/export`.

### Mounts

Everything mounted right now: how big it is, how full, and which page set it up
(**Set up by**). The bar under **Usage** turns orange past 65% full and red past
85%, so a filesystem that's filling up stands out. **Unmount** unmounts it.

![Mounts](images/filesystems-mounts.png)

If you mounted something yourself outside ThothNAS, it shows as *Not managed by
ThothNAS*, with a button to take it over.

On an ext4 (or ext2, ext3) filesystem, here or under *Block Devices*, the
**sliders** button opens its settings, which can change while it's mounted:

- **Space kept for root**: ext4 keeps 5% of the disk that only the system
  can fill, so it keeps working when the disk is full. On a 4 TB data disk
  that's 200 GB no share can use; 0 or 1% is fine for a disk that holds only
  data. Keep 5% on the system disk.
- **Label**, the name the disk shows under.
- **Check at boot** every so many mounts or days (0 is never).
- **On an error**: carry on, make it read-only (the safest for your data), or
  stop the system.

### fstab

`/etc/fstab` is the list of filesystems Linux mounts when it starts. This tab
holds ThothNAS's own entries. **Apply to fstab** writes them into their own
marked part of the file and mounts any that aren't mounted yet; anything else in
the file is left alone.

![fstab entries](images/filesystems-fstab.png)

Entries get the `nofail` option, so a missing or broken data disk doesn't stop
the NAS from starting.

**Check at boot** has Linux look for errors on the filesystem, and repair them,
before mounting it. New entries have it off. For a data disk with ext4 or FAT, pick
*After the system disk*; *First* is for the system disk only. XFS and Btrfs
don't use it. On ext4, the checks every so many mounts or days (see
[Mounts](#mounts)) happen at boot only when this is on. In `/etc/fstab` it's the last number on the line
(`fs_passno`), and **dump** is the one before it (`fs_freq`), for an old backup
program; leave it at 0.

#### Moving a mount point

To mount a disk somewhere else, say `/srv/media` instead of `/srv/disk1`, use
the **Move** button (two arrows) on its entry rather than editing it. Type the
new place and press **Check**, and ThothNAS lists:

- what it will change to the new place: shares, backup jobs and their
  destinations, Compose folders and variables, VM storage, share links and
  anything else in ThothNAS that uses folders on that disk;
- what uses a folder *holding* the disk (a share of all of `/srv`, for
  example), and whether that folder still holds it at the new place;
- what it can't change, for you to check afterwards: compose files and scripts
  that mention the old place, MergerFS patterns such as `/srv/disk*`, and KVM
  storage pools.

![Moving a mount point](images/dlg-fstab-move.png)

While it moves, the disk is mounted at both places, so nothing loses it. Then
the old mount is removed. If a program outside ThothNAS still has files open
there, the old mount stays until that program stops. It's gone after a
restart either way.

Tick **Leave a link at the old place** to put a link at `/srv/disk1` pointing to
`/srv/media`, so things set up outside ThothNAS keep working. ThothNAS only
adds the link when the old folder is empty. It never removes files to make room
for it.

The new place must be a new or empty folder. Anything mounted inside the old
place has to be unmounted first.

## Snapshots: what they are

A **snapshot** keeps a folder exactly as it was at one moment. It's made in a
second and takes no space at first; it grows only as the files in the folder
change. If a file is deleted or overwritten by mistake, or ruined by
ransomware, you copy it back out of a snapshot. Btrfs, ZFS and bcachefs can all
take them.

- Snapshots live on the **same disks** as the files, so they don't replace a
  backup: a failed disk takes them with it. A **send** or **replication** job
  (below) copies them to another disk or another NAS.
- A **snapshot job** takes one on a schedule, every hour say, and deletes the
  oldest so only the newest so many (or those from the last so many days) are
  kept. It can also delete older ones early when the disk gets too full.
- Windows can show them as **Previous Versions**: right-click a file or folder
  on the share, then *Properties › Previous Versions*. Turn this on for a share
  on the [Samba](03-sharing.md#shares-adding-a-share) page.
- Snapshots of a btrfs or bcachefs folder are kept in `.snapshots` at the top
  of the disk, and of ZFS in the hidden `.zfs/snapshot` folder. Backups made
  with Borg, restic, rsnapshot or rsync leave `.snapshots` out, so they don't
  copy every snapshot again.

## Btrfs

*Storage › Btrfs* is always there; btrfs is part of Linux. Format a disk as
btrfs on the [Filesystems](#filesystems) page and mount it; it shows up here.

![Btrfs filesystems](images/btrfs.png)

- **Filesystems** lists each one with where it's mounted, how many disks it
  has, how it keeps data (*single*, or *raid1* for two copies on different
  disks) and how full it is. The buttons show the **Usage**, open the
  **Scrub** window, **Balance** it and change its **Label**. A scrub reads
  everything and repairs bad data from the other copy; the window shows how far
  a running one is (the list says *scrubbing* meanwhile), and starts, stops or
  resumes one. On a one-disk filesystem, **Metadata twice (dup)** keeps two
  copies of the metadata (the filesystem's own records of where everything
  is), so a scrub can repair a bad spot in them; it's on by default, and
  turning it off saves a little space. *Balance* hands back space held by
  half-empty chunks, which stops a btrfs disk saying it's full while it isn't;
  it also changes how data is kept, for example to **raid1** after adding a
  second disk.
- **Disks** adds a disk to a filesystem (all its data is erased), replaces a
  failing one, or removes one after moving its data to the others. USB disks
  can't join other disks this way: a USB connection drops for a moment now and
  then, and btrfs then counts the disk as failed. A btrfs on one USB disk is
  fine. **Errors**
  counts read, write and checksum errors; [Notifications](08-system.md#notifications)
  tell you when they go up.
- **Subvolumes and snapshots**: a **subvolume** is a folder that can be
  snapshotted by itself. Make one per share (*Create subvolume*), such as
  `photos` and `documents`. Each subvolume's snapshots are listed under it.
  **Snapshot now** takes one. On a snapshot, **What changed since** compares it
  with now, and **⋯** can **restore** it as a new subvolume next to the
  original (to copy files back) or **roll back** the subvolume to it. Rolling
  back keeps the current subvolume as *name.before-date* until you delete it.
  *Sizes* turns on quotas, which show how much space each snapshot holds by
  itself; choose *simple quotas*, which cost little.

  ![Btrfs subvolumes and snapshots](images/btrfs-subvolumes-and-snapshots.png)

- **Scheduled jobs**:
  - **Snapshots** of a subvolume, every hour say, keeping the newest so many.
  - **Send to another disk or machine** copies the subvolume's snapshots to a
    folder on another btrfs disk, here or on another NAS over SSH. The first
    run copies everything; after that only what changed. **Show key** gives
    this NAS's SSH key to add on the other machine.
  - **Scrubs**, once a month, and **Balances** with filters, once a week, keep
    the filesystem healthy.

  ![A Btrfs snapshot job](images/dlg-btrfs-job.png)

> **Tip:** A snapshot doesn't include the subvolumes inside the one it's taken
> of. If the system disk is btrfs and Timeshift (*Backup › System Backup*)
> already snapshots it, this page leaves `/` and `/home` to Timeshift.

## ZFS

*Storage › ZFS* (the **ZFS** feature) manages ZFS, a filesystem and volume
manager in one. It checks every file it reads against a checksum, repairs
damaged files from the other copy, and takes instant snapshots. 4 GB of memory
or more is best.

![ZFS pools](images/zfs.png)

### Pools

A **pool** is a group of disks, such as `tank`. **Create pool** asks for a name,
the empty disks, and how to combine them:

- **Mirror**: every disk holds the same data (like RAID 1);
- **RAID-Z1 / Z2 / Z3**: one, two or three disks' worth of space holds parity,
  so that many disks can fail (like RAID 5 / 6);
- **Basic**: no copies, all the space; nothing survives a failed disk.

A disk marked *USB* can only be a pool on its own, for example to receive
backups. A USB connection drops for a moment now and then, and a pool of
several disks counts the disk as failed, so a USB disk can't join other disks:
not in a new pool, added to one, attached as a mirror or replacing one of
several.

![Creating a ZFS pool](images/dlg-zfs-pool.png)

*More options* sets compression (*lz4* is a good default), the mount point
(`/tank` by default) and how the disks are recorded: by **disk ID**, so a pool
still finds its disks after they move to other ports. **Import pool** brings in
a pool made on another system, for example after moving the disks.

On each pool: **Status** shows each disk's state and errors, **Disks** takes a
disk offline, brings it back, **replaces** a failing one, **attaches** a disk to
make a mirror (or grows a RAID-Z by one disk), detaches one, and **Add disks**
adds space or an SSD as read cache, write log or a *special* vdev for
metadata. The **stethoscope** starts a **scrub**, which reads every file and
repairs any damage; run one every month or so. *More* has the pool's history,
**Clear errors**, **TRIM** for SSDs, **Export** (before moving the disks to
another machine) and **Destroy**.

### Datasets

A **filesystem** is a folder in a pool with its own settings and snapshots,
such as `tank/photos`; make one per kind of data. A **volume** is a virtual disk
for virtual machines or iSCSI. **Create filesystem** asks for a name, and
optionally a mount point, a record size (1M suits large media files),
compression and **encryption** with a passphrase.

![ZFS datasets](images/zfs-datasets.png)

- An encrypted dataset shows a lock. **Encryption** (in its **⋯** menu) **locks** and
  **unlocks** it, and changes the passphrase. Without the passphrase nobody can
  read the data, you included. It can also **unlock at boot** in one of these ways:
  - with the passphrase kept on the NAS;
  - with its key fetched from a web server;
  - by a **Tang server** on your network (the dataset then opens only at home);
  - by the machine's **TPM2** security chip (the disks can't be read in another
    machine);
  - by both a Tang server and the TPM2.

  For Tang and TPM2 the passphrase is sealed with Clevis, which is installed the
  first time, and only the sealed form is kept on the NAS. Enter the passphrase
  at the top of the dialog first. The optional thumbprint (`tang-show-keys` on
  the Tang server) makes sure it's really your Tang server. If you change the
  passphrase later, it's sealed again for you.

  ![Unlocking a ZFS dataset at boot with a Tang server](images/dlg-zfs-encryption.png)

- The **⋯** menu also **renames** it, makes a **clone** (a writable copy that shares the
  space until it changes), **mounts** or unmounts it, and **deletes** it. A
  dataset that a share or job uses can't be renamed or deleted.
- **Properties** shows and changes every ZFS setting, such as compression,
  quota or record size.

### Snapshots

The **Snapshots** tab lists snapshots, newest first. Pick a dataset to see only
its own. **What changed since** lists the files added, changed and removed;
**clone** makes a new filesystem from a snapshot; **roll back** puts the
dataset back as it was (newer snapshots of it are deleted); *Delete* removes one
snapshot, or it and every older or newer one.

### Scheduled jobs, ARC and settings

- **Snapshots** of a dataset, with or without the datasets inside it, keeping the
  newest so many or those from the last so many days.
- **Scrubs** of one pool or every pool; the job waits for the scrub to finish, so
  a scrub that finds problems shows as failed.
- **Replication** sends a dataset's snapshots to another pool here or on another
  NAS over SSH, only what changed after the first run. It can send encrypted
  data as it is, so the other NAS stores it without being able to read it.
  It can also **fetch** a dataset from another NAS, which suits a backup server:
  only the backup server has a key to the other machine, so someone who breaks
  into that machine can't log in to the backups.

  1. On the backup server, choose *Show key* on the Jobs tab, and add the key on
     the other NAS (its *Network › SSH* page, or `~/.ssh/authorized_keys`).
  2. Add a replication job and choose *Fetch from another machine (SSH)*. The
     destination must not exist yet; the first run makes it.

  The copy is **read-only**, and nothing in it is rolled back or deleted because
  of a change on the other NAS, even if snapshots or datasets are deleted there.
  Old snapshots stay until *Keep on this NAS* says how many to keep. Don't make
  the copy writable or take snapshots of it yourself: any change to it makes the
  next run fail. If you delete snapshots by hand, keep the newest one, as the
  next run starts from it. The other machine's mount points and its own NFS and
  Samba share settings aren't taken over.

  To fetch without logging in as root, let a snapshot job on the other NAS make
  the snapshots, tick *Send the snapshot job's snapshots* with the same prefix,
  and allow the user there to send: `zfs allow backupuser send tank/data`. With
  *With the datasets inside it* or without a snapshot job, the user needs more
  rights.
- **ARC** shows ZFS's read cache in memory and how often it finds what's asked
  for. **Settings** can cap it, if virtual machines need fixed memory, and
  sends ZFS's own warnings (a failed disk, a scrub with errors) to
  [Notifications](08-system.md#notifications). **Logs** shows what the jobs did,
  every pool event, and the remote key fetches at boot.

## RAID

*Storage › RAID* (the **mdadm** feature) combines disks into one **array**,
which you then format and mount like a single disk.

![RAID arrays](images/raid.png)

- **RAID 1** (mirror): every disk holds the same data. Two disks give you the
  space of one, and either can fail.
- **RAID 5**: three or more disks; one disk's worth of space holds parity, and
  any one disk can fail.
- **RAID 6**: four or more disks; two can fail.
- **RAID 10**: mirrors striped together, four or more disks; fast, and survives
  one failed disk per mirror.
- **RAID 0**: no redundancy at all. Avoid it for data you care about.

To make one:

1. Click **Create array**, give it a name, choose the level and tick the disks.
   Only empty disks are offered, and never USB disks: a USB connection drops
   for a moment now and then, and the array then counts the disk as failed.

   ![Creating a RAID array](images/dlg-raid-create.png)

2. The array appears straight away, and starts **syncing**: copying the disks
   so they match. You can use it while it syncs. With big disks this takes
   hours.
3. Format and mount it on *Storage › Filesystems* (it's called `md0`, `md1`...),
   as for a [new disk](#preparing-a-new-disk).

On each array:

- **Add disks** adds a spare (which takes over by itself when a disk fails) or
  grows the array.
- **Remove disk** takes a failing disk out, so you can replace it. The array
  rebuilds onto a spare, or onto the new disk once you add it.
- **Add journal** (RAID 5 and 6) gives the array a **write journal**: see
  below.
- **Check** reads every disk and compares them. Linux also runs a check once a
  month by itself. **Stop check** stops one that's running.
- The **i** button shows the full details.

When a disk fails, the status changes from **clean** to **degraded** and, if
[notifications](08-system.md#notifications) are on, you get a message. Replace
the disk soon: until then, one more failure loses the array.

### Write journal

RAID 5 and 6 can have a **write journal**: an extra disk, ideally a fast SSD,
that every write goes to first. If the power goes in the middle of a write, the
array finishes it from the journal instead of being left with wrong parity (the
"write hole"), and it doesn't need a long resync after a crash. Small writes can
also get faster.

- Choose one under **Write journal** when you create the array, or add one
  later with **Add journal**. Adding one later only works while nothing uses
  the array: unmount its filesystem first. It takes a moment.
- The journal needs little space; a small SSD is enough.
- Every write depends on the journal. If the journal disk fails, the array
  becomes **read-only** until you add another, so use a reliable SSD (or a
  RAID 1 of two SSDs as the journal). It can't be taken out of a working array.
- An array with a journal can't grow onto more disks; you can still add spares.

## LVM

*Storage › LVM* (the **lvm** feature) pools disks into a **volume group** and
carves it into **volumes** that you can resize later. It's handy when you don't
know yet how much space each kind of data needs.

![LVM volume groups and volumes](images/lvm.png)

1. **Create group**: name it and pick one or more empty disks.
2. **Create volume**: pick the group, a name and a size, such as `500G`.
3. Format and mount the volume (`/dev/<group>/<volume>`) on *Storage ›
   Filesystems*.

Later, **Resize** grows a volume (and its filesystem); ext4 can also shrink, XFS
can't. **Snapshot** keeps a copy of how the volume was, storing only what
changes afterwards, up to the size you give it. **Add disks** grows the group;
**Remove disk** moves its data to the other disks first, if they have room.

## bcachefs

*Storage › bcachefs* (the **bcachefs** feature, Debian only) is a newer
filesystem that can span several disks, keep more than one **copy** of
everything, **compress** files, **encrypt** them, take **snapshots**, and put a
fast SSD in front of big, slow hard disks. It needs Linux 6.16 or newer: if your
kernel is older, installing the feature says so; a newer one can be installed on
the [Kernel](08-system.md#kernel) page. The module that runs bcachefs is
downloaded ready-made when one exists for your kernel, and otherwise built on
the NAS, which takes a few minutes. Since bcachefs 1.40 that build needs a newer
Rust than Debian 13 has, so it's done in a container with its own toolchain
(using Docker if you have it, otherwise Podman is added); the first build takes
longer, as the toolchain is set up too.

> **Tip:** bcachefs is young. For data you can't afford to lose, ZFS or RAID are
> older and better known; if you use bcachefs, keep good backups.

![bcachefs filesystems](images/bcachefs.png)

### Creating a filesystem

Click **Create filesystem**. Everything on the chosen devices is erased.

![Creating a bcachefs filesystem](images/dlg-bcachefs-create.png)

- **Label** and **Devices**: one or more empty disks. USB disks aren't offered.
- **Copies of data (replicas)**: 2 keeps every file on two disks, so one can
  fail. It needs at least that many disks.
- **Use device groups**: for fast and slow tiers, such as writing to and caching
  on an SSD, then moving data to hard disks in the background.
- **Compression** (*zstd* or *lz4* save space), **Checksum**, and **Encrypted**
  with a passphrase (and **Unlock at boot** to open it by itself).
- **Mount it now** and **and at boot** mount it straight away and at every
  start. Click **Erase and create**.

### The tabs

- **Filesystems**: each filesystem, where it's mounted, its devices, how many
  copies it keeps, and how full it is. Its buttons show the **Usage**, change the
  **Options**, **Snapshot the whole filesystem now**, take it offline, and
  **Unmount** it.
- **Devices**: add a disk to a filesystem, or **evacuate** one (move its data to
  the others) before taking it out. **Grow** uses the new space of a disk that
  was made bigger, such as an LVM volume, a virtual machine's disk or a
  partition.
- **Subvolumes**: folders that can be snapshotted on their own, and their
  snapshots.

  ![bcachefs subvolumes](images/bcachefs-subvolumes.png)

- **Scheduled jobs**: **snapshots** of a subvolume on a schedule, keeping the
  newest so many, and **scrubs**, which read everything and repair bad data from
  the other copies.
- **Damage**: files whose data couldn't be read or repaired. Restore them from a
  backup, then clear the record.
- **Settings** shows where the kernel module came from, and why, if it couldn't
  be built. **Build the module** picks how it's built when there's no
  ready-made one: *Automatically* (DKMS when it can, otherwise in a container),
  *With DKMS*, or *In a container*; saving installs bcachefs again to switch
  over. It also chooses where the bcachefs tools come from. **Log** shows what
  the jobs did.

## MergerFS

*Storage › MergerFS* (the **mergerfs** feature) shows the folders of several
disks as **one folder**. Each file is still stored whole on one disk, so if a
disk dies you lose only the files on that disk, and the other disks still read
normally anywhere. It suits films, music and photos on disks of different sizes.

![A MergerFS pool](images/mergerfs.png)

**Add Pool** asks for:

- **Name** and **Mount point**: where the joined folder appears. It is
  `/srv/mergerfs/<name>` unless you choose another folder. Share this folder,
  not the separate disks;
- **Folders**: the folders to join, one per line, such as `/srv/disk1` and
  `/srv/disk2`. **Add a disk** adds the folder a mounted disk is at, and a
  pattern such as `/srv/disk*` takes every matching folder;
- **Create policy**: which disk new files go to. **Percentage free random
  distribution** (pfrd), the default, fills the disks evenly;
- **Minimum free space**: a disk with less free space than this gets no new
  files until all the disks are that full (4 GB unless you change it);
- **Options**: mergerfs mount options, for those who know them;
- **Mount at boot**: mounts the pool when you save it and every time the
  system starts. At startup the pool waits for its disks, and if one of them
  is missing the pool stays unmounted instead of hiding files.

The button above a pool's folders (such as **3 folders**) opens a list of
them, each with a bar showing how full its disk is, and one for the whole
pool. The thin line on a bar is where the minimum free space starts. The list
also warns you about:

- **On the system disk**: the folder is on the disk the system runs from.
  Usually this means the disk that should be there isn't mounted, so new files
  fill up the system disk instead;
- **Same disk as…**: two folders are on one disk, which counts once in the
  pool's total;
- **Full**: the disk has less free space than the minimum and gets no new files;
- **Missing** or **Not responding**: the folder isn't there, or its disk
  didn't answer within a few seconds.

The page remembers which lists you left open.

**Mount** and **Unmount** start and stop the pool. They don't change Mount at
boot. A pool that a share or a backup uses can't be deleted until you remove
them. **⋯** has the rest:

- **Restart** remounts the pool. Saving does this by itself, but only when
  no files in the pool are open.
- **Remove a folder…** takes one folder out of the pool and copies its files
  back into the pool, onto the other folders. Do this before you take a disk
  out. It first checks that the files fit. Tick **Delete each file…** to
  empty the old disk as it goes. If the copy fails, the folder goes back into
  the pool.
- **Balance** moves files between the disks until they are about equally
  full. On big disks this takes hours.
- **Remove duplicates…** finds files that are on more than one disk and keeps
  one copy: the newest, oldest, largest, smallest, or the one on the disk with
  the most free space. Start with a **practice run**, which only lists what it
  would delete.

Balance and Remove duplicates leave SnapRAID's parity and content files and
disk quota files alone.

MergerFS doesn't protect anything by itself; pair it with SnapRAID.

## Encryption

*Storage › Encryption* (the **luks** feature) encrypts a whole disk, partition
or array. Without the passphrase, whoever has the disk sees only noise; that
protects you if a disk is stolen or sent back for repair.

![Encrypted devices](images/luks.png)

1. Click **Encrypt a device**, pick an empty disk and choose a passphrase.
   Everything on the disk is erased.
2. Click **Unlock** and type the passphrase. An unlocked device appears as
   `/dev/mapper/<name>-crypt`.
3. On *Storage › Filesystems*, format that `-crypt` device and mount it, as for a
   [new disk](#preparing-a-new-disk).

**Lock** unmounts it and locks it again. **⋯** has:

- **Add / Change / Remove / Test a key**: a device can have several passphrases,
  for example one for you and a spare kept somewhere safe.
- **Download header backup**: the header holds the keys. If it gets damaged,
  the data is gone even with the right passphrase. Download this backup and keep
  it **off** the NAS. **Restore header…** puts it back.
- **Unlock at boot**, so the disk opens by itself when the NAS starts: with a
  **key file** stored on the NAS, a **Tang server** on your network (the disk
  then opens only at home), or the machine's **TPM2** security chip if it has
  one.

> **Careful:** If you forget every passphrase, nobody can get your data back,
> including you. Write the passphrase down and keep it somewhere safe.
> [Configuration backups](04-backup.md#configuration-backup) can include the key
> files too.

## SnapRAID

*Storage › SnapRAID* (the **snapraid** feature) protects a set of data disks with
one or more **parity** disks. Unlike RAID, it doesn't work all the time: it
takes a snapshot of the parity when it **syncs**, usually once a night. Files
changed since the last sync aren't protected yet. It's a good fit for media that
rarely changes, often together with MergerFS.

![A SnapRAID array](images/snapraid.png)

1. Type a name and click **Add array**.
2. **Add drive** for each disk: give it a short name (`d1`, `d2`...), its mount
   point, and its role: **data**, or **parity**. Tick **content** on several
   drives: these keep SnapRAID's list of files.

   The parity disk must be at least as large as the largest data disk.
3. **Rules** leave folders or files out (EXCLUDE), such as temporary files.
4. **Schedule & settings** sets when it runs, such as every night at 3:00, and
   how much to **scrub** each time (check a part of the data against the
   parity).
5. **Run sync script** runs it now. **Run snapraid…** runs single steps, such as
   *status*, *diff* (what changed), *check* or *fix*.

To bring back a disk's files after it fails, put in a new disk, mount it where
the old one was, and run **fix** for that drive from its **Run…** menu. The
**Log** tab shows each run's output.

## Remote Mounts

*Storage › Remote Mounts* (the **remotemount** feature) mounts a folder from
somewhere else so it looks like a local folder on the NAS: a share on another
NAS or a Windows PC (**SMB/CIFS**), an **NFS** export, **SFTP**, **FTP**,
**WebDAV**, or cloud storage (**S3**, and anything **rclone** can reach, such as
Google Drive or OneDrive).

![Remote mounts](images/remotemount.png)

**Add share** asks for the server, the share or path, and a user name and
password if needed. The folder appears under `/srv/remotemount/<name>`. You can
then copy to it with [rsync](04-backup.md#rsync), back up to it, or share it
again.

**Mount** and **Unmount** connect and disconnect it; **Logs** (in the **⋯** menu) shows why a
mount failed (usually a wrong password, or the other machine is switched off).

## iSCSI Disks

*Storage › iSCSI Disks* (the **iscsi** feature) uses a disk that another machine
shares over **iSCSI**, such as another NAS or a storage server, as if it were
inside this one. It's the other end of
[iSCSI targets](03-sharing.md#iscsi-targets), which shares this NAS's disks.


**Add target**:

1. Type the other machine's address and press **Find its targets**; pick one
   from the list (or type its name, which looks like
   `iqn.2003-01.org.example:disk1`).
2. If the target asks for a login, enter its **CHAP user** and **password**.
3. **Connect when this machine starts** connects it again after every restart.

Once connected, the disk shows up on *Storage › Filesystems* like any other disk,
where you can format and mount it. ThothNAS mounts filesystems on iSCSI disks only
after the network is up.

If the other machine only lets some machines in, give it the name shown under
**This machine**.

> **Careful:** Never connect the same disk to two machines at once. Ordinary
> filesystems (ext4, XFS, Btrfs) get damaged when two machines write to them.

Unmount its filesystems on *Storage › Filesystems* before you **Disconnect**;
ThothNAS refuses while they're mounted.

