# 4. Backup

**A NAS is not a backup.** RAID and mirrors protect against a *disk* failing.
They don't protect against a file deleted by mistake, a virus that scrambles
files, a fire, or a power surge that takes out the whole machine. For that you
need copies kept somewhere else.

A good rule of thumb is **3-2-1**: three copies of anything important, on two
different kinds of storage, with one away from home (at a relative's house, or
in the cloud).

## Which backup page should I use?

All of these run on a schedule, keep older versions, and can be started by hand.

| Page | What it's good for |
|---|---|
| **BorgBackup** | Your main backup. Space-saving (it never stores the same data twice), encrypted, keeps many versions. To a disk, another NAS or a borg storage service. |
| **restic** | The same idea as Borg, and can also back up straight to **cloud storage** (S3, Backblaze B2 and others). |
| **rsnapshot** | Keeps hourly, daily, weekly and monthly copies of folders as **plain folders** you can browse; unchanged files take no extra space. |
| **rsync** | Keeps an exact, plain **copy** of a folder on another disk or machine. Simple, but only the latest version. |
| **Cloud Sync** | Copies folders to **cloud storage** (Google Drive, Dropbox, S3, Backblaze B2…) as plain files you can open there, optionally encrypted. Only the latest version. |
| **USB Backup** | Copies a folder to a **USB drive** as soon as you plug it in, then tells you it's safe to unplug. Good for a copy you keep somewhere else. |
| **System Backup** | Backs up the **system disk** (Linux and ThothNAS), so a dead system disk can be replaced quickly. |
| **Configuration backup** (*Settings*) | Saves **ThothNAS's setup** in one small file. Not your files. |

> **Tip:** Backups must go to a **different disk** from the data they protect,
> ideally one that's not part of the same RAID or pool. ThothNAS refuses to back
> up into a folder that the write cache keeps in memory.

A few words used on these pages:

- A **repository** is where a backup tool keeps its backups: a folder on a disk,
  or a place on another machine or in the cloud.
- An **archive** (Borg) or **snapshot** (restic) is one backup run: how the
  folders looked at that moment.
- **Keep** (or *prune*, *forget*, *retention*) settings say how many old
  versions to keep, such as the last 7 daily, 4 weekly and 6 monthly. Older ones
  are removed so the disk doesn't fill up.
- A **schedule** says when a job runs. ThothNAS uses **cron** notation: five
  fields for minute, hour, day of month, month and day of week. `30 2 * * *`
  means 2:30 every night; `0 8 * * 1` means 8:00 every Monday. `*` means
  "every".
- **Run later if missed** is for a NAS that isn't on all the time. If the NAS was
  off or asleep when a job was due, the job runs once, a few minutes after the
  NAS is on again, however many times it was missed. Several missed jobs run one
  after another. BorgBackup, restic, rsync and Cloud Sync jobs have it, and so do
  [scheduled jobs](06-automation.md). It counts from when you tick it.

## BorgBackup

*Backup › BorgBackup* (the **borgbackup** feature).

![BorgBackup jobs](images/borgbackup.png)

### 1. Make a repository

On the **Repositories** tab, click **Add repository**.

![Borg repositories](images/borgbackup-repositories.png)

- **Path**: where backups go. A folder on another disk, such as
  `/srv/backup/borg`, or another machine over SSH, such as
  `user@otherhost:/backups/nas`.
- **Encryption**: choose *Encrypted, key kept in the repository* and a
  **passphrase**. Write the passphrase down somewhere safe, away from the NAS:
  without it the backups can't be read.

The new repository shows **not set up**: click **Create** to set it up (or **Open
existing** for one that already holds backups, for example after a reinstall).
Its **⋯** menu has checking, compacting (freeing space after old archives are
removed), mounting it as folders, downloading the key and changing the
passphrase.

### 2. Add a backup job

On **Backup jobs**, click **Add job**.

![Adding a Borg backup job](images/dlg-borg-job.png)

- **Name** and **Repository**.
- **Folders to back up**, one per line. The folder button helps you browse.
- **Exclude**: patterns to leave out, such as `*.tmp`. Snapshot folders
  (`.snapshots`, see [Snapshots](02-storage.md#snapshots-what-they-are)) are
  always left out.
- **Compression**: *lz4* is fast; *zstd* saves more space.
- **Keep after each backup**: how many hourly, daily, weekly, monthly and yearly
  archives to keep. Leave a mix, such as 7 daily, 4 weekly, 6 monthly.
- **Run before / Run after**: optional commands, such as stopping an app while
  its files are copied.
- **Schedule**: when it runs, such as `30 2 * * *` for 2:30 every night. For
  more than one time, separate them with `;`, such as
  `0 * * * 1-5; 30 2 * * 0,6` for every hour on weekdays and once a night at
  weekends. A repository's compact schedule works the same way.
- **Notify**: when to send a [notification](08-system.md#notifications), such as
  *When it fails*.

Click **Run** to start one now. **Last run** shows when it last ran and whether
it worked (**ok**). The job's **⋯** menu also shows the archives it has made
and how much space they take (**List its archives**, **Info on its archives**).

### 3. Getting files back

On the **Archives** tab, choose the repository to list its archives.

![Borg archives](images/borgbackup-archives.png)

On an archive, **Restore** copies its files into a folder you choose (pick an
empty folder, then move what you need from there), and **Export** saves the whole
archive as a `.tar.gz` file. You can also mount the repository from the
Repositories tab and browse every archive like a folder.

**Logs** shows the output of each run. **Serve** lets *other* machines back up to
this NAS with borg over SSH, each limited to its own folder. A client set to
**Append only** can't really delete its old backups: its pruning only marks them.
Give it a **Scheduled compact** (or press **Compact** on its row) so this NAS
frees that space. Wait long enough between compacts to notice if the client was
attacked, because what it deleted can't be brought back after one.

## restic

*Backup › restic* (the **restic** feature) works much like Borg, but can also
back up straight to cloud storage.

![restic backup jobs](images/restic.png)

1. **Repositories** › add one: a local folder, SFTP, a REST server, S3 or
   compatible (Backblaze B2, Wasabi, MinIO…), or any **rclone** remote. Give it a
   password and choose how many snapshots to keep.

   ![restic repositories](images/restic-repositories.png)

2. **Backup jobs** › **Add job**: the repository, the folders and a schedule.
3. **Snapshots** lists each backup. Pick one to **restore** it into a folder,
   or tick two and press **Compare** to see which files were added, removed or
   changed between them.

   ![restic snapshots](images/restic-snapshots.png)

4. **Restore tests** are jobs that restore a backup now and then to check it
   really works, and tell you if it doesn't. A backup you've never restored is
   only a hope.

The flask button next to a backup job makes a **dry run**: it lists what the job
would back up without saving anything (and without running its scripts).

To leave a folder out of backups without editing the job, put a marker file in
it, such as an empty file named `.nobackup`, and add that name under **Skip
folders that hold one of these files** in the job or in **Settings**. Everything
in the folder is left out; the backup only keeps the empty folder and the marker
file, so you can see where it was.

**REST server** lets other computers at home back up to this NAS with restic.
**Settings** has the cache folder and what to leave out of every job, and
**Log** shows each run's output.

## rsnapshot

*Backup › rsnapshot* (the **rsnapshot** feature) keeps dated copies of folders as
**ordinary folders**, so you can open yesterday's or last month's copy in the
file browser or over a share. Files that didn't change are shared between
copies, so each copy costs little space.

![rsnapshot jobs](images/rsnapshot.png)

**Add job**: the **source** folder, the **destination** (on another disk), and
how many **hourly, daily, weekly and monthly** copies to keep. The **Schedule**
tab sets when each level runs. The copies appear in the destination as
`daily.0` (newest), `daily.1` and so on.

## rsync

*Backup › rsync* (the **rsync** feature) copies a folder to another disk or
machine, and keeps the copy up to date. It's the simplest backup, and the copy is
plain files, but it only holds the **latest** version: if you delete or damage a
file and the job runs, the copy changes too (unless you untick deleting).

![rsync jobs](images/rsync.png)

**Add job**:

- **Mode**: a copy between two folders on the NAS, or *pull* from / *push* to
  another machine.
- **Source** and **destination**: local folders, or another machine
  (`user@host:/path`) or rsync server (`host::module`).
- **Delete what's gone from the source**: keeps the copy an exact mirror.
- **Schedule** and when to **email** the result.

The play button runs a job now and shows the totals when it's done; the list
button runs it and shows each file it copies or deletes as it goes. The flask
button makes a **trial run**: it lists what would change without changing
anything.

To copy to another machine over SSH without a password, add the NAS's public key
(the **SSH key** box on the page) to that machine's `authorized_keys`. The **Server** tab turns on an rsync
server so *other* machines can copy to the NAS.

![The rsync server](images/rsync-server.png)

## Cloud Sync

*Backup › Cloud Sync* (the **cloudsync** feature) copies folders to cloud
storage, and back. The files stay ordinary files there, so you can open them on
the service's own website or app; restic, by contrast, stores backups in its own
format. Cloud Sync keeps only the latest version of each file.


### Remotes

A **remote** is a place in the cloud. **Add remote** and pick the kind:

- **S3**: Amazon S3, or any S3-compatible service (Wasabi, Cloudflare R2,
  MinIO…) with its **endpoint** address. Needs an access key, secret key and
  bucket.
- **Backblaze B2**: the key ID, application key and bucket.
- **Google Drive** and **Dropbox**: these need you to sign in through a web
  browser, which the NAS doesn't have. On a computer, install
  [rclone](https://rclone.org/downloads/), run `rclone authorize "drive"` (or
  `"dropbox"`), sign in, and paste the token it prints.
- **WebDAV** (Nextcloud, ownCloud…), **SFTP** and **FTP**: the address, user
  and password.
- **Other**: anything else rclone supports (OneDrive, pCloud, Mega, Box…). Set
  it up with `rclone config` on a computer and paste its lines from rclone.conf.

**Encrypt before it leaves the NAS** scrambles the files and their names, so
the service can't read them. You can open them only through ThothNAS (or rclone
with the same password), so **keep the password safe**: without it the files
are lost. It's chosen when the remote is added and can't be changed later.

**Test** tries a remote by listing its top folder.


### Jobs

**Add job** copies a folder on the NAS to a folder on a remote (or the other
way, to get files back):

- **Copy** adds new and changed files, and never deletes.
- **Mirror** also deletes from the copy what's gone from the source. If the
  folder on the NAS is empty, a mirror job stops instead of emptying the cloud.
- **Leave out** takes patterns such as `*.tmp`.
- **Speed limit** keeps the upload from filling your internet connection: `5M`
  is 5 MB per second; `08:00,1M 23:00,off` limits it only in the daytime.

The flask button makes a **trial run**: it lists what would change without
changing anything. The **Log** tab keeps the output of every run.


## USB Backup

*Backup › USB Backup* (the **usbbackup** feature) copies a folder to a USB drive
**by itself when you plug the drive in**. When it's done, the drive is unmounted
and you get a notification saying it's safe to unplug. Keep the drive away from
the NAS between backups: a copy in another place survives a fire or theft.


1. Plug the drive in. It shows under **USB drives plugged in now**. Drives
   formatted for Windows or Mac (exFAT, NTFS, FAT32) work, as do Linux ones
   (ext4 keeps file owners and permissions).
2. Press **+** next to it, choose the **folder on the NAS** and a **folder on
   the drive**, and save.
3. Unplug the drive and plug it in again: the copy starts. Its result appears in
   the table and the log.

The job can also copy the other way, **from the drive to the NAS**, to bring
photos in from a camera's card reader, for example.

**Delete what's gone from the source** keeps the copy an exact mirror; leave it
off to keep files you deleted on the NAS. The drive is recognized by its
filesystem, so a drive formatted again needs choosing again in its job.

## System Backup

*Backup › System Backup* (the **sysbackup** feature) backs up the **system
disk**: Linux, its settings and ThothNAS. If the system disk dies, you can put
in a new one and restore everything as it was, instead of reinstalling. Your
data disks aren't included; back those up with the pages above.

![System backup](images/sysbackup.png)

1. On **Settings**, choose where backups go (**Keep backups in**: a folder on
   another drive), the **Method**, how many to keep, and a schedule:
   - **dd**: an image of the system partition and boot pieces. Restores to an
     identical or larger disk.
   - **ddfull**: an image of the whole system disk. Simplest to restore, largest
     to keep.
   - **fsarchiver**: an archive of the system's files. Restores to a disk of a
     different size, and can be encrypted.
   - **borg** or **rsync**: the system's files, as with the pages above.

   ![System backup settings](images/sysbackup-settings.png)

2. **Back up now** makes one straight away and shows how it's getting on (with
   the time left for dd and ddfull). **Keep only the newest…** removes old ones;
   backups that failed don't count.
3. **Make a recovery drive** copies a backup and a restore helper onto a USB
   stick.

A restore overwrites the system disk, so it runs from a USB stick (a recovery
drive made here, or a rescue system such as SystemRescue from the
[Kernel](08-system.md#kernel) page), not from ThothNAS. The **Restoring** tab has
step-by-step instructions written for your machine.

**Snapshots (Timeshift)** (the **timeshift** feature) takes quick snapshots of
the system, for example before an upgrade, so you can go back if it goes wrong.

## Configuration backup

*Settings › Backup* saves **ThothNAS's whole setup** in one small,
encrypted file: shares, users and their passwords, mounts, schedules, backup
jobs, features, VM settings and keys. It doesn't hold your files.

![Configuration backup, on the Backup tab of Settings](images/settings-backup.png)

If the system disk ever dies, install Linux and ThothNAS on a new disk, keep the
data disks connected, and upload this file. ThothNAS reinstalls the features,
creates the users again, brings RAID, LVM, ZFS and encrypted disks back up,
mounts them, and rewrites every share and service. It shows what it will do
before it starts.

- **Download a backup now**: choose a passphrase (twice) and click
  **Download**. Keep the file and the passphrase somewhere other than the NAS.
- **Scheduled backups**: tick **Save a backup to a folder on a schedule**, pick a
  folder on a **data disk** (not the system disk), a schedule, and how many to
  keep. Then also back that folder up with one of the jobs above.
- **Include the key files that unlock encrypted disks**: the backup can then
  unlock your encrypted disks, so guard it like a key.
- **Restore a backup**: choose the file, type its passphrase and click **Check the
  backup**. ThothNAS shows what it would change, and asks before it does.

> **Tip:** This is the cheapest insurance there is. Set up a scheduled
> configuration backup on day one.
