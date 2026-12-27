# 3. Sharing

Sharing makes folders on the NAS reachable from other devices. Which page you
use depends on what's connecting:

| To reach files from | Use |
|---|---|
| Windows, Mac, Linux computers, and most phone file apps | **Samba** |
| Linux machines, some media players, other servers | **NFS** |
| Anywhere, securely, with a file transfer app | **SFTP** |
| Smart TVs, game consoles, media players | **DLNA** |
| Someone outside the house, without an account | **Share links** |
| Network boot of a device (advanced) | **TFTP** |
| Other machines installing and updating their software from the NAS | **APT mirror** |
| A computer that should see the NAS as its own disk (advanced) | **iSCSI** or **NVMe over TCP** |

Before sharing, make sure the folder exists on a data disk (see
[Storage](02-storage.md)) and that the people who'll use it have accounts (see
[Users & Groups](08-system.md#users--groups)).

## Samba: Windows, Mac and Linux shares

*Sharing › Samba* (the **samba** feature) is the share most people want. A share
shows up as a network drive in Windows File Explorer and in the Mac Finder.

![The Samba page](images/samba.png)

The page has four tabs: **Shares**, **Users** (Samba passwords), **Connected**
(who has a share open) and **Settings** (the server itself).

### Settings: turning it on

On the **Settings** tab, tick **Enabled** and click **Save**. The status turns
**Running**. The defaults suit most homes:

- **Workgroup**: leave it as `WORKGROUP` unless your Windows PCs use another.
- **Description**: the name shown next to the NAS in network lists.
- **Show in Windows Network**: makes the NAS appear under *Network* in Windows
  File Explorer.
- **macOS improvements**, under **Macs**: tick it if you have Macs (see
  [Macs](#macs)).
- **Share each user's home folder**: everyone also gets a private share with
  their own name.
- **Empty recycle bins after**: how many days deleted files stay in a share's
  recycle bin (0 keeps them until you empty it).

### Users: Samba passwords

Samba keeps its own copy of each person's password. When you set a password on
the Users page, it's set here too. The **Users** tab shows who has one (**set**).
Accounts created before Samba was installed show **none**: click **Set** and
give them one.

> **Tip:** Anywhere ThothNAS asks for a user or a group, such as who can use a
> share, the button with the people icon next to the box lists the ones on the
> NAS to pick from. Wherever you set a new password, the dice button makes a
> random one and copies it for you.

### Shares: adding a share

1. On the **Shares** tab, click **Add share**.

   ![Adding a Samba share](images/dlg-samba-share.png)

2. Fill it in:
   - **Name**: what people see, such as `Photos`.
   - **Folder**: the folder on the NAS. The folder button lets you browse.
   - **Comment**: a description, such as *Family photos*.
   - **Can read and write** and **Can only read**: user names, or a group with
     `@` in front (such as `@family`), separated by commas. Leave both empty to
     let everyone with a Samba password read and write.
   - **Guests**: *No guests* (everyone needs a password), *Guests allowed*
     (anyone at home can open it without a password), or *Guests only*.
   - **Recycle bin**: deleted files go to a hidden `.recycle` folder in the
     share instead of disappearing. Strongly recommended.
   - **Read only for everyone**: nobody can change anything, whatever the lists
     say.
   - **Time Machine backups**: lets Macs use this share for Time Machine.
   - **Snapshots as Previous Versions**: when the folder is on Btrfs, ZFS or
     bcachefs and a snapshot job snapshots it (see
     [Snapshots](02-storage.md#snapshots-what-they-are)), Windows lists the
     snapshots under *Properties › Previous Versions* of any file or folder in
     the share, to open or restore. The share shows *no snapshots* until the
     first one is taken.
3. Click **Save**.

> **Tip:** The share also needs the right **folder permissions**: Linux must
> allow those users to read and write the folder. If people get *Access denied*,
> use *System › Files › Permissions* to give the group access (see
> [Files](08-system.md#files)).

#### Macs

Macs keep extra things with a file, such as tags and colors. With **macOS
improvements** on the **Settings** tab, Samba stores them the way a Mac expects:
Finder is faster and leaves fewer `._` files behind. Turn it on before you copy
files from a Mac, then disconnect the share on the Mac and connect again.

**Let Macs change file permissions** is off to begin with, so a file copied from
a Mac gets the share's usual permissions and everyone who may use the share can
open it. Turn it on if you use `chmod` on the Mac or keep scripts and programs on
the share. A Mac can then also make files that other people can't open or change.
It only works with the macOS improvements on; connect the Mac again after
changing it.

To back up a Mac with **Time Machine**:

1. Add a share of its own for it, such as `TimeMachine`, tick **Time Machine
   backups**, and set a **size limit**. Without one, the backups grow until the
   disk is full. This also turns on the macOS improvements.
2. On the Mac, open *System Settings › General › Time Machine*, click **Add
   Backup Disk** and choose the share. It's in the list by itself while the
   Mac is on the same network. Sign in with your Samba name and password.

#### Connecting from your devices

The line under the share list shows the addresses.

- **Windows:** open File Explorer and type `\\homenas\Photos` in the address bar
  (use your NAS's name and share). To keep it, right-click **This PC** › **Map
  network drive**, pick a letter and enter the same address. Log in with your
  NAS user name and password.
- **Mac:** in Finder, choose **Go › Connect to Server** and enter
  `smb://homenas.local/Photos`, or the address with numbers shown on the page,
  such as `smb://192.168.1.50/Photos`.
- **Linux:** in the file manager, enter `smb://homenas.local/Photos`.
- **Phones:** most file manager apps have an *SMB* or *Network share* option.

**Empty recycle bin** on a share does so straight away.

### Connected

The **Connected** tab lists who is connected now: the user, the device's
address, the Samba version, which shares and files it has open, and since when.
**Disconnect** ends a device's connection, which closes its open files (unsaved
changes in them may be lost). The device connects again the next time someone
uses the share, so to keep it out, take it off the share. Every service's
connections are together on [Connections](#connections).

## NFS shares

*Sharing › NFS Shares* (the **nfs** feature) shares folders the way Linux and
Unix systems prefer. NFS doesn't ask for passwords; it trusts **addresses**, so
only allow the devices or network you mean to.

![NFS exports](images/nfs.png)

1. Click **Add Export**, pick the folder and add a comment.

   ![Adding an NFS export](images/dlg-nfs-export.png)

2. On the export, click **+ Client** and enter who may connect: one address
   (`192.168.1.20`), or your whole home network (`192.168.1.0/24`). The
   **options** set what they can do; `ro` is read-only, `rw` read and write.
   To add several devices or networks with the same options, separate them
   with spaces (`192.168.1.20 192.168.1.21`).

Each change takes effect when you save it. **Active Exports** shows what's being
shared right now, **Connected** shows which computers are using the exports
(see [Connections](#connections)), and **Preview /etc/exports** shows the file
ThothNAS writes.
**Start**, **Stop** and **Restart** control the NFS service.

Folders you shared before ThothNAS, by editing `/etc/exports` yourself, keep
working, but they don't show on the page. **Import existing** lists them; import
the ones you want to manage here, and they move onto the page with the same
clients and options.

### Settings

The **Settings** tab sets how the NFS server runs. **Threads** is how many
requests it handles at once; the usual 8 is plenty at home, so raise it only
when many computers use the shares heavily at the same time. **NFS versions**
picks which versions computers may use. Linux computers use version 4, which
needs only one port through the [firewall](07-network.md#firewall); keep
version 3 on for Macs (they use it unless told otherwise), older devices and
some media players. Saving restarts the NFS server, and connected computers carry on
after a short pause.

On a Linux computer, connect with
`sudo mount -t nfs homenas:/tank/media /mnt/media`, or use another ThothNAS's
[Remote Mounts](02-storage.md#remote-mounts) page.

## SFTP

*Sharing › SFTP* (the **sftp** feature) gives each person secure access to
chosen folders, encrypted, with a file transfer app such as FileZilla, WinSCP,
Cyberduck, or a phone app. Each person sees **only** the folders shared with
them, not the rest of the NAS.

![SFTP](images/sftp.png)

1. In **Server**, tick **Enabled**, choose a **Port** (2222 here, so it doesn't
   clash with the NAS's own SSH on 22), and choose how people log in:
   **Password logins**, **Key logins**, or both. Click **Save**.
2. In **Shares**, pick a **User** and a **Folder**, and optionally a name for how
   it appears (such as `/photos`). Tick **Read only** if they should only
   download. Click **Add share**.
3. To log in with a key instead of a password, paste the person's public key
   (one line starting with `ssh-ed25519` or `ssh-rsa`) under **Public keys** and
   click **Save keys**.

Connect with the address shown in the Server box, such as
`sftp -P 2222 alex@192.168.1.50`, or by entering the host, port, user name and
password in the app.

## DLNA: media for TVs

*Sharing › DLNA* (the **minidlna** feature) makes films, music and photos appear
on smart TVs, game consoles and media players, usually under *Media servers* or
*Sources*. There's no login: anything in the chosen folders can be played by
any device at home.

![The DLNA page](images/minidlna.png)

1. Tick **Enabled**, and set the **Name shown on TVs and players**.
2. Under **Folders**, add each media folder and say what's in it (**Video**,
   **Audio**, **Pictures** or **All media**).
3. Click **Save**. The NAS scans the folders, which can take a while the first
   time. **Rescan media** starts again, for example after moving lots of files.

If new files don't appear on the TV, click **Rescan media**.

## TFTP

*Sharing › TFTP* (the **tftp** feature) serves files for **network booting**:
devices that start up from the network, such as thin clients, IP phones or a PC
booting an installer. Most homes don't need it.

![TFTP](images/tftp.png)

Tick **Enabled**, choose the **Folder to serve** and click **Save**. TFTP has no
passwords, so keep only boot files in that folder. **Allow uploading new files**
lets devices save files there (some network equipment backs up its settings
this way).

## APT mirror

*Sharing › APT Mirror* (the **aptmirror** feature) keeps a copy of the
Debian or Ubuntu software archive on the NAS. The other Linux machines in
the house (PCs, servers, Raspberry Pis, VMs) then install and update their
software from the NAS instead of the internet: each update is downloaded
once, and it's fast even when the internet connection is slow.

A mirror is one of two kinds:

- A **cache** downloads a package the first time one of your machines asks
  for it, and keeps it for the others. It needs little room (you set the
  most it may use, under **Room for caches**; the packages used least
  recently are removed first) and no schedule. But the first machine to
  install something waits for the download, and updates need the internet
  to be up. For most homes, this is the one to choose. A cache needs a
  folder for the mirrors that only root can change (owned by root, such as
  one made with `chmod 755`), not a shared folder others can write to.
- A **full copy** downloads the whole archive for the releases and
  architectures you choose, on a schedule. It needs a lot of room (about
  100 GB for Debian's main packages of one release on one kind of
  processor), and the first download can take hours, but your machines can
  install anything from it even when the internet is down.

1. Under **Web server**, choose the **Folder that holds the mirrors**, on a
   data disk with plenty of free space, tick **Serve the mirrors to other
   machines** and click **Save**. The port is 8070 unless you change it.
2. Under **Mirrors**, click **Add**, choose the **Kind**, and choose what to
   copy in **Start from**: *Debian*, *Debian security updates*, *Ubuntu*, or *Another
   repository*. The release (and, for a full copy, the kind of processor)
   are filled in for this NAS; change them to match the machines that will
   use the mirror (for example `amd64, arm64` for PCs and Raspberry Pis). Debian needs two
   mirrors, the main archive and the security updates, because they come
   from different servers.
3. For a full copy, give it a **Schedule** (every night is usual), so the
   machines that use it keep getting updates. Click **Save**. The first
   update of a full copy starts if you agree; **Update now** runs
   one at any time, and **Log of the last update** in the **⋯** menu shows what
   the last one did. A cache has nothing to update.
4. In the **⋯** menu, see **How other machines use it**: one command
   to run on each machine, which adds a file pointing apt at the NAS. Turn
   off that machine's own entries for the same releases afterwards, or it
   downloads everything twice. On another ThothNAS, use *System ›
   Repositories › Change an address* instead (see
   [Repositories](08-system.md#repositories)).

For *Another repository*, the project's instructions give the server, the
folder and the release: in `deb https://example.org/debian stable main`,
the server is `example.org`, the folder `debian`, the release `stable` and
the component `main`. Paste its key so the NAS can check that what it
downloads is genuine. Machines using such a mirror fetch the key from the
NAS with the command shown there.

> **Tip:** Removing a mirror asks whether to delete its files too. Keeping
> them means adding it again later only downloads what changed.

## iSCSI targets

*Sharing › iSCSI Targets* (the **iSCSI Targets** feature) offers a **virtual disk** over the
network. The other computer sees it as a disk of its own, which it formats and
uses as it likes. It's useful for a game library on a PC, or for virtual
machine hosts. Only one computer should use a target at a time.

![iSCSI targets](images/iscsi.png)

1. **Create image** makes a disk image file of a size you choose, such as
   `/srv/data/iscsi/games.img`. (A whole disk or LVM volume works too.)
2. **Add target**: give it a name and pick the image as its **backing**.
   **Allowed initiators** limits which computers may connect, by their
   initiator name (Windows shows it on the *Configuration* tab of iSCSI
   Initiator); empty allows anyone. To require a user name and password, fill
   in **CHAP user** and **CHAP password** (Windows wants a password of 12 to 16
   characters). With **mutual CHAP** the computer checks the NAS's own name
   and password too.
3. Tick **Serve iSCSI targets** at the top.

On Windows, open **iSCSI Initiator**, type the NAS's address under *Quick
Connect*, connect, then format the new disk in *Disk Management*.

**Grow…** makes an image bigger later; the computer using it must then extend
its partition.

A disk or volume given to a target belongs to the other computer from then on.
ThothNAS keeps it off its other pages: it can't be formatted, mounted, put in
a RAID array, pool or volume group, or shared again over NVMe, until the
target is deleted. Disks are saved by their serial number, so the target still
gets the right disk if the disks are found in another order at the next start.

Turning off, deleting or changing a target while a computer is connected
disconnects that computer. After a change it connects again by itself within a
few seconds and sees the change; after turning off or deleting, it can't.
Changing one target leaves the computers on the others connected.

### Which program serves the targets

**Global options › Served by** chooses between two:

- **tgt**, a program of its own, and the one used unless you choose
  otherwise. It runs inside a container too (where the kernel belongs to the
  host), and it can allow computers by **address** (`192.168.1.0/24`) as well
  as by name, and take extra options of its own.
- **LIO**, the iSCSI target built into the Linux kernel. It's faster, but new
  in ThothNAS. In testing, changing a target while a computer was connected
  to it crashed Debian 13's kernel, which stops the whole NAS, so with LIO
  ThothNAS refuses to edit, grow, turn off or delete a target while a
  computer is connected to it, and says which. Disconnect that computer first
  (in Windows' iSCSI Initiator, select the target and click **Disconnect**),
  make the change, then connect again. Turning iSCSI off or switching to tgt
  waits the same way.

**Automatic** uses tgt, and LIO only where tgt can't run. With LIO, limit
which computers can reach iSCSI by address on the
[Firewall](07-network.md#firewall) page instead. Switching disconnects every
computer for a moment; ThothNAS refuses to switch to LIO while a target
uses something only tgt can do, and says which.

## NVMe over TCP

*Sharing › NVMe over TCP* does the same job as iSCSI with the newer NVMe
protocol: it's faster, but needs a Linux client (or Windows Server). It's hidden
from the sidebar until you show it (see
[Edit sidebar](01-getting-started.md#choosing-which-pages-the-sidebar-shows)).
Like iSCSI, it keeps a disk it shares off ThothNAS's other pages.

![NVMe over TCP](images/nvmet.png)

1. **Add port**: the address and port to listen on (4420 is usual).
2. **Add subsystem**: add a **namespace** (a disk, volume or image file), tick
   **Allow any host** or list the allowed clients, and link it to the port.
3. Tick **Serve NVMe targets**.

Connect from Linux with
`nvme connect -t tcp -a 192.168.1.50 -s 4420 -n <NQN>`, using the NQN shown on
the subsystem.

## S3 storage

*Sharing › S3 storage* runs an **S3** server, the kind of storage cloud
services such as Amazon S3 offer. Many backup programs and apps can store
there: restic, rclone, Kopia, Duplicati, Synology Hyper Backup, Nextcloud and
others. It uses [Versity Gateway](https://github.com/versity/versitygw), run in
Docker, so it needs the **Docker** feature. The page offers to install it.

Choose a **buckets folder**. Each folder in it is a **bucket**, and each
object a normal file in that folder, so you can also see the files over Samba
or NFS, and back them up like any other folder. Turn on **Run the S3 server**
and **Save**. The first time, ThothNAS downloads the gateway and makes the
**main keys**.

![S3 storage](images/s3.png)

The **Connecting** card shows the address and the main keys. The main keys
reach every bucket, so give each program a **user** of its own instead:

- **Add user** asks for an access key (a name such as `backups`) and a secret
  key (leave it empty for a random one). **May reach** sets what it can use:
  only its own buckets, its own and new ones it makes, or everything.
- **Files it uploads belong to** an account on the NAS. Choose the account
  that should open those files over the network shares.

**Add bucket** makes a new folder. Each bucket's **Owner** is the user that may
use it. A folder you make yourself in the buckets folder appears there too.
Give it an owner, or only the main keys reach it.

Symlinks in the buckets folder aren't followed: a link someone puts in their
bucket over Samba or SSH doesn't open another bucket or anything else. Put the
files themselves in the bucket instead.

The server answers on port 7070 on your network. For HTTPS, or to reach it
from outside, add a host on [Network › Reverse proxy](07-network.md#reverse-proxy)
pointing at `http://127.0.0.1:7070`. Programs should use *path-style*
addresses, which most do by themselves.

## Connections

*Sharing › Connections* shows everyone connected to the NAS's sharing services
right now, in one list that refreshes every few seconds: who it is, the
device's address, what they're using (shares, open files, iSCSI targets) and
since when. Pick a service at the top to see only its connections.

![Connections](images/connections.png)

| Service | What's shown |
|---|---|
| **NFS** | Computers using NFS version 4, with their name and open files. Version 3 keeps no list of its computers, so only the addresses with a connection open show, without a **Disconnect** button. |
| **Samba** | Each user and device, the shares and files they have open, and whether the connection is encrypted. |
| **SSH** and **SFTP** | Each login, by user. Someone still typing their password shows as *signing in*. |
| **iSCSI** | Each computer logged in to an iSCSI target. |
| **NVMe over TCP** | The addresses with a connection open. The kernel keeps no other list, so these can't be disconnected. |

**Disconnect** ends a connection: open files are closed and an SSH session
stops, along with anything running in it. NFS, Samba and iSCSI computers
usually connect again by themselves, as long as they're still allowed to. To
keep a device out, remove it from the share, export or target, or block it on
the [firewall](07-network.md#firewall).

## Share links

Share links let you send someone a **web link** to a file or folder, like a
cloud drive, without giving them an account. They're under *System › Files ›
Share links* (see [Files](08-system.md#share-links)).
