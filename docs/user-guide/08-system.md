# 8. System

The *System* group holds everything about the NAS itself: files, hardware,
people, updates and messages. Some pages (Temperatures, Kernel, Systems, DB
Editor) are hidden from the sidebar until you show them with
[Edit sidebar](01-getting-started.md#choosing-which-pages-the-sidebar-shows).

## Files

*System › Files* is a file manager for the whole NAS, in the browser.

![The file browser](images/files.png)

### Browse

Click a folder to open it; the path at the top (**srv / data / Documents**) takes
you back up. You can also type a path and click **Go**.

- **Upload** sends files from your computer; **New Folder** and **New File**
  create them.
- On each row: **download** a file (or open a folder), **share** it with a
  [share link](#share-links), **…** for more (rename, move, copy, permissions,
  and so on), and **delete**.
- **Sizes** works out how much space each folder takes.
- Files copied or moved onto a FAT or exFAT drive (most USB sticks) get the
  drive's own permissions and owner, since it can't keep theirs. It can't hold
  symlinks either: a copy leaves them out and lists them when it's done, and a
  move leaves them where they were.

> **Careful:** The file browser works as the administrator and can change any
> file on the NAS, including Linux's own. Stay inside your data folders (under
> `/srv`, or your ZFS pools) unless you know what you're doing.

### Search

Finds files by name across the NAS, using an index that's rebuilt every night
(and on demand). This tab appears once the **Locate** feature is installed from
[Features](01-getting-started.md#features-add-only-what-you-need).

Click a result to open its folder in **Browse**. Files can be deleted right from
the results with **Delete**, or several at once: tick them (or **Select
all**) and click **Delete selected**. Deleted files can't be brought back. Only
files can go from here, not folders (open a folder in Browse to see what's in it
first), and nothing in the system's own folders such as `/usr` or `/etc`. A
result that's greyed out was removed since the index was last updated.

![Searching for files](images/files-search.png)

### Symlinks

Makes a **symbolic link**: a shortcut that makes a folder appear in a second
place, for example a folder of one disk inside a share on another.

### Permissions

Every file and folder in Linux has an **owner**, a **group**, and rules for what
the owner, the group and everyone else may do. If people can't open or save
files in a share, the permissions are usually why.

![Resetting permissions](images/files-permissions.png)

**Reset permissions** sets a whole folder, and everything in it, to one simple
rule: owned by the administrator and the **group** you pick (such as `family`),
and folders with **775** (the group can read and write; others can only read).
Pick a stricter choice to keep others out entirely. **Where is it used?** shows
which shares and jobs use the folder before you change it.

### Share links

Share links send someone a **web link** to a file or folder, without an account,
like a cloud drive. Folders show as a list with a download for each file and a
ZIP of everything.

![Share links](images/files-share-links.png)

1. Under **Share link server**, tick **Serve share links** and click **Save**.
2. On the **Browse** tab, click **⋯** on a file or folder, then **Share link**. Add a
   comment, and optionally a **password**, an **expiry date** and a **download
   limit**.
3. Copy the link and send it.

The **Links** list shows every link with its downloads; the bin removes one.
For links that work from outside the house, the port (8095 here) must be
reachable from the internet: forward it on your router, use **HTTPS**, and set
**Public address** to the address people will use. The firewall's *Share links*
row must allow *Anyone*. Only files under `/srv`, `/mnt`, `/media`, `/home` and
`/export` can be shared.

People who aren't administrators see only their own links and can share only
what they can open themselves; the server settings are for administrators
(see [What other people see](#what-other-people-see)).

### Clean up

Finds what fills a filesystem and could go: caches, old logs, the Windows and
Mac clutter left on shares (`Thumbs.db`, `.DS_Store`, `._` files), empty
folders, and so on.

![Clean up](images/files-clean-up.png)

Click **Look** on a filesystem. Looking changes nothing; you then tick what to
remove and clean it.

### Duplicates

Finds files stored more than once, such as photos copied from the same phone
twice. Choose the folders and a minimum size, start a scan, then pick which
copies to delete.

![Finding duplicate files](images/files-duplicates.png)

## Hardware

*System › Hardware* describes the machine, in three tabs. **Copy as text**
copies all of them and the disks, handy when asking for help. The screenshot is of the
example NAS, which is itself a virtual machine.

![Hardware](images/hardware.png)

### Overview

The maker and model, the processor (and whether it can run virtual machines
and speed up encryption), and the memory, slot by slot. The disks are on
[Storage › Disks](02-storage.md#disks).

### Network

Each network port, its speed now and the fastest it can go, its controller and
its MAC address.

### Devices

PCI and USB devices. If the machine has an **NPU** (an AI accelerator, such as
the one built into Rockchip RK3588 boards, Intel and AMD laptop chips, or a
Coral or Hailo card), an *AI accelerators* card shows it and whether it's ready
to use. **No driver** means Linux has no driver loaded for it, and the card
names the one it needs. **Turned off** means the board's device tree leaves it
off: on most ARM boards you turn it on with an overlay. Once it's ready, apps
such as Frigate or Immich can use it when their container is given the device
file shown.

## Temperatures

*System › Temperatures* shows the machine's temperature sensors (processor,
disks, motherboard) with graphs over the last hour to month.

![Temperatures](images/tempmon.png)

**Detect sensors** lists what the machine has, each disk included; tick the
ones to show. A disk that is asleep (spun down) is left asleep, so its graph
has gaps while it rests. Every disk's temperature needs the **Disk health
monitoring** feature; without it only NVMe disks (and SATA disks, when the
kernel's `drivetemp` module is loaded) report one. **Add
sensor** reads anything else, with a command that prints a number. Each sensor
can **notify above** a temperature, and be shown on the dashboard.

## CPU power

*System › CPU power* (the **cpupower** feature) sets how fast the processor
runs and how much power it saves. A NAS spends most of its time waiting, so
saving power costs little and keeps it cooler and quieter. Each setting starts
on *as it is*, which keeps what the system chose; change only what you need.

- **Power profile** decides how the speed follows the work: *schedutil* or
  *powersave* suit most NASes, *performance* keeps the processor at full speed
  all the time.
- **Lowest** and **highest speed** set limits. Lowering the highest speed is
  the surest way to cut heat and noise.
- **Energy preference** (newer Intel and AMD processors) is a hint from
  *performance* to *power*.
- **Boost** lets the processor run above its base speed when busy; turning it
  off makes it cooler.
- **Intel performance bias** and **AMD P-State mode** only show on processors
  that have them.

Tick **Use these settings, now and after every restart** and **Save**: they
apply at once and again at every start. Untick it and save to stop; the current
settings then stay until the next restart. **Now** shows what each group of
processors is doing, and **Details from cpupower** the full report. In a
virtual machine the host decides the speed, so there's nothing to set.

## UPS (battery backup)

A **UPS** (uninterruptible power supply) is a battery box between the wall and
the NAS. In a power cut it keeps the NAS running for a few minutes, and
*System › UPS* (the **nut** feature) shuts the NAS down cleanly before the
battery runs out.

![UPS](images/nut.png)

1. Connect the UPS's USB cable to the NAS, tick **Enabled**, and click **Detect
   USB UPS**. Most work with the driver `usbhid-ups`.
2. Under **Shut down**, choose when: after so long **on battery**, or **when the
   battery is low**.
3. Tick **Send power events as notifications** and **Save**.

**Status** shows the battery charge, the time it would last, and the load. If
other computers share the same UPS, choose *shared with others*: they can watch
it over the network and shut down when the NAS tells them to.

## Power schedule

*System › Power schedule* turns the NAS off at night, or puts it to sleep, and
on again in the morning. That saves power when nobody uses it.

![Power schedule](images/powersched.png)

**Add schedule** asks:

- **What to do**: *Turn off*, or *Sleep (suspend)*. Sleep keeps what's in memory
  and wakes faster, but not every machine sleeps well. Turn off always works.
- **At** and **On these days**: when to do it, such as 23:30 every day.
- **Turn on again at** and its days: when the NAS's own clock switches it on
  again. Leave it empty to turn it on yourself.
- **If busy, wait up to**: when a backup, sync, scrub or package install is
  running at that time, ThothNAS waits for it to finish, up to this long. If it's
  still busy then, the NAS stays on that night, and you get a notification.

Turning on again uses the **wake alarm** of the NAS's hardware clock. The top
card says whether the clock has one. Some boards have an alarm but still can't
be switched on with it from off. Before you rely on it, choose how and click
**Test now**: the NAS turns off (or sleeps) and should come back a few minutes
later. If it doesn't, turn it on with its button, and use the schedule only to
turn off, or wake the NAS with Wake-on-LAN from another machine.

### When nobody uses it

This card turns the NAS off, or puts it to sleep, whenever it has been quiet for
a while, instead of at a set time. Tick **Enabled**, choose how many quiet
minutes to wait, and click **Save**. The badge at the top of the card then says
what is using the NAS now, or how long it has been quiet.

The wait starts again whenever:

- a backup, job, task, update or RAID check is running,
- someone is logged in over SSH, has a terminal open, or uses ThothNAS's pages
  (a page left open doesn't count),
- there is network traffic, such as copying files or watching a film, or the
  processor or the disks are busy.

The other settings:

- **Only between**: the hours it may happen in, such as 22:00 and 07:00. Leave
  both empty for the whole day.
- **Turn on again at**: when the NAS switches itself on, every day. It needs the
  wake alarm described above. Empty: you turn it on yourself, or wake it with
  Wake-on-LAN.
- **Stay on while one of these machines is on**: for a PC or TV that uses the
  NAS now and then. The NAS stays on as long as one of them answers a ping.
  Phones and some PCs don't always answer.
- **What counts as busy**: the limits for traffic, processor and disks. If the
  badge keeps naming one of them while nobody uses the NAS, raise it a little.

> **Careful:** Apps, websites and virtual machines on the NAS stop with it. They
> only keep it on while they cause traffic or work. If you open an app rarely,
> the NAS may be off just then.

While the NAS is off, nothing on it works: shares, apps and backups that would
run at night. Move scheduled jobs to a time when it's on, or tick **Run later if
missed** in the job, so it runs once the NAS is on again.

## NVIDIA graphics card

*System › NVIDIA* (the **nvidia** feature) installs NVIDIA's driver, so the NAS
can use an NVIDIA card for **video encoding** (Jellyfin, Plex, HandBrake),
**AI tools** such as Ollama, and other **CUDA** programs. It's the driver
without a desktop. It works with cards from the **GeForce 16 and RTX 20**
series onwards. Installing it takes a few minutes; then restart.

![NVIDIA](images/nvidia.png)

The page shows each card's temperature, load, video encoding, memory and
power, and which programs are using it.

- **Driver** shows the version installed and the one running. After a driver
  update they differ until you restart. **Driver series** keeps updates on one
  series of NVIDIA's drivers, such as 595, if a program needs it. **Newest**
  moves to new series as they come out.
- **Kernels** shows whether the driver is built for each installed kernel.
  That's done by itself when a kernel is installed. If a kernel is too new
  for the driver, the build fails, and you get a notification
  (*NVIDIA driver problems*) before you restart into it. Click **Rebuild**
  after updating the driver, or pick the kernel you have now on the Kernel
  page.
- **Secure Boot**: if it's on, the firmware has to trust the driver's
  signing key once. The page shows the two steps; the second needs a screen
  and keyboard on the NAS.

### Containers

To let Docker containers use the card, click **Install NVIDIA for
containers** (the **nvidia-container** feature; Docker must be installed).
Then add these lines to a service in its stack:

```yaml
    environment:
      - NVIDIA_DRIVER_CAPABILITIES=compute,video,utility
    deploy:
      resources:
        reservations:
          devices:
            - driver: nvidia
              count: all
              capabilities: [gpu]
```

**Test in a container** starts a small container with the card and shows what
it sees.

## Write cache

*System › Write cache* (the **writecache** feature) is for NASes whose system is
on an **SD card, USB stick or small SSD**. Linux writes logs all the time, which
wears these out. The write cache keeps those writes in memory and writes them
to disk only now and then.

![Write cache](images/writecache.png)

Choose where changes are kept (memory, compressed memory, or a folder on a data
disk), how much memory it may use, and how often to **write to disk**. Compressed
memory is offered only when the system's kernel has it (Proxmox's kernel doesn't). Changes
still in memory are lost in a power cut, so flush at least daily (a UPS helps).
On a normal hard disk or SSD, you don't need this.

## Services & Logs

*System › Services & Logs* lists the **services**: the programs that run in the
background, such as Samba (`smbd`), Docker, or the SSH server.

![Services](images/services.png)

- **State** shows whether each one is running. The drop-down shows *Running*,
  *Failed*, the ones *On the dashboard*, or all services.
- **Starts at boot**: *Yes*, or *When needed* (started by something else).
- **Stop** or **Start**, and **Restart**. The **⋯** menu shows its log and puts
  the service on the dashboard's *System services* card or takes it off.
  Until you pin or unpin one, ThothNAS picks the services of the features
  you've installed. *Pick them automatically again* (under *On the
  dashboard*) goes back to that.

The **Logs** tab shows the system **journal**: the messages every service writes.
Pick a service, a time range or *errors only* to find out why something isn't
working.

Click the lines you want explained to pick them (Shift-click picks a range),
then click **Ask AI** to ask an AI chat about them. If you pick none, it uses the
newest lines shown. See [Asking an AI chat](09-troubleshooting.md#asking-an-ai-chat).

![The system journal](images/services-logs.png)

## Processes

*System › Processes* is like the Task Manager on Windows: every program running,
with its CPU, memory and disk use, sorted by any column. Click one to pause,
resume, change its priority, or end it. The **Disk activity** tab shows how busy
each disk is.

![Processes](images/processes.png)

## Errors

*System › Errors* collects everything that went wrong recently. See
[When something goes wrong](09-troubleshooting.md#the-errors-page).

## Config changes

*System › Config changes* shows every change to the system's settings files
(the files in `/etc`), so you can see exactly what ThothNAS did when you saved
something, installed a feature or ran a task. Each change says what caused it:
a page and who was signed in, a task, a scheduled job, or ThothNAS starting up.
Changes made another way, such as in the terminal or by a system update, are
listed as **made outside ThothNAS**, so they're never mixed up with ThothNAS's
own.

Click a change to see its files. Each file shows what was removed (red, with
**−**) and added (green, with **+**), with line numbers, and the changed part
of a line marked more strongly. The buttons beside a file show the whole file
around the changes, the file as it was right after the change, and every change
ever made to that file. That list follows the file back to its old name when it
was renamed with only a small change, such as a script renamed on *Scripts*. Type part of a file name (such as `smb.conf`) in the box
above the list to see only the changes to matching files.

Files that change by themselves all the time are left out, such as the clock
that boards without a battery-backed clock save every hour
(`fake-hwclock.data`).

Passwords and keys never go into the history. The password file, private
keys, and files only the administrator account can read are kept as a
fingerprint, size and owner only, so the history shows *that* such a file
changed but not what's in it. Settings that only the administrator can read but
that are plain settings, such as virtual machines, the network, the UPS and
WireGuard, are shown in full. In every file, a password (`password = ...`, a
WireGuard private key, a VM's console password) is replaced by `••••••` and a
short code before it's stored. The code changes when the password does, so you
can see that a password was changed without seeing it.

Untick **Record changes to settings files** to stop recording. You can keep what
has been recorded or delete it. **Delete history** starts over. When two things
run at once (say, a feature installing while you save a share), a change can be
listed under the other one.

## Notifications

*System › Notifications* makes the NAS **tell you** about problems: a disk
failing, a RAID array degraded, a filesystem filling up, a backup that failed,
a power cut, updates waiting (for the system or for your Docker apps' images),
someone banned for guessing passwords.

![Notification channels](images/notifications.png)

### Where they go

Click **Add channel** and choose how you want to hear:

![Adding a notification channel](images/dlg-notify-channel.png)

- **Email**, through your email provider's SMTP server (its address, port, your
  user name and an app password; your provider's help pages list these);
- **ntfy** or **Gotify** (push messages to a phone app);
- **Telegram**, **Discord**, **Slack**, **Pushover**;
- a **webhook** for anything else.

Each channel has a **level**: everything, or only warnings and errors. **Save and
test** sends a test message so you know it works.

### What to send

![What to send](images/notifications-what-to-send.png)

For each kind of event, choose **Right away**, **Daily summary**, **Weekly
summary** or **Off**. A problem that lasts, such as a full disk, is sent when it
starts, as a reminder every so many hours, and once more when it's over. Set
when a filesystem counts as nearly full (**Warning at** and **Urgent at**, in
percent).

### Disk health & system mail

- **Disk health (SMART)** installs **smartd**, which watches each disk's health,
  runs regular self-tests, and warns you when a disk starts to fail, usually
  well before it does. **Install it.**
- **System mail**: Linux programs email the `root` user about problems. This
  passes that mail on to your own address, through your email channel.

![Disk health and system mail](images/notifications-disk-health-system-mail.png)

If another mail server (postfix, exim4 or nullmailer) handles the system's mail,
this card shows how many messages wait in its queue. **Delete queued mail**
throws them all away, for instance when a broken setting has piled up hundreds
that would otherwise all be sent once it's fixed.

**History** shows every message sent, and whether it got through. Messages that
can't be sent are tried again for a day. When a channel has been broken for a
while, **Discard waiting** stops the ones still waiting, the failed ones and
those held for a summary from being sent, so you don't get them all at once
when it works again; they stay in the list, marked discarded. To stop just one,
open it and press **Don't send**.

![Notification history](images/notifications-history.png)

## HTTPS Certificate

*System › HTTPS Certificate* (the **acme** feature) gets a free certificate from
**Let's Encrypt** for the web interface, so browsers open it over HTTPS without
a warning, and renews it before it runs out (certificates last 90 days).


A certificate is for a **name** you own, such as `nas.example.com`; an address
like `192.168.1.50` or a name like `nas.local` can't get one. Let's Encrypt
checks that the name is yours in one of two ways:

- **HTTP**: the name points at your home's internet address, and your router
  forwards **port 80** to the NAS. ThothNAS answers there only while it gets or
  renews the certificate.
- **DNS**: ThothNAS adds a short-lived record at your **DNS provider**
  (Cloudflare, deSEC, DuckDNS, Hetzner, OVH and over 100 others) through its
  API. Nothing has to be open to the internet, so this works for a NAS only
  reachable at home, and for names like `*.example.com`. **What this provider
  needs** lists the settings to enter, such as an API token.

Fill in the **Settings**, save, and press **Get certificate**. Then **Use for the
web interface** turns on HTTPS with it (*Settings › Server*); confirm the change
on the page that opens, as for any server setting. Renewals are checked every
night, and ThothNAS restarts by itself when it loads a new certificate.

> **Tip:** Try your settings with **Let's Encrypt test** first if you're unsure:
> it has no limits on attempts, though browsers don't trust its certificates.
> Let's Encrypt allows only a few failed attempts an hour.

You get a notification if a renewal fails, and again while the certificate is
less than two weeks from running out.

## Updates

*System › Updates* keeps Linux, ThothNAS and the installed features up to date
with security fixes.

![Updates](images/updates.png)

- **Available Updates** shows what can be updated. When the package lists
  were updated in the last day (automatic updates do this daily when turned on), the
  list shows as soon as the page opens, with how long ago that was.
  **Check for Updates** fetches the latest list. **Upgrade All** installs them,
  with any new packages they need, but never removes a package.
  **Dist-Upgrade** also allows updates that remove packages.
  An update marked **kept back** is one Upgrade All skips: either it needs
  a package removed (Dist-Upgrade installs it), or it's being rolled
  out gradually and reaches this machine in a few days. Hover over the badge to see which.
- **Install** next to an update installs just that one. If it needs newer
  versions of other packages, or packages you don't have yet, those are
  installed with it, and the list of them is shown before anything changes. An
  update that would remove a package can't be installed this way; use
  Dist-Upgrade for it. Held packages have no Install button.
- **What's new** next to an update shows its release notes: what changed
  since the version you have. When ThothNAS itself has an update, its notes
  show above the list. Fetching them needs the internet.
- On **DietPi**, a card shows which version of DietPi you have. DietPi's own
  scripts and system files aren't packages, so **Upgrade All** doesn't update
  them. **Check for Updates** also looks for a new DietPi version, and **Update
  DietPi** installs it, the same as running `dietpi-update`. File sharing,
  Docker, scheduled jobs and some other services stop while it runs, and all
  package updates are installed with it. If it fails, ThothNAS starts the
  services again. Automatic updates leave DietPi's own update to you.
- **Install** and **Remove** find and install or remove other software packages.
- **Clean up** frees space: the cache of downloaded packages, packages nothing
  needs any more, leftover settings, and old system logs.
- **Held** lists the packages kept at the version installed now (see below).
- **Automatic** installs updates by itself on a schedule (all updates, or
  security updates only). It needs the *unattended-upgrades* feature.

![Automatic updates](images/updates-automatic.png)
- **History** lists what was installed, updated and removed, and when (see below).
- **Live Output** shows what an update is doing. It keeps going if you leave
  the page: come back to Updates to follow it again, or open it from the tasks
  button at the top.

> **Tip:** Some updates, such as a new Linux kernel, only take effect after a
> restart. Until you restart, the power button in the top bar shows an orange
> dot, and you get a **Restart needed** notification. If automatic updates
> restart the NAS by themselves, that notification waits a day for them to do
> it. The Power button also offers **Update and restart**.

### Held packages

A *held* package stays at the version installed now. Updates leave it alone,
automatic updates and **Upgrade All** included, until you release it. Use it
when a new version of a program breaks something: hold it, and release it
once a fixed version is out.

- On **Held**, type a package's name and press **Hold**. Each held package
  shows the version it's kept at, and the update waiting for it, if any.
  **Release** lets updates install its new versions again.
- On **Available Updates**, each package has a **Hold** button too, and held
  ones are marked *held*.

Held packages come back with a configuration restore, once they're installed.

> **Careful:** a held package doesn't get security fixes either. Release it as
> soon as you can.

### History

**History** answers "what changed?", for example when something stopped
working after an update. It lists every time software was installed, updated
or removed, newest first: from this page, from automatic updates, from a
feature being installed, or typed at the command line.

![Update history](images/updates-history.png)

- Each row shows when it ran, what ran it, how many packages changed, and
  whether it finished. *Failed* means a package couldn't be installed or set
  up; *Running* means it hasn't finished yet; *Didn't finish* means it was
  stopped part way.
- Click a row to see each package, with the version before and after.
- **Log** shows what was on screen while it ran, including any error
  messages.
- Type in the search box to find when a package was last updated, and to
  which version.

The system keeps about a year of history.

## Repositories

*System › Repositories* shows where the NAS gets its software from: the
*repositories* (software archives) apt uses, such as Debian's own, and any
added for Docker, Proxmox or other programs. Most people never need to
change anything here; it's for adding a program's own repository, turning
one off, or getting updates from an [APT mirror](03-sharing.md#apt-mirror)
on another NAS.

Each file in `/etc/apt/sources.list.d` (and `/etc/apt/sources.list`) is a
card listing its entries. An entry is an address, the releases (*suites*,
such as `trixie` and `trixie-updates`) and the parts of the archive
(*components*, such as `main` and `non-free-firmware`).

- The **On** box turns an entry off without deleting it.
- Each entry has **Edit** and **Delete**. The buttons at the top of a
  card add an entry to that file, **edit the whole file as text**, or delete
  the file.
- **Add repository** adds a program's repository. Paste the `deb ...` line
  from its instructions to fill in the fields, and give the address of its
  key (or paste the key). It's saved as its own file, with its key, and comes
  back with a configuration restore.
- **Change an address** points every entry that uses one address at another.
  To use an APT mirror on another NAS, change `http://deb.debian.org/debian`
  to the mirror's address, such as `http://nas.local:8070/debian`.
- **Check** asks every repository for its package list (`apt update`), to see
  that they all answer.
- **Clean up apt** starts apt afresh: it removes the package files it
  downloaded and every package list, then fetches the lists again. Use it
  when updates or installs keep failing after a repository was changed or
  removed. If a repository still fails, it's named at the end; fix or turn
  off that entry and press **Check**.

Every change is checked before it's kept: if apt can't read the result, the
file stays as it was and the page says why. **Changes** at the bottom lists
the versions before each change; the eye compares one with the file now, and
the arrow puts it back.

> **Careful:** a wrong address or a missing key stops updates from that
> repository, and a repository you don't trust can install anything. Only add
> repositories from projects you trust. Files marked *written by a feature*
> may be written again when that feature is updated.

### Pinning

When more than one repository offers a package, apt installs the version with
the highest *priority*, and the newest version when the priorities are the
same. Every repository is normally 500, so the newest version wins. A
*pinning rule* changes the priority for some packages, or all of them, from
one repository. For example:

- Get just one program from Debian's *backports* (newer versions for the
  current release): a rule for that program, from backports, set to
  **Prefer them**.
- Stop a program's own repository from replacing system packages: a rule for
  `*` (every package) from that repository, set to **Only when asked for**,
  and a second rule for the program's own packages set to **Prefer them**.

**Repositories and their priority** lists each repository apt knows and its
priority now; **Rule** next to one starts a rule for it. **Add rule** asks
for:

- **Packages**: package names, with `*` for any characters, such as
  `jellyfin*`. `*` alone means every package.
- **From**: the repository. Choose it from the list, or choose *One version*
  and add a version number, such as `version 2.3.*`, to keep to versions that
  start with it.
- **Use them**: **Prefer them** (990), **As normal** (500), **Only when asked
  for, then keep them up to date** (100: installed only when you ask for that
  package and nothing else has it, as backports are), or **Never** (-1).
  **Always, even going back to an older version** (1001 and up) puts back older
  versions than the ones installed, so the page asks first.

Rules are saved in `/etc/apt/preferences.d/thothnas-pin-<name>` and come back
with a configuration restore. The other files in `/etc/apt/preferences.d` are
listed too, and can be edited the same way; those *written by a feature*, such
as ZFS's, may be written again when that feature is updated. Every change is
checked by apt and listed under **Changes**, as for repositories.

**Which version would be installed?** shows, for one package, the version
installed, the version apt would install, and every version each repository
offers, with its priority. Use it to check that a rule does what you meant.

A rule counts from the next install or update; it doesn't change what's
installed now. To keep one package at the version installed now, hold it
instead ([Held packages](#held-packages)).

## Kernel

*System › Kernel* is for advanced users. The **kernel** is the core of Linux.

- **Kernels** lists the installed kernels, chooses which one starts by default,
  or boots a different one just once. It can also install the **Proxmox
  kernel**, a newer kernel with ZFS built in.
- **Boot tools** adds rescue systems (such as SystemRescue) and a memory tester
  (memtest86+) to the boot menu, for when something's badly wrong.
- **Write ISO** writes an ISO image, such as a boot tool, onto a USB stick.

![Kernels](images/kernel.png)

## Systems: running other NASes from this one

If you have more than one ThothNAS, *System › Systems* lets you run them all
from one browser tab.

![Systems](images/systems.png)

1. On this NAS, tick **Run other systems from this one** at the top of the page.
   It's off until you do (see below for why).
2. Click **Add a system** and enter the other NAS's address and a
   user who is an administrator there.
3. For an `https` address, ThothNAS first shows the other NAS's certificate
   fingerprint (a long string of letters and digits) before it sends the
   password. Check that it matches the one shown on the other NAS's own
   *System › Systems* page, under **Systems that can run this one**. If it
   doesn't match, cancel: something between the two may be listening in.
4. Use the switcher next to the NAS's name in the top bar to move between them.
   You stay logged in here; the other NAS lets you in as the same user, so that
   user must exist there and be an administrator. The switcher shows each NAS's
   ThothNAS version in small print after its name. After you update another
   NAS, its new version shows there, and on this page, once you've opened it again.

**Systems that can run this one** lists the other NASes that were given access
to this one; remove one to take its access away straight away.

Only add NASes you look after yourself. When you open another NAS here, its
pages run inside this ThothNAS with your login to it. That's what lets one tab
run them all, but it also means that if someone ever took over one of them, they
could use your login to make changes on this NAS, and from here on the others.
Keep every NAS you add as up to date and as well protected as this one. Untick
**Run other systems from this one** to stop opening them from here: they stay
listed and can be removed, and open again once you tick it. Other
tools that run several machines from one page work the same way: Cockpit warns
about it, and Proxmox VE treats all the machines in a cluster as one.

## Users & Groups

*System › Users & Groups* manages the people who use the NAS. Each person gets
their own **user** account, with a password, for shares, SFTP and (if you let
them) ThothNAS itself. **Groups** make permissions easy: give a group access to a
share, and everyone in the group has it.

![Users](images/users.png)

### Adding a person

1. Click **Add User**.

   ![Adding a user](images/dlg-user-add.png)

2. Enter a **user name** (short, lower case, no spaces, such as `sam`), their
   **full name**, and a **password** of at least 8 characters. The dice button
   next to the password makes a strong random one, such as `Kq7w-RmZ3-pX9d-4tHn`,
   shows it and copies it, ready to paste into a password manager or a message
   to the person. The eye button shows what you typed.
3. **Additional groups**: add the groups they should be in, such as `family`.
   The button next to the box lists the groups on the NAS to tick, so you don't
   have to remember their names. Add `thothnas` only for people who should
   manage the NAS.
4. Click **Save**.

The password also becomes their Samba password, so they can use the shares
straight away.

On each user: **Edit** and **Set password**, and in the **⋯** menu **Groups**,
**Lock** (stops them logging in without deleting anything) and **Delete**. Changing someone's
password, locking them or deleting them also signs them out of ThothNAS. **Show system accounts**
also lists the accounts Linux and its programs use; leave those alone.

On the **Groups** tab, **Add Group** creates one, and you add members there or
from the user's groups button.

### What other people see

At first only the administrators in the `thothnas` group can log in to
ThothNAS. Tick **Let other people sign in too** in *Settings › Server* and
everyone else with an account on the NAS can log in as well. They get a much
smaller ThothNAS, for their own things only:

- **Home**, with links to the rest and how much space is left in the folders
  they can open.
- **Files**, starting from the data folders (`/srv`, `/mnt`, `/media`,
  `/export`) and their own home folder. They can open, change and delete only
  what their account is allowed to, just as over the shared folders. Other
  people's private folders and the system's files stay closed to them.
- **Share links** of their own. A link only shows what they can open
  themselves; if they lose access to a folder, links to it stop working too.
- **Settings** for their own account: appearance, password and two-factor login.

They can't see or change anything about the NAS itself: no storage, shares,
users, services, updates, restarting or terminal.

Two kinds of accounts can't log in at all: system accounts (the ones Linux and
its programs use) and accounts whose **shell** is `nologin`. To give someone
the shared folders but not ThothNAS, set their shell to `/usr/sbin/nologin`
when you add or edit them.

Untick **Let other people sign in too** to keep ThothNAS for administrators
again. Anyone else who is signed in is signed out, and the shared folders
still work for them as before.

### Roles

![Roles](images/users-roles.png)

A **role** gives the members of a group more than their own things, without
making them administrators. For example, someone could look after backups
without being able to change the rest of the NAS. On the **Roles** tab, **Add
Role** asks for:

- a **name** and a short **description**;
- the **groups** it's for. Everyone in those groups gets the role, and taking
  someone out of the group takes it away at once;
- for each section, what the role may do there:
  - **View** shows the page.
  - **Operate** also runs what's set up there, such as starting a backup job.
  - **Manage** also changes it.

Sections that could be used to take over the whole NAS, such as Terminal,
Users & Groups or Compose, show *administrators only* and can't be given to a
role. Sections are opened to roles one by one, as each is checked. Until then
they show *administrators only* too. So far a role can get:

- **view** on Hardware, Temperatures and Errors (people see only the errors
  from what they did themselves);
- up to **manage** on Disk power, Disk speed (tests only in the data folders),
  Dynamic DNS (not the *Other* providers), Power schedule and Speed test;
- up to **operate** on the backups: BorgBackup, restic, rsync, rsnapshot,
  Cloud Sync, USB Backup and System Backup. An operator sees the jobs and their
  logs and starts them, but can't change them, restore from them or delete
  backups. Scripts and extra options, which can hold passwords, show as
  *only administrators see this*.

- **view** on Filesystems, RAID, LVM and MergerFS, and up to **operate** on
  ZFS, Btrfs, bcachefs and SnapRAID: run their scheduled snapshot, scrub and
  replication jobs, and SnapRAID's sync script. Lines about encryption keys
  are left out of what they show.

- **view** on Notifications: the problems going on and what was sent, but not
  where messages go or what they said.

Three roles come built in. **Backup operator** gives the backup part,
**Storage watcher** lets people look at disks, storage, temperatures and
alerts, and **Viewer** lets them look at everything a role can give. None of
the three can change anything except starting backups and jobs. Add a group to it,
such as `backup-ops`, to use it.

The sections a person's roles open appear in their sidebar under their own
pages, and buttons they may not use are hidden. What they change is recorded
in *Config changes* under their name.

People with a role sign in like everyone else, so **Let other people sign in
too** must be on in *Settings › Server*. The `thothnas` group can't be given a
role: its members can already do everything.

![Groups](images/users-groups.png)

> **Tip:** Make a group per kind of access (for example `family` and `kids`) and
> give shares to groups rather than to single people. When someone new arrives,
> you just add them to the group.

## Terminal

*System › Terminal* opens a **command line** on the NAS in the browser, logged in
as you. It's there for following instructions from a guide or a helper, and for
anything ThothNAS has no page for. Pick what to open (the NAS itself, or a
running container or VM) and click **New tab**. You can open as many tabs as
you need, for example one running a long copy and another to look around;
click a tab to switch to it and its **×** to end it.

Terminals keep running while you use other pages. When you come back to
Terminal, every tab is still there with what it printed meanwhile, so a long
command isn't stopped by looking up something elsewhere. A terminal ends when
you close its tab, when you sign out, or after an hour with no page showing
it. If the connection drops (for example on a flaky Wi-Fi), **Reconnect**
picks the same terminal up again.

### Settings

The **Settings** tab sets how long a terminal no page shows keeps running
(0 keeps it until you sign out), how much of its output is kept to show when
you come back, and how many terminals can be open at once. It also sets the
font, its size, how many lines you can scroll back through, and the cursor.
Open tabs take a new look as soon as you save. For work that has to keep going
however long you are away, run it inside `screen` or `tmux`.

**Show a terminal panel at the bottom of every page** puts a slim **Terminal**
bar under every page. Click it (or press **Ctrl+`**) to open your terminals
right there, so you can follow a command while you use another page. It holds
the same terminals as the Terminal page: **+** opens a new one, a tab's **×**
ends it, and dragging the panel's top edge makes it taller or shorter. Once
open, the panel stays open as you move between pages and picks each terminal
up again where it was; the chevron hides it. Until you open it, it costs
pages nothing.

![Terminal](images/terminal.png)

## DB Editor

*System › DB Editor* shows ThothNAS's own settings database. It's for
troubleshooting with help from someone who knows ThothNAS; changing things here
can break pages. Use the pages themselves instead.
