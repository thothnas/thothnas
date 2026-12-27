# 1. Getting started

## What you need

- **A computer to be the NAS.** An old desktop or a small mini PC is plenty. It
  needs a 64-bit Intel or AMD processor and at least 1 GB of memory (2 GB for
  sharing and backups, 4 GB if you want ZFS, antivirus or apps, 8 GB or more
  for virtual machines). Older 32-bit ARM boards (Helios4, ODROID-HC1,
  Raspberry Pi 2...) work for sharing files and backups, but not for virtual
  machines, ZFS, bcachefs or Docker. 64-bit RISC-V boards (such as the
  VisionFive 2) work too, but many Docker apps aren't made for them yet, and
  most can't run virtual machines.
- **A system disk** of 8 GB or more, ideally a small SSD. This holds Linux and
  ThothNAS.
- **Data disks** for your files. Keep them separate from the system disk: then
  if the system disk ever fails, your files are untouched.
- **Debian 13 or newer, or Ubuntu 26.04 or newer**, installed on the system disk.
  Older versions aren't supported. **DietPi** works too, when it's based on
  Debian 13 or newer (its "Trixie" images): see
  [Installing on DietPi](#installing-on-dietpi).
- **A network cable** to your router. Wi-Fi works, but a cable is faster and
  more reliable for a NAS.

## Installing ThothNAS

This is the one part that needs a command, typed once on the NAS itself (or
over SSH from another computer). The NAS needs to be connected to the internet.

1. Log in with the account you made when installing Linux, and type:

   ```sh
   curl -fsSL https://thothnas.org/install.sh | sudo bash
   ```

   This installs ThothNAS and makes your account an administrator of it
   (a member of the `thothnas` group). The `root` account never can log in.
   New versions of ThothNAS later show up in *System › Updates*.

   If it says `curl: command not found`, type `sudo apt install curl` first. If
   it says `sudo: command not found`, type `su -`, then your root password,
   then the same command without `sudo`, and then (with your own user name
   instead of `yourname`):

   ```sh
   usermod -aG thothnas yourname
   ```

2. At the end it shows the NAS's web address, for example
   `http://192.168.1.50:5000`. The NAS's screen also shows it just above the
   login prompt. Write it down.

That's the last command you need. Everything else happens in the browser.

> **Tip:** Ask your router to always give the NAS the same address (often called
> a "DHCP reservation" or "static lease" in the router's settings). Then the
> address you bookmark keeps working.

### Installing on DietPi

On DietPi you log in as `root`, so type the command without `sudo`:

```sh
curl -fsSL https://thothnas.org/install.sh | bash
```

It makes DietPi's own `dietpi` account the ThothNAS administrator, so you log
in to the web page as `dietpi`, with the password you chose when setting up
DietPi.

A few of DietPi's settings meet ThothNAS's:

- **SSH:** DietPi starts with the Dropbear SSH server, and ThothNAS sets up
  OpenSSH, which can't run beside it. ThothNAS leaves Dropbear alone; to manage
  SSH from *Network › SSH*, first choose **OpenSSH** as the SSH server in
  `dietpi-software`.
- **Logs:** DietPi keeps `/var/log` in memory (DietPi-RAMlog) and empties it
  every hour, so the logs of backups and other jobs, and the list of past
  installs and updates on *System › Updates*, only go back an hour and are
  gone after a restart. To keep them, set **Log System** to **Full** in
  `dietpi-software` and restart. Then you can turn on ThothNAS's
  [write cache](08-system.md#write-cache) instead, if you want logs kept in memory and
  written to disk now and then.
- **Software:** install sharing and other services from ThothNAS's *Features*
  page, not from `dietpi-software`. The two would each set up the same service
  their own way.
- **Network:** if ThothNAS takes over the network (*Network*, **Set up
  interfaces here…**), make further network changes there, not in
  `dietpi-config`.
- **Updates:** DietPi turns off apt's daily update timers and checks for
  updates its own way. Turning on **Automatic** updates in ThothNAS turns
  those timers back on. New versions of DietPi itself show on ThothNAS's
  *Updates* page, where **Update DietPi** installs them; there's no need to run
  `dietpi-update`.
- **Time:** installing ThothNAS's time sync (chrony) sets DietPi's own time sync
  mode to *Custom*, so the two don't both set the clock.

## Logging in

On any computer at home, open a web browser and go to the NAS's address, such as
`http://192.168.1.50:5000`. Log in with the user name and password of the
account you added to the `thothnas` group.

Other people in the house can log in with their own accounts too, once you
let them in *Settings › Server*. They see a much smaller ThothNAS, just for
their own things; see
[What other people see](08-system.md#what-other-people-see).

![The login page](images/login.png)

The moon button in the corner switches between light and dark colors.

If you leave ThothNAS alone for an hour, it logs you out by itself. You can
change how long in *Settings › Server*.

If you turned on [two-factor login](#two-factor-login), the next page asks for
the code your phone's authenticator app shows.

> **Careful:** If the page won't open or your password is refused, see
> [Getting back in](09-troubleshooting.md#getting-back-in-when-the-page-wont-open).

## Finding your way around

![The dashboard](images/dashboard.png)

Every page has the same parts:

- **The sidebar** on the left lists the pages, grouped into Storage, Sharing,
  Backup, Services, Automation, Network and System. Click a group's name to fold
  it away. **Features**, **User Guide**, **About** and **Edit sidebar** are at the
  bottom.
- **The top bar** shows the page's name and, on the right:
  - **The NAS's name** (here *homenas*). If you run more than one ThothNAS, this
    switches between them (see [Systems](08-system.md#systems-running-other-nases-from-this-one)).
  - **Help** (the question mark) opens the part of this guide about the page
    you're on, in a panel at the side, so you can read it while you work. On a
    page with tabs it opens the part about the tab you're on, when there is
    one. **Guide** at the top of the panel opens it in the full guide.
  - **Recent tasks** (a list icon), shown while something runs in the
    background, such as installing a feature or running a backup. Click it to
    watch the progress.
  - **Power** (the on/off icon), to restart or shut down the NAS.
  - **Your initial** opens your account menu: who you're logged in as,
    **Settings**, light or dark colors (or follow your device's setting), and
    **Log out**.

    ![The account menu](images/dlg-user-menu.png)

- **The page itself.** Many pages have **tabs** along the top, such as *Block
  Devices, Mounts, fstab* on the Filesystems page. Tables have a **Filter** box to
  find a row, and the small grid icon at the top right of a table chooses which
  columns to show. Click a column's heading to sort by it; click again to sort the
  other way, and a third time to go back to the usual order. Each table remembers
  how you sorted it.
- **Dialogs** close when you click outside them or press **Escape**. If you
  changed something in one and haven't saved it, you're asked first.
- **Settings** you changed on a page show **Unsaved changes** beside **Save**
  until you save them, and you're asked before leaving the page.
- **Errors** after you press a button in a dialog show inside it, and stay until
  you change something.
- **⋯** at the end of a row lists more things you can do with it.

### This guide, inside ThothNAS

**User Guide** at the bottom of the sidebar has this whole guide, with its
pictures, so you can read it even when the NAS has no internet. Pick a chapter
on the left, or type in **Search the guide** to find every section that
mentions something (try *snapshot* or *Samba password*). **PDF** beside it
downloads the guide as one file for printing.

### Restarting or shutting down

Click the power icon in the top bar.

![The Power dialog](images/dlg-power.png)

An orange dot on the power icon means an update only takes effect after a
restart, and the dialog names the packages that asked for it.

If updates are waiting, you can install them first: **Update and restart** or
**Update and shut down**. Anyone using the NAS's shares, apps or virtual
machines is cut off until it's back.

> **Tip:** Always shut down from here (or the NAS's power button, if it's set up
> for that) rather than pulling the plug. A sudden power cut can damage files
> that were being written. A [UPS](08-system.md#ups-battery-backup) protects
> against power cuts.

## The dashboard

The dashboard is the first page after logging in. Across the top are the
current **CPU** use, **memory** use, how full the **system disk** is, and the
**load** (roughly, how many things are waiting for the processor; below the
number of processor cores is fine).

**History** draws graphs of the last hour, 6 hours, day or week: CPU, memory,
load, network traffic and disk activity. The grid button on each graph shows the
same numbers as a table.

Further down are cards for the things you've set up, such as virtual machines,
Compose apps, the VPN, disks, RAID and backups, each with a **Manage** button
that opens its page. A card that lists things has a **Filter** box: type part of
a name, or a state such as *stopped* or *failed*, to show only those. A card
that shows only the first few says how many more there are, and the filter
finds those too.

**Filesystems** shows how full each disk and pool is, with the same bars as
*Storage › Filesystems › Mounts*: orange past 65% full, red past 85%. Its filter
also matches the device and the filesystem type (such as *ext4*), and you can
choose how they're sorted: fullest first, least space free, largest, or by name.

**System services** shows whether the services behind the features you've
installed are running: Samba, SSH, Docker, your VPN tunnels and so on. A service
you've turned off isn't listed. *On demand* means the service starts by itself
when something needs it. Its **Choose** button lets you pick the services
yourself (see [Services & Logs](08-system.md#services--logs)).

Click **Customize** to choose which cards are shown, and in what order:

![Customizing the dashboard](images/dlg-dashboard-customize.png)

## Features: add only what you need

A fresh ThothNAS is small. Most pages, such as RAID, backups and virtual
machines, are **features** you install when you want them. Open **Features** at
the bottom of the sidebar. Two are installed for you right after ThothNAS
itself, because nearly every NAS uses them: **Samba** (sharing folders with
Windows, macOS and phones) and the **SSH server**. You can uninstall either one
like any other feature. Samba's server stays off until you turn it on on its
Settings tab. SFTP uses the same software as SSH, but its page stays out of the
sidebar until you install it here.

![The Features page](images/features.png)

Each feature says what it's for and which software it installs.

- **Install** adds it. This downloads software, so it takes from a few seconds
  to a few minutes (ZFS takes longest, as it's built for your system). The
  progress shows in a window; you can close the window and it carries on.
- **Uninstall** removes the software again. **Your settings and data are kept**,
  so installing it later brings everything back.
- **Repair** reinstalls a feature's software and restarts its services, for when
  something about it has stopped working.
- **Show in sidebar** hides or shows the feature's page without uninstalling it. A feature you
  install is added to the sidebar. If its software was already on the system
  (*Installed outside ThothNAS*), its page works but stays out of the sidebar
  until you tick **Show in sidebar** or click **Manage**.

Use the search box and the drop-down to find a feature. The number next to
**Features** in the sidebar (such as *+1*) counts the features not yet installed.

## Choosing which pages the sidebar shows

Click **Edit sidebar** at the bottom of the sidebar. Click a page to hide it (it
turns gray with a crossed-out eye) or show it again. To change the order, drag a
page up or down within its section (or select it and press **Alt+↑** or
**Alt+↓**). Click **Done** when you're finished. Each person who logs in has
their own sidebar. **Reset to defaults** shows the main pages and the features
installed from the Features page again, in the usual order. Some pages most
people don't need, such as Processes and Repositories, start hidden; Btrfs
starts hidden unless the system has a btrfs filesystem.

![Editing the sidebar](images/dlg-sidebar-edit.png)

## Settings

Open **Settings** from the menu under your initial at the top right. It has
five tabs; people who aren't administrators see only their own settings,
without tabs.

![The Settings page](images/settings.png)

### Account

Your own settings, for your account only:

- **Appearance**: the language of the pages, light or dark (or follow your
  computer's setting), the color theme, fonts, what the browser tab shows, and
  a background picture (see below). *The browser's language* uses the language
  your browser asks for when ThothNAS has it, and English otherwise.
  *Translation check* is for people translating ThothNAS: it shows every piece
  of text that can be translated in odd letters between ⟦ ⟧, so any normal
  text left on a page is text that was missed.
- **Password** changes the password of your own account. It's also your
  password for the shared folders. Changing it signs you out of ThothNAS
  everywhere else (other computers, phones and browsers), in case someone
  else was signed in as you.
- **Two-factor login** asks for a code from your phone as well as the password
  (see below).
- **API tokens** let scripts and other programs use ThothNAS (see below).

#### Background picture

**Choose picture…** puts a photo of your own behind every page. Only you see
it, on any computer you sign in from. Large photos are made smaller before
they're sent to the NAS.

- **Tint** covers the picture with the theme's own color, so text stays easy
  to read. Higher is calmer; 85% suits most photos.
- **Blur** softens the picture. A little blur keeps busy photos in the
  background.
- **See-through panels** and **See-through sidebar** let the picture show
  faintly through the boxes and the sidebar. They look nice but can make
  scrolling slower on older computers and phones.

**Remove** goes back to the theme's plain background.

#### Two-factor login

With two-factor login on, signing in takes your password **and** a six-digit
code from an **authenticator app** on your phone (Aegis, 2FAS, Google
Authenticator, Microsoft Authenticator, Bitwarden and others). The code changes
every 30 seconds, so someone who learns your password still can't get in. Each
person turns it on for their own account:

1. Open *Settings › Account* and press **Set up two-factor login**.
2. In the app, add an account and scan the square code, or type in the key
   shown under it.
3. Type the code the app shows into **Code from the app** and press **Turn on**.
4. ThothNAS shows ten **recovery codes**. Print them or save them somewhere
   other than your phone: each one lets you sign in once if the phone is lost.
   They are shown only this once (**New recovery codes** makes a fresh set,
   and asks for a current code or one of the old recovery codes).

To turn it off you need a current code. Neither can be done with an
[API token](#api-tokens). If someone lost their phone *and* their
recovery codes, an administrator can turn it off for them under **Other users with
two-factor login**, or on the NAS itself with `sudo tn-firstaid twofactor-off`.

> **Tip:** The phone's clock must be right; authenticator apps set it
> themselves if the phone sets its time automatically.

After ten wrong codes for an account within 15 minutes, ThothNAS stops
accepting codes for that account, recovery codes included, until 15 minutes
have passed, so nobody can try codes until one works. Wait, then sign in again.

Adding this NAS on another one's *System › Systems* page asks for a code too
when that user has two-factor login.

#### API tokens

A token lets a script or another program, such as Home Assistant, a phone app
or `curl`, use ThothNAS's API without your password. **New token** asks for:

- a **name**, so you know later what uses it;
- what it **may do**: *everything you can do*, or *look only*, which can read
  but change nothing. An administrator's look-only token reads what a
  [role](08-system.md#roles) could be allowed to see, plus the dashboard's
  figures: not pages only administrators can have (such as WireGuard, the
  Network or Services), the database, files' contents, keys, scripts or other
  systems, since those hold passwords that could be used to make changes;
- when it **stops working**: after 30, 90 or 365 days, or never;
- your **password**, since a token skips two-factor login.

The token is shown once. Copy it into the program then. The program sends it in
each request's `Authorization` header:

```
curl -H "Authorization: Bearer tn_…" https://nas.local:5000/api/auth/status
```

[The API](06-automation.md#the-api) explains how a program finds the addresses
to use and what comes back.

The list shows when and from where each token was last used. Delete a token
when nothing uses it any more, or when it may have leaked. A token stops working
too when its owner is no longer allowed to sign in, when the account is locked
or deleted, and it never passes to a new account given the same name. Administrators see
everyone's tokens and can delete any of them.

### Themes

All the themes on this NAS, each with a small picture of it in light and dark
mode. Everyone still picks their own under *Account › Appearance*; **Use**
switches yours.

- **New theme** starts from the standard Thoth look. **Copy and edit** starts
  from a built-in theme (the built-in ones themselves can't be changed), and
  **Copy** from one you made.
- In the editor every color has a box for light mode and one for dark mode.
  Click the colored square to pick a color, or type any CSS value. Leave a box
  empty to keep the value shown faintly in it. Dark mode uses the light value
  unless you give it its own.
- The whole page shows your theme while you edit, and **Light** / **Dark** at
  the top switch between the two. Nobody else sees it until you press **Save**.
- **Extra CSS rules** are for people who know CSS and want to change shapes
  too, such as rounder buttons.
- The download button saves the theme as a `.css` file, and **Import…** adds
  one, for example from another ThothNAS.
- **Delete** removes a theme you made. Anyone using it goes back to the
  standard theme.

A theme saved with the same file name as a built-in one replaces it for
everyone; deleting it brings the built-in back. Themes you make are kept in
configuration backups.

### Login page

The heading on the login box, and a background picture. Everyone sees these.

### Server

How ThothNAS itself is reached:

- **Listen address** and **Port** (5000 unless you change it).
- **Only on these interfaces** limits the web page to some network
  connections, for example the home network but not the VPN.
- **Use HTTPS** encrypts the connection between the browser and the NAS.
  To get a certificate that browsers trust, without warnings, see
  [HTTPS Certificate](08-system.md#https-certificate).
- **Administrators group** is the Linux group whose members run the whole
  NAS (`thothnas`). **Let other people sign in too** lets anyone else with an
  account log in, but only to their own files, share links and settings.
  It's off at first.
- **Log out after** sets how many idle minutes before you're logged out.

**Save and restart** applies these. If you can't reach ThothNAS afterwards,
wait two minutes: the old settings come back by themselves.

### Backup

**Configuration backup** saves your whole ThothNAS setup in one small file.
See [Configuration backup](04-backup.md#configuration-backup). Do set this up.

## A first setup, from start to finish

Here's a typical first afternoon with a new NAS. Each step links to the part of
the guide that explains it.

1. **Prepare the data disks.** For one disk, format it and mount it under `/srv`
   on *Storage › Filesystems* ([how](02-storage.md#preparing-a-new-disk)). For two
   or more, consider a mirror so a failed disk loses nothing: RAID
   ([how](02-storage.md#raid)) or ZFS ([how](02-storage.md#zfs)).
2. **Add the family.** On *System › Users & Groups*, add an account for each
   person and put them in a group, such as `family`
   ([how](08-system.md#users--groups)).
3. **Make folders and shares.** Install the Samba feature, then add a share for
   each main folder, such as Documents, Photos and Media
   ([how](03-sharing.md#samba-windows-mac-and-linux-shares)).
4. **Back it up.** A NAS isn't a backup by itself. Set up at least one backup
   job to a separate disk or another place ([choosing one](04-backup.md)).
5. **Turn on notifications**, so the NAS tells you when a disk is failing or a
   backup didn't run ([how](08-system.md#notifications)).
6. **Save the configuration backup** to a data disk on a schedule
   ([how](04-backup.md#configuration-backup)).
7. **Check for updates** now and then, or let them install by themselves
   ([how](08-system.md#updates)).
