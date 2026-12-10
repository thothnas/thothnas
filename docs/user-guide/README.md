# ThothNAS User Guide

ThothNAS turns an ordinary computer running Debian or Ubuntu into a home NAS
(network attached storage): one box that keeps the family's files, photos and
backups in one place and shares them with every computer, phone and TV in the
house. You run it from a web browser. You don't need to know Linux or type
commands.

This guide walks through every page of ThothNAS. The screenshots come from an
example home NAS called **homenas**, used by the Morgan family: Alex, Sam and
Jo. Your NAS will have different disks, names and numbers, but the pages look
the same.

## Contents

1. [Getting started](01-getting-started.md): installing, logging in, finding your
   way around, and a first setup from start to finish
2. [Storage](02-storage.md): disks, snapshots, Btrfs, ZFS, RAID, LVM, MergerFS, encryption, SnapRAID
   and other computers' shares
3. [Sharing](03-sharing.md): Windows and Mac shares (Samba), NFS, SFTP, media for
   TVs (DLNA), TFTP, an APT mirror, iSCSI, NVMe over TCP and download links
4. [Backup](04-backup.md): BorgBackup, restic, rsnapshot, rsync, the system disk
   backup and the configuration backup
5. [Apps and virtual machines](05-services.md): virtual machines, microVMs, Docker
   Compose apps and antivirus
6. [Scripts and schedules](06-automation.md): your own commands, run by hand or on
   a schedule
7. [Network](07-network.md): addresses and names, WireGuard VPN, the firewall,
   a reverse proxy for your apps, fail2ban and speed tests
8. [System](08-system.md): files, hardware, temperatures, UPS, services, updates,
   notifications, users and more
9. [When something goes wrong](09-troubleshooting.md): the Errors page, logs, and
   getting back in when the web page won't open
10. [Words you'll meet](10-glossary.md): a glossary of NAS and Linux terms

## How to read this guide

- You don't need to read it in order. Chapter 1 is worth reading first; after
  that, jump to whatever you're setting up.
- Menu paths are written with **›**. *Sharing › Samba* means: open the
  **Sharing** group in the sidebar on the left, then click **Samba**.
- Boxes marked **Tip** are shortcuts and good habits. Boxes marked **Careful**
  are about things that can lose data or lock you out. Read those.
- Many pages are optional *features* that you install when you want them
  (see [Features](01-getting-started.md#features-add-only-what-you-need)). If a
  page in this guide isn't in your sidebar, that feature isn't installed yet.
