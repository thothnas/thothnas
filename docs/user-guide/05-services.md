# 5. Apps and virtual machines

Besides storing files, a NAS that's on all the time is a good home for other
software: a smart-home hub, an ad blocker, a photo gallery, a media server. The
*Services* group in the sidebar has three ways to run them, plus antivirus.

| Page | What runs there | Good for |
|---|---|---|
| **Compose** | **Apps** in Docker containers, described in a short text file | Most home server apps: Jellyfin, Immich, Nextcloud, Home Assistant (container), Pi-hole, Uptime Kuma… |
| **KVM / VMs** | Whole **virtual computers** with their own operating system | Windows, Home Assistant OS, a desktop Linux, anything that needs its own system |
| **MicroVMs** | Tiny, fast-starting Linux virtual machines | Small isolated services, experiments |

Virtual machines need a processor with virtualization (Intel VT-x or AMD-V)
turned on in the computer's BIOS, and enough memory for each guest. On ARM
boards the bootloader has to start Linux in EL2, and RISC-V processors need
the H (hypervisor) extension, which most current boards lack. *System ›
Hardware* shows whether this machine can run them, and why not. Apps and
virtual machines often store a lot; keep their data on a data disk, not the
system disk.

## Compose (Docker apps)

*Services › Compose* (the **docker** feature) runs apps as **containers**. A
container is a packaged app with everything it needs, kept apart from the rest
of the system. A **stack** is one app (sometimes several containers working
together) described in a `compose.yaml` file: which **image** to download, which
**ports** to open, and which **folders** to keep its data in.

On RISC-V boards the feature installs Docker from the distribution, because
Docker's own repository doesn't cover them. Most app images aren't built for
RISC-V yet, so many stacks fail to download there; base images such as debian,
ubuntu and alpine work.

![Compose stacks](images/compose.png)

### Adding an app

Use the **Add stack…** menu at the top:

- **From example library**: pick a well-known app from the list; the compose
  file is filled in for you to check and adjust.
- **Blank stack**: paste a compose file, for example from the app's own
  installation instructions (look for "Docker Compose").
- **From URL**: fetch a compose file from a web address.
- **From running container**: write a compose file for a container that's
  already running.
- **Import existing folders**: pick up stacks you already have on disk. Choose
  the folder to look in and the list fills in with every stack found in it and
  its sub-folders. By default each stack's folder is copied into the stacks
  folder set under **Settings**, and the original is left as it is; untick
  **Copy each folder** to use the stacks where they are.

Give the stack a **name** and a **folder** (such as `/srv/data/compose/<name>`).
Then, on the stack's card:

- **Up** downloads the images and starts the app. The first time takes a
  while.
- **Update** downloads newer images and restarts the app with them.
- **Edit files** changes the compose file and any extra files, such as `.env`.
- **⋯** has the other commands. **Down** stops the app and removes its
  containers (the data folders stay), **Restart** restarts it and **Logs** shows
  what it has been printing. There are also pulling images, backing up the
  stack's folders, and deleting the stack.

While images download, the output window shows a bar for each image, with how
much of it has come down and how many of its layers are done.

Each stack lists its containers, with their state and a button to
start or restart them; **⋯** has stop, recreate and logs; **Refresh** checks them all again.
**Up all**, **Update all**, **Pull all** and **Down all** act on every stack at
once.

![Docker containers](images/compose-containers.png)

Most apps then open in a browser at the NAS's address and the app's port, for
example `http://192.168.1.50:3001` for Uptime Kuma. The **Ports** tab lists every
port in use.

> **Tip:** Put each app's data in folders on a data disk (the `volumes:` lines in
> the compose file), and include those folders in your [backups](04-backup.md).
> Then the app can be rebuilt from its compose file at any time.

### The other tabs

- **Containers**, **Images**, **Networks** and **Volumes** list Docker's own
  objects, with buttons to clean up unused ones (**Prune**). On **Images**,
  **Project** names the stacks whose containers use each image.
- **Images** also shows whether a **newer version** of each image is out, by
  asking the registry it came from (Docker Hub, ghcr.io and so on). **update
  available** means the tag now points at a newer image: pull it, or update the
  stacks that use it. **Refresh** asks again. Images built here show a dash.
  To hear about updates without looking, turn on **Container image updates** on
  the [Notifications](08-system.md) page, as a daily or weekly summary.
- **Registries**, below the images, lists the registries this NAS is logged in
  to, whether each login worked and when that was last checked. **Test login**
  checks a saved login again, for example after changing a password or when a
  token has run out.
- **Dockerfiles** builds your own images. **Import** picks up folders that
  already have a Dockerfile, along with the files it uses, the same way stacks
  are imported.
- **Backups** copies a stack's folders, and **Schedule** runs stack commands on a
  timetable, for example *update every Sunday night*. A job can run on every
  stack, the ones whose names match a filter, minus any it **leaves out**. Images
  you built here (from **Dockerfiles**) aren't on any registry, so pulling them
  fails; tick **Pull and Update skip images built on this NAS** and the job
  pulls only the rest of the stack. The same switch on the **Settings** tab does
  this for the stacks' **Pull** and **Update** buttons. When a pull fails, the
  job tries again a few times, sooner when the registry is only briefly
  refusing requests because it's busy. It pulls two images at a time, which
  **Settings** can change. Restore also reads stack
  backups copied in from another NAS that keeps them the same way (a folder per
  stack with a `vol.list` file and numbered folders), and adds the stack to
  **Stacks**. Backups made with borg have to be extracted by hand.
- **Stats** shows each container's CPU, memory and network use.
- **Global Env** holds values (such as a time zone) available to every stack.
- **Settings** sets where Docker keeps its data. Point it at a data disk, since
  images can get large. There are two folders: **Docker storage** holds volumes
  and Docker's own files, and **containerd storage** holds the images and
  containers on newer Docker installs. Choose a folder on a disk formatted as
  ext4, XFS, Btrfs or ZFS for containerd, not on a MergerFS pool or a network
  share. **Save & apply** stops the containers, copies containerd's data to the
  new folder and starts them again. The old folder is left for you to delete
  once everything works. When either folder is on a data disk, Docker starts
  only once that disk is mounted.

## KVM / virtual machines

*Services › KVM / VMs* (the **kvm** feature) runs complete virtual computers.

![Virtual machines](images/kvm.png)

### Creating a virtual machine

Click **New VM**.

![The New Virtual Machine dialog](images/dlg-kvm-new.png)

- **Name**, and **OS Variant** (type a few letters, such as `win11` or
  `debian13`, so the VM gets suitable settings).
- **vCPUs** and **Memory**: what the VM may use. Don't give it more than the NAS
  can spare.
- **Storage**: the **Pool** (where its disk file goes) and **Disk Size**.
- **Network**: *Virtual network* (`default`) puts the VM behind the NAS, able to
  reach the internet. To make it a full member of your home network, with its
  own address from your router, choose a **bridge** (set one up on the
  [Network](07-network.md#network) page first).
- **Install ISO**: the installer image of the operating system. Upload or
  download ISOs on the **Volumes & ISOs** tab.
- **UEFI boot** and **TPM 2.0**: tick both for Windows 11.
- **Start after creation**, then click **Create**.

Open the VM's screen with the **VNC** button, and install the operating system
as on a real computer. The screen opens inside ThothNAS, so only someone signed
in as an administrator can see it or type into it; other computers on the
network can't connect to it. It closes when the VM stops, when you sign out, and
after 30 minutes without keyboard or mouse use (change this on the **Settings**
tab).

**Install Appliance** sets up a ready-made VM in one go, such as **Home
Assistant OS**, an **OpenMediaVault 8** installer, **IPFire** (a firewall) or
**Talos Linux**.

![Installing an appliance](images/dlg-kvm-appliance.png)

### Running virtual machines

Each VM has a green **Start** button, or **Shut down** while it runs (asks the
guest to turn off cleanly), and **Manage** (memory, disks, devices, snapshots and
more). **⋯** has the rest: **Reboot**, **Pause** and **Clone**, and in red
**Reset** (like the reset button), **Force off** (like pulling the plug) and
**Delete**.

The **Screen** column shows a small live picture of the VM's display. Click the
**Autostart** column to start the VM whenever the NAS starts.

### Moving a VM to another ThothNAS

If you have a second ThothNAS, you can move a VM to it. The two need to know
each other first: add the other one on *System › Systems* (see
[Systems](08-system.md#systems-running-other-nases-from-this-one)). It needs the
**kvm** feature too, with a storage pool that is a folder.

1. Click **Manage** on the VM, then **Backup / Move**, and **Move…** under
   **Move to another ThothNAS**.
2. Choose the system. ThothNAS asks it whether the VM fits there, and says what's
   in the way if it doesn't.
3. Choose the storage pool there and what to connect the VM's network to.
4. Click **Move**. A running VM is shut down first, once you tick that it may be.
   How long it takes depends on the disks and your network: about 15
   minutes for 100 GB over a gigabit cable. The VM is off all that time.

The VM keeps its name, network address, UEFI settings, TPM and snapshots. If
the connection drops, the copy waits and goes on. If it fails altogether, start
the move again within two days and it goes on from where it stopped, as long as
you haven't started the VM in between.

**The VM here isn't deleted.** It stays, shut down and with autostart off, until
you've tried the new one and delete it yourself. Never run both at the same time:
they have the same name and address on your network.

Some things can't come along:

- Devices passed through from the NAS (USB, graphics cards) and folders shared
  with the VM. The dialog lists them, and you add new ones on the other side.
- Installer discs are ejected; ISO files stay where they are.
- Backup jobs. Make a new one on the other NAS.
- VMs whose disk is a whole drive or a ZFS or LVM volume, and linked clones,
  can't be moved this way. A VM can't move between Intel/AMD and ARM either.

If Windows asks to be activated again, that's because the processor changed.

### The other tabs

- **LXC Containers**: lightweight Linux systems that share the NAS's kernel.
- **Networks**: virtual networks VMs can use.
- **Storage Pools**: folders or disks where VM disks are kept.
- **Volumes & ISOs**: VM disk files and installer images; upload or download
  ISOs here, and move an ISO to another pool from its **⋯** menu (eject it
  from any VM first).

![Volumes and ISOs](images/kvm-volumes-isos.png)
- **Backups**: copies of VMs, made now or on a schedule, and restored later.
  **Sync list** tidies the list of restore points: it removes backups whose
  files are gone and adds backups it finds in your backup jobs' folders.
- **Monitor**: CPU, memory, disk and network use of each running VM.
- **Settings**: **Starting at boot** shows the folders that VMs set to start
  with the NAS wait for: they start only once the disks holding those folders
  are mounted. **Start delay** holds them back further, counted from when the
  NAS starts, for VMs that need something slower to be up first (a network
  share, another server). Leave it at 0 unless you need it. Both apply from the
  next restart. **Web consoles** sets how many minutes a VM's screen in the
  browser stays open without keyboard or mouse use (0 keeps it open).

![KVM settings](images/kvm-settings.png)

## MicroVMs

*Services › MicroVMs* (the **microvm** feature) runs very small Linux virtual
machines (Firecracker) that start in a second or two and use little memory. Each
one runs a ready-made Linux image.

![MicroVMs](images/microvm.png)

1. On **Settings**, choose where microVMs are stored (a folder on a data disk).
2. On **Networks**, add a network. *NAT* gives VMs private addresses behind the
   NAS; a *bridge* puts them on your home network.
3. On **Images**, download an image from the list.

   ![MicroVM images](images/microvm-images.png)

4. On **VMs**, click **Add VM**: a name, the image, the network and the memory.
   Then start it.

Each VM has **Start** or **Shut down**, and **Edit**; **⋯** has the rest.
**Console** opens the VM's text console on the Terminal page (press
**Ctrl+\\** to leave it without stopping the VM). **Snapshots** takes a
**snapshot** or goes back to one. A snapshot or backup of a running VM also
holds its memory, so the VM goes on where it was. An update of Firecracker can
make older saved memory unusable; the VM then gets its disks back and starts
afresh. **Disks** adds extra disks
(removing one asks whether to keep or delete its image file), and **Backups** and **Schedule** back
VMs up.

## Antivirus

*Services › Antivirus* (the **clamav** feature) scans folders for viruses and
other malware with ClamAV. It's most useful for shares that Windows computers
use, or folders that files arrive in from outside. It needs about 1–1.5 GB of
memory while it runs.

![Antivirus](images/clamav.png)

1. In **Settings**, tick **Enabled**, choose a **Quarantine folder** (where
   infected files are moved to), and click **Save**. Virus signatures are
   downloaded and kept up to date by themselves (**Checks per day**).
2. Under **Scans**, click **Add scan**: the folder, a schedule, and what to do
   with what it finds: **only report**, **move to quarantine**, or **delete**.
3. **Run** starts a scan now; **Last result** shows **clean** or what it found.

**Scan on access** checks files in chosen folders as soon as they're saved or
opened, and can block infected files. You'll get a
[notification](08-system.md#notifications) for every virus found, if that's
ticked.
