# 9. When something goes wrong

## The Errors page

*System › Errors* collects everything that went wrong recently in one place:
failed tasks (such as a feature that didn't install), scheduled jobs and backups
that failed, and error messages ThothNAS showed you. The number next to
**Errors** in the sidebar counts new ones.

![The Errors page](images/errors.png)

Each entry says what failed, when, and for whom, with the error message. Here a
copy job to an old NAS failed because that NAS was switched off.

- **Details** shows the full output: usually the last lines say what
  went wrong.
- **Copy**, in the **⋯** menu like the next two, copies the entry, ready to paste into a message when you ask for
  help. **Copy all** copies the whole list.
- **Ask an AI chat about this error** asks what the error means; see
  [Asking an AI chat](#asking-an-ai-chat).
- **Remove** removes an entry; **Clear** empties the list. The drop-down
  shows everything, or one kind of entry.

Repeats of the same error within 10 minutes are counted on one entry, and the
newest 500 are kept.

## Asking an AI chat

An AI chat such as Claude, ChatGPT or Grok can often explain an error message
and suggest a fix. The **Ask AI** button (a magic wand) is on the *Errors* page,
in the *Logs* tab of *Services & Logs*, and in the window that shows a task's
output, such as a command run from *Run a command* on *Scripts*. It shows the text it will send: the error, a line saying what it is, and
which Debian version you run. Pick the chat in **Ask**, check the text, then
click **Open in ...**. The chat opens in a new browser tab with the question
already asked. ThothNAS remembers which chat you picked.

- Logs and errors can include user names, IP addresses, and the names of your
  computers and folders. Remove anything you don't want to share before you
  send it. The text goes straight from your browser to that site, not through
  ThothNAS.
- You need to be signed in to that chat's website.
- Long output is cut down to its last lines, where the error usually is. If the
  text is still too long to send in a link (for example, after you added to it),
  it's copied instead, and the chat opens empty for you to paste it in.
- AI chats can be wrong. Before you run a command one suggests, make sure you
  understand what it does, especially one that deletes, formats or wipes
  anything.

## Where to look next

| Problem | Where to look |
|---|---|
| A share, backup or app stopped working | **Errors**, then *Services & Logs*: is its service running? Its **logs** button shows its messages. |
| A disk or array has a problem | *Storage › Disks*, and *Storage › RAID* or *ZFS* |
| The NAS is slow | *Processes*: sort by CPU or memory. *Disk activity*: is a disk 100% busy? The dashboard graphs show when it started. |
| A feature misbehaves after an update | *Features* › **Repair** on that feature |
| People can't open or save files in a share | *Files › Permissions* (see [Permissions](08-system.md#permissions)) |
| A filesystem is full | *Files › Clean up*, and check backup jobs' **Keep** settings |
| Messages don't arrive | *Notifications › History*, and **Save and test** on the channel |

## Getting back in when the page won't open

If the ThothNAS page doesn't open, or won't accept your password, the cause is
usually one of these:

- the NAS has a **new address** (the router gave it another one);
- a **network or server setting** put the web page somewhere you can't reach;
- the **firewall** or **fail2ban** is blocking your computer;
- too many wrong passwords: the login page says **Too many failed sign-ins**
  and lets that computer try again after 15 minutes. It says so on every
  computer when someone else guessed at your user name 50 times (see
  [fail2ban](07-network.md#fail2ban));
- your account isn't in the **thothnas** group (the login page then says the
  same as for a wrong password, so it can't be used to check passwords).

First, wait **two minutes**: changes to the server, network and firewall settings
made from ThothNAS undo themselves if you can't reach the NAS to keep them.

Then use **first aid**, on the NAS itself. Connect a screen and keyboard (or log
in over SSH), log in with your Linux account, and type:

```sh
sudo tn-firstaid
```

It shows what's wrong, the addresses ThothNAS can be reached at, and a menu of
fixes. You can also ask for one fix directly:

| Command | What it does |
|---|---|
| `sudo tn-firstaid status` | Only reports what's wrong, and where to open ThothNAS (and your apps' addresses, when the [reverse proxy](07-network.md#reverse-proxy) is on) |
| `sudo tn-firstaid reset-web` | Puts the web page back on every network connection, port 5000, plain HTTP |
| `sudo tn-firstaid admin yourname` | Lets that user log in (creates the user if needed) |
| `sudo tn-firstaid twofactor-off yourname` | Turns off [two-factor login](01-getting-started.md#two-factor-login) for someone who lost their phone and recovery codes |
| `sudo tn-firstaid network` | Fixes a network connection: pick it, then get its address from the router or type in a fixed address, gateway and DNS servers (see below) |
| `sudo tn-firstaid dhcp` | Gets an address from the router again |
| `sudo tn-firstaid undo` | Undoes a server or network change that's waiting to be kept |
| `sudo tn-firstaid unban` | Unblocks an address fail2ban banned (it asks which, or give the address after `unban`) |
| `sudo tn-firstaid firewall-off` | Turns the firewall off, so every service can be reached again |
| `sudo tn-firstaid repair` | Finishes half-done installs, checks the settings database, rewrites the schedules |
| `sudo tn-firstaid restart` | Restarts ThothNAS |
| `sudo tn-firstaid logs` | Shows ThothNAS's own log |

The NAS's screen also shows its web address above the login prompt.

### Fixing a network connection

`sudo tn-firstaid network` lists the NAS's network connections, whether each
has a cable plugged in, and its address. Pick one, then choose how it gets
its address:

- **From the router (DHCP)**, the usual choice at home.
- **A fixed address you type in**, such as `192.168.1.10/24` (the `/24` is the
  same as the netmask `255.255.255.0`), then the router's address (the
  gateway) and the DNS servers.

When ThothNAS sets up the network (Network page), the change works like one
made on that page: if you don't keep it within two minutes, it's undone. A
network card ThothNAS doesn't set up yet is added. If you replaced a card, or
its name changed after a hardware change, pick the new card: first aid offers
to move the old card's settings to it, with any bridge, bond or VLAN on it.

When NetworkManager sets up the network, its own settings are changed, for good,
and undone the same way if you don't keep them.

When another program sets up the network, first aid can set the address
**just for now**, until the NAS restarts, so you can reach the web page and set
it up for good on the Network page. Or it can let **ThothNAS manage the
network** from now on, with the setting you chose.

Without questions, for example over a script:

```sh
sudo tn-firstaid network eth0 --static 192.168.1.10/24 --gateway 192.168.1.1 --dns "192.168.1.1" --yes
sudo tn-firstaid network eth0 --dhcp --temporary --yes
```

## If the system disk dies

Your files are on the data disks, so they're safe. To get the NAS back:

1. Put in a new system disk and install Debian or Ubuntu and ThothNAS on it, as
   in [Installing ThothNAS](01-getting-started.md#installing-thothnas). Keep the
   data disks connected.
2. Either restore a [System Backup](04-backup.md#system-backup) onto the new disk,
   or log in and restore your
   [configuration backup](04-backup.md#configuration-backup) on the Settings
   page. ThothNAS reinstalls the features, recreates the users, brings back the
   arrays, pools and mounts, and sets up the shares and jobs again.

## If a data disk dies

- **In a RAID 1/5/6, a ZFS mirror or raidz:** the NAS keeps working with the
  remaining disks. Replace the failed disk soon: on *RAID*, **Remove disk** the
  failed one and **Add disks** the new one; on ZFS, replace it in the pool. The
  array or pool rebuilds by itself.
- **In SnapRAID:** put in a new disk, mount it where the old one was, and run
  **fix** for that drive.
- **A single disk with no redundancy:** restore its files from your backups onto
  a new disk.

## Asking for help

When you ask someone for help, include:

- what you were doing, and what you expected to happen;
- the entry from **Errors** (use its copy button);
- your hardware (*Hardware* › **Copy as text**).
