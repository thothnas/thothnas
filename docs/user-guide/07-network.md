# 7. Network

## Network

*Network › Network* shows and sets how the NAS is connected.

![The Network page](images/network.png)

The page has five tabs.

### Interfaces

**Interfaces** lists the network connections (`ens4`, `eth0`, `enp3s0`…)
with their state and **addresses**. An address marked **DHCP** was given by
your router. **Show virtual interfaces** also lists the ones made for
containers and VMs.

#### Changing the network setup

At first, the network is set up the way Linux was installed. **Set up interfaces
here…** lets ThothNAS take it over, so you can give the NAS a **fixed address**,
or make a **bridge** (so virtual machines can join your home network as if they
were separate computers), a **bond** (two network cables working as one), or a
**VLAN**.

Before you switch over, the page lists **settings that would be lost**: ones
your old setup has and ThothNAS can't make, such as static routes, commands that
run when the network starts, or a changed MAC address. If you need one of them,
press **Cancel** and leave the network as it is. **Hand the network back…**
brings the old setup back later, too. A network card that got its name from the
old setup, as on many cloud servers, keeps it.

If you edit ThothNAS's network file (`/etc/netplan/10-thothnas.yaml`) by hand,
the page tells you, shows **what changed**, and asks before it replaces the file.
A copy of your version is kept in `/var/lib/thothnas/network/edited-by-hand.yaml`.

#### With NetworkManager

If **NetworkManager** sets up the network, as on a computer with a desktop, on
Armbian or on Raspberry Pi OS, there's nothing to take over. The page shows
NetworkManager's own settings, and you change them right here. ThothNAS changes only
what you changed; anything else stays, and the **Options** column names what
the page has no field for. You can go on using the desktop's network settings or
`nmtui` as well.

If a setting was changed there while you were editing it here, ThothNAS doesn't
apply yours over it: press **Discard changes** and make the change again.

The changes stay in NetworkManager, so a ThothNAS configuration backup doesn't
hold them.

> **Careful:** A wrong network setting can cut the NAS off. ThothNAS **undoes a
> change by itself** unless you click to keep it within 5 minutes, so if the
> page stops responding, just wait. That also works if the NAS is restarted
> meanwhile. If you're still locked out, see
> [Getting back in](09-troubleshooting.md#getting-back-in-when-the-page-wont-open).

> **Tip:** It's often simpler to leave the NAS on DHCP and ask your router to
> always give it the same address.

### Wi-Fi

**Wi-Fi** connects the NAS to a Wi-Fi network. It's there when the NAS has a
Wi-Fi card (a USB Wi-Fi adapter shows up once it's plugged in). A cable is
faster and more reliable, so use Wi-Fi when a cable can't reach.

1. The first time, **Install Wi-Fi** adds the programs it needs.
2. **Look for networks** lists the networks the card can see, with their
   signal and band (2.4, 5 or 6 GHz). Click **Join** on yours and type its
   password. A network that doesn't show its name goes in with **Hidden
   network…**.
3. **Apply** (at the bottom of the tab, or on the Interfaces tab) connects.
   As with any network change, keep it within a few minutes or it's undone.

You can save more than one network, for example the main router and a
repeater; the NAS joins whichever it can reach. **Country** (two letters, such
as `DE` or `US`) lets the card use the channels allowed where you live; some
5 GHz networks can't be found without it. The card's address (DHCP or a fixed
address) is set on the **Interfaces** tab, like any other connection.

With NetworkManager, the network is saved there. Otherwise, saving a network
lets ThothNAS take over the network, as **Set up interfaces here…** does, and Wi-Fi networks already set up when Linux was installed are
kept. WPA2 and WPA3 Personal and open networks work; the WPA Enterprise logins
of offices and universities, and the old WEP, don't.

> **Careful:** If the NAS is reached only over Wi-Fi, a wrong password cuts it
> off until the change is undone by itself. Keep a cable at hand the first
> time, or check the password twice.

### Names and DNS

- **Host name** is the NAS's name on the network. Other computers also find it
  as `<name>.local`, such as `homenas.local`. If you rename the NAS, devices that
  know it by its old name need the new one.
- **DNS** shows the router (gateway) and the name servers the NAS is using, and
  lets you choose other servers, such as `1.1.1.1 9.9.9.9`.
- **Hosts file** gives names to other machines on the network without DNS,
  such as `192.168.1.20 printer`. **Add** an address and one or more names for
  it. The names only work on the NAS itself: on its command line, and for
  backups, mounts and other jobs that reach those machines by name. To name
  machines for every device in the house, use your router's DNS settings
  instead. Entries already in the file are listed under **Other entries** and
  left as they are.

### Time

The time zone, and keeping the clock right from time servers. **Let other
machines on the network set their clocks from this NAS** makes it a time server
for the house.

### Where services listen

Limits a service to some interfaces, for example Samba only on the home network
and not on the VPN. **Change** on each service chooses its interfaces.

## SSH

*Network › SSH* (the **ssh** feature) sets up the SSH server, which lets you
log in to the NAS's command line from another computer (`ssh user@homenas.local`).
Most installs already have it, so the feature shows as installed.

Until you press **Save** the first time, the page only shows the settings SSH
uses now; ThothNAS doesn't change anything.

- **SSH is on** turns the server on or off. Turning it off doesn't end the
  sessions already open, and you can still use the **Terminal** page.
- **Port**: 22 is the usual one. Another port doesn't make SSH much safer, but
  it cuts down the noise from bots trying passwords. The firewall and fail2ban
  follow the change by themselves.
- **Logging in as root**: **With a key only** is a good choice; **Not allowed**
  is safer still if you log in as yourself and use `sudo`.
- **Password logins** and **Key logins**: keys are much harder to guess than
  passwords. Before you turn passwords off, check that you can log in with your
  key.
- **Port forwarding** lets people reach other machines and services through
  their SSH login. Turn it off if nobody needs that.
- **Only members of these groups may log in**: leave it empty to let everyone
  with an account log in, or name groups, such as `sudo`.
- **Extra sshd options** adds settings ThothNAS doesn't have a box for, one
  per line, such as `MaxAuthTries 3`.

**Connecting** shows the command to use, and the NAS's **fingerprints**: the
first time you connect, your computer asks whether it trusts one of these.

**Public keys** adds keys for a user without editing files: paste the line
from the user's `~/.ssh/id_ed25519.pub` (one key per line). They work along
with any the user already has in their own `~/.ssh/authorized_keys`.

> **Careful:** If you turn SSH off or lock yourself out of it, the ThothNAS
> page still works: change the settings back here.

## WireGuard VPN

*Network › WireGuard* (the **wireguard** feature) is a **VPN** (virtual private
network). With it, your phone or laptop can reach the NAS, and its shares, from
anywhere, through an encrypted tunnel, as if you were at home.

![WireGuard tunnels](images/wireguard.png)

### Letting your devices in

1. **Add Tunnel**: give it a name, an interface name such as `wg0`, a private
   network for the VPN, such as `10.8.0.1/24`, and a **listen port** (51820 is
   the usual one). Each tunnel needs its own network and port. **DNS** is the
   name server your devices use while connected (the NAS keeps its own).
   Tick **enabled** and save.
2. On your **router**, forward that UDP port (51820) to the NAS's address, so
   the tunnel can be reached from the internet. Your router's manual calls this
   "port forwarding". If your home internet address changes, a free dynamic DNS
   name (often offered by the router) gives it a fixed name.
3. On the **Clients** tab, click **Add Client** for each device: a name (such as
   `alex-phone`), its **address** in the VPN network, one no other device uses
   (such as `10.8.0.2`, then `10.8.0.3`...), and the **endpoint**: your home's
   internet address or name and the port, such as `myhome.example.net:51820`.

   ![WireGuard clients](images/wireguard-clients.png)

4. On the **Tunnels** tab, choose **Write config & reload** from the tunnel's
   **⋯** menu, then click **Up**. Do the first again whenever you add a client or
   change the tunnel.
5. Install the **WireGuard** app on the phone or laptop. On a phone, click the
   **QR code** button and scan it with the app. On a laptop, use the
   **download** button and import the file into the app.

   ![A client's QR code](images/dlg-wireguard-qr.png)

6. Turn the tunnel on in the app. You can now reach the NAS at its VPN address
   (here `10.8.0.1`).

> **Careful:** The QR code and the downloaded file each hold a secret key. Anyone
> with them can join your VPN. Don't share them, and delete a client here if a
> device is lost: it's cut off right away. Deleting a tunnel stops it and cuts off
> all its clients.

### Connecting out

The **Connections** tab is the other way round: the NAS connects to a WireGuard
server elsewhere, such as a VPN provider, or a friend's NAS for off-site
backups. Paste the `.conf` file from the provider (**Fill in from file**) and
choose what goes through it: some networks only, or **all internet traffic from
the NAS and its containers**, with a **kill switch** that blocks traffic if the
VPN drops.

![WireGuard connections](images/wireguard-connections.png)

## Firewall

*Network › Firewall* (the **firewall** feature) decides **who can connect to
each service** on the NAS. Without it, anything listening can be reached by
anyone who can reach the NAS. At home behind a router that's usually fine; the
firewall is a good extra layer, and important if the NAS is reachable from the
internet.

![The Firewall page](images/firewall.png)

1. Tick **Turn the firewall on** and click **Save**.
2. Under **Who can connect to each service**, choose for each one:
   - **The local network**: devices at home (private addresses, such as
     `192.168.x.x`), and your WireGuard clients;
   - **Anyone**: also the internet, for example for the WireGuard VPN itself, or
     share links you send to people outside;
   - **Nobody**, or **set addresses** only.
3. Click **Save**.

ThothNAS lists every service as you install it, and follows it if you change its
port. **Other ports** is for programs ThothNAS doesn't know about: **Add rule**
with a name, the port and who may connect. Ports opened by Compose apps and VMs
with their own addresses follow their own settings, not this page.

- **Ping from**: who may ping the NAS.
- **Block these addresses completely**: addresses or networks never let in.
- **Keep a list of refused connections**: logs what was blocked.
- **The local network** box shows what counts as local; **Also count these
  networks as local** adds more.
- **Show the rules** shows the actual firewall rules, for the curious.

> **Careful:** The ThothNAS web page itself can't be closed to everyone. A
> firewall change from this page is **undone by itself after 90 seconds** unless
> you keep it from a device the new rules still let in, in case it locks you
> out.

## Reverse proxy

*Network › Reverse proxy* (the **proxy** feature) lets you open your web apps
(Jellyfin, Nextcloud, Immich, or anything else you run in Compose) at **names
of their own**, such as `https://jellyfin.example.com`, instead of the NAS's
address and a port number. Every app gets HTTPS with one certificate, all
through one port, and a browser trusts it.

You need:

- a **domain**, with a name for each app that leads to the NAS: a DNS record at
  your domain's provider, or in your router's DNS for names only used at home;
- a **certificate** for those names. The easiest is one for `*.example.com`
  from *System › HTTPS Certificate* with the DNS check: it covers every name
  under your domain. A certificate you made yourself works too.

Then:

1. Under **Proxy server**, choose the certificate, tick **Serve the hosts
   below** and click **Save**.
2. Under **Hosts**, click **Add** for each app: its **name**, and **where it
   answers**, with its port. For an app running in Compose, choose it under **A
   container on this NAS** and the address is filled in (and a name, when your
   certificate is for `*.example.com`). Otherwise enter it, such as
   `http://127.0.0.1:8096` for Jellyfin on the NAS itself. **Test** checks that
   something answers there.
3. Choose **who can open it**: only the local network (and your WireGuard
   clients), or anyone, also from the internet.

From the internet, your router also has to forward the HTTPS port (443) to the
NAS, and with the firewall on, the reverse proxy has to be open to **Anyone**
there. Hosts kept to the local network stay closed to the internet either way.

The proxy only answers the names listed under **Hosts**. Opening the NAS by its
address, or by a name that isn't listed, gives an error such as
*unrecognized name* in the browser.

The **Certificate** column shows whether the certificate is good for each name;
a browser warns about a name it doesn't cover. A host can also have a
**certificate of its own**, for names under another domain: choose it in the
host's settings. A host whose certificate files are missing is left out until
they're back; the others keep working.

### Signing in with ThothNAS

Many apps have a login of their own, but some don't, or you may not want to
trust theirs on the internet. Tick **Sign in with a ThothNAS account first**,
and the proxy asks for a ThothNAS user name and password (and the code, if the
account uses two-factor login) before anything of the app is shown.

- Administrators may always sign in. **Who may sign in** adds other users and
  groups.
- **Stay signed in for** sets how many days a browser stays signed in to each
  host. **Sign everyone out** ends every one of those logins at once.
- **Remember a login check for** (seconds): normally the proxy asks ThothNAS
  about every single request. Apps that load many files at once, such as photo
  galleries, open faster when the answer is remembered for a few seconds, say
  10. Signing everyone out, or taking someone off a host, then takes up to that
  long to apply.
- Wrong passwords count for fail2ban like those on the ThothNAS login page.
- Apps on phones and TVs (the Jellyfin app, say) can't get past this login; use
  it for apps you open in a browser.

### ThothNAS itself on port 443

The proxy and the ThothNAS web interface can't both use the same port. If you
reach ThothNAS on port 443 now and want the proxy there too:

1. Set the web interface to another port, such as 5000, on *Settings ›
   Server*.
2. Here, add a host with your NAS's name that **goes to ThothNAS itself**.
3. Set the proxy's HTTPS port to 443 and save.

ThothNAS is then at `https://nas.example.com` through the proxy, and still at
port 5000 if something goes wrong with the proxy.

> **Tip:** With the HTTP check on *System › HTTPS Certificate*, the proxy
> passes Let's Encrypt's check on to it, as long as the proxy's HTTP port is 80.

### A reverse proxy of your own

If you reach ThothNAS through another reverse proxy (Caddy, Traefik, nginx on
another machine) that changes the name the request was sent to, ThothNAS checks
the name that proxy passes on only when the proxy runs on the NAS itself. For a
proxy on another machine, saving anything in ThothNAS fails with *this request
came from another website*. Add the proxy's address to `/etc/thothnas.conf` and
restart ThothNAS (`systemctl restart thothnas`):

```ini
[server]
trusted_proxies = 192.168.1.20
```

Several addresses, or networks such as `192.168.1.0/24`, go on the same line
with spaces between them.

## Dynamic DNS

*Network › Dynamic DNS* keeps a name such as `mynas.duckdns.org` pointing at your
home's internet address. Most internet providers change that address now and
then. With a dynamic DNS name you can still reach the NAS from outside, for
example with [WireGuard](#wireguard-vpn) or the [reverse proxy](#reverse-proxy),
and an HTTPS certificate can be made for that name.

![Dynamic DNS](images/ddns.png)

1. Make a name with a dynamic DNS provider. DuckDNS, deSEC, Dynu and FreeDNS
   are free. If you own a domain, Cloudflare, Namecheap and OVH work too.
2. Click **Add name**, choose the provider, and type the full name and what the
   provider gave you: a token, or a user name and password. The hint under the
   provider says where to find it. A provider that isn't listed usually works
   with **Other (dyndns2 protocol)**.
3. Choose which addresses to publish. **IPv4** is the address your router has
   on the internet. For **IPv6**, *This NAS's own address* is usually right:
   with IPv6 every device has its own public address.
4. **Save**. ThothNAS updates the name straight away and shows the result.

The **Public address** card shows the address the internet sees now. ThothNAS
checks it every 5 minutes and tells the provider only when it changed, and
once a week anyway so free names don't expire. When an update fails, it tries
again, waiting a little longer each time. When the provider refuses the login
or the name, ThothNAS stops trying, so the provider doesn't block it, and
marks the name *stopped*. Fix the entry and save it to start again. Either way
you get a notification (the *Dynamic DNS* kind on System › Notifications).

A name only gets you to your router. To reach a service on the NAS from
outside, the router must also forward its port to the NAS.

## Network discovery

*Network › Network discovery* (the **avahi** feature) lets other machines find
the NAS by itself: as `nas.local` instead of its address, and in the lists where
Macs, iPhones and Linux desktops show what's on the network. This is also called
mDNS, Avahi or, by Apple, Bonjour. Samba uses it as well, so with Samba installed
the page is there already.

![Network discovery](images/avahi.png)

- **Enabled** turns it on. With it off, `nas.local` stops working and Macs no
  longer show the NAS by themselves.
- **Announce on the network**: tick what others should see: the ThothNAS web
  page, SSH, SFTP and the NFS folders. Each is announced only while it runs, and
  a changed port is followed within a minute. Samba shares and Time Machine
  aren't in the list, because Samba announces them itself.
- **Use IPv6 too** also answers over IPv6.
- **Pass announcements between networks** is for a NAS connected to several
  networks, such as VLANs: machines on one then find what's announced on the
  others. Leave it off with only one network.

By default all network interfaces are used. On a NAS with Docker or virtual
machines that can go wrong: the NAS hears itself through one of their networks,
takes it for another machine with the same name, and becomes `nas-2.local`. If
that happens, choose only your home network's interface on the **Where services
listen** tab of *Network › Network*.

### Your own announcements

**Add announcement** tells other machines about an app, for example one in a
Docker container:

- **Name**: what they show. `%h` becomes the name of the NAS.
- **Type**: what it is, such as `_http._tcp` for a web page. Pick one from the
  list, or type the one the app's documentation gives.
- **Port**: the port the app uses on the NAS.
- **Details**: rarely needed; one per line, such as `path=/admin` for a web page
  that isn't at the top address.

Each is saved in `/etc/avahi/services` as a file with its name in it, such as
`thothnas-own-photos.service` for one called *Photos*.

An announcement only says where something is. It doesn't open the firewall.

## fail2ban

*Network › fail2ban* (the **fail2ban** feature) watches for someone guessing
passwords, and **bans** their address for a while after too many failures. It
watches SSH and SFTP logins and the ThothNAS login page.

Even without fail2ban, the ThothNAS login page slows guessing down: after 10
wrong passwords from one address in 15 minutes (or 50 for one user name from
anywhere), it refuses sign-ins there until the 15 minutes have passed, even
with the right password.

The limit for one user name means that someone who guesses at your user name
from many addresses can keep you out of the login page too, for 15 minutes at
a time. If that happens, sign in over SSH or at the NAS itself in the meantime,
and turn on fail2ban, which bans the guessing addresses so the count stops
growing. An administrator's user name that isn't easy to guess (not *admin*)
makes this unlikely.

![fail2ban](images/fail2ban.png)

- **Enabled** turns it on.
- **Never ban**: addresses or networks that are never banned. Add your home
  network (such as `192.168.1.0/24`) so a mistyped password at home can't lock
  you out. If your own address isn't covered, the page warns you and offers an
  **Add** button.
- **Failures allowed … within (seconds)**: for example 5 failures within 10
  minutes.
- **Ban for**: how long, in seconds; `-1` bans forever.
- **Send a notification for each ban**.

**Banned now** lists banned addresses, with a button to unban one. **Jails** are
the services being watched; **Add jail** watches another one, and **Edit**
changes a jail's own limits. For an app in a Docker container, tick **The app
runs in a Docker container**, or its bans don't reach it; give the ports
published on the NAS (such as `8080`), not the container's own.

## Speed test

*Network › Speed test* (the **iperf3** feature) measures the network speed
between the NAS and another machine, to check a cable, a switch or Wi-Fi.

![The speed test page](images/iperf3.png)

- **Test server**: tick it, and other machines can test against the NAS with the
  iperf3 program (`iperf3 -c <the NAS's address>`).
- **Test to another server**: enter another machine running an iperf3 server,
  choose **upload** or **download**, and click **Run test**. **Save as scheduled
  test** repeats it on a schedule.

The **Results log** shows each result. On a wired gigabit network, expect a
little over 900 Mbit/s.
