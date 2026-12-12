# User guide tools

The guide's screenshots come from a throwaway VM with an example home setup (the
Morgan family's `homenas`), so they can be taken again whenever the UI changes.

| File | What it does |
|---|---|
| `start-vm.sh` | Starts the guide VM: `tests/vm/run.sh --keep` with every feature installed, the backports kernel (for bcachefs), 8 GB of memory and eight 16 GB spare disks. Run with `sudo`; leave it running. |
| `update-images.sh` | From the host: copies these tools into the VM, takes the screenshots there, compresses them, copies back the ones the chapters use, and builds the PDF. |
| `demo-data.py` | Runs in the VM: the example setup (RAID 1, a ZFS pool, a btrfs disk, an encrypted disk, users, shares, backups with history, apps, VMs, VPN, UPS, firewall...). Formats the VM's spare disks; never run it on a real NAS. |
| `shots.py` | Runs in the VM: logs in as `alex` in headless Chromium, light theme, and shoots every page, each of its tabs, and the dialogs listed in it. |
| `build-pdf.py` | Joins the chapters into `ThothNAS-User-Guide.pdf`, with a cover and contents, and links between chapters kept. |

## Taking the screenshots again

```sh
sudo docs/user-guide/tools/start-vm.sh          # once; about 30 minutes, then leave it running
docs/user-guide/tools/update-images.sh --demo   # the first time: example setup, shots, PDF
docs/user-guide/tools/update-images.sh          # later: shots and PDF again
docs/user-guide/tools/update-images.sh --no-pdf samba dlg-samba-share   # just these shots
```

To run the VM on a faster machine, start it without `sudo` as
`docs/user-guide/tools/start-vm.sh --remote [USER@]HOST` (the same `--remote` as
`tests/vm/run.sh`; see `tests/vm/README.md`). Its ports are forwarded here and
`update-images.sh` fetches the VM's SSH key from there the first time (kept in
`tests/vm/.artifacts/guide-vm-remote-HOST.key`), so the rest is the same. If it
can't log in there by itself, it prints the `scp` command to copy the key once.

`update-images.sh` finds the VM's SSH port in `tests/vm/.artifacts/guide-vm.log`.
Press Ctrl-C in the `start-vm.sh` terminal when you're done; the VM's disks stay
in its run folder under `tests/vm/.artifacts/` until you delete it.

## Notes

- The demo makes the NAS reachable as `192.168.1.50` (an extra address on the
  VM's network card, gone after a reboot) so pages show home-network addresses.
  If the VM was restarted, run `sudo python3 ~/guide/demo-data.py address kvm microvm`
  in it again: the address and the running VMs don't come back by themselves.
- Only images referenced from the chapters are kept in `images/`. To use another
  tab's shot, reference it as `images/<page>-<tab>.png` (for example
  `images/compose-volumes.png`) and run `update-images.sh` again.
- The Connections shot needs devices connected. Its `("around", ...)` step in
  `shots.py` runs `demo-data.py connections` first (the NAS mounts its own NFS
  export and opens Samba shares as alex, jo and a guest, through `192.168.1.50`)
  and `demo-data.py connections_off` after it, so the mount never shows in the
  other shots. These two steps run only when named. The SSH row is
  `update-images.sh`'s own login.
- A new page needs a line in `SHOTS` in `shots.py`; a new dialog shot uses a
  `("js", ...)` step that opens it and a `("shot", DIALOG)` step.
- The RAID array's first sync is slowed to 100 KB/s (until the VM restarts), so
  the second disk image doesn't fill 16 GB on the host.
