# ThothNAS Developer Handbook

How ThothNAS is put together, and how to change it without breaking the
parts that look after the whole system. For people working on ThothNAS
itself; the [user guide](../user-guide/README.md) is for NAS owners.

`AGENTS.md` at the top of the repository is the short version: the layout,
the rules and the test commands on one page. This handbook is the long one.

## Contents

1. [How ThothNAS is built](01-architecture.md): the process, files on the
   system, a request from browser to system, features, the module map
2. [Adding a section](02-adding-a-section.md): a new page step by step, from
   the blueprint to scheduled jobs, with a checklist
3. [The page](03-the-page.md): templates, the helpers in `main.js` (pickers,
   passwords, help, tasks), pages shown through another system, styling
4. [Living with the rest of the system](04-system-integration.md): folders,
   mounts, backups and the write cache, network interfaces, the firewall,
   shared files, snapshots, notifications
5. [Running other systems](05-systems.md): how one ThothNAS runs another
   through signed requests
6. [Configuration backup](06-config-backup.md): what a backup holds and how a
   restore puts the system back
7. [The user guide and help](07-user-guide.md): the guide in the web
   interface, help for each page, writing and screenshots
8. [Testing](08-testing.md): unit tests, the end-to-end test, the VM and the
   test box
9. [Packaging](09-packaging.md): the `.deb`, dependencies, upgrades, supported
   releases
10. [Conventions](10-conventions.md): safety, code, text, license
11. [Translations](11-translations.md): marking text in Python, templates and
    JavaScript, adding a language, the pseudo-language, converting a section

## Where to start

- New to the code: chapter 1, then read `modules/iperf3.py` and its template
  side by side with chapter 2.
- Adding a page: chapter 2 and its checklist.
- Changing something that touches the whole system (storage, network,
  backups): chapter 4 first.
