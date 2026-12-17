# NetFinder

A small Windows program with two tabs:

- **Find device**: plug a device into the PC with an Ethernet cable, choose the
  adapter and press **Find device**. For 60 s it lists every device it hears on
  that cable, with IP, MAC, how it was found, and what to do if the device is
  in another subnet (for example: "give the PC 192.168.0.250 / 255.255.255.0").
- **IP scanner**: scans a range you enter (`192.168.1.1-254`, `192.168.1.0/24`,
  `10.0.0.5-10.0.1.20`, several separated by commas). It shows the IP, name,
  MAC (local subnets), ping time and chosen open ports, and saves the list as CSV.

Python 3 standard library only, Tkinter window, nothing to install.

## Finding a unit on a cable

Plug the unit straight into the PC (a docking station's port is fine), choose
that adapter, then use one of:

- **Find device, then power-cycle the unit.** Many units announce themselves
  only while starting up (SLP, mDNS, SSDP, ...). Windows throws those messages
  away unless a program has joined their multicast group, so Find device joins
  the common discovery groups on the adapter while it searches. Tested: a unit
  at 192.168.0.50 was caught by its SLP announcements with the PC on 169.254.x.x.
- **Find device also reads LLDP, ARP and IGMP** (as administrator), with
  Windows' own packet capture (`pktmon`). These reveal a device's IP in any
  subnet even when it sends no IP traffic a program can receive:
  - LLDP, every few seconds, often with IP and model. Tested: an L-Acoustics
    LA12X at 192.168.1.3 (only AVB/Milan + LLDP) shows as "192.168.1.3, LA12X"
    within about 10 s, no power-cycle.
  - ARP announcements/probes and IGMP, which many devices send while starting
    up: power-cycle the unit during the search. (Tested: a unit at 192.168.0.50
    sent IGMP at power-on.)
  pktmon is one shared tool for the whole PC, so NetFinder only uses it when it
  is completely idle (no capture, no filters) and otherwise says it skipped it.
  It stops its own capture afterwards (or at the next start, if NetFinder was
  closed mid-search). pktmon reserves about 384 MB of memory while it captures.
  Only frames that came in on the chosen adapter are used, so these rows are
  shown even when the IP is in another network's subnet.
- **Art-Net (lighting: Martin, MA, Robe, Chauvet)** is part of Try common subnets (and so
  of Find device's step 1). Art-Net gear sits in 2.x.x.x/8 or 10.x.x.x/8, too
  large to ask address by address, so NetFinder briefly adds 2.0.0.250/8 and
  10.255.255.250/8 and sends one ArtPoll; every Art-Net device answers with its
  IP and name. Tested: a Martin MAC Aura XIP at 2.161.80.233, which sends nothing
  on its own, showed as "MAC Aura XIP" within seconds. While 2.0.0.250/8 is on,
  internet addresses in 2.x.x.x are routed to the cable for a few seconds.
  Networks used by another adapter (e.g. an office network in 10.x) are skipped.
  Robe fixtures and Chauvet Net-X nodes default to 2.x.x.x (255.0.0.0) per their
  manuals. Only devices with Art-Net switched on answer: sACN-only devices don't.
- **Search length**: Find device runs 1, 2 or 5 minutes or until you press Stop
  (remembered). Use longer for units that take a while to boot.
- **"also try common subnets"** (ticked by default, remembered; administrator):
  Find device then runs in two steps: first Try common subnets (about a minute),
  then the listening above, all in one list, with a progress bar. For units that
  are completely silent even while starting up (tested: a unit at 192.168.0.8
  sent nothing for 2.5 minutes including a power-cycle; step 1 found it).
  Skipped with a note when not administrator or on a network with DHCP.
- **Try common subnets** (no power-cycle needed; needs administrator rights).
  For a running unit that never sends anything by itself. NetFinder gives the
  adapter temporary extra addresses in the usual factory-default subnets
  (192.168.0/1/2/10/100.x, 10.0.0/1.x, 172.16.0.x, plus your own under
  **Extra subnets**, /24 or smaller; which brand defaults each covers is noted
  in `subnets.py`: Yamaha CL/QL 192.168.0.128, L-Acoustics L-NET 192.168.1.x,
  MA network switch 192.168.100.x), asks every address there (ARP), then
  removes the temporary addresses and switches the adapter back to automatic
  addressing if it was on automatic (Windows switches it to manual when an
  address is added). About 30-60 s. Safety:
  - refused on an adapter that got its address from a network (DHCP), i.e. a
    real network where extra addresses could clash with real devices;
  - subnets that exist on another adapter (e.g. the office Wi-Fi) are skipped;
  - the temporary addresses are only in Windows' active settings, so they are
    gone after a restart, and an interrupted search is cleaned up at the next
    start (`temp_addresses` in settings.json is empty when nothing is left).

Windows hands NetFinder's plain listener the *broadcasts* that arrive on the PC's
other network ports too (tested: office Wi-Fi broadcasts showed up while
listening on the dock), and cannot say which port a packet came in on. So, as
administrator, Find device listens with pktmon **on the chosen adapter only**:
Wi-Fi traffic never reaches it, nothing needs filtering (tested with Wi-Fi on:
only the cable's devices showed). Only when pktmon is busy (or the adapter is not
in its list) does it fall back to the plain listener, and then devices in the
Wi-Fi's subnet are noted "maybe on the Wi-Fi"; turn Wi-Fi off if they get in the
way. Rows come from pktmon in rounds of about 10 s.

## Start

- Double-click the **NetFinder** shortcut in this folder (the program makes
  it on its first start on each PC and fixes it if the folder moves), or
  **Start NetFinder.bat**;
- run **Create Desktop Shortcut.bat** once for a desktop icon.

Dark mode is the default; the **Light mode / Dark mode** button at the bottom
switches, and the choice is remembered (`%LOCALAPPDATA%\NetFinder\settings.json`).
Both modes have the same layout and control sizes; only the colours differ.
The window's size, position and maximised state are remembered too (a position
on a monitor that is no longer there is ignored).

Needs Python 3.11 or newer; nothing else. If Python is missing, both .bat
files offer to install Python 3.14 from python.org through winget, for the
current Windows user only (no admin prompt), and then carry on
(`tools\ensure_python.ps1`). Without winget they point to python.org.

Updates from the private repo also need a GitHub login on that PC: the GitHub
CLI signed in (`winget install GitHub.cli`, then `gh auth login`) or a token
file (see Updating). Without it everything works except the update button.

## Administrator rights

NetFinder asks for administrator rights by itself at every start (Windows
shows its usual "make changes to this device?" prompt; answer Yes). Answer No
and it simply runs without them. Untick **Start as administrator** at the
bottom of the window to stop asking.

Without them, Find device uses ping, the ARP table and mDNS/SSDP discovery,
which finds devices in the PC's own subnet and those that answer discovery.
**Restart as administrator** (button in the program) also lets it read every
packet on the cable, so a device with a fixed IP in *any* subnet is found once
it sends anything. It also shows devices that ask for DHCP (with their MAC and
the IP they want). Power-cycling the device during the search helps: most
devices announce themselves while booting.

Windows Firewall may ask whether Python may use the network the first time;
allow it on private networks.

## Updating

Nothing is installed, so nothing needs reinstalling. Press **Check for
updates** at the bottom of the window. It downloads the newest version from
GitHub (`REPO` in `net_finder/__init__.py`), replaces the program files in this
folder and restarts. The program also checks quietly at start-up and shows
"Update available" when there is one. The desktop shortcut stays valid.

While the repository is **private**, the PC needs a GitHub login to download:

- on a PC with the GitHub CLI signed in (`gh auth login`), nothing more is
  needed: the program asks `gh` for the login each time and stores nothing;
- on any other PC, save a GitHub token with read-only "Contents" access to
  this repository in `%LOCALAPPDATA%\NetFinder\github_token.txt`.

A copy that is a git folder (like `C:\Projects\NetFinder`) is updated with
git: fetch plus fast-forward, refused while it has uncommitted changes.

To publish a new version: change the code, raise `__version__` in
`net_finder/__init__.py`, commit and push to `main`.

## Icon

`icon.ico` (used by the shortcuts and the window) is built from a square
picture: the picture's shape in white on a rounded teal tile, 16 to 256 px
(up to 48 px as bitmaps, 64 px and up as PNG: 43 KB in all). To change it:

```
powershell -NoProfile -ExecutionPolicy Bypass -File tools\make_icon.ps1 -Source C:\path\to\picture.png
```

(Without `-Source` it uses `icon.png` in this folder. The current picture is in
the repository's history: `git show defe7ea:icon.png`.) A PNG renamed to `.ico`
does not work as a Windows icon.

## Tests

```
python -m unittest discover -s tests -t .
```

(or double-click **Run Tests.bat**)

## Files

| File | What |
|---|---|
| `net_finder/app.py` | the window: both tabs, tables, Find device steps, update button |
| `net_finder/pktcap.py` | pktmon capture on the chosen adapter: LLDP, ARP, IGMP, IPv4 |
| `net_finder/listen.py` | fallback packet listener, discovery groups, mDNS/SSDP probes, port names (Dante, SLP, Art-Net, ...) |
| `net_finder/subnets.py` | Try common subnets: temporary addresses, ARP sweep, restoring automatic addressing |
| `net_finder/artnet.py` | Art-Net discovery (ArtPoll / ArtPollReply) |
| `net_finder/scanner.py` | IP scanner tab: range parsing, threaded ping/ARP scan |
| `net_finder/netinfo.py` | adapters (PowerShell) and ARP table (Windows API) |
| `net_finder/winapi.py` | ping, ARP, ARP table, admin check, through ctypes |
| `net_finder/updater.py` | update from GitHub |
| `net_finder/theme.py` | dark/light look, title bar, column-line colour |
| `net_finder/window_state.py` | remembers window size, position, maximised |
| `net_finder/settings.py` | saved choices in `%LOCALAPPDATA%\NetFinder\settings.json` |
| `net_finder/shortcut.py` | keeps the NetFinder shortcut in the program folder |
| `NetFinder.pyw` | starts NetFinder from any folder (used when restarting as administrator) |
| `tools/ensure_python.ps1` | finds Python, or offers to install it (used by the .bat files) |
| `tools/make_icon.ps1` | builds `icon.ico` from a picture |
