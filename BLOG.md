# probefetch v5.4.0

> A single-file system telemetry collector that fits in your brain and your PATH.

**November 2026** · MIT License · Python 3.8+ · Zero dependencies
**Author:** Jeremy Anderson · **Website:** [dcos.net](https://dcos.net) · **Contact:** info@dcos.net

There is a category of sysadmin tool that never gets enough attention: the kind
that outputs exactly one line of text. Not a table, not a tree, not a dashboard —
just a dense, delimited string you can grep, log, embed in a prompt, or pipe into
a monitoring script without thinking twice.

`probefetch.py` is one of those tools. It is a single ~2,900-line Python file
with no external dependencies that gathers system information across Linux,
macOS, BSD, and Solaris, colors it with ANSI 256 / truecolor themes, and prints
it all on a single line. Written by
[Jeremy Anderson](https://dcos.net) and released under the MIT license.

## What it looks like

```
Host: atlas - OS: Linux 6.8.0/x86_64 - Distro: Ubuntu 24.04 - CPU: 8 x AMD Ryzen 7 5800X (3700.00 MHz) - GPU: NVIDIA GeForce RTX 3070 8192MB (5888 CUDA cores, 184 tensor cores (3rd gen), CC 8.6, SM 1725MHz/mem 7000MHz, 220W, PCIe 4x16, drv 535.183.01) - Processes: 312 - Uptime: 14d 6h 32m - Users: 1 - Load Average: 0.83 - Memory Usage: 7842.50MB/16384.00MB (47.86%) - Disk Usage: 186.42GB/512.00GB (36.41%)
```

One line. Thirteen data points. Machine-parseable by splitting on ` - `.
That is the entire design philosophy.

## Special modes

Beyond the default overview, there are seven focused modes, each producing its
own independent output line, plus two report modes. These exist because a full
system overview is not always what you need. Sometimes you want to know what
development tools are installed. Sometimes you need a quick security posture
check. Sometimes you just want package counts, or — if you are building a distro
— a map of which kernel modules your hardware actually needs.

| Flag | Purpose |
| --- | --- |
| `--devel` | Languages, compilers, build tools, and package managers |
| `--admin` | Admin panels, databases, monitoring, and web servers |
| `--devops` | Containers, orchestration, IaC, CI/CD, and cloud CLIs |
| `--kernel` | Kernel version, compiler, security modules, module count |
| `--pkgs` | Installed package count per detected package manager |
| `--security` | Firewall status, hardening tools, ASLR, kernel restrictions |
| `--net` | Interfaces, IPs, gateway, DNS, TCP connection counts |
| `--drivers` | PCI/USB device matrix: bound and missing drivers, with hardware-to-module matching resolved from `modules.alias` (aimed at distro developers) |
| `--all` | Every default section and every special mode rendered as a single clean two-column table |
| `--all-safe` | Same as `--all` but with machine-identifying fields redacted (hostname, MAC NIC-unique half, IPv4 address, gateway, DNS) for forum / public-screenshot pasting |

Each mode probes only what is relevant. `--security` checks UFW status from
`/etc/ufw/ufw.conf`, reads ASLR level from `/proc/sys/kernel/randomize_va_space`,
and detects installed tools like Fail2Ban, Lynis, and ClamAV on your PATH.
`--devel` runs version checks against sixteen common development tools and
reports only those found. No bloat, no missing-tool warnings — just the facts.

`--drivers` is the mode written for distro developers. It walks
`/sys/bus/pci/devices` and `/sys/bus/usb/devices`, prints every device with its
class, vendor and device IDs, the driver currently bound to it, and the kernel
module(s) that claim its modalias — resolved by parsing
`/lib/modules/<kernel>/modules.alias` field by field. Devices with no bound
driver are flagged **MISSING** and listed with their candidate modules, so you
know exactly what to pull into an initramfs or a minimal install ISO. The report
ends with a **Known names** summary — the deduplicated driver and module names
observed — and a **Name references** table that resolves each name to its
`MODULE_DESCRIPTION` string read straight from a Linux kernel source tree
(looked up via the `PROBEFETCH_KERNEL_TREE` env var, then `/usr/src/linux`),
turning a bare `r8169` into "RealTek RTL-8169 Gigabit Ethernet driver" so every
module's purpose is visible at a glance. The tree scan is pure file reads
(Makefile/Kbuild object lists plus `MODULE_DESCRIPTION` / `#define` macros), so
it stays compatible with `--sleuth`.

`--all` runs the whole collection at once and lays it out as one bordered table,
for the times you want the complete picture rather than a single line.

> For pasting into a forum signature or a public screenshot, `--all-safe`
> renders the same table with the machine-identifying bits redacted: the
> hostname becomes `redacted`, an IPv4 address, gateway, and DNS become
> `redacted`, and a MAC keeps its vendor OUI but masks its NIC-unique half
> (`06:90:4e:XX:XX:XX`). The hardware profile — CPU, GPU, RAM, disk, distro,
> kernel, drivers — is left intact, since those fields are not unique to the box.

## Stealth mode

One feature worth calling out separately is stealth mode, activated with
`--sleuth` or `--stealth`. When enabled, the script does not spawn a single
subprocess. Every piece of information is gathered by reading files directly
from `/proc`, `/sys`, and `/etc`.

> This makes it safe to run inside container images, chroot environments, build
> systems with restricted execution policies, and production machines where
> shell-command auditing is enforced.

In stealth mode you still get hostname, OS, distro, CPU (from `/proc/cpuinfo`),
GPU (from `/sys/bus/pci/devices`), uptime (from `/proc/uptime`), memory (from
`/proc/meminfo`), and more. What drops out are the things that inherently need a
process — tool version checks, process counts, and network IP lookups.

## Color themes

Terminal color support is auto-detected by inspecting `$COLORTERM` and `$TERM`.
If your terminal advertises truecolor, you get 24-bit RGB. If it supports 256
colors, the palette is mapped to the nearest cube index. If neither, colors are
disabled entirely.

Eight themes are built in: `auto` `dark` `light` `solarized` `dracula`
`gruvbox` `nord` `mono`.

The `mono` theme uses bold and dim escapes only, with no color at all — useful
when you want emphasis without chromatic noise. And when stdout is not a TTY
(piped to a file, grep, or another program), all ANSI codes are suppressed
automatically.

## Accurate metrics, not naive ones

Two details in the implementation are worth mentioning because they address
common pitfalls in system information tools.

**Memory.** On Linux kernels 3.14 and later, the script reads `MemAvailable`
from `/proc/meminfo` instead of estimating available memory by subtracting
`MemFree`, `Buffers`, and `Cached` from `MemTotal`. The kernel's
`MemAvailable` accounts for page cache that can be reclaimed without swapping,
giving a much more accurate picture of how much memory is actually free for new
applications. Pre-3.14 kernels step down to the `MemFree + Buffers + Cached`
estimate.

**Disk.** On Linux, the script filters `df` output to include only physical
block devices — matching paths like `/dev/sd*`, `/dev/nvme*`, `/dev/vd*`,
`/dev/md*`, and a handful of others. Loop devices (used heavily by snap packages
and ISO mounts), network mounts (NFS, CIFS), tmpfs, and other virtual
filesystems are excluded. Without this filter, a system with several snap
packages could report significantly inflated disk totals.

## Platform breadth

The script handles more than just "Linux and macOS." CPU detection alone covers
eleven architectures: x86, ARM (v6, v7, and bare), Alpha, IA-64, MIPS, PA-RISC,
PowerPC, S/390, SH, and SPARC. Each architecture reads different fields from
`/proc/cpuinfo` and formats the output accordingly.

Linux distribution detection works through a four-step descent: `/etc/os-release`,
then `/usr/lib/os-release` (for chroots and containers), then a table of
sixty-plus release-file fingerprints, and finally `/etc/issue` as a last resort.
Each step is tried in order and the first match wins; nothing further runs once a
match is found. Distro families like Red Hat, SUSE, and Debian have additional
content-parsing logic to correctly identify derivatives (Rocky, Alma, SLES,
Raspbian, and so on).

## How to use it

```bash
# Copy the file, make it executable, run it
chmod +x probefetch.py
./probefetch.py

# Special modes
./probefetch.py --devel
./probefetch.py --security
./probefetch.py --net
./probefetch.py --drivers     # PCI/USB driver matrix for distro work
./probefetch.py --all         # everything, in one clean table
./probefetch.py --all-safe    # same, redacted for forums / public screenshots

# Stealth mode for containers or audited environments
./probefetch.py --sleuth --theme=nord

# Selective output
./probefetch.py hostname cpu memory

# Pipe-friendly (colors auto-disabled)
./probefetch.py | grep -oP 'Memory Usage: \K.*'
```

> **No installation step.** There is no `pip install`, no virtual environment, no
> build system. The script uses only the Python standard library. Copy it to any
> machine with Python 3.8 or later and it works.

## Real-world use cases

- **MOTD / login banner.** Add a one-liner to `/etc/update-motd.d/90-probefetch`
  and every SSH session starts with a system overview.
- **Cron-based logging.** Run `probefetch.py --sleuth --theme=mono` on a cron
  schedule and append to a log file for historical tracking.
- **Shell prompts.** Embed a selective output in your PS1 or starship prompt for
  at-a-glance system context in every terminal.
- **Inventory scripts.** Pipe output into a central collector to build a
  lightweight asset inventory without deploying an agent.
- **Distro driver selection.** Run `probefetch.py --drivers` on target hardware
  to see every PCI/USB device, which have bound drivers, and — for the ones that
  do not — which kernel modules claim them from `modules.alias`. That is the
  list of modules to pull into an initramfs or a minimal install ISO.
- **Full system report.** `probefetch.py --all` renders every default section
  and every special mode as one bordered two-column table — useful for a
  single-shot audit, a support ticket attachment, or a boot-time summary.
- **Forum footers and public screenshots.** `probefetch.py --all-safe` gives you
  the same full table with the hostname, MAC NIC-unique half, IP, gateway, and
  DNS redacted — safe to paste into a forum signature, a shared image, or a
  public issue without leaking the machine's network identity.
- **Container health checks.** Use `--sleuth` to verify container environment
  properties without installing any additional packages inside the image.
- **Quick audits.** `--security` gives you a one-line security posture summary.
  `--admin` tells you what infrastructure software is present. `--devops`
  answers "what DevOps tooling is on this box?"

## What it is not

This is not a replacement for `neofetch`, `fastfetch`, `hwinfo`, or any full
system profiler. Those tools render ASCII distro logos and terminal images, lay
out tall multi-field info cards (shell, DE, WM, theme, resolution), or enumerate
every device with its full capability tree. probefetch does none of that. Its
default mode and each special mode are deliberately one line — something you
drop into a prompt, a log, or a forum signature without wrapping.

But it is no longer only one line. `--all` and `--all-safe` render every section
as a two-column table, `--drivers` lays out the full PCI and USB driver matrix,
and individual fields carry real depth — the GPU field alone reports model,
VRAM, CUDA cores, tensor cores, compute capability, driver version, clocks,
power, and PCIe link. The single line is the centerpiece, not the ceiling.

It is also not a monitoring agent. It does not push metrics anywhere or maintain
state between invocations. It is a point-in-time snapshot tool. Think of it as a
more opinionated, more colorful, more portable sibling of `uname -a`.

## Get it

The source is a single Python file, licensed under the MIT license and
maintained by Jeremy Anderson. Download it, read it, modify it, ship it with
your infrastructure code, or embed it in your dotfiles repo. There is nothing
else to install.

**Website:** [dcos.net](https://dcos.net) · **Contact:** info@dcos.net
**Source:** [git.dcos.net/dcosnet/probefetch](https://git.dcos.net/dcosnet/probefetch)

---

Based on `sysinfo.pl` by David Rudie, Travis Morgan, and Nils Goers.
Rewritten in Python as **probefetch** by Jeremy Anderson with expanded platform
support, color themes, stealth mode, and additional special modes.
Licensed under the MIT License.
