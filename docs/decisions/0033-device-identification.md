# ADR 0033: Device identification

- Status: accepted for the device identification PR (2026-12-19).

## Context

Analysts want each device on the map to say what it is: a Windows PC, a TV and which TV, a
PlayStation 5, a printer. In a home lab or a small network the scanner usually runs without raw
sockets, so Nmap's OS fingerprinting is not available, but passive records are: Zeek's DHCP, DNS
(which includes mDNS), HTTP and TLS logs, the ports a device answers on, Nmap's version banners,
and Sysmon from Windows machines. The core rules apply: inference is never shown as fact or
applied silently, every claim links to the records it came from, the core works offline, and
workspace isolation is enforced in the database. Server roles (ADR 0010) answer a different
question (which services a host provides) and stay as they are.

## Decisions

**Fixed, explainable rules written for Cartographer.** `core/device_rules.py` holds tables that
turn one observed value into weighted claims about five attributes: operating system, OS version,
device class, vendor and model. The tables cover:

- HTTP user agents (PlayStation, Xbox, Nintendo Switch, Samsung Tizen TVs, LG webOS, Roku,
  Chromecast, Fire TV, Apple TV, iPhone, iPad, Mac, Android with its model code, ChromeOS,
  Windows and built-in Windows services, Linux desktops);
- DNS names looked up and TLS server names requested (console networks, TV platforms, OS
  connection tests, update services, smart home clouds). Names that phone apps also use have low
  weights;
- host names from DHCP, the asset, its identifiers, Sysmon and scans (Windows default names,
  iPhone, Galaxy, PS5, printer default names such as `BRW<MAC>` and `NPI<hex>`, and others);
- the DHCP vendor class (`MSFT 5.0`, `android-dhcp-14`, dhcpcd with kernel and board);
- mDNS services the device announced (only records with answers, so a phone asking for Cast
  devices is not taken for one), instance names such as `[TV] Samsung Q80 Series (55)` and
  `[LG] webOS TV OLED55C1AUB`, and TXT model fields (`model=`, `md=`, `ty=`, `usb_MFG=`);
- sets of TCP ports answered or open in scans (Windows RPC and SMB, iPhone sync, Google Cast,
  Roku ECP, Samsung and Philips TV APIs, PlayStation Remote Play, Sonos, printing, RTSP);
- Nmap banners, its `ostype` and `devicetype` hints, CPE names and OS guesses (when a privileged
  scan made them);
- Sysmon events from the machine (Windows or Linux by file paths) and SSH banners;
- MAC vendors (below) and the VM vendors' fixed ranges.

No third-party fingerprint database is copied. Fingerbank's DHCP fingerprints, Nmap's
`nmap-os-db` and `nmap-mac-prefixes` (NPSL) and public JA3/JA4 lists are not shipped: their terms
either do not allow it or are unclear. JA3/JA4 values are stored with TLS records (ADR 0004) and
can be matched later from an operator-supplied list.

**MAC vendors offline.** `core/oui.py` reads the IEEE Registration Authority's MA-L and IAB
listings as bundled in netaddr (BSD-3-Clause, pure Python). An operator can add newer IEEE CSV
exports (`oui.csv`, `mam.csv`, `oui36.csv`) to the reference folder; they take precedence, longest
match first. Locally administered (randomized) and multicast addresses are not looked up, and the
interface says so. A block the IEEE splits into MA-M/MA-S assignments is named only with those
files present.

**Scores.** A signal's contribution is its rule's weight times 0.75 to 1, rising with the number
of records. One rule counts once per value, however many records match it. A value's score is
1 - exp(-sum of contributions). Values that refine another (Android refines Linux, Raspberry Pi OS
refines Debian, TV refines media player, laptop refines computer) inherit their parent's support
instead of competing with it. Values under 0.35 are not reported; levels are high (0.85 and up),
medium (0.6) and low. When a value that does not refine the top one scores at least 60 percent of
it, the attribute is marked contested and both are shown. The operating system can imply a class
or vendor (iOS implies an Apple phone) at a low weight. Scores rank agreement between records;
they are not probabilities, and the interface says that and that names and announcements are set
by the device or its user.

**Storage and review.** A run stores one `device_identifications` row per asset that has any
records (migration 0025), with every signal: the source, the rule, the observed value (capped,
stored and shown as text), its claims, record count and up to three evidence ids. Only an asset
recorded as `unknown` gets a suggested type, and only when the class scores 0.6 or more; it waits
on the Review tab. Accepting sets the asset type as the analyst's decision (optionally another
type), bumps the asset version and writes `asset.updated` and `device_identification.accepted`
audit events. Rejecting is audited and the same type is not suggested again. A new run supersedes
earlier pending and informational rows. The table has the member RLS policy and a trigger that
keeps the row in its asset's workspace. Running and deciding need edit rights; reading needs read
rights.

**When it runs.** On request (all assets on the Review tab, one asset on its panel), and about 30
seconds after each successful import, as the importing user. A short-lived Valkey key makes
imports that finish together share one run. The default window is the 30 days up to the newest
stored session, like role assessments; DHCP, scans and host observations are matched by MAC and
asset links as well as address.

**Display.** The asset list and map responses carry the newest identification of each asset as
`device` (label, class, OS, vendor, model, confidence, level, `inferred: true`). On the map an
asset with no recorded type shows the inferred class icon in a dashed frame, and every identified
asset gets an italic label line with the confidence in its tooltip. A recorded type always wins
the icon. New asset types `tv`, `game_console`, `media_player` and `camera` let an analyst record
what was found.

**Sensor setup.** The packet analyzer now loads `policy/protocols/dhcp/software` (checked in Zeek
9.0.2) so captures log the vendor class. Live and folder sources need the same script on the
sensor; the deployment guide says so.

## Consequences and limits

- What is not on the wire is not seen. Encrypted traffic gives only DNS and TLS names; a device
  behind a randomized MAC that never sends DHCP, mDNS or cleartext HTTP may stay unidentified,
  and the panel lists what would help.
- Names and announcements can be changed by the user: a laptop named "PS5" is read as a console
  if nothing contradicts it. The observed values are always shown next to the claim.
- Exact models are known only when a device announces them (Samsung and LG TVs over mDNS,
  printers, Apple model identifiers, Android model codes, dhcpcd board names). Otherwise the
  model stays empty rather than guessed. The Tizen version gives the TV model year from
  Samsung's published platform table.
- UPnP/SSDP device descriptions (which name TV models) are not read: Zeek has no SSDP analyzer
  and the unprivileged scanner cannot run Nmap's UDP scripts. A follow-up could fetch them with
  an explicit, scoped discovery profile.
- Rules change with the code; each change belongs in the CHANGELOG.
- Migration 0025 follows 0023 on main. Migration 0024 (automatic map building) is in a parallel
  branch; whichever merges second sets its `down_revision` to the other.
