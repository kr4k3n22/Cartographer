# ruff: noqa: E501  (rule tables are kept one rule per line for review)
"""Rule tables for device identification (ADR 0033).

Every rule is written for Cartographer from public documentation and observed default
behaviour of the products named; no third-party fingerprint database is copied. A rule turns one
observed value (a user agent, a host name, a DHCP vendor class, a looked-up DNS name, an mDNS
service, a set of answered ports, a scanner banner, a MAC vendor) into claims about the device:
its operating system, OS version, device class, vendor and model. Each rule has a weight that
says how much that one value should count. Weights are judgement calls, kept small for values
that apps or other devices can produce too (a phone running the PlayStation app also looks up
playstation.net), and every claim is shown with the value it came from.

Claim values may use {1}, {2}... for the rule's regular expression groups.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass, field

# Attributes a rule can claim.
ATTRS = ("os", "os_version", "device_class", "vendor", "model")

# Device classes, the label shown, and the asset type an analyst could accept for it.
CLASSES: dict[str, tuple[str, str]] = {
    "computer": ("Computer", "workstation"),
    "laptop": ("Laptop", "laptop"),
    "server": ("Server", "server"),
    "virtual_machine": ("Virtual machine", "virtual_machine"),
    "mobile": ("Phone or tablet", "mobile_device"),
    "phone": ("Phone", "mobile_device"),
    "tablet": ("Tablet", "mobile_device"),
    "tv": ("TV", "tv"),
    "media_player": ("Media player", "media_player"),
    "smart_speaker": ("Smart speaker", "media_player"),
    "game_console": ("Game console", "game_console"),
    "printer": ("Printer", "printer"),
    "camera": ("Camera", "camera"),
    "network": ("Network device", "router"),
    "router": ("Router", "router"),
    "access_point": ("Access point", "access_point"),
    "storage": ("Network storage", "storage"),
    "iot": ("Smart home or IoT device", "iot"),
    "sbc": ("Single-board computer", "iot"),
}

# A more specific value agrees with its parent rather than competing with it: a claim that a
# device runs Linux supports "Android", and a claim that it plays media supports "TV".
PARENTS: dict[str, dict[str, str]] = {
    "os": {
        "Android": "Linux", "Fire OS": "Android", "Android TV": "Android", "Tizen": "Linux",
        "webOS": "Linux", "ChromeOS": "Linux", "Roku OS": "Linux", "Ubuntu": "Linux",
        "Debian": "Linux", "Raspberry Pi OS": "Debian", "Fedora": "Linux",
        "Embedded Linux": "Linux", "iPadOS": "iOS", "Windows Server": "Windows",
        # Xbox system software is built on Windows; Apple's systems and the PlayStation's are
        # BSD-derived, which is as far as a TCP fingerprint can see (ADR 0035).
        "Xbox system software": "Windows", "macOS": "BSD family", "iOS": "BSD family",
        "tvOS": "BSD family", "PlayStation system software": "BSD family",
        "FreeBSD": "BSD family",
    },
    "device_class": {
        "laptop": "computer", "server": "computer", "phone": "mobile", "tablet": "mobile",
        "tv": "media_player", "smart_speaker": "media_player", "router": "network",
        "access_point": "network",
    },
}  # fmt: skip


@dataclass(frozen=True)
class Rule:
    id: str
    pattern: re.Pattern[str]
    weight: float
    claims: dict[str, str]
    note: str = ""
    unless: re.Pattern[str] | None = None
    derive: Callable[[re.Match[str]], dict[str, str]] | None = field(default=None, compare=False)


def _r(
    rid: str, pattern: str, weight: float, note: str = "", unless: str | None = None,
    derive: Callable[[re.Match[str]], dict[str, str]] | None = None, **claims: str,
) -> Rule:  # fmt: skip
    return Rule(
        rid,
        re.compile(pattern, re.IGNORECASE),
        weight,
        claims,
        note,
        re.compile(unless, re.IGNORECASE) if unless else None,
        derive,
    )


def apply(rule: Rule, text: str) -> tuple[dict[str, str], str] | None:
    """The claims a rule makes about one observed value, or None if it does not match."""
    m = rule.pattern.search(text)
    if not m or (rule.unless and rule.unless.search(text)):
        return None
    out: dict[str, str] = {}
    for key, template in rule.claims.items():
        value = template
        for i, g in enumerate(m.groups(), start=1):
            value = value.replace("{" + str(i) + "}", (g or "").strip())
        value = value.strip()
        if value and "{" not in value:
            out[key] = value
    if rule.derive:
        out.update({k: v for k, v in rule.derive(m).items() if v})
    return out, rule.note


# --- helpers used by rules ------------------------------------------------------------------

# Samsung's published Tizen TV platform versions by TV model year.
TIZEN_TV_YEAR = {
    "2.3": "2015", "2.4": "2016", "3.0": "2017", "4.0": "2018", "5.0": "2019", "5.5": "2020",
    "6.0": "2021", "6.5": "2022", "7.0": "2023", "8.0": "2024", "9.0": "2025",
}  # fmt: skip


def _tizen(m: re.Match[str]) -> dict[str, str]:
    version = next((g for g in m.groups() if g), "")
    year = TIZEN_TV_YEAR.get(version, "")
    if not version:
        return {}
    return {"os_version": f"Tizen {version}" + (f" ({year} TV model year)" if year else "")}


ANDROID_MODEL_VENDORS = (
    (re.compile(r"^SM-[TX]\d", re.I), "Samsung", "tablet"),
    (re.compile(r"^SM-", re.I), "Samsung", "phone"),
    (re.compile(r"^Pixel", re.I), "Google", "phone"),
    (re.compile(r"^moto", re.I), "Motorola", "phone"),
    (re.compile(r"^(OnePlus|CPH\d|[A-Z]{2}\d{4}$)", re.I), "OnePlus", "phone"),
    (re.compile(r"^(Redmi|POCO|Mi |M2\d{3}|2\d{3}[A-Z0-9]{4,})", re.I), "Xiaomi", "phone"),
    (re.compile(r"^BRAVIA", re.I), "Sony", "tv"),
    (re.compile(r"^AFT", re.I), "Amazon", "media_player"),
    (re.compile(r"^SHIELD", re.I), "NVIDIA", "media_player"),
)


def _android(m: re.Match[str]) -> dict[str, str]:
    version, model = (m.group(1) or ""), (m.group(2) or "").strip()
    out = {"os_version": f"Android {version}" if version else ""}
    # Chrome's reduced user agent sends "K" instead of the model.
    if model and model not in ("K", "Linux", "U") and len(model) <= 40:
        out["model"] = model
        for pattern, vendor, cls in ANDROID_MODEL_VENDORS:
            if pattern.search(model):
                out["vendor"], out["device_class"] = vendor, cls
                break
    return out


WINDOWS_NT = {"10.0": "10 or 11", "6.3": "8.1", "6.2": "8", "6.1": "7", "6.0": "Vista"}


def _windows_nt(m: re.Match[str]) -> dict[str, str]:
    v = WINDOWS_NT.get(m.group(1) or "", "")
    return {"os_version": f"Windows {v}" if v else ""}


def _apple_model(m: re.Match[str]) -> dict[str, str]:
    ident = (m.group(1) or "").strip()
    return apple_model_claims(ident)


def apple_model_claims(ident: str) -> dict[str, str]:
    """Claims from an Apple model identifier such as iPhone15,3 or MacBookPro18,3."""
    for prefix, cls, os_name in (
        ("iPhone", "phone", "iOS"), ("iPad", "tablet", "iPadOS"), ("AppleTV", "media_player", "tvOS"),
        ("AudioAccessory", "smart_speaker", "audioOS"), ("MacBook", "laptop", "macOS"),
        ("iMac", "computer", "macOS"), ("Macmini", "computer", "macOS"), ("MacPro", "computer", "macOS"),
        ("Mac", "computer", "macOS"), ("Watch", "mobile", "watchOS"),
    ):  # fmt: skip
        if ident.startswith(prefix):
            return {"vendor": "Apple", "device_class": cls, "os": os_name,
                    "model": f"{ident} (Apple model identifier)"}  # fmt: skip
    return {}


# --- HTTP user agents (the device is the client) --------------------------------------------

USER_AGENT: tuple[Rule, ...] = (
    _r("ua.ps5", r"PlayStation 5|\bPS5\b", 1.6, vendor="Sony", model="PlayStation 5", device_class="game_console", os="PlayStation system software"),
    _r("ua.ps4", r"PlayStation 4|\bPS4\b", 1.6, vendor="Sony", model="PlayStation 4", device_class="game_console", os="PlayStation system software"),
    _r("ua.xbox_series", r"Xbox Series ([XS])", 1.6, vendor="Microsoft", model="Xbox Series {1}", device_class="game_console", os="Xbox system software"),
    _r("ua.xbox_one", r"Xbox One", 1.4, vendor="Microsoft", model="Xbox One", device_class="game_console", os="Xbox system software"),
    _r("ua.xbox", r"\bXbox\b", 1.0, vendor="Microsoft", device_class="game_console", os="Xbox system software"),
    _r("ua.switch", r"Nintendo Switch", 1.6, vendor="Nintendo", model="Switch", device_class="game_console", os="Nintendo Switch system software"),
    _r("ua.tizen_tv", r"(?:SMART-TV|SmartTV|\bTV Safari).*?Tizen (\d+\.\d+)|Tizen (\d+\.\d+).*?(?:SMART-TV|SmartTV|TV Safari)", 1.6,
       "Samsung TVs run Tizen; the Tizen version follows the model year.", derive=_tizen,
       vendor="Samsung", device_class="tv", os="Tizen"),
    _r("ua.webos_tv", r"Web0S|webOS.*(?:SmartTV|TV)", 1.4, vendor="LG", device_class="tv", os="webOS"),
    _r("ua.roku", r"Roku/DVP-(\d+\.\d+)|\bRoku\b", 1.4, vendor="Roku", device_class="media_player", os="Roku OS", os_version="Roku OS {1}"),
    _r("ua.chromecast", r"\bCrKey/", 1.4, "Chromecast and Google TV devices send CrKey.", vendor="Google", device_class="media_player", model="Chromecast or Google TV"),
    _r("ua.firetv", r"Android [\d.]+; (AFT[A-Z0-9]+)", 1.5, vendor="Amazon", device_class="media_player", os="Fire OS", model="Fire TV ({1})"),
    _r("ua.appletv", r"AppleTV(\d+,\d+)|\btvOS[ /](\d+)", 1.4, vendor="Apple", device_class="media_player", os="tvOS"),
    _r("ua.iphone", r"\(iPhone; (?:CPU )?iPhone OS (\d+)_(\d+)", 1.4, vendor="Apple", device_class="phone", os="iOS", os_version="iOS {1}.{2}"),
    _r("ua.ipad", r"\(iPad; (?:CPU )?OS (\d+)_(\d+)", 1.4, vendor="Apple", device_class="tablet", os="iPadOS", os_version="iPadOS {1}.{2}"),
    _r("ua.apple_model", r"\b((?:iPhone|iPad|MacBookPro|MacBookAir|MacBook|iMac|Macmini|AppleTV|AudioAccessory)\d+,\d+)\b", 1.2, derive=_apple_model),
    _r("ua.mac", r"Macintosh; (?:Intel|PPC) Mac OS X", 1.0,
       "Browsers on macOS report a frozen 10.15 version, so no version is read.", vendor="Apple", device_class="computer", os="macOS"),
    _r("ua.android", r"Android (\d+)(?:\.[\d.]+)?; (?:[a-z]{2}[-_][a-z]{2}; )?([^;)]+?)(?: Build/[^;)]*)?(?:\)|;)", 1.2,
       unless=r"\bAFT[A-Z0-9]+|CrKey", derive=_android, os="Android"),
    _r("ua.chromeos", r"\bCrOS\b", 1.2, device_class="laptop", os="ChromeOS"),
    _r("ua.windows", r"Windows NT (\d+\.\d+)", 1.2, unless=r"Xbox|Windows Phone", derive=_windows_nt, os="Windows", device_class="computer"),
    _r("ua.windows_service", r"Microsoft-CryptoAPI/|Microsoft-Delivery-Optimization/|Windows-Update-Agent/|Microsoft NCSI|Microsoft-WNS/|MICROSOFT_DEVICE_METADATA_RETRIEVAL_CLIENT", 1.0,
       "Built-in Windows services.", os="Windows"),
    _r("ua.ubuntu", r"\bUbuntu\b", 0.8, os="Ubuntu"),
    _r("ua.fedora", r"\bFedora\b", 0.8, os="Fedora"),
    _r("ua.linux_desktop", r"X11; (?:[A-Za-z]+; )?Linux (?:x86_64|i686|aarch64)", 0.8, unless=r"CrOS", os="Linux", device_class="computer"),
    _r("ua.apt", r"Debian APT-HTTP/", 0.6, "Debian and Ubuntu package manager.", os="Linux"),
    _r("ua.sonos", r"\bSonos/", 1.4, vendor="Sonos", device_class="smart_speaker"),
)  # fmt: skip


# --- DNS names looked up and TLS server names sent (the device is the client) ---------------
# Matched on the whole name or a parent domain. Shared app domains get low weights.

DOMAIN: tuple[tuple[str, float, dict[str, str], str], ...] = (
    ("playstation.net", 0.7, {"vendor": "Sony", "device_class": "game_console"}, "PlayStation Network; the PlayStation phone app uses it too."),
    ("playstation.com", 0.4, {"vendor": "Sony", "device_class": "game_console"}, "PlayStation services; also apps and browsers."),
    ("sonyentertainmentnetwork.com", 0.6, {"vendor": "Sony", "device_class": "game_console"}, "PlayStation Network."),
    ("xboxlive.com", 0.6, {"vendor": "Microsoft", "device_class": "game_console"}, "Xbox network; Windows Xbox apps use it too."),
    ("conntest.nintendowifi.net", 1.2, {"vendor": "Nintendo", "device_class": "game_console"}, "Nintendo console connection test."),
    ("ctest.cdn.nintendo.net", 1.2, {"vendor": "Nintendo", "device_class": "game_console"}, "Nintendo Switch connection test."),
    ("nintendo.net", 0.6, {"vendor": "Nintendo", "device_class": "game_console"}, "Nintendo network services."),
    ("samsungotn.net", 1.0, {"vendor": "Samsung", "device_class": "tv", "os": "Tizen"}, "Samsung TV firmware updates."),
    ("samsungacr.com", 1.0, {"vendor": "Samsung", "device_class": "tv"}, "Samsung TV content recognition."),
    ("samsungcloudsolution.com", 0.7, {"vendor": "Samsung", "device_class": "tv"}, "Samsung Smart TV services."),
    ("samsungcloudsolution.net", 0.7, {"vendor": "Samsung", "device_class": "tv"}, "Samsung Smart TV services."),
    ("samsungcloud.tv", 0.8, {"vendor": "Samsung", "device_class": "tv"}, "Samsung TV Plus."),
    ("lgtvsdp.com", 1.0, {"vendor": "LG", "device_class": "tv", "os": "webOS"}, "LG Smart TV platform."),
    ("lgsmartad.com", 0.9, {"vendor": "LG", "device_class": "tv"}, "LG TV advertising."),
    ("lgappstv.com", 0.9, {"vendor": "LG", "device_class": "tv", "os": "webOS"}, "LG TV app store."),
    ("roku.com", 0.7, {"vendor": "Roku", "device_class": "media_player", "os": "Roku OS"}, "Roku services; the Roku phone app uses it too."),
    ("fireoscaptiveportal.com", 1.0, {"vendor": "Amazon", "os": "Fire OS"}, "Fire OS connection test (Fire TV, Fire tablets)."),
    ("device-metrics-us.amazon.com", 0.6, {"vendor": "Amazon"}, "Amazon device telemetry."),
    ("device-metrics-us-2.amazon.com", 0.6, {"vendor": "Amazon"}, "Amazon device telemetry."),
    ("captive.apple.com", 0.9, {"vendor": "Apple"}, "Apple connection test (iPhone, iPad, Mac, Apple TV)."),
    ("mesu.apple.com", 0.7, {"vendor": "Apple"}, "Apple software update catalogue."),
    ("gdmf.apple.com", 0.7, {"vendor": "Apple"}, "Apple software update."),
    ("push.apple.com", 0.5, {"vendor": "Apple"}, "Apple push notifications."),
    ("msftconnecttest.com", 1.0, {"os": "Windows"}, "Windows network connection test."),
    ("msftncsi.com", 1.0, {"os": "Windows"}, "Windows network connection test."),
    ("windowsupdate.com", 0.8, {"os": "Windows"}, "Windows Update."),
    ("update.microsoft.com", 0.8, {"os": "Windows"}, "Windows Update."),
    ("settings-win.data.microsoft.com", 0.9, {"os": "Windows"}, "Windows settings and telemetry."),
    ("connectivitycheck.gstatic.com", 0.8, {"os": "Android"}, "Android connection test; ChromeOS uses it too."),
    ("connectivitycheck.android.com", 0.9, {"os": "Android"}, "Android connection test."),
    ("android.clients.google.com", 0.7, {"os": "Android"}, "Google Play services."),
    ("connectivity-check.ubuntu.com", 1.0, {"os": "Ubuntu"}, "Ubuntu NetworkManager connection test."),
    ("security.ubuntu.com", 0.7, {"os": "Ubuntu"}, "Ubuntu package updates."),
    ("archive.ubuntu.com", 0.7, {"os": "Ubuntu"}, "Ubuntu package updates."),
    ("deb.debian.org", 0.6, {"os": "Debian"}, "Debian package updates."),
    ("security.debian.org", 0.6, {"os": "Debian"}, "Debian package updates."),
    ("nmcheck.gnome.org", 0.9, {"os": "Linux", "device_class": "computer"}, "GNOME desktop connection test."),
    ("raspberrypi.org", 0.7, {"vendor": "Raspberry Pi", "os": "Raspberry Pi OS", "device_class": "sbc"}, "Raspberry Pi OS updates."),
    ("raspberrypi.com", 0.7, {"vendor": "Raspberry Pi", "os": "Raspberry Pi OS", "device_class": "sbc"}, "Raspberry Pi OS updates."),
    ("meethue.com", 0.9, {"vendor": "Philips Hue", "device_class": "iot"}, "Philips Hue bridge cloud; the Hue app uses it too."),
    ("tuyaus.com", 0.9, {"device_class": "iot"}, "Tuya smart home cloud."),
    ("tuyaeu.com", 0.9, {"device_class": "iot"}, "Tuya smart home cloud."),
    ("tuyacn.com", 0.9, {"device_class": "iot"}, "Tuya smart home cloud."),
    ("tplinkcloud.com", 0.5, {"vendor": "TP-Link"}, "TP-Link cloud (Kasa and Tapo devices, the Kasa app)."),
    ("sonos.com", 0.6, {"vendor": "Sonos", "device_class": "smart_speaker"}, "Sonos services; the Sonos app uses it too."),
    ("ring.com", 0.4, {"vendor": "Ring", "device_class": "camera"}, "Ring cloud; the Ring app uses it too."),
    ("hik-connect.com", 0.9, {"vendor": "Hikvision", "device_class": "camera"}, "Hikvision camera cloud."),
    ("ezvizlife.com", 0.9, {"vendor": "EZVIZ", "device_class": "camera"}, "EZVIZ camera cloud."),
    ("epsonconnect.com", 0.8, {"vendor": "Epson", "device_class": "printer"}, "Epson printer cloud."),
    ("hpeprint.com", 0.8, {"vendor": "HP", "device_class": "printer"}, "HP ePrint printer cloud."),
    ("ui.com", 0.4, {"vendor": "Ubiquiti"}, "Ubiquiti services."),
    ("ubnt.com", 0.4, {"vendor": "Ubiquiti"}, "Ubiquiti services."),
)  # fmt: skip


def domain_rule(name: str) -> tuple[str, float, dict[str, str], str] | None:
    name = name.rstrip(".").lower()
    for suffix, weight, claims, note in DOMAIN:
        if name == suffix or name.endswith("." + suffix):
            return suffix, weight, claims, note
    return None


# --- Host names (DHCP, DNS, Sysmon, the asset's own name) -----------------------------------

HOSTNAME: tuple[Rule, ...] = (
    _r("name.windows_desktop", r"^desktop-[a-z0-9]{7}$", 1.2, "Windows' default computer name.", os="Windows", device_class="computer"),
    _r("name.windows_laptop", r"^laptop-[a-z0-9]{7,8}$", 1.2, "Windows' default computer name on laptops.", os="Windows", device_class="laptop"),
    _r("name.windows_server", r"^win-[a-z0-9]{11}$", 1.0, "Windows Server's default computer name.", os="Windows Server", device_class="server"),
    _r("name.iphone", r"iphone", 1.0, vendor="Apple", device_class="phone", os="iOS"),
    _r("name.ipad", r"ipad", 1.0, vendor="Apple", device_class="tablet", os="iPadOS"),
    _r("name.macbook", r"macbook|\bmbp\b", 0.9, vendor="Apple", device_class="laptop", os="macOS"),
    _r("name.imac", r"\bimac\b|mac-?mini|mac-?studio", 0.9, vendor="Apple", device_class="computer", os="macOS"),
    _r("name.appletv", r"apple-?tv", 1.0, vendor="Apple", device_class="media_player", os="tvOS"),
    _r("name.homepod", r"homepod", 1.0, vendor="Apple", device_class="smart_speaker"),
    _r("name.galaxy", r"galaxy-?(s|a|z|note|tab)?\d*", 0.8, vendor="Samsung", device_class="phone", os="Android"),
    _r("name.android", r"^android-[0-9a-f]{8,16}$", 1.0, "Android's default DHCP host name.", os="Android", device_class="mobile"),
    _r("name.pixel", r"^pixel-?\d", 0.8, vendor="Google", device_class="phone", os="Android"),
    _r("name.ps5", r"^ps5(\b|[-_])", 1.2, vendor="Sony", model="PlayStation 5", device_class="game_console"),
    _r("name.ps4", r"^ps4(\b|[-_])", 1.2, vendor="Sony", model="PlayStation 4", device_class="game_console"),
    _r("name.playstation", r"playstation", 0.9, vendor="Sony", device_class="game_console"),
    _r("name.xbox", r"xbox", 1.0, vendor="Microsoft", device_class="game_console"),
    _r("name.nintendo", r"nintendo|switch-?oled", 0.9, vendor="Nintendo", device_class="game_console"),
    _r("name.samsung_tv", r"samsung.*\btv\b|\[tv\]\s*samsung|\btv\b.*samsung", 1.0, vendor="Samsung", device_class="tv"),
    _r("name.lg_tv", r"lgwebostv|webos-?tv|lg-?tv|\[lg\]\s*webos", 1.0, vendor="LG", device_class="tv", os="webOS"),
    _r("name.bravia", r"bravia", 1.0, vendor="Sony", device_class="tv"),
    _r("name.roku", r"^roku", 1.0, vendor="Roku", device_class="media_player", os="Roku OS"),
    _r("name.chromecast", r"chromecast", 1.0, vendor="Google", device_class="media_player"),
    _r("name.google_home", r"google-?(home|nest)", 0.9, vendor="Google", device_class="smart_speaker"),
    _r("name.echo", r"^(amazon-[0-9a-f]+|echo-?\w*)$", 0.6, "Amazon devices use amazon-<hex> as their DHCP name.", vendor="Amazon"),
    _r("name.firetv", r"fire-?tv", 1.0, vendor="Amazon", device_class="media_player", os="Fire OS"),
    _r("name.kindle", r"kindle", 0.9, vendor="Amazon", device_class="tablet", os="Fire OS"),
    _r("name.sonos", r"sonos", 1.0, vendor="Sonos", device_class="smart_speaker"),
    _r("name.hue", r"philips-hue|hue-?bridge", 1.0, vendor="Philips Hue", device_class="iot"),
    _r("name.raspberrypi", r"raspberry|^rpi\d?\b|^raspberrypi", 0.9, vendor="Raspberry Pi", device_class="sbc", os="Linux"),
    _r("name.hp_printer", r"^npi[0-9a-f]{6}$|^hp[0-9a-f]{6}", 0.9, "HP printers' default host name.", vendor="HP", device_class="printer"),
    _r("name.brother", r"^brw[0-9a-f]{12}$|^brn[0-9a-f]{12}$", 1.2, "Brother printers' default host name (BRW/BRN and the MAC).", vendor="Brother", device_class="printer"),
    _r("name.epson", r"^epson[0-9a-f]{6}", 1.0, "Epson printers' default host name.", vendor="Epson", device_class="printer"),
    _r("name.canon", r"^canon", 0.6, vendor="Canon", device_class="printer"),
    _r("name.synology", r"synology|diskstation", 0.8, vendor="Synology", device_class="storage"),
    _r("name.qnap", r"qnap", 0.8, vendor="QNAP", device_class="storage"),
    _r("name.unifi", r"^(unifi|uap-|u6-|usw-|udm)", 0.8, vendor="Ubiquiti", device_class="network"),
    _r("name.esp", r"^esp[-_]?[0-9a-f]{6}$|espressif|^esp32", 0.9, "ESP8266/ESP32 default host name.", device_class="iot"),
    _r("name.tasmota", r"^(tasmota|shelly|wled)", 1.0, device_class="iot"),
)  # fmt: skip


# --- DHCP vendor class (option 60), as Zeek's dhcp/software policy logs it ------------------

DHCP_VENDOR: tuple[Rule, ...] = (
    _r("dhcp.msft", r"^MSFT 5\.0", 1.4, "Windows' DHCP client.", os="Windows"),
    _r("dhcp.android", r"^android-dhcp-(\d+)", 1.4, "Android's DHCP client with its version.", os="Android", os_version="Android {1}"),
    _r("dhcp.dhcpcd", r"^dhcpcd-[\d.]+:Linux-([^:]+):([^:]*):(.+)$", 1.0, "dhcpcd reports its kernel and hardware.", os="Linux", model="{3}"),
    _r("dhcp.dhcpcd_short", r"^dhcpcd[- ][\d.]+", 0.6, os="Linux"),
    _r("dhcp.udhcp", r"^udhcp\b", 0.8, "BusyBox DHCP client, common on embedded devices.", os="Embedded Linux"),
    _r("dhcp.ubnt", r"^ubnt\b", 1.0, vendor="Ubiquiti", device_class="network"),
    _r("dhcp.hp", r"Hewlett-Packard|JetDirect", 1.0, vendor="HP", device_class="printer"),
)  # fmt: skip


# --- mDNS services the device announced -----------------------------------------------------

MDNS_SERVICE: dict[str, tuple[float, dict[str, str], str]] = {
    "_googlecast": (0.9, {"device_class": "media_player"}, "Google Cast receiver (Chromecast, Google TV, Cast-enabled TVs and speakers)"),
    "_airplay": (0.4, {"device_class": "media_player"}, "AirPlay receiver (Apple TV, Mac, HomePod, many TVs)"),
    "_raop": (0.3, {"device_class": "media_player"}, "AirPlay audio receiver"),
    "_companion-link": (0.8, {"vendor": "Apple"}, "Apple device companion link"),
    "_apple-mobdev2": (0.9, {"vendor": "Apple", "device_class": "mobile"}, "Apple iPhone or iPad sync"),
    "_sleep-proxy": (0.5, {"vendor": "Apple"}, "Apple Bonjour sleep proxy (Apple TV, HomePod)"),
    "_hap": (0.6, {"device_class": "iot"}, "HomeKit accessory"),
    "_ipp": (1.0, {"device_class": "printer"}, "IPP printing"),
    "_ipps": (1.0, {"device_class": "printer"}, "IPP printing over TLS"),
    "_printer": (0.9, {"device_class": "printer"}, "LPD printing"),
    "_pdl-datastream": (1.0, {"device_class": "printer"}, "Raw printing"),
    "_uscan": (0.6, {"device_class": "printer"}, "Network scanner (often a multifunction printer)"),
    "_sonos": (1.2, {"vendor": "Sonos", "device_class": "smart_speaker"}, "Sonos speaker"),
    "_spotify-connect": (0.3, {"device_class": "media_player"}, "Spotify Connect receiver"),
    "_amzn-wplay": (0.8, {"vendor": "Amazon", "device_class": "media_player"}, "Amazon Fire TV casting"),
    "_hue": (1.2, {"vendor": "Philips Hue", "device_class": "iot"}, "Philips Hue bridge"),
    "_matter": (0.6, {"device_class": "iot"}, "Matter smart home device"),
    "_esphomelib": (1.0, {"device_class": "iot"}, "ESPHome device"),
    "_workstation": (0.6, {"os": "Linux"}, "Avahi workstation announcement"),
    "_adisk": (0.4, {"vendor": "Apple"}, "Time Machine disk"),
    "_smb": (0.2, {}, "SMB file sharing"),
}  # fmt: skip

MDNS_INSTANCE: tuple[Rule, ...] = (
    _r("mdns.samsung_tv", r"\[TV\]\s*Samsung\s+([^.(]+?)\s*(?:\((\d{2,3})\))?(?:\.|$)", 1.6,
       "Samsung TVs announce themselves as [TV] Samsung <series> (<size>) by default.",
       vendor="Samsung", device_class="tv", os="Tizen", model="{1} ({2}-inch)"),
    _r("mdns.samsung_tv_nosize", r"\[TV\]\s*Samsung\s+([^.(]+?)\s*(?:\.|$)", 1.4, vendor="Samsung", device_class="tv", model="{1}"),
    _r("mdns.lg_tv", r"\[LG\]\s*webOS TV\s*([A-Z0-9]+)", 1.6, "LG TVs announce themselves as [LG] webOS TV <model>.",
       vendor="LG", device_class="tv", os="webOS", model="{1}"),
)  # fmt: skip

# TXT keys inside mDNS answers that name a model.
MDNS_TXT = re.compile(
    r"(?:^|[\s\"'])(md|model|ty|usb_MDL|usb_MFG)=([^\"'=]{1,80}?)(?=\s+[A-Za-z_]{1,16}=|[\"']|$)"
)


# --- Answered or open ports ------------------------------------------------------------------
# (ports that must all be present as tcp, weight, claims, note)

PORT_SETS: tuple[tuple[frozenset[int], float, dict[str, str], str], ...] = (
    (frozenset({135, 445}), 0.8, {"os": "Windows"}, "Windows RPC and SMB"),
    (frozenset({5357}), 0.6, {"os": "Windows"}, "Windows WSD API"),
    (frozenset({3389}), 0.5, {"os": "Windows"}, "Remote Desktop (also xrdp on Linux)"),
    (frozenset({5985}), 0.6, {"os": "Windows"}, "WinRM"),
    (frozenset({62078}), 1.0, {"vendor": "Apple", "device_class": "mobile"}, "iPhone/iPad sync service (lockdownd)"),
    (frozenset({8008, 8009}), 0.8, {"device_class": "media_player"}, "Google Cast"),
    (frozenset({8060}), 1.2, {"vendor": "Roku", "device_class": "media_player", "os": "Roku OS"}, "Roku External Control Protocol"),
    (frozenset({8001, 8002}), 0.8, {"vendor": "Samsung", "device_class": "tv"}, "Samsung Smart TV remote control API"),
    (frozenset({3000, 3001}), 0.4, {"vendor": "LG", "device_class": "tv"}, "LG webOS TV remote control API (ports also common for web development)"),
    (frozenset({1925, 1926}), 0.8, {"vendor": "Philips", "device_class": "tv"}, "Philips TV JointSPACE API"),
    (frozenset({9295}), 0.8, {"vendor": "Sony", "device_class": "game_console"}, "PlayStation Remote Play"),
    (frozenset({1400}), 1.0, {"vendor": "Sonos", "device_class": "smart_speaker"}, "Sonos control"),
    (frozenset({548}), 0.5, {"os": "macOS"}, "Apple Filing Protocol"),
    (frozenset({7000}), 0.3, {"device_class": "media_player"}, "AirPlay"),
    (frozenset({9100}), 0.9, {"device_class": "printer"}, "Raw printing"),
    (frozenset({515}), 0.6, {"device_class": "printer"}, "LPD printing"),
    (frozenset({631}), 0.3, {"device_class": "printer"}, "IPP (also CUPS on computers)"),
    (frozenset({554}), 0.5, {"device_class": "camera"}, "RTSP video streaming"),
)  # fmt: skip


# --- Scanner banners (Nmap -sV product, version and extra info, and its CPE and hints) ------

BANNER: tuple[Rule, ...] = (
    _r("banner.windows", r"Microsoft Windows|Microsoft-HTTPAPI|Microsoft IIS|Microsoft Terminal Services", 0.8, os="Windows"),
    _r("banner.openssh_windows", r"OpenSSH_for_Windows", 1.0, os="Windows"),
    _r("banner.ubuntu", r"\bUbuntu\b", 0.9, os="Ubuntu"),
    _r("banner.raspbian", r"\bRaspbian\b", 0.9, os="Raspberry Pi OS", vendor="Raspberry Pi"),
    _r("banner.debian", r"\bDebian\b", 0.8, unless=r"Raspbian", os="Debian"),
    _r("banner.dropbear", r"\bdropbear\b", 0.5, "Small SSH server common on routers and embedded devices.", os="Embedded Linux"),
    _r("banner.synology", r"Synology|DiskStation", 1.0, vendor="Synology", device_class="storage"),
    _r("banner.qnap", r"\bQNAP\b", 1.0, vendor="QNAP", device_class="storage"),
    _r("banner.roku", r"\bRoku\b", 1.0, vendor="Roku", device_class="media_player"),
    _r("banner.sonos", r"\bSonos\b", 1.0, vendor="Sonos", device_class="smart_speaker"),
    _r("banner.samsung_tv", r"Samsung (?:AllShare|SmartTV|Smart TV|TV)", 1.0, vendor="Samsung", device_class="tv"),
    _r("banner.lg_tv", r"\bLG\b.*(?:webOS|Smart ?TV)|webOS", 0.9, vendor="LG", device_class="tv", os="webOS"),
    _r("banner.chromecast", r"Chromecast|Google Cast", 1.0, vendor="Google", device_class="media_player"),
    _r("banner.airplay", r"Apple (?:AirTunes|AirPlay)", 0.6, device_class="media_player"),
    _r("banner.printer", r"\b(HP|Hewlett[- ]Packard|Brother|Epson|Canon|Lexmark|Xerox|Kyocera|Ricoh)\b.*(?:printer|JetDirect|LaserJet|OfficeJet|DeskJet|PIXMA|WorkForce|ENVY)", 1.0, vendor="{1}", device_class="printer"),
    _r("banner.hikvision", r"Hikvision", 1.0, vendor="Hikvision", device_class="camera"),
    _r("banner.dahua", r"\bDahua\b", 1.0, vendor="Dahua", device_class="camera"),
    _r("banner.mikrotik", r"MikroTik|RouterOS", 1.0, vendor="MikroTik", device_class="router"),
    _r("banner.ubiquiti", r"Ubiquiti|UniFi|EdgeOS|AirOS", 0.9, vendor="Ubiquiti", device_class="network"),
    _r("banner.miniupnp", r"MiniUPnP|miniupnpd", 0.5, "UPnP daemon used by home routers.", device_class="router"),
    _r("banner.plex", r"Plex Media Server", 0.2, device_class="server"),
)  # fmt: skip

NMAP_OSTYPE: dict[str, str] = {
    "windows": "Windows", "linux": "Linux", "mac os x": "macOS", "macos": "macOS", "ios": "iOS",
    "android": "Android", "freebsd": "FreeBSD", "routeros": "Embedded Linux", "embedded": "Embedded Linux",
}  # fmt: skip
NMAP_DEVICETYPE: dict[str, str] = {
    "media device": "media_player", "printer": "printer", "webcam": "camera", "game console": "game_console",
    "phone": "mobile", "router": "router", "broadband router": "router", "wap": "access_point",
    "switch": "network", "firewall": "network", "storage-misc": "storage", "general purpose": "computer",
}  # fmt: skip

NMAP_OS: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(p, re.I), v)
    for p, v in (
        (r"Windows Server", "Windows Server"), (r"Windows", "Windows"), (r"Mac OS X|macOS", "macOS"),
        (r"\biOS\b", "iOS"), (r"Android", "Android"), (r"FreeBSD", "FreeBSD"), (r"Linux", "Linux"),
    )
)  # fmt: skip

# CPE operating systems (cpe:/o:vendor:product).
CPE_OS: dict[str, str] = {
    "microsoft:windows": "Windows", "linux:linux_kernel": "Linux", "apple:mac_os_x": "macOS",
    "apple:macos": "macOS", "apple:iphone_os": "iOS", "google:android": "Android",
    "canonical:ubuntu_linux": "Ubuntu", "debian:debian_linux": "Debian", "freebsd:freebsd": "FreeBSD",
}  # fmt: skip


# --- MAC vendors (IEEE registry organisation names) -----------------------------------------

OUI_VENDOR: tuple[Rule, ...] = (
    _r("oui.sie", r"Sony Interactive Entertainment", 1.2, "Registered to Sony's PlayStation business.", vendor="Sony", device_class="game_console"),
    _r("oui.nintendo", r"\bNintendo\b", 1.2, vendor="Nintendo", device_class="game_console"),
    _r("oui.roku", r"\bRoku\b", 1.2, vendor="Roku", device_class="media_player"),
    _r("oui.sonos", r"\bSonos\b", 1.2, vendor="Sonos", device_class="smart_speaker"),
    _r("oui.apple", r"^Apple, Inc", 1.0, vendor="Apple"),
    _r("oui.samsung", r"Samsung Electronics", 0.8, "Samsung makes phones, tablets, TVs and appliances.", vendor="Samsung"),
    _r("oui.lg", r"^LG Electronics|LG Innotek", 0.8, vendor="LG"),
    _r("oui.sony", r"^Sony (?:Corporation|Mobile|Group|Home)", 0.6, vendor="Sony"),
    _r("oui.google", r"^Google, Inc", 1.0, vendor="Google"),
    _r("oui.nest", r"Nest Labs", 1.0, vendor="Google", device_class="iot"),
    _r("oui.amazon", r"Amazon Technologies|^Amazon\.com", 1.0, vendor="Amazon"),
    _r("oui.microsoft", r"^Microsoft", 0.6, "Microsoft hardware (Xbox, Surface) and Hyper-V.", vendor="Microsoft"),
    _r("oui.rpi", r"Raspberry Pi", 1.2, vendor="Raspberry Pi", device_class="sbc", os="Linux"),
    _r("oui.espressif", r"Espressif", 1.0, "Wi-Fi chips used in many smart home devices.", device_class="iot"),
    _r("oui.signify", r"Signify|Philips Lighting", 1.0, vendor="Philips Hue", device_class="iot"),
    _r("oui.tuya", r"Tuya", 1.0, device_class="iot"),
    _r("oui.hp", r"^HP Inc|Hewlett[- ]Packard", 0.6, vendor="HP"),
    _r("oui.brother", r"Brother Industries", 1.0, vendor="Brother", device_class="printer"),
    _r("oui.epson", r"Seiko Epson", 1.0, vendor="Epson", device_class="printer"),
    _r("oui.canon", r"^Canon", 0.6, vendor="Canon"),
    _r("oui.ubiquiti", r"Ubiquiti", 1.0, vendor="Ubiquiti", device_class="network"),
    _r("oui.tplink", r"TP-LINK|TP-Link", 0.6, vendor="TP-Link"),
    _r("oui.netgear", r"NETGEAR", 0.6, vendor="Netgear", device_class="network"),
    _r("oui.mikrotik", r"Routerboard|MikroTik", 1.0, vendor="MikroTik", device_class="router"),
    _r("oui.cisco", r"^Cisco", 0.5, vendor="Cisco"),
    _r("oui.synology", r"Synology", 1.2, vendor="Synology", device_class="storage"),
    _r("oui.qnap", r"QNAP", 1.2, vendor="QNAP", device_class="storage"),
    _r("oui.hikvision", r"Hikvision", 1.2, vendor="Hikvision", device_class="camera"),
    _r("oui.dahua", r"Dahua", 1.2, vendor="Dahua", device_class="camera"),
    _r("oui.vizio", r"VIZIO", 1.2, vendor="Vizio", device_class="tv"),
    _r("oui.hisense", r"Hisense", 0.8, vendor="Hisense", device_class="tv"),
    _r("oui.tcl", r"TCL King|TCL Technoly|^TCL ", 0.6, vendor="TCL"),
    _r("oui.vmware", r"^VMware", 1.4, vendor="VMware", device_class="virtual_machine"),
    _r("oui.virtualbox", r"PCS Systemtechnik", 1.4, "VirtualBox's default MAC range.", vendor="Oracle VirtualBox", device_class="virtual_machine"),
    _r("oui.intel", r"^Intel Corporate", 0.4, "Intel network chips are mostly in PCs and laptops.", device_class="computer"),
    _r("oui.dell", r"^Dell", 0.5, vendor="Dell", device_class="computer"),
    _r("oui.lenovo", r"^Lenovo|LCFC", 0.5, vendor="Lenovo", device_class="computer"),
    _r("oui.asus", r"ASUSTek", 0.4, vendor="ASUS"),
    _r("oui.xiaomi", r"Xiaomi", 0.6, vendor="Xiaomi"),
    _r("oui.huawei", r"Huawei", 0.5, vendor="Huawei"),
    _r("oui.oneplus", r"OnePlus", 0.8, vendor="OnePlus", device_class="phone"),
    _r("oui.motorola", r"Motorola Mobility", 0.8, vendor="Motorola", device_class="phone"),
    # Added in ADR 0035. Patterns are checked against the names as the IEEE lists them.
    _r("oui.nvidia", r"^NVIDIA", 0.6, "NVIDIA makes the Shield TV and Jetson boards, and network cards.", vendor="NVIDIA"),
    _r("oui.valve", r"^Valve Corporation", 1.0, "Valve makes the Steam Deck.", vendor="Valve", device_class="game_console"),
    _r("oui.meta", r"Meta Platforms Technologies|Oculus VR", 1.0, "Meta's Quest headsets.", vendor="Meta", device_class="game_console"),
    _r("oui.garmin", r"Garmin International", 1.0, vendor="Garmin", device_class="iot"),
    _r("oui.ecobee", r"^ecobee", 1.2, vendor="ecobee", device_class="iot", model="thermostat"),
    _r("oui.wyze", r"Wyze Labs", 1.0, "Wyze mostly sells cameras.", vendor="Wyze", device_class="camera"),
    _r("oui.arlo", r"^Arlo Technology", 1.2, vendor="Arlo", device_class="camera"),
    _r("oui.ring", r"^Ring LLC", 1.2, "Ring doorbells and cameras.", vendor="Ring", device_class="camera"),
    _r("oui.ezviz", r"Ezviz", 1.2, vendor="EZVIZ", device_class="camera"),
    _r("oui.reolink", r"Reolink", 1.2, vendor="Reolink", device_class="camera"),
    _r("oui.axis", r"Axis Communications", 1.2, vendor="Axis", device_class="camera"),
    _r("oui.belkin", r"^Belkin", 0.6, "Belkin makes Wemo plugs and network gear.", vendor="Belkin"),
    _r("oui.bose", r"^Bose Corporation", 1.0, vendor="Bose", device_class="smart_speaker"),
    _r("oui.soundunited", r"Sound United", 1.0, "Denon and Marantz receivers and speakers.", vendor="Sound United", device_class="media_player"),
    _r("oui.yamaha", r"^YAMAHA CORPORATION", 0.8, "Yamaha receivers and speakers.", vendor="Yamaha", device_class="media_player"),
    _r("oui.panasonic.av", r"Panasonic Corporation AVC", 0.8, "Panasonic's TV and AV business.", vendor="Panasonic", device_class="tv"),
    _r("oui.panasonic", r"^Panasonic", 0.5, vendor="Panasonic"),
    _r("oui.sharp", r"^SHARP Corporation", 0.6, vendor="Sharp"),
    _r("oui.tpvision", r"TP Vision", 1.2, "TP Vision makes Philips-branded TVs.", vendor="Philips", device_class="tv"),
    _r("oui.uei", r"Universal Electronics", 0.6, "Remotes and set-top box parts.", device_class="media_player"),
    _r("oui.eero", r"^eero", 1.2, vendor="eero", device_class="access_point"),
    _r("oui.irobot", r"iRobot", 1.2, vendor="iRobot", device_class="iot", model="robot vacuum"),
    _r("oui.roborock", r"Roborock", 1.2, vendor="Roborock", device_class="iot", model="robot vacuum"),
    _r("oui.dreame", r"Dreame Technology", 1.2, vendor="Dreame", device_class="iot", model="robot vacuum"),
    _r("oui.fitbit", r"^Fitbit", 1.0, vendor="Fitbit", device_class="iot"),
    _r("oui.withings", r"^Withings", 1.0, vendor="Withings", device_class="iot"),
    _r("oui.netatmo", r"^Netatmo", 1.0, vendor="Netatmo", device_class="iot"),
    _r("oui.lutron", r"Lutron Electronics", 1.0, vendor="Lutron", device_class="iot"),
    _r("oui.smartthings", r"SmartThings", 1.0, vendor="Samsung SmartThings", device_class="iot"),
    _r("oui.simplisafe", r"^SimpliSafe", 1.0, vendor="SimpliSafe", device_class="iot"),
    _r("oui.peloton", r"Peloton Interactive", 1.0, vendor="Peloton", device_class="iot"),
    _r("oui.tesla", r"^Tesla,? ?Inc", 1.0, "Tesla vehicles and Powerwall gateways.", vendor="Tesla", device_class="iot"),
    _r("oui.gopro", r"^GoPro", 1.0, vendor="GoPro", device_class="camera"),
    _r("oui.dji", r"DJI TECHNOLOGY", 1.0, vendor="DJI", device_class="camera"),
    _r("oui.fortinet", r"^Fortinet", 1.2, vendor="Fortinet", device_class="network"),
    _r("oui.paloalto", r"^Palo Alto Networks", 1.2, vendor="Palo Alto Networks", device_class="network"),
    _r("oui.juniper", r"^Juniper Networks", 1.0, vendor="Juniper", device_class="network"),
    _r("oui.aruba", r"^Aruba", 1.0, vendor="Aruba", device_class="access_point"),
    _r("oui.ruckus", r"Ruckus Wireless", 1.0, vendor="Ruckus", device_class="access_point"),
    _r("oui.zyxel", r"Zyxel", 0.8, vendor="Zyxel", device_class="network"),
    _r("oui.dlink", r"D-Link", 0.6, vendor="D-Link", device_class="network"),
    _r("oui.linksys", r"Linksys", 0.8, vendor="Linksys", device_class="router"),
    _r("oui.avm", r"^AVM (?:Audiovisuelles|GmbH)", 1.0, "AVM makes FRITZ!Box routers.", vendor="AVM", device_class="router"),
    _r("oui.sagemcom", r"Sagemcom", 1.0, "ISP-supplied routers.", vendor="Sagemcom", device_class="router"),
    _r("oui.arris", r"^ARRIS Group", 0.8, "Cable modems, routers and set-top boxes.", vendor="ARRIS", device_class="network"),
    _r("oui.xerox", r"^XEROX|^Xerox Corp", 1.0, vendor="Xerox", device_class="printer"),
    _r("oui.lexmark", r"LEXMARK", 1.2, vendor="Lexmark", device_class="printer"),
    _r("oui.kyocera", r"^KYOCERA CORPORATION|^KYOCERA Corporation", 0.8, vendor="Kyocera", device_class="printer"),
    _r("oui.ricoh", r"^RICOH COMPANY", 1.0, vendor="Ricoh", device_class="printer"),
    _r("oui.zebra", r"Zebra Technologies", 0.8, "Label printers and handheld scanners.", vendor="Zebra"),
    _r("oui.wd", r"Western Digital", 0.8, vendor="Western Digital", device_class="storage"),
    _r("oui.supermicro", r"Super Micro Computer", 1.0, vendor="Supermicro", device_class="server"),
    _r("oui.proxmox", r"Proxmox Server Solutions", 1.4, vendor="Proxmox", device_class="virtual_machine"),
    _r("oui.parallels", r"^Parallels", 1.4, vendor="Parallels", device_class="virtual_machine"),
    _r("oui.xen", r"^Xensource", 1.4, vendor="Xen", device_class="virtual_machine"),
    _r("oui.oppo", r"OPPO MOBILE", 0.8, vendor="OPPO", device_class="phone"),
    _r("oui.vivo", r"vivo Mobile Communication", 0.8, vendor="vivo", device_class="phone"),
    _r("oui.realme", r"^Realme", 0.8, vendor="realme", device_class="phone"),
    _r("oui.nothing", r"Nothing Technology", 0.8, vendor="Nothing", device_class="phone"),
    _r("oui.huaweidevice", r"Huawei Device Co", 0.6, "Huawei's consumer devices arm.", vendor="Huawei", device_class="mobile"),
    _r("oui.honor", r"Honor Device", 0.8, vendor="Honor", device_class="mobile"),
)  # fmt: skip

# MAC prefixes outside the IEEE vendor names that still say something.
MAC_PREFIX: dict[str, tuple[float, dict[str, str], str]] = {
    "52:54:00": (1.4, {"device_class": "virtual_machine", "vendor": "QEMU/KVM"}, "QEMU/KVM default MAC range"),
    "00:15:5d": (1.4, {"device_class": "virtual_machine", "vendor": "Microsoft Hyper-V"}, "Hyper-V MAC range"),
    "00:50:56": (1.4, {"device_class": "virtual_machine", "vendor": "VMware"}, "VMware MAC range"),
    "00:0c:29": (1.4, {"device_class": "virtual_machine", "vendor": "VMware"}, "VMware MAC range"),
    "08:00:27": (1.4, {"device_class": "virtual_machine", "vendor": "Oracle VirtualBox"}, "VirtualBox MAC range"),
}  # fmt: skip


# TCP/IP stack hints (ADR 0035). A host sets the TTL of its packets to an initial value (64,
# 128 or 255) that each router on the way lowers by one, so the received TTL rounds up to the
# operating system's default. The SYN or SYN-ACK window size, window scale and the timestamps
# option add to that. These are weak hints, weighted below banners and user agents: settings
# can be changed, and a NAT or proxy in the path rewrites them.
LINUX_WINDOWS = frozenset({5840, 14600, 28960, 29200, 43690, 64240, 65160})
MAX_HOPS = 30


def initial_ttl(ttl: int) -> int | None:
    """The default the sender most likely used, or None if the hop count would be implausible."""
    if not 0 < ttl <= 255:
        return None
    start = next(i for i in (32, 64, 128, 255) if ttl <= i)
    return start if start - ttl <= MAX_HOPS else None


def tcp_stack(
    ttl: int, win: int | None = None, scale: int | None = None, ts_opt: bool | None = None
) -> tuple[str, float, dict[str, str], str] | None:
    """(rule id, weight, claims, note) for one TTL, or one SYN/SYN-ACK header signature."""
    start = initial_ttl(ttl)
    if start == 128:
        if scale == 8 and ts_opt is False:
            return ("tcp.windows", 1.1, {"os": "Windows"},
                    "Initial TTL 128 with window scale 8 and no TCP timestamps is how the "
                    "Windows TCP stack opens connections.")  # fmt: skip
        return ("tcp.ttl128", 0.8, {"os": "Windows"},
                "Initial TTL 128 is the Windows default (Xbox consoles run Windows too).")  # fmt: skip
    if start == 255:
        return ("tcp.ttl255", 0.5, {"device_class": "network"},
                "Initial TTL 255 is the default on most routers and switches, and on some "
                "embedded and Solaris systems.")  # fmt: skip
    if start == 64 and ts_opt:
        if scale == 7 and win in LINUX_WINDOWS:
            return ("tcp.linux", 0.9, {"os": "Linux"},
                    "Initial TTL 64, window scale 7, timestamps and a window of "
                    f"{win} match the Linux TCP stack (Android included).")  # fmt: skip
        if scale == 6 and win == 65535:
            return ("tcp.bsd", 0.8, {"os": "BSD family"},
                    "Initial TTL 64, window 65535, scale 6 and timestamps match a BSD-derived "
                    "stack: Apple macOS, iOS and tvOS, FreeBSD, or a PlayStation.")  # fmt: skip
    return None
