"""Rule-based categorisation of vault items from non-secret metadata only
(path, item name, URI hosts). Personal keywords go in the config file."""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - python < 3.11
    tomllib = None  # type: ignore

OTHER = "Other"

# Order matters: the first category whose keywords match wins.
DEFAULT_RULES: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("Crypto", ("crypto", "trezor", "ledger", "wallet", "bitcoin", "btc", "ethereum",
                "eth", "binance", "coinbase", "kraken", "metamask", "monero",
                "electrum", "bitstamp")),
    ("Banking", ("bank", "banque", "homebanking", "boursorama", "revolut", "paypal",
                 "n26", "lcl", "creditagricole", "credit-agricole", "societegenerale",
                 "bnpparibas", "bnp", "caisse-epargne", "hellobank", "fortuneo", "ing",
                 "wise", "transferwise", "qonto", "lydia", "sumeria", "amex", "visa",
                 "mastercard", "card", "cards", "stripe", "degiro", "traderepublic",
                 "boursedirect", "assurance", "insurance", "axa", "maif", "macif",
                 "allianz", "matmut", "livret", "finance", "bankin", "leetchi", "ecotree", "linxea", "yomoni", "xe.com", "donation", "giveffektivt", "cardif")),
    ("Admin", ("impots", "gouv", "caf", "franceconnect", "service-public", "ants",
               "urssaf", "pole-emploi", "francetravail", "laposte", "net-entreprises",
               "passport", "idnum", "admin-fr", "mairie", "cpam", "docusign", "yousign", "notaire")),
    ("Health", ("ameli", "mutuelle", "doctolib", "sante", "health", "pharma", "alan",
                "hopital", "hospital", "maiia", "qare", "dentist", "medecin")),
    ("Homelab", ("nas", "proxmox", "homeassistant", "home-assistant", "hass", "mqtt",
                 "ntfy", "syncthing", "nextcloud", "owncloud", "jellyfin", "n8n", "gitea",
                 "forgejo", "vaultwarden", "immich", "paperless", "traefik", "authelia",
                 "authentik", "grafana", "prometheus", "portainer", "nixos", "taskd",
                 "taskwarrior", "miniflux", "freshrss", "wallabag", "homelab",
                 "selfhosted", "zigbee", "esphome", "octoprint", "frigate", "pihole",
                 "adguard", "sonarr", "radarr", "lidarr", "prowlarr", "nzbget", "sabnzbd")),
    ("Email", ("mail", "gmail", "protonmail", "proton", "fastmail", "outlook", "hotmail",
               "imap", "smtp", "mailbox", "posteo", "tutanota", "zoho", "yahoo", "fairmail", "live.com", "thunderbird")),
    ("Social", ("facebook", "twitter", "instagram", "linkedin", "mastodon", "reddit",
                "discord", "slack", "telegram", "signal", "whatsapp", "matrix", "element",
                "tiktok", "snapchat", "pinterest", "tumblr", "meetup", "bsky", "bluesky",
                "threads", "irc", "libera", "x.com", "freenode", "weechat", "oftc", "whatsapp")),
    ("Shopping", ("amazon", "ebay", "leboncoin", "fnac", "darty", "cdiscount", "aliexpress",
                  "decathlon", "intersport", "ikea", "boulanger", "vinted", "zalando",
                  "illicado", "etsy", "rakuten", "carrefour", "auchan", "leclerc", "lidl",
                  "castorama", "leroymerlin", "manomano", "ldlc", "topachat", "shop",
                  "store", "boutique", "temu", "shein", "veepee", "showroomprive",
                  "laredoute", "sephora", "backmarket", "groupon", "cadeau", "gift", "grosbill", "samsung", "midas", "wedoogift", "bambulab", "materiel.net", "apple.com")),
    ("Travel", ("sncf", "ouigo", "trainline", "airbnb", "booking", "norwegian", "ryanair",
                "easyjet", "airfrance", "klm", "lufthansa", "transavia", "vueling", "uber",
                "blablacar", "ratp", "navigo", "hotels", "expedia", "kayak", "skyscanner",
                "tripadvisor", "accor", "marriott", "hilton", "flixbus", "bolt", "lime",
                "velib", "getaround", "travel", "voyage", "hertz", "sixt", "europcar", "esta", "ariane", "visa-us", "passeport")),
    ("Gaming", ("steam", "epicgames", "gog", "playstation", "psn", "xbox", "nintendo",
                "battle.net", "blizzard", "ubisoft", "riot", "minecraft", "mojang",
                "humblebundle", "itch.io")),
    ("Media", ("netflix", "spotify", "deezer", "youtube", "disney", "primevideo", "canal",
               "plex", "opensubtitles", "ticket", "music", "imdb", "nzb", "usenet",
               "torrent", "tracker", "bandcamp", "soundcloud", "qobuz", "tidal",
               "crunchyroll", "audible", "kindle", "kobo", "letterboxd", "trakt", "twitch",
               "dazn", "arte", "festival", "giganews", "nzbplanet", "nzbgeek", "themoviedb", "tmdb", "kavita", "tdarr", "jellystat", "billetreduc", "seedbox", "ygg", "overseerr", "jellyseerr", "bazarr")),
    ("Utilities", ("free.fr", "freebox", "orange", "sosh", "sfr", "bouygues", "bbox",
                   "livebox", "edf", "engie", "totalenergies", "enedis", "grdf", "veolia",
                   "suez", "electricite", "energy", "ekwateur", "octopus", "fibre",
                   "syndic", "loyer", "foncia", "nexity")),
    ("Network", ("wifi", "wi-fi", "wlan", "ssid", "router", "routeur", "mikrotik",
                 "ubiquiti", "unifi", "ruckus", "turris", "openwrt", "pfsense", "opnsense",
                 "wireguard", "vpn", "openvpn", "tailscale", "zerotier", "headscale",
                 "firewall", "switch", "dns")),
    ("Sport", ("strava", "garmin", "intervals.icu", "zwift", "komoot", "trainingpeaks",
               "wahoo", "polar", "suunto", "e-tube", "shimano", "lookcycle", "amazfit",
               "fitbit", "coros", "cycling", "velo", "bike", "runkeeper", "decathlon-coach")),
    ("Devices", ("bios", "uefi", "yubikey", "nitrokey", "solokey", "printer", "camera",
                 "android", "iphone", "phone", "sim", "pin", "puk", "hard drive",
                 "harddrive", "disk", "luks", "veracrypt", "tv", "laptop",
                 "keyboard", "ssd", "usb", "bitlocker")),
    ("Backup", ("backup", "backups", "restic", "borg", "borgbase", "rsync.net",
                "backblaze", "wasabi", "dropbox", "mega", "pcloud", "icloud", "onedrive",
                "hubic", "storage")),
    ("Cloud", ("github", "gitlab", "bitbucket", "aws", "amazonaws", "gcp", "googlecloud",
               "azure", "hetzner", "ovh", "scaleway", "dedibox", "digitalocean",
               "cloudflare", "dockerhub", "docker", "npmjs", "pypi", "crates", "heroku",
               "vercel", "netlify", "linode", "gandi", "namecheap", "godaddy", "porkbun",
               "quay", "redhat", "digicert", "letsencrypt", "root-me", "hackthebox",
               "tryhackme", "stackoverflow", "jetbrains", "atlassian", "jira", "sentry",
               "datadog", "openai", "anthropic", "huggingface", "kaggle", "hashicorp", "siderolabs", "cloudfront", "fedoraproject", "linuxfoundation", "picoctf", "ctf", "online.net", "sav.com", "wiz.io", "bitwarden")),
    ("Infra", ("ssh", "server", "servers", "serveur", "root", "unseal", "token", "api",
               "apikey", "hmac", "keyfile", "secret", "certificat", "certificate", "cert",
               "pem", "gpg", "pgp", "rdp", "kube", "kubernetes", "k8s", "k3s", "talos",
               "cluster", "ldap", "okta", "sso", "oauth", "velero", "rundeck", "shinken",
               "nagios", "zabbix", "jenkins", "argocd", "ansible", "terraform", "consul",
               "elasticsearch", "kibana", "redis", "mysql", "postgres", "mongodb",
               "database", "adm", "prod", "staging", "preprod", "dashboard", "vault", "filer", "scality", "ceph", "supervisor", "webui", "web ui", "oneview", "openmanage", "idrac", "ipmi", "ilo", "tftp", "nessus", "admin account", "hydra", "adva", "switch", "nexus", "netbox", "snmp", "bastion", "s3")),
    ("Education", ("coursera", "udemy", "edx", "openclassrooms", "school", "ecole",
                   "university", "universite", "moodle", "duolingo", "indeed",
                   "welcometothejungle", "malt", "payfit", "lucca", "swile")),
)

GENERIC_DIRS = {"http", "https", "web", "www", "sites", "lastpass", "divers", "misc",
                "other", "imported", "import"}


@dataclass(frozen=True)
class Config:
    rules: Tuple[Tuple[str, Tuple[str, ...]], ...] = DEFAULT_RULES
    scopes: Dict[str, str] = field(default_factory=lambda: {"personal": "Personal", "work": "Work"})
    default_scope: str = "Personal"
    overrides: Dict[str, str] = field(default_factory=dict)  # pass path or name -> category

    @property
    def categories(self) -> List[str]:
        return list(dict.fromkeys([c for c, _ in self.rules] + [OTHER]))


def default_config_path() -> str:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(base, "pvw", "organize.toml")


def _str_list(value, where: str) -> Tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError(f"{where}: expected a list of strings")
    return tuple(v.lower() for v in value)


def load_config(path: Optional[str]) -> Config:
    """Optional TOML: [scopes], default_scope, [extra_rules] (prepended), [overrides]."""
    path = path or default_config_path()
    if not os.path.exists(path) or tomllib is None:
        return Config()
    with open(path, "rb") as f:
        raw = tomllib.load(f)
    extra = tuple((str(k), _str_list(v, f"extra_rules.{k}"))
                  for k, v in (raw.get("extra_rules") or {}).items())
    scopes = {str(k).lower(): str(v) for k, v in (raw.get("scopes") or {}).items()}
    base = Config()
    return Config(
        rules=extra + base.rules,
        scopes=scopes or base.scopes,
        default_scope=str(raw.get("default_scope") or base.default_scope),
        overrides={str(k): str(v) for k, v in (raw.get("overrides") or {}).items()},
    )


# ------------------------------------------------------------------ matching

_TOKEN_RE = re.compile(r"[a-z0-9]+")


def host_of(uri: str) -> str:
    try:
        return (urlsplit(uri if "://" in uri else f"https://{uri}").hostname or "").lower()
    except ValueError:  # malformed URI
        return ""


def _hosts(uris: Sequence[str]) -> List[str]:
    out = []
    for u in uris:
        try:
            host = urlsplit(u if "://" in u else f"https://{u}").hostname or ""
        except ValueError:
            host = ""
        if host:
            out.append(host.lower())
    return out


def _matches(keyword: str, text: str, tokens: set) -> bool:
    if " " in keyword or "." in keyword or "-" in keyword or len(keyword) >= 5:
        return keyword in text
    if len(keyword) == 4:  # "bank" ~ "bankin", "mail" ~ "mailflow"
        return any(t.startswith(keyword) for t in tokens)
    return keyword in tokens


def _is_private_ip(text: str) -> bool:
    try:
        return ipaddress.ip_address(text).is_private
    except ValueError:
        return False


def _match_text(text: str, rules) -> Optional[str]:
    text = text.lower()
    tokens = set(_TOKEN_RE.findall(text))
    compact = text.replace(" ", "")
    for category, keywords in rules:
        if any(_matches(k, text, tokens) or (len(k) >= 5 and k in compact) for k in keywords):
            return category
    return None


def categorize(path: str, name: str, uris: Sequence[str], cfg: Config) -> Optional[str]:
    """Most specific evidence first: overrides, URI hosts, non-generic directories
    (deepest first, e.g. `personal/Trezor/pin`), then the entry name."""
    for key in (path, name):
        if key and key in cfg.overrides:
            return cfg.overrides[key]
    parts = [p for p in path.split("/") if p]
    dirs = [d for d in parts[1:-1] if d.lower() not in GENERIC_DIRS]
    candidates = _hosts(uris) + list(reversed(dirs)) + [name or (parts[-1] if parts else "")]
    if any(_is_private_ip(t) for t in candidates):
        return "Network"
    for text in candidates:
        found = _match_text(text, cfg.rules)
        if found:
            return found
    return None


def scope_of(path: str, folder: str, cfg: Config) -> str:
    first = (path or folder).split("/", 1)[0].lower()
    return cfg.scopes.get(first, cfg.default_scope)
