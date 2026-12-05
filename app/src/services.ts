// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// Plain-English meaning of ports, protocols and well-known domains.

export interface ServiceInfo {
  name: string;
  why: string;
  plaintext?: boolean;
}

const TCP: Record<number, ServiceInfo> = {
  20: { name: "FTP data", why: "file transfer (unencrypted)", plaintext: true },
  21: { name: "FTP", why: "file transfer login and commands (unencrypted)", plaintext: true },
  22: { name: "SSH", why: "encrypted remote shell / file copy" },
  23: { name: "Telnet", why: "remote shell with no encryption", plaintext: true },
  25: { name: "SMTP", why: "sending email between mail servers", plaintext: true },
  53: { name: "DNS over TCP", why: "looking up names (large answers or zone transfers)" },
  80: { name: "HTTP", why: "web traffic without encryption", plaintext: true },
  88: { name: "Kerberos", why: "Windows/Active Directory login tickets" },
  110: { name: "POP3", why: "fetching email without encryption", plaintext: true },
  111: { name: "RPC portmapper", why: "Unix RPC / NFS service lookup" },
  135: { name: "MS RPC", why: "Windows remote procedure calls" },
  139: { name: "NetBIOS session", why: "old Windows file sharing" },
  143: { name: "IMAP", why: "reading email without encryption", plaintext: true },
  179: { name: "BGP", why: "internet routing between routers" },
  389: { name: "LDAP", why: "directory lookups (unencrypted)", plaintext: true },
  443: { name: "HTTPS", why: "encrypted web / app API traffic" },
  445: { name: "SMB", why: "Windows file sharing" },
  465: { name: "SMTPS", why: "sending email (encrypted)" },
  514: { name: "Syslog/rsh", why: "logging or legacy remote shell" },
  587: { name: "SMTP submission", why: "sending email from a mail client" },
  631: { name: "IPP", why: "printing" },
  636: { name: "LDAPS", why: "directory lookups (encrypted)" },
  853: { name: "DNS over TLS", why: "encrypted name lookups" },
  873: { name: "rsync", why: "file synchronisation" },
  993: { name: "IMAPS", why: "reading email (encrypted)" },
  995: { name: "POP3S", why: "fetching email (encrypted)" },
  1433: { name: "MS SQL", why: "Microsoft SQL Server database" },
  1521: { name: "Oracle DB", why: "Oracle database" },
  1883: { name: "MQTT", why: "IoT messaging (unencrypted)", plaintext: true },
  2049: { name: "NFS", why: "network file system" },
  3000: { name: "Dev web server", why: "a local web app / API (often development servers)" },
  3306: { name: "MySQL/MariaDB", why: "database" },
  3389: { name: "RDP", why: "Windows remote desktop" },
  4444: { name: "port 4444", why: "commonly used by Metasploit and other remote-access tools" },
  5222: { name: "XMPP", why: "chat / messaging" },
  5228: { name: "Google push", why: "Google Play / Android push notifications" },
  5353: { name: "mDNS", why: "local device discovery" },
  5432: { name: "PostgreSQL", why: "database" },
  5900: { name: "VNC", why: "remote desktop / screen sharing" },
  6379: { name: "Redis", why: "in-memory database" },
  6667: { name: "IRC", why: "chat; also used by old botnets for command and control" },
  8000: { name: "HTTP-alt", why: "web server on an alternative port", plaintext: true },
  8008: { name: "HTTP-alt", why: "web server on an alternative port (Chromecast uses it)", plaintext: true },
  8009: { name: "Cast/AJP", why: "Google Cast control or Tomcat AJP" },
  8080: { name: "HTTP proxy/alt", why: "web proxy or web server on an alternative port", plaintext: true },
  8443: { name: "HTTPS-alt", why: "encrypted web on an alternative port" },
  8883: { name: "MQTT/TLS", why: "IoT messaging (encrypted)" },
  9000: { name: "port 9000", why: "a local web app / API (common for dev servers, PHP-FPM, Portainer, MinIO)" },
  9100: { name: "JetDirect", why: "raw printing" },
  27017: { name: "MongoDB", why: "database" },
};

const UDP: Record<number, ServiceInfo> = {
  53: { name: "DNS", why: "looking up the address of a name", plaintext: true },
  67: { name: "DHCP", why: "getting an IP address on the network" },
  68: { name: "DHCP", why: "getting an IP address on the network" },
  69: { name: "TFTP", why: "simple file transfer (often network boot / firmware)", plaintext: true },
  123: { name: "NTP", why: "setting the clock" },
  137: { name: "NetBIOS name", why: "old Windows name lookups on the LAN" },
  138: { name: "NetBIOS datagram", why: "old Windows browsing announcements" },
  161: { name: "SNMP", why: "device monitoring", plaintext: true },
  443: { name: "QUIC / HTTP3", why: "encrypted web / app traffic over UDP" },
  500: { name: "IKE", why: "setting up a VPN (IPsec)" },
  514: { name: "Syslog", why: "sending logs", plaintext: true },
  1194: { name: "OpenVPN", why: "VPN tunnel" },
  1900: { name: "SSDP / UPnP", why: "devices announcing themselves on the LAN (smart TVs, routers, media)" },
  3478: { name: "STUN/TURN", why: "voice/video calls finding a path through NAT" },
  4500: { name: "IPsec NAT-T", why: "VPN tunnel" },
  5353: { name: "mDNS", why: "local device discovery (Bonjour/Avahi, Chromecast, printers)" },
  5355: { name: "LLMNR", why: "Windows local name lookups" },
  51820: { name: "WireGuard", why: "VPN tunnel" },
};

/** Ports often abused by malware or remote-access tools. */
export const SUSPICIOUS_PORTS = new Set([1337, 31337, 4444, 5554, 6666, 6667, 6668, 6669, 12345, 27374, 20034, 1080, 9001, 9030, 9050, 9150]);

export function serviceFor(proto: string, port: number): ServiceInfo | undefined {
  if (proto === "tcp") return TCP[port];
  if (proto === "udp") return UDP[port];
  return undefined;
}

/** Well-known organisations by domain suffix; first match wins. */
const DOMAIN_OWNERS: [RegExp, string][] = [
  [/(^|\.)spotify(cdn)?\.(com|net)$|scdn\.co$|spotify\.map\.fastly\.net$/, "Spotify (music streaming)"],
  [/(^|\.)(google|googleapis|gstatic|googleusercontent|gvt\d|ggpht|googlevideo|youtube|ytimg|google-analytics|googletagmanager|doubleclick|googlesyndication|1e100)\.(com|net)$/, "Google"],
  [/(^|\.)(googlecast|_googlecast)\b/, "Google Cast"],
  [/(^|\.)(microsoft|msft|live|office|office365|outlook|windows|windowsupdate|azure|bing|msn|skype|microsoftonline|msedge)\.(com|net)$/, "Microsoft"],
  [/(^|\.)(apple|icloud|mzstatic|apple-dns)\.(com|net)$/, "Apple"],
  [/(^|\.)(facebook|fbcdn|instagram|whatsapp|messenger|fb)\.(com|net)$/, "Meta (Facebook/WhatsApp/Instagram)"],
  [/(^|\.)(telegram|t)\.(org|me)$/, "Telegram"],
  [/(^|\.)(anthropic\.com|claude\.ai)$/, "Anthropic (Claude)"],
  [/(^|\.)(openai\.com|chatgpt\.com)$/, "OpenAI"],
  [/(^|\.)(github|githubusercontent|githubassets)\.(com|io)$/, "GitHub"],
  [/(^|\.)(amazonaws|amazon|cloudfront|aws)\.(com|net)$/, "Amazon / AWS"],
  [/(^|\.)(cloudflare|cloudflare-dns)\.(com|net)$|one\.one\.one\.one$/, "Cloudflare"],
  [/(^|\.)(akamai|akamaized|akamaiedge|akamaitechnologies|edgekey|edgesuite)\.(com|net)$/, "Akamai (CDN)"],
  [/(^|\.)fastly\.net$|fastlylb\.net$/, "Fastly (CDN)"],
  [/(^|\.)(ubuntu|canonical|snapcraft|launchpad)\.(com|net)$/, "Canonical / Ubuntu"],
  [/(^|\.)(fedoraproject|redhat)\.(org|com)$/, "Fedora / Red Hat"],
  [/(^|\.)(mozilla|firefox)\.(org|com|net)$/, "Mozilla"],
  [/(^|\.)(netflix|nflxvideo|nflximg|nflxso)\.(com|net)$/, "Netflix"],
  [/(^|\.)(discord|discordapp)\.(com|gg|net)$/, "Discord"],
  [/(^|\.)(slack|slack-edge)\.com$/, "Slack"],
  [/(^|\.)(zoom)\.(us|com)$/, "Zoom"],
  [/(^|\.)(ipify)\.org$|ifconfig\.(me|co)$|icanhazip\.com$|ipinfo\.io$|ip-api\.com$/, "public-IP lookup service"],
  [/\.local$/, "local network device (mDNS)"],
];

export function domainOwner(domain: string): string | undefined {
  const d = domain.toLowerCase().replace(/\.$/, "");
  for (const [re, owner] of DOMAIN_OWNERS) if (re.test(d)) return owner;
  return undefined;
}

/** Extra hints by name (shown in "why"). */
export function domainPurpose(domain: string): string | undefined {
  const d = domain.toLowerCase();
  if (/analytics|telemetry|metrics|tracking|doubleclick|googletagmanager|segment\.io|sentry/.test(d)) return "analytics / telemetry";
  if (/ipify|ifconfig|icanhazip|ipinfo|ip-api|whatismyip/.test(d)) return "checking this machine's public IP address";
  if (/update|download|snapcraft|archive\.ubuntu|mirror/.test(d)) return "software updates / downloads";
  if (/spclient|audio|stream|video|media/.test(d)) return "media streaming";
  if (/push|notify|notification|mtalk/.test(d)) return "push notifications";
  if (/^api\.|\.api\./.test(d)) return "app API calls";
  if (/cdn|static|assets/.test(d)) return "loading static content from a CDN";
  return undefined;
}
