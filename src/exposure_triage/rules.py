"""Banner-evidence rule table and queue ranking.

Rules only restate what a scan row shows (port, service name, product
string, tunnel flag, or NSE script output). A match means "look at this
manually", never that a flaw is present. Every queue item cites the
rule IDs that fired so a reviewer can audit the ranking.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from pathlib import Path

from exposure_triage.parse import ServiceObs

__all__ = [
    "CATEGORIES",
    "FALLBACK_RULES",
    "PRIORITIES",
    "RULES",
    "SCRIPT_RULE_IDS",
    "QueueItem",
    "Rule",
    "RuleFileError",
    "build_queue",
    "classify_address",
    "effective_context",
    "effective_rules",
    "load_rules_files",
    "rule_to_dict",
    "subnet_label",
]

PRIORITIES = ("P1", "P2", "P3", "P4")

CATEGORIES = (
    "control-plane",
    "data-store",
    "remote-management",
    "directory-network",
    "cleartext-legacy",
    "web",
    "other",
)

_TCP = frozenset({"tcp"})
_TCP_UDP = frozenset({"tcp", "udp"})
_SENSITIVE_CATEGORIES = {"control-plane", "data-store", "remote-management", "cleartext-legacy"}
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_FTP_ANON_RE = re.compile(r"anonymous (?:ftp )?login\s+(?:is\s+)?allowed", re.IGNORECASE)
_SMB_SIGNING_NOT_REQUIRED_RE = re.compile(
    r"message[ _]signing[^\n]{0,60}?\bbut not required\b"
    r"|message[ _]signing\s*:\s*not required\b"
    r"|message[ _]signing\s+is not required\b",
    re.IGNORECASE,
)
_SMB_SIGNING_DISABLED_RE = re.compile(
    r"message[ _]signing[^\n]{0,60}?\bdisabled\b", re.IGNORECASE
)
_SMB_V1_RE = re.compile(r"NT LM 0\.12|\(SMBv1\)", re.IGNORECASE)
_SSL_LEAST_STRENGTH_RE = re.compile(r"least strength:\s*([A-F])\b", re.IGNORECASE)
_VULN_NEGATIVE_STATE_RE = re.compile(r"state\s*:\s*not vulnerable\b", re.IGNORECASE)
_VULN_POSITIVE_STATE_RE = re.compile(r"state\s*:\s*vulnerable\b", re.IGNORECASE)
_SMB_SCRIPT_IDS = {"smb-security-mode", "smb2-security-mode"}
# Vuln-category NSE scripts whose ids carry no "vuln" marker. Exact ids
# only, so an unrelated script is never treated as vuln evidence.
_VULN_CATEGORY_SCRIPT_IDS = frozenset({"vulners", "ssl-heartbleed", "ssl-poodle"})
_HTTP_SERVICE_NAMES = {"http", "https", "http-proxy"}

# RFC 5737 documentation ranges and the RFC 3849 IPv6 range. Scans of
# synthetic or lab data often use these; they are not public addresses,
# but they are also not evidence of an internal network, hence the
# separate label in classify_address.
_DOC_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)


def _product(*patterns: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(p, re.IGNORECASE) for p in patterns)


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    base_score: int
    reason: str
    check: str
    remediation: str
    ports: frozenset[int] = frozenset()
    port_ranges: tuple[tuple[int, int], ...] = ()
    http_ports: frozenset[int] = frozenset()
    services: frozenset[str] = frozenset()
    product_patterns: tuple[re.Pattern[str], ...] = ()
    protocols: frozenset[str] | None = None
    skip_if_tls: bool = False

    def matches(self, svc: ServiceObs) -> bool:
        service_name = (svc.service_name or "").lower()
        if self.skip_if_tls and (svc.tunnel or "").lower() == "ssl":
            return False
        if self.protocols is not None and (svc.protocol or "").lower() not in self.protocols:
            return False
        if svc.service_confirmed:
            # A probed service identity wins over the port number: the port
            # alone does not fire this rule (3306 running http is not MySQL,
            # 8080 running ssh is not generic http). The exception is a port
            # where http/https is the transport the named service itself
            # speaks and the probe product is commonly generic (WinRM on
            # 5985, etcd on 2379). Ports whose service the probe identifies
            # by product (Docker on 2375, Elasticsearch on 9200) are not in
            # http_ports, so a generic http server moved onto one of them
            # does not fire the named rule.
            if svc.port in self.http_ports and service_name in _HTTP_SERVICE_NAMES:
                return True
        elif svc.port in self.ports:
            return True
        elif any(lo <= svc.port <= hi for lo, hi in self.port_ranges):
            return True
        if service_name and service_name in self.services:
            return True
        if svc.product and any(p.search(svc.product) for p in self.product_patterns):
            return True
        return False


def _r(rule_id: str, category: str, score: int, reason: str, check: str, fix: str, **kw) -> Rule:
    return Rule(
        id=rule_id, category=category, base_score=score, reason=reason,
        check=check, remediation=fix, **kw,
    )


RULES: tuple[Rule, ...] = (
    # --- devops / control planes -------------------------------------------
    _r("CP-DOCKER-API", "control-plane", 95,
       "Port or product matches a container engine API (Docker).",
       "Manually confirm authentication and TLS on the API, and whether it "
       "needs to be reachable beyond a management network.",
       "Bind the API to localhost or a management segment, require TLS with "
       "client certificates, and firewall it from untrusted networks.",
       ports=frozenset({2375, 2376}),
        services=frozenset({"docker"}),
       product_patterns=_product(r"\bdocker\b"), protocols=_TCP),
    _r("CP-K8S-API", "control-plane", 95,
       "Port or product matches a Kubernetes control-plane API or kubelet.",
       "Manually confirm API authentication, authorisation, and network "
       "reachability with the cluster owner.",
       "Restrict the API server and kubelet ports to admin networks and "
       "require authenticated, encrypted access.",
       ports=frozenset({6443, 10250}), http_ports=frozenset({6443, 10250}),
        services=frozenset({"kubernetes"}),
       product_patterns=_product(r"\bkubernetes\b", r"\bk3s\b"), protocols=_TCP),
    _r("CP-ETCD", "control-plane", 95,
       "Port or product matches etcd, a coordination store cluster state trusts.",
       "Manually confirm client authentication and TLS between members.",
       "Require peer and client TLS with authentication and keep etcd off "
       "untrusted networks.",
       ports=frozenset({2379, 2380}), http_ports=frozenset({2379, 2380}),
        product_patterns=_product(r"\betcd\b"), protocols=_TCP),
    _r("CP-CONSUL", "control-plane", 90,
       "Port or product matches a Consul service-discovery/control service.",
       "Manually confirm the Consul ACL token and HTTPS enforcement.",
       "Run Consul with ACLs enabled and restrict the HTTP API to a "
       "management network.",
       ports=frozenset({8500, 8501}), http_ports=frozenset({8500, 8501}),
        product_patterns=_product(r"\bconsul\b"), protocols=_TCP),
    _r("CP-ZOOKEEPER", "control-plane", 80,
       "Port matches ZooKeeper, a coordination service for clustered systems.",
       "Manually confirm whether SASL/authentication is enabled and who can reach it.",
       "Enable SASL authentication and restrict the port to cluster members.",
       ports=frozenset({2181}), services=frozenset({"zookeeper"}),
       product_patterns=_product(r"\bzookeeper\b"), protocols=_TCP),
    _r("CP-JENKINS", "control-plane", 85,
       "Product matches Jenkins, a CI server that can hold build credentials.",
       "Manually confirm login is required and review who can run jobs or scripts.",
       "Require authentication, keep agents off untrusted networks, and "
       "restrict the UI to approved users/networks.",
       services=frozenset({"jenkins"}), product_patterns=_product(r"\bjenkins\b"), protocols=_TCP),
    _r("CP-GITLAB", "control-plane", 80,
       "Product matches GitLab, a source-code hosting and CI platform.",
       "Manually confirm authentication, public project visibility, and runner exposure.",
       "Require login for internal projects and restrict admin/runner access.",
       services=frozenset({"gitlab"}), product_patterns=_product(r"\bgitlab\b"), protocols=_TCP),
    _r("CP-GITEA", "control-plane", 80,
       "Product matches Gitea, a self-hosted source-code platform.",
       "Manually confirm registration policy and project visibility.",
       "Disable open registration if not needed and require login.",
       services=frozenset({"gitea"}), product_patterns=_product(r"\bgitea\b"), protocols=_TCP),
    _r("CP-RANCHER", "control-plane", 90,
       "Product matches Rancher, a Kubernetes management plane.",
       "Manually confirm admin authentication and network reachability.",
       "Restrict the management UI/API to admin networks.",
       product_patterns=_product(r"\brancher\b"), protocols=_TCP),
    _r("CP-PORTAINER", "control-plane", 90,
       "Port or product matches Portainer, a container management UI/API.",
       "Manually confirm authentication and which Docker endpoints it controls.",
       "Require strong authentication and restrict Portainer to a management network.",
       ports=frozenset({9000, 9443}),
        product_patterns=_product(r"\bportainer\b"), protocols=_TCP),
    _r("CP-PROXMOX", "control-plane", 90,
       "Port or product matches Proxmox VE, a hypervisor management interface.",
       "Manually confirm authentication and whether the UI belongs on this network.",
       "Restrict the Proxmox ports to a management network and require MFA where supported.",
       ports=frozenset({8006}), http_ports=frozenset({8006}),
        product_patterns=_product(r"\bproxmox\b"), protocols=_TCP),
    _r("CP-VSPHERE", "control-plane", 85,
       "Product matches VMware/vSphere management services.",
       "Manually confirm management authentication and network segmentation.",
       "Keep vSphere management interfaces on a dedicated management network.",
       ports=frozenset({902}), services=frozenset({"vmware-auth"}),
       product_patterns=_product(r"\bvsphere\b", r"\bvcenter\b",
            r"\bvmware\b.*\b(?:esxi|esx|vcenter)\b"), protocols=_TCP),
    _r("CP-RABBITMQ", "control-plane", 85,
       "Port or product matches RabbitMQ messaging or its management interface.",
       "Manually confirm broker and management-page authentication.",
       "Require broker authentication/TLS and restrict the management port "
       "to administrators.",
       ports=frozenset({5672, 15671, 15672}), http_ports=frozenset({15671, 15672}),
        product_patterns=_product(r"\brabbitmq\b"), protocols=_TCP),
    # --- data stores --------------------------------------------------------
    _r("DS-MONGODB", "data-store", 95,
       "Port, service, or product matches MongoDB, a data store.",
       "Manually confirm authentication is required before any data access, "
       "using owner-approved methods.",
       "Bind MongoDB to trusted application hosts or a private network and "
       "require authentication and TLS.",
       ports=frozenset({27017, 27018}), services=frozenset({"mongodb", "mongo"}),
       product_patterns=_product(r"\bmongodb\b", r"\bmongo\b"), protocols=_TCP),
    _r("DS-REDIS", "data-store", 95,
       "Port, service, or product matches Redis/Valkey, an in-memory data store.",
       "Manually confirm an AUTH password or ACL and network reachability.",
       "Require authentication (ACL or password) and keep Redis on a private "
       "network; add TLS if it crosses segments.",
       ports=frozenset({6379, 6380}), services=frozenset({"redis"}),
       product_patterns=_product(r"\bredis\b", r"\bvalkey\b"), protocols=_TCP),
    _r("DS-ELASTICSEARCH", "data-store", 95,
       "Port or product matches Elasticsearch/OpenSearch, a search data store.",
       "Manually confirm authentication, TLS between nodes, and snapshot exposure.",
       "Enable authentication and TLS and restrict cluster ports to cluster members.",
       ports=frozenset({9200, 9300}),
        services=frozenset({"elasticsearch"}),
       product_patterns=_product(r"\belasticsearch\b", r"\bopensearch\b"), protocols=_TCP),
    _r("DS-MYSQL", "data-store", 95,
       "Port, service, or product matches MySQL or MariaDB.",
       "Manually confirm authentication, bind address, and remote-root policy "
       "with the database owner.",
       "Bind to application hosts or a private network, require TLS for "
       "remote connections, and remove remote root access.",
       ports=frozenset({3306}), services=frozenset({"mysql"}),
       product_patterns=_product(r"\bmysql\b", r"\bmariadb\b"), protocols=_TCP),
    _r("DS-POSTGRES", "data-store", 95,
       "Port, service, or product matches PostgreSQL.",
       "Manually confirm host-based authentication rules with the database owner.",
       "Restrict pg_hba.conf entries to application hosts and require TLS "
       "for non-local connections.",
       ports=frozenset({5432}), services=frozenset({"postgresql", "postgres"}),
       product_patterns=_product(r"\bpostgresql\b", r"\bpostgres\b"), protocols=_TCP),
    _r("DS-MSSQL", "data-store", 95,
       "Port, service, or product matches Microsoft SQL Server.",
       "Manually confirm authentication mode and whether SA/remote access is needed.",
       "Disable mixed-mode authentication if unused and restrict the port "
       "to application hosts.",
       ports=frozenset({1433}), services=frozenset({"ms-sql-s", "mssql"}),
       product_patterns=_product(r"\bmicrosoft sql\b", r"\bmssql\b"), protocols=_TCP),
    _r("DS-ORACLE", "data-store", 95,
       "Port, service, or product matches Oracle database listener.",
       "Manually confirm listener restrictions and database authentication requirements.",
       "Restrict listener reachability to application hosts and apply Oracle "
       "listener hardening guidance.",
       ports=frozenset({1521}), services=frozenset({"oracle-tns"}),
       product_patterns=_product(r"\boracle\b.*\b(?:listener|tns|database)\b"), protocols=_TCP),
    _r("DS-COUCHDB", "data-store", 90,
       "Port or product matches Apache CouchDB, a document data store.",
       "Manually confirm the admin party/authentication setup on the HTTP API.",
       "Create an admin user and require authentication on all databases.",
       ports=frozenset({5984}),
        product_patterns=_product(r"\bcouchdb\b"), protocols=_TCP),
    _r("DS-CASSANDRA", "data-store", 90,
       "Port or product matches Apache Cassandra.",
       "Manually confirm the authenticator and encryption settings with the owner.",
       "Enable the password authenticator and internode TLS; restrict ports "
       "to cluster/application hosts.",
       ports=frozenset({9042, 9160}), product_patterns=_product(r"\bcassandra\b"), protocols=_TCP),
    _r("DS-MEMCACHED", "data-store", 90,
       "Port or product matches memcached, a cache that trusts its network. "
        "memcached over UDP has been used for reflection/amplification, so "
        "UDP exposure is especially sensitive.",
       "Manually confirm memcached is not reachable from untrusted networks.",
       "Bind memcached to localhost or a private interface; it has no "
       "built-in authentication in typical deployments.",
       ports=frozenset({11211}), services=frozenset({"memcached"}),
       product_patterns=_product(r"\bmemcached\b"), protocols=_TCP_UDP),
    _r("DS-CLICKHOUSE", "data-store", 90,
       "Port or product matches ClickHouse, an analytics data store.",
       "Manually confirm HTTP/native interface authentication and bind address.",
       "Require authentication and restrict the interfaces to trusted hosts.",
       ports=frozenset({8123}),
        product_patterns=_product(r"\bclickhouse\b"), protocols=_TCP),
    _r("DS-NEO4J", "data-store", 85,
       "Port or product matches Neo4j, a graph database.",
       "Manually confirm database authentication and TLS on the Bolt port.",
       "Keep the default password changed, require authentication, and "
       "restrict Bolt/HTTP to application hosts.",
       ports=frozenset({7474, 7687}),
        product_patterns=_product(r"\bneo4j\b"), protocols=_TCP),
    _r("DS-INFLUXDB", "data-store", 85,
       "Port or product matches InfluxDB, a time-series data store.",
       "Manually confirm API tokens/authentication are enforced.",
       "Enable authentication and restrict the API port to collectors and dashboards.",
       ports=frozenset({8086}),
        product_patterns=_product(r"\binfluxdb\b"), protocols=_TCP),
    _r("DS-SOLR", "data-store", 85,
       "Port or product matches Apache Solr, a search index service.",
       "Manually confirm Solr authentication and whether the admin UI is exposed.",
       "Enable Solr security (authentication/authorisation) or bind to a private network.",
       ports=frozenset({8983}),
        product_patterns=_product(r"\bsolr\b"), protocols=_TCP),
    _r("DS-KAFKA", "data-store", 85,
       "Port or product matches Apache Kafka, a streaming/data platform.",
       "Manually confirm client authentication and listener configuration.",
       "Require SASL/TLS on listeners and restrict broker ports to producers/consumers.",
       ports=frozenset({9092}), services=frozenset({"kafka"}),
       product_patterns=_product(r"\bkafka\b"), protocols=_TCP),
    # --- remote management --------------------------------------------------
    _r("RM-IPMI", "remote-management", 95,
       "Port or product matches IPMI/BMC out-of-band management.",
       "Manually confirm BMC credentials were changed from defaults and the "
       "interface sits on a management network, with the owner.",
       "Move BMC interfaces to a dedicated management network, enforce "
       "strong unique credentials, and restrict access to a jump host.",
       ports=frozenset({623}), services=frozenset({"ipmi"}),
       product_patterns=_product(r"\bipmi\b", r"\bibm\b.*\bbmc\b"),
       protocols=frozenset({"udp"})),
    _r("RM-RDP", "remote-management", 90,
       "Port, service, or product matches Remote Desktop Protocol (RDP).",
       "Manually confirm NLA, account lockout, and that RDP is not directly "
       "reachable from untrusted networks.",
       "Put RDP behind a VPN/jump host, require NLA and MFA, and restrict "
       "the port to admin networks.",
       ports=frozenset({3389}), services=frozenset({"ms-wbt-server", "rdp"}),
       product_patterns=_product(r"\bremote desktop\b", r"\brdp\b",
             r"\bterminal services\b"), protocols=_TCP_UDP),
    _r("RM-VNC", "remote-management", 90,
       "Port, service, or product matches VNC remote framebuffer access.",
       "Manually confirm VNC authentication strength and whether a tunnel is required.",
       "Tunnel VNC over SSH/VPN, require strong authentication, and restrict "
       "the port to management hosts.",
       port_ranges=((5900, 5909),), services=frozenset({"vnc", "rfb"}),
       product_patterns=_product(r"\bvnc\b", r"\brealvnc\b", r"\btightvnc\b"), protocols=_TCP),
    _r("RM-WINRM", "remote-management", 85,
       "Port matches WinRM remote management (HTTP or HTTPS).",
       "Manually confirm authentication, HTTPS or message encryption, and "
       "which hosts may call WinRM.",
       "Prefer the HTTPS listener (5986) with valid certs and restrict "
       "WinRM to management hosts.",
       ports=frozenset({5985, 5986}), http_ports=frozenset({5985, 5986}),
        services=frozenset({"winrm"}),
       product_patterns=_product(r"\bwinrm\b"), protocols=_TCP),
    _r("RM-X11", "remote-management", 80,
       "Port matches X11 display access, which grants keyboard/screen control.",
       "Manually confirm X11 access controls and whether X forwarding is needed.",
       "Disable direct X11 TCP listening; use SSH X11 forwarding instead.",
       port_ranges=((6000, 6009),), services=frozenset({"x11"}), protocols=_TCP),
    _r("RM-SSH", "remote-management", 50,
       "Port, service, or product matches SSH remote administration.",
       "Manually confirm key-based login policy, root-login setting, and "
       "source restrictions with the owner (review config/logs, not password guesses).",
       "Prefer key-only authentication, disable direct root login, and "
       "restrict SSH sources where practical.",
       ports=frozenset({22}), services=frozenset({"ssh"}),
       product_patterns=_product(r"\bopenssh\b", r"\bssh\b"), protocols=_TCP),
    _r("RM-TELNET", "remote-management", 85,
       "Telnet provides remote login administration in cleartext.",
       "Manually confirm Telnet is required; credentials cross the network "
       "unencrypted.",
       "Replace Telnet with SSH and disable the Telnet service.",
       ports=frozenset({23}), services=frozenset({"telnet"}),
       product_patterns=_product(r"\btelnet\b"), protocols=_TCP),
    # --- directory / network services --------------------------------------
    _r("DN-LDAP", "directory-network", 70,
       "Port, service, or product matches LDAP/Active Directory directory access.",
       "Manually confirm bind requirements, signing/encryption, and which "
       "hosts may query the directory.",
       "Require LDAPS or StartTLS plus LDAP signing, and restrict directory "
       "ports to application/domain hosts.",
       ports=frozenset({389, 636, 3268, 3269}),
       services=frozenset({"ldap", "ldaps"}),
       product_patterns=_product(r"\bldap\b"), protocols=_TCP_UDP),
    _r("DN-KERBEROS", "directory-network", 65,
       "Port matches Kerberos authentication service.",
       "Manually confirm KDC exposure is limited to domain members.",
       "Restrict Kerberos ports to domain-member networks.",
       ports=frozenset({88}), services=frozenset({"kerberos-sec", "kerberos"}),
       protocols=frozenset({"tcp", "udp"})),
    _r("DN-SNMP", "directory-network", 70,
       "Port matches SNMP network management.",
       "Manually confirm SNMP version (v3 preferred) and read/write communities "
       "with the owner; the banner does not show community strings.",
       "Use SNMPv3 with auth/privacy, disable write access unless required, "
       "and restrict sources.",
       ports=frozenset({161, 162}), services=frozenset({"snmp"}),
       product_patterns=_product(r"\bsnmp\b"), protocols=frozenset({"udp", "tcp"})),
    _r("DN-SMB", "directory-network", 75,
       "Port, service, or product matches SMB file/directory sharing.",
       "Manually confirm SMB signing and whether SMBv1 is disabled, "
       "with the owner.",
       "Require SMB signing, disable SMBv1, and restrict SMB to trusted hosts.",
       ports=frozenset({139, 445}),
       services=frozenset({"microsoft-ds", "netbios-ssn", "smb"}),
       product_patterns=_product(r"\bsmb\b", r"\bmicrosoft-ds\b", r"\bsamba\b"), protocols=_TCP),
    _r("DN-RPC", "directory-network", 65,
       "Port matches RPC services (SunRPC/msrpc) often tied to directory and file services.",
       "Manually confirm which RPC services are required and their network scope.",
       "Restrict RPC ports to hosts that need them; disable unused RPC services.",
       ports=frozenset({111, 135}), services=frozenset({"sunrpc", "msrpc", "rpcbind"}),
       product_patterns=_product(r"\brpcbind\b", r"\bmsrpc\b"), protocols=_TCP_UDP),
    _r("DN-DNS", "directory-network", 40,
       "Port matches a DNS service.",
       "Manually confirm whether this resolver should answer external queries "
       "and whether recursion is open, with the owner.",
       "Restrict recursion to trusted clients and run authoritative and "
       "resolver roles separately where possible.",
       ports=frozenset({53}), services=frozenset({"domain", "dns"}),
       product_patterns=_product(r"\bdns\b", r"(?:\bisc\s+bind\b|^\s*bind\b)",
             r"\bdnsmasq\b", r"\bunbound\b"), protocols=_TCP_UDP),
    _r("DN-DHCP", "directory-network", 40,
       "Port matches DHCP address assignment.",
       "Manually confirm this is an authorised DHCP server for the segment.",
       "Restrict DHCP to the intended segment and monitor for rogue servers.",
       ports=frozenset({67, 68}), services=frozenset({"dhcp"}),
       protocols=frozenset({"udp"})),
    _r("DN-NTP", "directory-network", 30,
       "Port matches NTP time service.",
       "Manually confirm NTP mode (server/client) and source restrictions.",
       "Restrict NTP to intended clients and keep the daemon patched.",
       ports=frozenset({123}), services=frozenset({"ntp"}),
       protocols=frozenset({"udp"})),
    _r("DN-RADIUS", "directory-network", 70,
       "Port or product matches RADIUS authentication/AAA.",
       "Manually confirm RADIUS shared secrets and client allow-lists with the owner.",
       "Rotate shared secrets, restrict NAS sources, and prefer RadSec/TLS "
       "where clients support it.",
       ports=frozenset({1812, 1813}), services=frozenset({"radius", "radacct"}),
       product_patterns=_product(r"\bradius\b"), protocols=frozenset({"udp", "tcp"})),
    _r("DN-TACACS", "directory-network", 75,
       "Port or product matches TACACS+ device administration AAA.",
       "Manually confirm TACACS+ keys and device allow-lists with the owner.",
       "Rotate TACACS+ keys and restrict access to network devices/admin hosts.",
       ports=frozenset({49}), services=frozenset({"tacacs"}),
       product_patterns=_product(r"\btacacs\b"), protocols=_TCP),
    # --- cleartext / legacy -------------------------------------------------
    _r("CL-TELNET", "cleartext-legacy", 95,
       "Telnet is a cleartext legacy remote-login protocol.",
       "Manually confirm Telnet is required; it sends credentials in cleartext.",
       "Replace Telnet with SSH and disable the Telnet service.",
       ports=frozenset({23}), services=frozenset({"telnet"}),
       product_patterns=_product(r"\btelnet\b"), protocols=_TCP),
    _r("CL-RSH", "cleartext-legacy", 95,
       "Port matches legacy r-services (rsh/rlogin/rexec) with cleartext, "
       "host-trust based authentication.",
       "Manually confirm these legacy services are required and can be removed.",
       "Disable rsh/rlogin/rexec and use SSH instead.",
       ports=frozenset({512, 513, 514}),
       services=frozenset({"exec", "rexec", "login", "shell"}), protocols=_TCP),
    _r("CL-FTP", "cleartext-legacy", 80,
       "Port or product matches FTP without an observed TLS tunnel.",
       "Manually confirm whether operator accounts traverse this cleartext "
       "service, and whether anonymous login is allowed (see script evidence if present).",
       "Prefer SFTP/FTPS with valid certificates and disable anonymous FTP "
       "unless it is an intended public drop.",
       ports=frozenset({21}), services=frozenset({"ftp"}),
       product_patterns=_product(r"\bftp\b", r"\bvsftpd\b", r"\bproftpd\b"),
       protocols=_TCP, skip_if_tls=True),
    _r("CL-TFTP", "cleartext-legacy", 70,
       "Port matches TFTP, a cleartext file-transfer protocol with no authentication.",
       "Manually confirm TFTP is required and limited to the intended segment/files.",
       "Disable TFTP unless needed; if needed, restrict sources and served files.",
       ports=frozenset({69}), services=frozenset({"tftp"}),
       product_patterns=_product(r"\btftp\b"), protocols=frozenset({"udp"})),
    _r("CL-NFS", "cleartext-legacy", 75,
       "Port or product matches NFS file sharing, which commonly trusts network position.",
       "Manually confirm NFS exports, allowed client networks, and UID mapping "
       "with the owner.",
       "Restrict exports to named client hosts and prefer NFSv4 with Kerberos "
       "or a restricted private network.",
       ports=frozenset({2049}), services=frozenset({"nfs"}),
       product_patterns=_product(r"\bnfs\b"), protocols=_TCP_UDP),
    _r("CL-HTTP", "cleartext-legacy", 45,
       "Port, service, or product matches plain HTTP without an observed TLS tunnel.",
       "Manually confirm no credentials or sensitive data cross this cleartext "
       "service, and whether it should redirect to HTTPS.",
       "Serve the application over HTTPS and redirect or close the plain-HTTP listener.",
       ports=frozenset({80, 8000, 8008, 8080, 8888}),
       services=frozenset({"http", "http-proxy"}), protocols=_TCP, skip_if_tls=True),
    _r("CL-POP3", "cleartext-legacy", 70,
       "POP3 appears without an observed TLS tunnel; mail retrieval may be cleartext.",
       "Manually confirm POP3 clients use POP3S or STARTTLS/STLS.",
       "Prefer POP3S (995) or IMAPS and disable cleartext POP3 where unused.",
       ports=frozenset({110}), services=frozenset({"pop3"}), protocols=_TCP, skip_if_tls=True),
    _r("CL-IMAP", "cleartext-legacy", 65,
       "IMAP appears without an observed TLS tunnel; mailbox access may be cleartext.",
       "Manually confirm clients use IMAPS or STARTTLS.",
       "Prefer IMAPS (993) and disable cleartext IMAP where unused.",
       ports=frozenset({143}), services=frozenset({"imap"}), protocols=_TCP, skip_if_tls=True),
    _r("CL-LDAP", "cleartext-legacy", 60,
       "Plain LDAP (389) can expose binds and queries if StartTLS/signing is not enforced.",
       "Manually confirm StartTLS and signing are required by the directory.",
       "Require StartTLS or LDAPS and LDAP signing/sealing.",
       ports=frozenset({389}), services=frozenset({"ldap"}), protocols=_TCP_UDP, skip_if_tls=True),
    _r("CL-SMTP", "cleartext-legacy", 35,
       "SMTP mail transfer port; content may cross networks in cleartext "
       "unless STARTTLS is enforced.",
       "Manually confirm STARTTLS policy and relay restrictions with the mail owner.",
       "Enforce STARTTLS where partners support it and restrict open relaying.",
       ports=frozenset({25, 587}), services=frozenset({"smtp", "submission"}),
        protocols=_TCP, skip_if_tls=True),
    _r("CL-FINGER", "cleartext-legacy", 65,
       "Port matches the legacy Finger service, which discloses user information.",
       "Manually confirm Finger is required; it commonly serves no modern purpose.",
       "Disable the Finger service.",
       ports=frozenset({79}), services=frozenset({"finger"}), protocols=_TCP),
    # --- web / generic ------------------------------------------------------
    _r("WEB-HTTPS", "web", 20,
       "Port or service matches HTTPS; identify the application behind it manually.",
       "Manually identify the application and confirm it belongs in this queue "
       "after higher-priority services have been checked.",
       "Ensure the certificate and application are maintained; no action "
       "from the banner alone.",
       ports=frozenset({443, 8443}), services=frozenset({"https"}), protocols=_TCP),
)

_TLS_FALLBACK = Rule(
    id="TLS-SERVICE", category="web", base_score=20,
    reason="Service answers over TLS (tunnel attribute in the scan); identify "
           "the application manually.",
    check="Manually identify the application and prioritise it after stronger matches.",
    remediation="Ensure the certificate and application are maintained.",
)
_OTHER_FALLBACK = Rule(
    id="OTHER-SERVICE", category="other", base_score=10,
    reason="No rule matched the observed port/service; kept in the queue so "
           "nothing open is silently dropped.",
    check="Manually confirm what service this is and whether it belongs here.",
    remediation="Document the service purpose and owner; reconsider exposure.",
)

# Fallback rows a queue item can carry as its primary rule. They are not
# part of RULES/effective_rules (--list-rules stays the match table), but
# --explain resolves them so an id copied from queue output works.
FALLBACK_RULES: tuple[Rule, ...] = (_TLS_FALLBACK, _OTHER_FALLBACK)


@dataclass
class QueueItem:
    priority: str
    score: int
    category: str
    primary_rule: str
    rule_ids: tuple[str, ...]
    host: str
    hostnames: tuple[str, ...]
    subnet: str
    port: int
    protocol: str
    state: str
    service_name: str
    product: str
    version: str
    extrainfo: str
    tunnel: str
    context: str
    context_source: str
    context_detail: str
    reason: str
    manual_check: str
    remediation: str
    evidence: str
    sources: tuple[str, ...]
    scripts: tuple[dict[str, str], ...]
    seen_count: int = 1
    baseline_status: str = ""
    baseline_priority: str = ""
    baseline_score: int | None = None

    def to_dict(self) -> dict[str, object]:
        payload = {
            "priority": self.priority,
            "score": self.score,
            "category": self.category,
            "primary_rule": self.primary_rule,
            "rule_ids": list(self.rule_ids),
            "matched_rules": list(self.rule_ids),
            "host": self.host,
            "hostnames": list(self.hostnames),
            "subnet": self.subnet,
            "port": self.port,
            "protocol": self.protocol,
            "state": self.state,
            "service": self.service_name,
            "product": self.product,
            "version": self.version,
            "extrainfo": self.extrainfo,
            "tunnel": self.tunnel,
            "context": self.context,
            "context_source": self.context_source,
            "context_detail": self.context_detail,
            "reason": self.reason,
            "manual_check": self.manual_check,
            "remediation": self.remediation,
            "evidence": self.evidence,
            "sources": list(self.sources),
            "scripts": list(self.scripts),
            "seen_count": self.seen_count,
        }
        if self.baseline_status:
            payload["baseline_status"] = self.baseline_status
            payload["baseline_priority"] = self.baseline_priority or None
            payload["baseline_score"] = self.baseline_score
        return payload


def classify_address(ip_text: str) -> tuple[str, str]:
    """Return (context, detail) for an address when no context was given."""
    try:
        addr = ipaddress.ip_address(ip_text)
    except ValueError:
        return "unknown", "host address is not an IP literal; context unknown"
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    if addr.is_loopback:
        return "internal", "loopback address"
    if addr.is_link_local:
        return "internal", "link-local address"
    if any(addr in net for net in _DOC_NETWORKS):
        return (
            "internal",
            "documentation range address (assumed internal; no --context given; "
            "pass --external if this range stands in for a public estate)",
        )
    if addr.is_multicast or addr.is_unspecified:
        return (
            "unknown",
            "multicast or unspecified address (context unknown; "
            "pass --context if needed)",
        )
    if addr.is_global:
        return "external", "public address (assumed external; no --context given)"
    return "internal", "non-public address (assumed internal; no --context given)"


def effective_context(svc: ServiceObs, setting: str) -> tuple[str, str, str]:
    setting = (setting or "auto").strip().lower()
    if setting in {"external", "internal"}:
        return setting, "command line", f"context set explicitly with --context {setting}"
    context, detail = classify_address(svc.ip)
    return context, "assumed from address", detail


def subnet_label(ip_text: str) -> str:
    try:
        addr = ipaddress.ip_address(ip_text)
    except ValueError:
        return "unknown"
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    prefix = 24 if addr.version == 4 else 64
    return str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False))


def _priority_for(score: int) -> str:
    if score >= 90:
        return "P1"
    if score >= 65:
        return "P2"
    if score >= 35:
        return "P3"
    return "P4"


# The only SCRIPT-* ids _script_notes can put on a queue item. --explain
# accepts exactly these, so a typo'd or bare "SCRIPT-" id stays unknown.
SCRIPT_RULE_IDS: tuple[str, ...] = (
    "SCRIPT-FTP-ANON",
    "SCRIPT-SMB-SIGNING-NOT-REQUIRED",
    "SCRIPT-SMBV1",
    "SCRIPT-SSL-WEAK-GRADE",
    "SCRIPT-VULN-LISTED",
)


def _script_notes(
    svc: ServiceObs, matched_ids: set[str]
) -> tuple[list[str], int, list[str]]:
    """Collect script-evidence rule IDs, score bonus, and extra reasons.

    Each script rule fires at most once per service. The SMB checks only
    apply when the SMB rule matched, and ftp-anon only on an FTP service
    (cleartext or FTPS), so stray script output on an unrelated service
    cannot boost the wrong queue item.
    """
    ids: list[str] = []
    reasons: list[str] = []
    bonus = 0

    if "CL-FTP" in matched_ids or (svc.service_name or "").lower() in {"ftp", "ftps"}:
        for script in svc.scripts:
            if script.id.lower() != "ftp-anon":
                continue
            if _FTP_ANON_RE.search(script.output) and not re.search(
                r"\bnot allowed\b", script.output, re.IGNORECASE
            ):
                ids.append("SCRIPT-FTP-ANON")
                reasons.append(
                    "NSE script ftp-anon reports anonymous FTP login is allowed; "
                    "confirm manually whether that is intended."
                )
                bonus += 15
                break

    if "DN-SMB" in matched_ids:
        for script in svc.scripts:
            if script.id.lower() not in _SMB_SCRIPT_IDS:
                continue
            state_text = None
            if _SMB_SIGNING_DISABLED_RE.search(script.output):
                state_text = "is disabled"
            elif _SMB_SIGNING_NOT_REQUIRED_RE.search(script.output):
                state_text = "is not required"
            if state_text is not None:
                ids.append("SCRIPT-SMB-SIGNING-NOT-REQUIRED")
                reasons.append(
                    f"NSE script {script.id.lower()} reports SMB message signing "
                    f"{state_text}; confirm manually whether requiring it "
                    "would break legacy clients."
                )
                bonus += 10
                break
        for script in svc.scripts:
            if script.id.lower() != "smb-protocols":
                continue
            if _SMB_V1_RE.search(script.output):
                ids.append("SCRIPT-SMBV1")
                reasons.append(
                    "NSE script smb-protocols lists the SMBv1 dialect "
                    "(NT LM 0.12) as offered; confirm manually whether "
                    "SMBv1 can be disabled."
                )
                bonus += 15
                break

    ssl_grades = [
        match.group(1).upper()
        for script in svc.scripts
        if script.id.lower() == "ssl-enum-ciphers"
        for match in _SSL_LEAST_STRENGTH_RE.finditer(script.output)
    ]
    if ssl_grades:
        weakest = max(ssl_grades)
        if weakest in {"D", "E", "F"}:
            ids.append("SCRIPT-SSL-WEAK-GRADE")
            reasons.append(
                "NSE script ssl-enum-ciphers reports a least cipher strength "
                f"grade of {weakest}; confirm manually whether weak ciphers "
                "can be disabled."
            )
            bonus += 10

    vuln_ids: list[str] = []
    cves: set[str] = set()
    for script in svc.scripts:
        sid = script.id.lower()
        if (
            sid == "vuln"
            or sid.startswith("vuln-")
            or "-vuln-" in sid
            or sid in _VULN_CATEGORY_SCRIPT_IDS
        ):
            if _VULN_NEGATIVE_STATE_RE.search(
                script.output
            ) and not _VULN_POSITIVE_STATE_RE.search(script.output):
                continue
            vuln_ids.append(script.id)
            cves.update(m.group(0).upper() for m in _CVE_RE.finditer(script.output))
    if vuln_ids:
        ids.append("SCRIPT-VULN-LISTED")
        cve_text = ", ".join(sorted(cves)) if cves else "no CVE identifiers in output"
        reasons.append(
            f"NSE script(s) {', '.join(sorted(set(vuln_ids)))} list findings "
            f"({cve_text}); verify applicability manually - script output is a lead, not proof."
        )
        bonus += 10
    return ids, bonus, reasons


def build_item(
    svc: ServiceObs, context_setting: str, rules: tuple[Rule, ...] = RULES
) -> QueueItem:
    matched = [rule for rule in rules if rule.matches(svc)]
    if not matched:
        is_tls = (svc.tunnel or "").lower() == "ssl"
        matched = [_TLS_FALLBACK] if is_tls else [_OTHER_FALLBACK]

    # Highest base score wins; earliest rule in the table breaks ties.
    primary = max(
        enumerate(matched), key=lambda pair: (pair[1].base_score, -pair[0])
    )[1]
    context, context_source, context_detail = effective_context(svc, context_setting)

    score = primary.base_score
    if len(matched) > 1:
        score += min(10, 5 * (len(matched) - 1))
    if context == "external" and primary.category in _SENSITIVE_CATEGORIES:
        score += 15
    elif context == "internal" and primary.category in _SENSITIVE_CATEGORIES:
        score += 5

    script_ids, script_bonus, script_reasons = _script_notes(
        svc, {rule.id for rule in matched}
    )
    score += script_bonus
    if svc.state == "open|filtered":
        score -= 15
    score = max(0, min(100, score))

    reasons = [primary.reason] + [r for r in script_reasons if r != primary.reason]
    if svc.state == "open|filtered":
        reasons.append(
            "Scan state is open|filtered (typical for UDP), so presence is "
            "not confirmed; verify manually."
        )
    if context_source == "assumed from address":
        reasons.append(f"Context assumed: {context_detail}.")

    sources = tuple(dict.fromkeys(
        ([svc.source_file] if svc.source_file else []) + list(svc.extra_sources)
    ))
    return QueueItem(
        priority=_priority_for(score),
        score=score,
        category=primary.category,
        primary_rule=primary.id,
        rule_ids=tuple([r.id for r in matched] + script_ids),
        host=svc.ip,
        hostnames=svc.hostnames,
        subnet=subnet_label(svc.ip),
        port=svc.port,
        protocol=svc.protocol,
        state=svc.state,
        service_name=svc.service_name,
        product=svc.product,
        version=svc.version,
        extrainfo=svc.extrainfo,
        tunnel=svc.tunnel,
        context=context,
        context_source=context_source,
        context_detail=context_detail,
        reason=" ".join(reasons),
        manual_check=primary.check,
        remediation=primary.remediation,
        evidence=svc.evidence_label(),
        sources=sources,
        scripts=tuple({"id": s.id, "output": s.output} for s in svc.scripts),
        seen_count=svc.seen_count,
    )


def build_queue(
    services: list[ServiceObs],
    context_setting: str = "auto",
    rules: tuple[Rule, ...] = RULES,
) -> list[QueueItem]:
    """Build one queue item per deduped service, highest priority first."""
    items = [build_item(svc, context_setting, rules) for svc in services]

    def host_key(item: QueueItem) -> tuple[int, int, str]:
        try:
            addr = ipaddress.ip_address(item.host)
            return (addr.version, int(addr), "")
        except ValueError:
            return (99, 0, item.host.lower())

    items.sort(key=lambda i: (-i.score, host_key(i), i.port, i.protocol))
    return items


# --- user-supplied rule files ----------------------------------------------
# A rules file is a JSON list of rule objects (or {"rules": [...]}). Each
# object uses the same fields as the built-in table: id, category, score,
# reason, check, fix, and optional ports, port_ranges, http_ports, services,
# product_patterns, protocols, skip_if_tls. Aliases base_score, manual_check
# and remediation are accepted for the score/check/fix fields. A rule whose
# id matches a built-in rule replaces it; any other id is added.

_RULE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_RULE_FIELDS = {
    "id", "category", "score", "base_score", "reason", "check", "manual_check",
    "fix", "remediation", "ports", "port_ranges", "http_ports", "services",
    "product_patterns", "protocols", "skip_if_tls",
}
_RULE_PROTOCOLS = {"tcp", "udp", "sctp"}


class RuleFileError(ValueError):
    """A --rules file cannot be read or fails validation."""


def _nesting_too_deep(value: object, limit: int = 100) -> bool:
    """Iterative depth check for decoded JSON (no recursion)."""
    stack: list[tuple[object, int]] = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        if depth > limit:
            return True
        if isinstance(item, dict):
            stack.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            stack.extend((child, depth + 1) for child in item)
    return False


def rule_to_dict(rule: Rule) -> dict:
    return {
        "id": rule.id,
        "category": rule.category,
        "score": rule.base_score,
        "reason": rule.reason,
        "check": rule.check,
        "fix": rule.remediation,
        "ports": sorted(rule.ports),
        "port_ranges": [list(pair) for pair in rule.port_ranges],
        "http_ports": sorted(rule.http_ports),
        "services": sorted(rule.services),
        "product_patterns": [pattern.pattern for pattern in rule.product_patterns],
        "protocols": sorted(rule.protocols) if rule.protocols is not None else None,
        "skip_if_tls": rule.skip_if_tls,
    }


def _rule_text(entry: dict, names: tuple[str, ...], where: str) -> str:
    for name in names:
        if name in entry:
            value = entry[name]
            if not isinstance(value, str) or not " ".join(value.split()):
                raise RuleFileError(f"{where}: field {name!r} must be a non-empty string")
            return " ".join(value.split())
    raise RuleFileError(f"{where}: missing required field {names[0]!r}")


def _rule_ports(entry: dict, name: str, where: str) -> frozenset[int]:
    value = entry.get(name, [])
    if not isinstance(value, list):
        raise RuleFileError(f"{where}: field {name!r} must be a list of ports")
    ports = set()
    for port in value:
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise RuleFileError(f"{where}: field {name!r} has invalid port {port!r}")
        ports.add(port)
    return frozenset(ports)


def _rule_from_entry(entry: object, where: str) -> Rule:
    if not isinstance(entry, dict):
        raise RuleFileError(f"{where}: each rule must be a JSON object")
    unknown = sorted(set(entry) - _RULE_FIELDS)
    if unknown:
        raise RuleFileError(f"{where}: unknown field(s): {', '.join(unknown)}")

    rule_id = entry.get("id")
    if not isinstance(rule_id, str) or not _RULE_ID_RE.match(rule_id.strip()):
        raise RuleFileError(f"{where}: field 'id' is missing or not a valid rule id")
    rule_id = rule_id.strip()

    category = entry.get("category")
    if category not in CATEGORIES:
        raise RuleFileError(
            f"{where}: category {category!r} is not one of: {', '.join(CATEGORIES)}"
        )

    if "score" in entry:
        score = entry["score"]
    elif "base_score" in entry:
        score = entry["base_score"]
    else:
        raise RuleFileError(f"{where}: missing required field 'score'")
    if isinstance(score, bool) or not isinstance(score, int) or not 0 <= score <= 100:
        raise RuleFileError(f"{where}: field 'score' must be an integer from 0 to 100")

    reason = _rule_text(entry, ("reason",), where)
    check = _rule_text(entry, ("check", "manual_check"), where)
    fix = _rule_text(entry, ("fix", "remediation"), where)

    ports = _rule_ports(entry, "ports", where)
    http_ports = _rule_ports(entry, "http_ports", where)

    ranges_raw = entry.get("port_ranges", [])
    if not isinstance(ranges_raw, list):
        raise RuleFileError(f"{where}: field 'port_ranges' must be a list of [low, high] pairs")
    ranges = []
    for pair in ranges_raw:
        if (
            not isinstance(pair, (list, tuple)) or len(pair) != 2
            or any(isinstance(v, bool) or not isinstance(v, int) for v in pair)
            or not 1 <= pair[0] <= pair[1] <= 65535
        ):
            raise RuleFileError(f"{where}: invalid port range {pair!r}")
        ranges.append((pair[0], pair[1]))

    services_raw = entry.get("services", [])
    if not isinstance(services_raw, list) or any(
        not isinstance(s, str) or not s.strip() for s in services_raw
    ):
        raise RuleFileError(f"{where}: field 'services' must be a list of service names")
    services = frozenset(s.strip().lower() for s in services_raw)

    patterns_raw = entry.get("product_patterns", [])
    if not isinstance(patterns_raw, list) or any(
        not isinstance(p, str) or not p for p in patterns_raw
    ):
        raise RuleFileError(f"{where}: field 'product_patterns' must be a list of regex strings")
    patterns = []
    for pattern in patterns_raw:
        try:
            patterns.append(re.compile(pattern, re.IGNORECASE))
        except re.error as exc:
            raise RuleFileError(f"{where}: invalid product pattern {pattern!r}: {exc}") from exc

    protocols_raw = entry.get("protocols")
    if protocols_raw is None:
        protocols = None
    elif isinstance(protocols_raw, list) and all(
        isinstance(p, str) and p.strip().lower() in _RULE_PROTOCOLS for p in protocols_raw
    ) and protocols_raw:
        protocols = frozenset(p.strip().lower() for p in protocols_raw)
    else:
        raise RuleFileError(
            f"{where}: field 'protocols' must be a non-empty list drawn from tcp, udp, sctp"
        )

    skip_if_tls = entry.get("skip_if_tls", False)
    if not isinstance(skip_if_tls, bool):
        raise RuleFileError(f"{where}: field 'skip_if_tls' must be true or false")

    if not (ports or http_ports or ranges or services or patterns):
        raise RuleFileError(
            f"{where}: rule {rule_id!r} has nothing to match on; give it at "
            "least one of ports, port_ranges, http_ports, services, product_patterns"
        )

    return Rule(
        id=rule_id, category=category, base_score=score, reason=reason,
        check=check, remediation=fix, ports=ports,
        port_ranges=tuple(ranges), http_ports=http_ports, services=services,
        product_patterns=tuple(patterns), protocols=protocols,
        skip_if_tls=skip_if_tls,
    )


def load_rules_files(paths) -> list[Rule]:
    """Load and validate every --rules file, in the order given."""
    rules: list[Rule] = []
    seen: dict[str, str] = {}
    for path_text in paths or []:
        path = Path(path_text)
        try:
            text = path.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeError) as exc:
            raise RuleFileError(f"cannot read rules file {path_text!r}: {exc}") from exc
        try:
            data = json.loads(text)
        except (json.JSONDecodeError, ValueError, RecursionError) as exc:
            raise RuleFileError(f"{path_text}: not valid JSON ({exc})") from exc
        # Decoder depth limits differ by platform. Reject deep input
        # before validation formats values with repr(), which recurses.
        if _nesting_too_deep(data):
            raise RuleFileError(f"{path_text}: not valid JSON (nesting too deep)")
        if isinstance(data, dict) and isinstance(data.get("rules"), list):
            entries = data["rules"]
        elif isinstance(data, list):
            entries = data
        else:
            raise RuleFileError(
                f"{path_text}: expected a JSON list of rules or an object with a 'rules' list"
            )
        for index, entry in enumerate(entries, start=1):
            rule = _rule_from_entry(entry, f"{path_text} rule {index}")
            key = rule.id.upper()
            if key in seen:
                raise RuleFileError(
                    f"{path_text}: duplicate rule id {rule.id!r} "
                    f"(first defined in {seen[key]})"
                )
            seen[key] = str(path_text)
            rules.append(rule)
    return rules


def effective_rules(custom: list[Rule]) -> tuple[Rule, ...]:
    """Built-in table with custom rules applied: same id replaces, else appends."""
    merged = list(RULES)
    positions = {rule.id.upper(): i for i, rule in enumerate(merged)}
    for rule in custom or []:
        key = rule.id.upper()
        if key in positions:
            merged[positions[key]] = rule
        else:
            positions[key] = len(merged)
            merged.append(rule)
    return tuple(merged)
