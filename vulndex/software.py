"""Standalone software that can be looked up in NVD.

Every CPE name below returned records from the NVD API on 2026-12-31. A name that is not
in this table is reported as ``cpe_unmapped`` instead of being guessed.
"""

import re
from typing import NamedTuple, Optional

from .model import SOFTWARE
from .versions import parser_for

CHECKED = '2026-12-31'


# NVD does not list every affected version of these, so a low count says little.
INCOMPLETE = {
    # Oracle names only the releases it supports on the day of the advisory: 17.0.8, but not 17.0.2.
    **dict.fromkeys(('java', 'openjdk'), 'only_supported_releases_listed'),
    # Vulnerabilities of a distribution are recorded per package, and ESXi updates as "7.0 update_3".
    **dict.fromkeys(
        ('ubuntu', 'centos', 'debian', 'redhat', 'fedora', 'alpine', 'vmware'), 'operating_system_not_covered'
    ),
}


class Software(NamedTuple):
    name: str
    type: str
    cpes: tuple[str, ...]  # 'part:vendor:product', the usual name first
    cve_products: tuple[str, ...] = ()  # lower-case 'vendor/product' used by the publishers of CVE records
    aliases: tuple[str, ...] = ()

    def of_release(self, version: str) -> 'Software':
        """The same product with the names its issuer uses for this release line (".NET 8.0")."""
        release = '.'.join(version.split('.')[:2])
        return self._replace(cve_products=tuple(n.replace('{release}', release) for n in self.cve_products))

    @property
    def vendor(self) -> str:
        return self.cpes[0].split(':')[1]

    @property
    def product(self) -> str:
        return self.cpes[0].split(':')[2]

    def cpe_names(self, version: str) -> list[str]:
        """Complete CPE 2.3 names of one version, for the ``cpeName`` parameter of NVD."""
        update = '*'
        portable = re.fullmatch(r'(\d[\d.]*)(p\d+)', version) if self.name == 'openssh' else None
        if portable:
            version, update = portable.groups()
        if self.name == 'minio':
            version = re.sub(r'^release\.', '', version.lower()).replace(':', '-')
        return [f'cpe:2.3:{cpe}:{_escape(version)}:{update}:*:*:*:*:*:*' for cpe in self.cpes]


def unreadable_version(software: Software, version: str) -> Optional[str]:
    """Why this version cannot be compared with advisories, or None when it can.

    Packages and banners add their own text: "1:9.2p1-2+deb12u2", "nginx/1.22.1", "1.0.2k-fips". No range
    would match, and the result would look safe. The upstream release is only suggested: a distribution
    may have fixed the vulnerabilities of that release without changing the number.
    """
    if software.name in INCOMPLETE:
        return None  # never reported as complete
    parse = parser_for(SOFTWARE, software.name)
    try:
        parse(version)
        return None
    except ValueError:
        pass
    reason = f"'{version}' is not a release number of {software.name} that advisories use"
    if software.name == 'mariadb':
        version = re.sub(r'^5\.5\.5-(?=\d)', '', version)  # sent by servers for old clients
    match = re.fullmatch(
        r'(?:\d+:)?(?:[A-Za-z][A-Za-z ]*[/_ -]?)?(v?\d+(?:\.\d+)+(?:p\d+|[a-z]{1,2}(?![a-z0-9]))?)(?:[-+~_ (].*|\.windows.*|)',
        version,
    )
    if not match or _NOT_FINAL.match(version, match.end(1)):
        return reason
    release = match.group(1)
    try:
        parse(release)
    except ValueError:
        return reason
    return (
        f'{reason}. The upstream release seems to be {release}: scan that. '
        'A distribution may have fixed some of its vulnerabilities without changing this number'
    )


# The text after the number shows that it is a prerelease, a patch level, a range or one of several versions.
_NOT_FINAL = re.compile(
    r'[-+~_ .]*[mp]\d'
    r'|.*(?<![a-z])(?:alpha|beta|rc|ea|dev|pre|preview|snapshot|milestone)(?![a-z])'
    r'|.*\s(?:or|and|to|through|until)\s'
    r'|.*(?:,\s*v?\d|\|)'
    r'|\s+[-<>=^~]',
    re.IGNORECASE,
)


def _escape(text: str) -> str:
    return re.sub(r'([^A-Za-z0-9._-])', r'\\\1', text)


def _names(text: str, separator: str = ',') -> tuple[str, ...]:
    return tuple(part.strip() for part in text.split(separator) if part.strip())


# name | type | CPE part:vendor:product, ... | vendor/product in CVE records; ... | other names, ...
_TABLE = """
docker | container_runtime | a:docker:docker, a:mobyproject:moby, a:docker:engine | moby/moby; docker/docker engine | docker-engine, docker-ce, docker-ee, moby
kubernetes | container_orchestration | a:kubernetes:kubernetes | kubernetes/kubernetes | k8s, kube
containerd | container_runtime | a:linuxfoundation:containerd | containerd/containerd |
runc | container_runtime | a:linuxfoundation:runc | opencontainers/runc |
podman | container_runtime | a:podman_project:podman | podman-container-tools/podman; containers/podman |
nginx | web_server | a:f5:nginx, a:f5:nginx_open_source, a:nginx:nginx | f5/nginx open source; nginx/nginx |
apache | web_server | a:apache:http_server | apache software foundation/apache http server | httpd, apache-httpd, apache2
caddy | web_server | a:caddyserver:caddy | caddyserver/caddy |
lighttpd | web_server | a:lighttpd:lighttpd | lighttpd/lighttpd |
tomcat | application_server | a:apache:tomcat | apache software foundation/apache tomcat | tomcat-server
postgresql | database | a:postgresql:postgresql | n/a/postgresql | postgres
mysql | database | a:oracle:mysql, a:oracle:mysql_server, a:mysql:mysql | oracle corporation/mysql server |
mariadb | database | a:mariadb:mariadb | mariadb/server; mariadb/mariadb |
redis | database | a:redis:redis, a:redislabs:redis | redis/redis |
mongodb | database | a:mongodb:mongodb | mongodb/mongodb server; mongodb inc/mongodb server; mongodb inc./mongodb server; mongodb, inc./mongodb server |
elasticsearch | search_engine | a:elastic:elasticsearch | elastic/elasticsearch |
sqlite | database | a:sqlite:sqlite | sqlite/sqlite |
couchdb | database | a:apache:couchdb | apache software foundation/apache couchdb |
nodejs | runtime | a:nodejs:node.js | nodejs/node | node, node.js
python | runtime | a:python:python | python software foundation/cpython | cpython
java | runtime | a:oracle:jdk | | jdk, oracle-jdk
openjdk | runtime | a:oracle:openjdk | | openjdk8, openjdk11, openjdk17
golang | runtime | a:golang:go | | go, go-lang
ruby | runtime | a:ruby-lang:ruby | ruby-lang/ruby |
php | runtime | a:php:php | php group/php; php/php |
perl | runtime | a:perl:perl | perl/perl |
rust | runtime | a:rust-lang:rust | rust-lang/rust |
dotnet | runtime | a:microsoft:.net | microsoft/.net {release}; microsoft/.net {release} runtime; microsoft/.net {release} installed on linux; microsoft/.net {release} installed on mac os; microsoft/.net {release} installed on windows | .net, dotnet-core
ubuntu | operating_system | o:canonical:ubuntu_linux | | ubuntu-linux
centos | operating_system | o:centos:centos | | centos-linux, centos-stream
debian | operating_system | o:debian:debian_linux | | debian-linux
redhat | operating_system | o:redhat:enterprise_linux | | rhel, red-hat-enterprise-linux
fedora | operating_system | o:fedoraproject:fedora | |
alpine | operating_system | o:alpinelinux:alpine_linux | | alpine-linux
macos | operating_system | o:apple:macos | | mac-os, osx
openssl | crypto_library | a:openssl:openssl | openssl/openssl; openssl projects/openssl library |
openssh | security_tool | a:openbsd:openssh | openbsd/openssh | ssh, sshd
gnutls | crypto_library | a:gnu:gnutls | gnutls project/gnutls |
libressl | crypto_library | a:openbsd:libressl | openbsd/libressl; libressl/libressl |
boringssl | crypto_library | a:google:boringssl | |
git | version_control | a:git-scm:git, a:git:git | git/git |
svn | version_control | a:apache:subversion | apache software foundation/apache subversion | subversion
mercurial | version_control | a:mercurial:mercurial | mercurial/mercurial; the mercurial project/mercurial | hg
curl | network_tool | a:haxx:curl, a:haxx:libcurl | curl/curl |
wget | network_tool | a:gnu:wget | gnu/wget; gnu project/wget; gnuwget/wget |
haproxy | load_balancer | a:haproxy:haproxy | haproxy/haproxy |
envoy | proxy | a:envoyproxy:envoy | envoyproxy/envoy |
squid | proxy | a:squid-cache:squid | squid-cache/squid |
rabbitmq | message_broker | a:broadcom:rabbitmq_server, a:vmware:rabbitmq, a:pivotal_software:rabbitmq | rabbitmq/rabbitmq-server |
kafka | message_broker | a:apache:kafka | apache software foundation/apache kafka | apache-kafka
activemq | message_broker | a:apache:activemq | apache software foundation/apache activemq |
zeromq | message_library | a:zeromq:libzmq | zeromq/libzmq | libzmq
prometheus | monitoring | a:prometheus:prometheus | prometheus/prometheus |
grafana | monitoring | a:grafana:grafana | grafana/grafana oss; grafana/grafana |
jaeger | monitoring | a:linuxfoundation:jaeger | |
zabbix | monitoring | a:zabbix:zabbix | zabbix/zabbix |
istio | service_mesh | a:istio:istio | istio/istio |
linkerd | service_mesh | a:linkerd:linkerd | |
kong | api_gateway | a:konghq:kong | kong/kong gateway | kong-gateway
traefik | api_gateway | a:traefik:traefik | traefik/traefik | traefik-proxy
jenkins | ci_cd | a:jenkins:jenkins | jenkins project/jenkins |
gitlab | ci_cd | a:gitlab:gitlab | gitlab/gitlab | gitlab-ce, gitlab-ee
maven | build_tool | a:apache:maven | apache software foundation/apache maven | maven-builder
gradle | build_tool | a:gradle:gradle | gradle/gradle |
memcached | cache | a:memcached:memcached | memcached/memcached |
varnish | cache | a:varnish_cache_project:varnish_cache, a:varnish-software:varnish_cache, a:varnish-cache:varnish | varnish-software/varnish cache; varnish software/varnish cache | varnish-cache
hadoop | big_data | a:apache:hadoop | apache software foundation/apache hadoop | apache-hadoop
spark | big_data | a:apache:spark | apache software foundation/apache spark | apache-spark
flink | big_data | a:apache:flink | apache software foundation/apache flink | apache-flink
airflow | workflow_orchestration | a:apache:airflow | apache software foundation/apache airflow | apache-airflow
openmetadata | data_catalog | a:open-metadata:openmetadata | open-metadata/openmetadata | open-metadata, open_metadata
virtualbox | virtualization | a:oracle:vm_virtualbox | oracle corporation/oracle vm virtualbox; oracle corporation/vm virtualbox |
vmware | virtualization | o:vmware:esxi | | esxi, vsphere
qemu | virtualization | a:qemu:qemu | qemu/qemu |
bind | dns_server | a:isc:bind | isc/bind 9 | bind9, named
dnsmasq | dns_server | a:thekelleys:dnsmasq | dnsmasq/dnsmasq |
powerdns | dns_server | a:powerdns:authoritative | powerdns/authoritative | pdns
postfix | mail_server | a:postfix:postfix | postfix/postfix |
dovecot | mail_server | a:dovecot:dovecot | open-xchange gmbh/ox dovecot ce |
exim | mail_server | a:exim:exim | exim/exim |
samba | file_server | a:samba:samba | samba/samba |
nfs | file_server | a:linux-nfs:nfs-utils | | nfs-utils
minio | storage | a:minio:minio | minio/minio |
borg | backup | a:borgbackup:borg | borgbackup/borg | borgbackup
rsync | backup | a:samba:rsync | rsyncproject/rsync; samba/rsync; rsync/rsync |
bacula | backup | a:bacula:bacula | |
nifi | data_pipeline | a:apache:nifi | apache software foundation/apache nifi | apache-nifi, apache_nifi
nexus | repository_manager | a:sonatype:nexus | | nexus-oss, nexus2
nexus3 | repository_manager | a:sonatype:nexus_repository_manager | sonatype/nexus repository 3; sonatype/nexus repository; sonatype/nexus repository manager | nexus-repository, nexus-repository-manager, nexus_repository_manager
poetry | package_manager | a:python-poetry:poetry | python-poetry/poetry | python-poetry, python_poetry
"""


def _load() -> dict[str, Software]:
    products = {}
    for line in _TABLE.strip().splitlines():
        name, kind, cpes, records, aliases = (field.strip() for field in line.split('|'))
        products[name] = Software(name, kind, _names(cpes), _names(records, ';'), _names(aliases))
    return products


PRODUCTS = _load()
_BY_NAME = {alias: product for product in PRODUCTS.values() for alias in (product.name, *product.aliases)}


def find(name: str) -> Optional[Software]:
    """Whole names only: 'my-nginx-plugin' is not nginx."""
    return _BY_NAME.get(name.strip().lower())
