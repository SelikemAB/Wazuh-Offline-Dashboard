#!/usr/bin/env python3
"""
wazuh_anonymise.py - replace IPs, hostnames, usernames and domains in Wazuh JSON logs
with consistent substitutes, so a sample can be shared without exposing real values.

  * The same real value always gets the same substitute, in every field and inside raw
    log text (full_log, descriptions, paths), and across runs that use the same map file.
  * Internal addresses stay internal: 10.x stays in 10/8, 172.16/12 in 172.16/12,
    192.168.x in 192.168/16, 100.64/10 in 100.64/10, link-local stays link-local.
    Public IPv4 goes to 198.18.0.0/15, public IPv6 to 2001:db8::/32 (both reserved,
    never routable). Loopback, multicast and documentation addresses are left as they are.
  * Generic account names attackers try (root, admin, oracle, postgres...) are kept so
    the sample still shows what was targeted; every other username is replaced.
    Machine accounts keep their trailing $ (DC-01$ -> HOST-003$).

Usage:
  python3 wazuh_anonymise.py ossec-alerts-21.json.gz --sample 5 --domain yourcompany.com --term yourcompany
      (a small shareable sample: up to 5 events per decoder and rule, authentication and vulnerability events only)
  python3 wazuh_anonymise.py ossec-archive-21.json.gz -o archive-21.anon.json --domain yourcompany.com
      (the whole file)

Getting a file: on the Wazuh manager, logs are in /var/ossec/logs/alerts/ and /var/ossec/logs/archives/
(YYYY/Mon/ossec-alerts-DD.json.gz, or alerts.json / archives.json for today). They are root-owned, so copy
one to your home folder with sudo first, then fetch it (Windows 10+ has scp built in):
  sudo cp /var/ossec/logs/alerts/2026/Sep/ossec-alerts-27.json.gz ~/ && sudo chown $USER ~/ossec-alerts-27.json.gz
  scp you@wazuh-manager:ossec-alerts-27.json.gz .
Run this script in the folder that holds the file, or give the full path to it.

Input: NDJSON (one event per line), a JSON array, or pretty-printed JSON; .gz is fine.
Output: NDJSON. The map file (default: wazuh-anon-map.json next to the output) turns the
substitutes back into real values. Keep it private and do not share it with the sample.
Standard library only; Python 3.8 or later.
"""
import argparse
import gzip
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sys

# ---------------------------------------------------------------- address classes
V4_INTERNAL = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '169.254.0.0/16')]
V4_KEEP = [ipaddress.ip_network(n) for n in ('0.0.0.0/8', '127.0.0.0/8', '224.0.0.0/4', '240.0.0.0/4',
                                             '192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24')]
V4_PUBLIC_POOL = ipaddress.ip_network('198.18.0.0/15')
V6_ULA = ipaddress.ip_network('fc00::/7')
V6_LINK = ipaddress.ip_network('fe80::/10')
V6_KEEP = [ipaddress.ip_network(n) for n in ('::/128', '::1/128', 'ff00::/8', '2001:db8::/32')]

# ---------------------------------------------------------------- field names
# Hostname fields are matched on the end of their dotted path (so _source-wrapped exports work too).
HOST_PATHS = ['agent.name', 'manager.name', 'predecoder.hostname', 'cluster.node', 'cluster.name', 'host.name', 'host.hostname',
              'data.hostname', 'data.srchost', 'data.dsthost', 'data.win.system.computer', 'data.win.eventdata.workstationName',
              'data.win.eventdata.workstation', 'data.win.eventdata.targetServerName']
# Username fields are matched on the key name alone, at any depth (case-insensitive).
USER_KEYS = ['dstuser', 'srcuser', 'user', 'username', 'user_name', 'login', 'account', 'account_name', 'targetusername',
             'subjectusername', 'targetoutboundusername', 'teleport_user', 'teleport_username', 'teleport_login', 'principal',
             'client_principal', 'cname', 'auid_name', 'uid_name', 'euid_name']
# Windows NetBIOS domain fields, matched on the key name.
NETBIOS_KEYS = ['targetdomainname', 'subjectdomainname', 'targetoutbounddomainname', 'accountdomain', 'logondomain', 'domainname']
# Package versions and conditions can look like IPv4 addresses (10.0.17763.5936); never touch them.
SKIP_PATHS = ['data.vulnerability.package.version', 'data.vulnerability.package.condition', 'data.vulnerability.cve',
              'data.vulnerability.reference', 'data.vulnerability.references', 'data.vulnerability.scanner.reference',
              'package.version', 'vulnerability.reference', 'timestamp', '@timestamp', 'rule.id', 'rule.groups', 'decoder.name']

KEEP_USERS = {'root', 'admin', 'administrator', 'guest', 'test', 'user', 'ubuntu', 'centos', 'ec2-user', 'debian', 'pi', 'oracle',
              'postgres', 'mysql', 'www-data', 'nobody', 'daemon', 'bin', 'sys', 'sshd', 'git', 'ftp', 'ftpuser', 'support', 'operator',
              'system', 'local service', 'network service', 'anonymous logon', 'unknown', 'invalid', 'sync', 'mail', 'apache', 'nginx',
              'backup', 'monitor', 'nagios', 'zabbix', 'jenkins', 'ansible', 'vagrant', 'deploy', 'dev', 'demo', 'uucp', 'games', 'man',
              'lp', 'news', 'proxy', 'list', 'irc', 'redis', 'elasticsearch', 'hadoop', 'tomcat', 'minecraft', 'steam', 'teamspeak'}
KEEP_USER_RE = re.compile(r'^(?:dwm|umfd)-\d+$', re.I)
KEEP_HOSTS = {'localhost', 'localhost.localdomain', 'unknown', 'wazuh.manager', 'wazuh-manager', 'wazuh.indexer', 'wazuh.dashboard'}
KEEP_NETBIOS = {'nt authority', 'workgroup', 'builtin', 'window manager', 'font driver host', 'nt service'}
KEEP_DOMAINS = {'localdomain', 'local', 'localhost', 'example.com', 'example.org', 'example.net', 'invalid', 'test'}
PLACEHOLDERS = {'', '-', '--', 'n/a', 'na', 'none', 'null', '(null)', 'unknown', '?'}
SECOND_LEVEL = {'com', 'co', 'org', 'net', 'gov', 'edu', 'ac', 'mil', 'or', 'ne', 'go', 'sch'}

IPV4_RE = re.compile(r'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d]|\.\d)')
# Candidates only: any run of hex digits and colons with at least two colons. ipaddress decides what is an address,
# so times (10:02:00) and MAC addresses (00:1a:2b:3c:4d:5e) are left alone.
IPV6_RE = re.compile(r'(?<![0-9A-Za-z:.])(?=[0-9A-Fa-f]*:[0-9A-Fa-f]*:)[0-9A-Fa-f:]{2,39}(?:%[\w.]+)?(?![0-9A-Za-z:.])')
EMAIL_RE = re.compile(r'(?<![\w.+-])([\w.+-]{1,64})@((?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24})(?![\w-])')
NAME_BOUND_L = r'(?<![A-Za-z0-9_.\-$])'
NAME_BOUND_R = r'(?![A-Za-z0-9_\-])'


def base_domain(dom):
    """yourcompany.com from corp.yourcompany.com; yourcompany.com.gh from ipa.yourcompany.com.gh."""
    labels = dom.lower().strip('.').split('.')
    if len(labels) <= 2:
        return '.'.join(labels)
    if len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL:
        return '.'.join(labels[-3:])
    return '.'.join(labels[-2:])


def match_case(template, value):
    return value.upper() if template.isupper() and not template.islower() else value


class Mapper:
    def __init__(self, path, extra_internal, keep_users, keep_hosts):
        self.path = path
        self.m = {'version': 1, 'key': secrets.token_hex(32), 'ip': {}, 'host': {}, 'user': {}, 'domain': {}, 'label': {}, 'term': {}}
        if os.path.exists(path):
            with open(path, encoding='utf-8') as fh:
                loaded = json.load(fh)
            self.m.update(loaded)
        self.key = bytes.fromhex(self.m['key'])
        self.extra_internal = extra_internal
        self.keep_users = keep_users
        self.keep_hosts = keep_hosts
        self.used = set(self.m['ip'].values())
        self.kept_ips = set()
        self.seen_ips = set()
        self.stats = {'ip_internal': 0, 'ip_public': 0, 'ip_kept': 0}

    def _seen(self, key, out):
        # count each distinct address once per run, whether it was new or already in the map
        if key in self.seen_ips:
            return
        self.seen_ips.add(key)
        sub = ipaddress.ip_address(out)
        public = sub in (V4_PUBLIC_POOL if sub.version == 4 else ipaddress.ip_network('2001:db8::/32'))
        self.stats['ip_public' if public else 'ip_internal'] += 1

    def save(self):
        tmp = self.path + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as fh:
            json.dump(self.m, fh, indent=1, ensure_ascii=False, sort_keys=True)
        os.replace(tmp, self.path)

    def _h(self, kind, value):
        return int.from_bytes(hmac.new(self.key, (kind + '\0' + value).encode('utf-8'), hashlib.sha256).digest()[:16], 'big')

    def _counter(self, kind, key, fmt):
        table = self.m[kind]
        if key not in table:
            table[key] = fmt.format(len(table) + 1)
        return table[key]

    # ---- addresses
    def _alloc(self, key, net, v6):
        size, base, h = net.num_addresses, int(net.network_address), self._h('ip', key)
        for i in range(min(size, 1 << 20)):
            cand = base + (h + i) % size
            if not v6 and (cand & 0xff) in (0, 255):
                continue
            s = str(ipaddress.IPv6Address(cand) if v6 else ipaddress.IPv4Address(cand))
            if s not in self.used:
                self.used.add(s)
                return s
        raise RuntimeError('address pool %s is full' % net)

    def ip(self, text):
        raw = text
        zone = ''
        if '%' in text:
            text, zone = text.split('%', 1)
            zone = '%' + zone
        try:
            addr = ipaddress.ip_address(text)
        except ValueError:
            return raw
        if addr.version == 6 and addr.ipv4_mapped:
            return '::ffff:' + self.ip(str(addr.ipv4_mapped))
        key = str(addr)
        if key in self.m['ip']:
            self._seen(key, self.m['ip'][key])
            return self.m['ip'][key] + zone
        if addr.version == 4:
            if any(addr in n for n in V4_KEEP) or addr == ipaddress.ip_address('255.255.255.255'):
                self.stats['ip_kept'] += key not in self.kept_ips
                self.kept_ips.add(key)
                return raw
            internal = next((n for n in V4_INTERNAL if addr in n), None)
            if internal is None and any(addr in n for n in self.extra_internal):
                internal = ipaddress.ip_network('172.16.0.0/12')
            target, v6 = (internal, False) if internal else (V4_PUBLIC_POOL, False)
        else:
            if any(addr in n for n in V6_KEEP):
                self.stats['ip_kept'] += key not in self.kept_ips
                self.kept_ips.add(key)
                return raw
            internal = V6_ULA if addr in V6_ULA else V6_LINK if addr in V6_LINK else None
            if internal is None and any(addr in n for n in self.extra_internal):
                internal = V6_ULA
            target = ipaddress.ip_network('fd00::/8') if internal is V6_ULA else ipaddress.ip_network('fe80::/64') if internal is V6_LINK else ipaddress.ip_network('2001:db8::/32')
            v6 = True
        out = self._alloc(key, target, v6)
        self.m['ip'][key] = out
        self._seen(key, out)
        return out + zone

    # ---- names
    def domain(self, dom):
        low = dom.lower().strip('.')
        if not low or low in KEEP_DOMAINS:
            return dom
        return match_case(dom, self._counter('domain', low, 'domain{:02d}.example'))

    def label(self, lab):
        return match_case(lab, self._counter('label', lab.lower(), 'zone{:02d}'))

    def known_domain_suffix(self, fqdn_low):
        best = None
        for d in self.m['domain']:
            if fqdn_low == d or fqdn_low.endswith('.' + d):
                if best is None or len(d) > len(best):
                    best = d
        return best

    def host(self, name):
        if not isinstance(name, str):
            return name
        s = name.strip()
        low = s.lower()
        if low in PLACEHOLDERS or low in KEEP_HOSTS or low in self.keep_hosts:
            return name
        if IPV4_RE.fullmatch(s) or (':' in s and IPV6_RE.fullmatch(s)):
            return self.ip(s)
        if '.' in s:
            labels = s.split('.')
            dom = self.known_domain_suffix(low)
            if dom is None:
                rest = '.'.join(labels[1:])
                if rest.lower() in KEEP_DOMAINS:
                    return match_case(s, self._counter('host', labels[0].lower(), 'host-{:03d}')) + '.' + rest
                self.register_domain(rest)
                dom = self.known_domain_suffix(low)
            nd = len(dom.split('.'))
            prefix = labels[:len(labels) - nd]
            if not prefix:
                return self.domain(s)
            out = [match_case(prefix[0], self._counter('host', prefix[0].lower(), 'host-{:03d}'))] + [self.label(x) for x in prefix[1:]]
            return '.'.join(out) + '.' + self.domain('.'.join(labels[len(labels) - nd:]))
        return match_case(s, self._counter('host', low, 'host-{:03d}'))

    def netbios(self, name):
        low = name.lower()
        if not low or low in KEEP_NETBIOS or low in PLACEHOLDERS:
            return name
        return self._counter('domain', 'netbios:' + low, 'DOMAIN{:02d}')

    def user(self, name):
        if not isinstance(name, str):
            return name
        s = name.strip()
        low = s.lower()
        if low in PLACEHOLDERS or s.isdigit():
            return name
        if '\\' in s:
            d, u = s.split('\\', 1)
            return self.netbios(d) + '\\' + self.user(u)
        if '@' in s:
            u, d = s.rsplit('@', 1)
            return self.user(u) + '@' + (self.host(d) if '.' in d else self.host(d))
        if low in KEEP_USERS or low in self.keep_users or KEEP_USER_RE.match(s):
            return name
        if s.endswith('$') and len(s) > 1:
            return self.host(s[:-1]) + '$'
        if IPV4_RE.fullmatch(s):
            return self.ip(s)
        return self._counter('user', low, 'user-{:03d}')

    def term(self, t):
        return match_case(t, self._counter('term', t.lower(), 'org{:02d}'))

    def register_domain(self, dom):
        low = dom.lower().strip('.')
        if not low or low in KEEP_DOMAINS or '.' not in low:
            return
        b = base_domain(low)
        if b not in KEEP_DOMAINS:
            self.domain(b)


def email_local(mapper, local):
    low = local.lower()
    if '/' in local:
        head, tail = local.split('/', 1)
        return head + '/' + email_local(mapper, tail)
    if '.' in local and mapper.known_domain_suffix(low):
        return mapper.host(local)
    return mapper.user(local)


class Anonymiser:
    def __init__(self, mapper, host_paths, user_keys, terms):
        self.m = mapper
        self.host_paths = [p.lower() for p in host_paths]
        self.user_keys = {k.lower() for k in user_keys}
        self.skip_paths = [p.lower() for p in SKIP_PATHS]
        self.terms = terms
        self.name_re = None
        self.fqdn_re = None
        self.term_re = None

    def _is_host_path(self, path):
        return any(path == p or path.endswith('.' + p) for p in self.host_paths)

    def _is_skip(self, path):
        return any(path == p or path.endswith('.' + p) for p in self.skip_paths)

    # ---- pass 1: learn names from structured fields and from e-mail addresses anywhere
    def learn(self, obj, path=''):
        if isinstance(obj, dict):
            for k, v in obj.items():
                self.learn(v, (path + '.' + k) if path else k)
        elif isinstance(obj, list):
            for v in obj:
                self.learn(v, path)
        elif isinstance(obj, str):
            low = path.lower()
            key = low.rsplit('.', 1)[-1]
            if self._is_host_path(low):
                self.m.host(obj)
            elif key in self.user_keys:
                self.m.user(obj)
            elif key in NETBIOS_KEYS:
                self.m.netbios(obj)
            for u, d in EMAIL_RE.findall(obj):
                self.m.register_domain(d)
            for u, d in EMAIL_RE.findall(obj):
                email_local(self.m, u)
            if not self._is_skip(low):
                for ip in IPV4_RE.findall(obj):
                    self.m.ip(ip)
                for ip in IPV6_RE.findall(obj):
                    self.m.ip(ip)

    def compile(self):
        hosts = [h for h in self.m.m['host'] if len(h) >= 3]
        users = [u for u in self.m.m['user'] if len(u) >= 3]
        nbs = [k[8:] for k in self.m.m['domain'] if k.startswith('netbios:') and len(k) >= 11]
        names = sorted(set(hosts) | set(users) | set(nbs), key=len, reverse=True)
        self.name_re = re.compile(NAME_BOUND_L + '(' + '|'.join(re.escape(n) for n in names) + ')' + NAME_BOUND_R, re.I) if names else None
        doms = sorted(self.m.m['domain'].keys(), key=len, reverse=True)
        doms = [d for d in doms if not d.startswith('netbios:')]
        self.fqdn_re = re.compile(r'(?<![A-Za-z0-9-])((?:[A-Za-z0-9-]{1,63}\.)*(?:' + '|'.join(re.escape(d) for d in doms) + r'))(?![A-Za-z0-9-])', re.I) if doms else None
        nb = sorted((k[8:] for k in self.m.m['domain'] if k.startswith('netbios:')), key=len, reverse=True)
        self.netbios_re = re.compile(r'(?<![A-Za-z0-9_-])(' + '|'.join(re.escape(n) for n in nb) + r')(?=\\)', re.I) if nb else None
        for t in self.terms:
            self.m.term(t)
        ts = sorted(self.m.m['term'].keys(), key=len, reverse=True)
        self.term_re = re.compile('(' + '|'.join(re.escape(t) for t in ts) + ')', re.I) if ts else None

    def _name_sub(self, mo):
        s = mo.group(1)
        low = s.lower()
        if low in self.m.m['host']:
            return match_case(s, self.m.m['host'][low])
        if low in self.m.m['user']:
            return self.m.m['user'][low]
        return self.m.m['domain'].get('netbios:' + low, s)

    def text(self, s):
        s = IPV4_RE.sub(lambda mo: self.m.ip(mo.group(0)), s)
        if ':' in s:
            s = IPV6_RE.sub(lambda mo: self.m.ip(mo.group(0)), s)
        if '@' in s:
            s = EMAIL_RE.sub(lambda mo: email_local(self.m, mo.group(1)) + '@' + self.m.host(mo.group(2)), s)
        if self.fqdn_re is not None:
            s = self.fqdn_re.sub(lambda mo: self.m.host(mo.group(1)), s)
        if self.netbios_re is not None and '\\' in s:
            s = self.netbios_re.sub(lambda mo: self.m.netbios(mo.group(1)), s)
        if self.name_re is not None:
            s = self.name_re.sub(self._name_sub, s)
        if self.term_re is not None:
            s = self.term_re.sub(lambda mo: self.m.term(mo.group(1)), s)
        return s

    # ---- pass 2: rewrite
    def rewrite(self, obj, path=''):
        if isinstance(obj, dict):
            return {k: self.rewrite(v, (path + '.' + k) if path else k) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.rewrite(v, path) for v in obj]
        if isinstance(obj, str):
            low = path.lower()
            if self._is_skip(low):
                return obj
            key = low.rsplit('.', 1)[-1]
            if self._is_host_path(low):
                return self.m.host(obj)
            if key in self.user_keys:
                return self.m.user(obj)
            if key in NETBIOS_KEYS:
                return self.m.netbios(obj)
            return self.text(obj)
        return obj


# ---------------------------------------------------------------- input
def open_text(path):
    with open(path, 'rb') as fh:
        magic = fh.read(2)
    if magic == b'\x1f\x8b':
        return gzip.open(path, 'rt', encoding='utf-8', errors='replace')
    return open(path, 'r', encoding='utf-8', errors='replace')


def events(path, bad):
    """Yields events from NDJSON, a JSON array, an indexer search response or concatenated JSON."""
    with open_text(path) as fh:
        head = fh.read(4096)
        rest_is_lines = True
        stripped = head.lstrip('﻿ \t\r\n')
        if stripped.startswith('['):
            rest_is_lines = False
        elif stripped.startswith('{'):
            first = stripped.split('\n', 1)[0].strip()
            try:
                json.loads(first)
            except ValueError:
                rest_is_lines = False
        if rest_is_lines:
            buf = head
            for chunk in iter(lambda: fh.read(1 << 20), ''):
                buf += chunk
                lines = buf.split('\n')
                buf = lines.pop()
                for line in lines:
                    yield from parse_line(line, bad)
            if buf.strip():
                yield from parse_line(buf, bad)
            return
        text = (head + fh.read()).lstrip('﻿')
    dec, i, n = json.JSONDecoder(), 0, len(text)
    while i < n:
        while i < n and text[i] in ' \t\r\n,':
            i += 1
        if i >= n:
            break
        try:
            obj, i = dec.raw_decode(text, i)
        except ValueError:
            bad[0] += 1
            break
        yield from unwrap(obj)


def parse_line(line, bad):
    line = line.strip().lstrip('﻿')
    if not line:
        return
    try:
        obj = json.loads(line)
    except ValueError:
        bad[0] += 1
        return
    yield from unwrap(obj)


def unwrap(obj):
    if isinstance(obj, list):
        for x in obj:
            yield from unwrap(x)
    elif isinstance(obj, dict) and isinstance(obj.get('hits'), dict) and isinstance(obj['hits'].get('hits'), list):
        for x in obj['hits']['hits']:
            yield from unwrap(x)
    elif isinstance(obj, dict):
        yield obj


# ---------------------------------------------------------------- sampling
def _src(ev):
    return ev['_source'] if isinstance(ev.get('_source'), dict) else ev


def sample_key(ev):
    """Group used by --sample, or None for events the dashboard does not use."""
    src = _src(ev)
    rule = src.get('rule') if isinstance(src.get('rule'), dict) else {}
    groups = rule.get('groups') if isinstance(rule.get('groups'), list) else []
    data = src.get('data') if isinstance(src.get('data'), dict) else {}
    dec = src.get('decoder') if isinstance(src.get('decoder'), dict) else {}
    vuln = data.get('vulnerability') if isinstance(data.get('vulnerability'), dict) else None
    if isinstance(src.get('vulnerability'), dict) and isinstance(src.get('package'), dict):
        return ('states-index', str(src['vulnerability'].get('severity', '')))
    auth = any(isinstance(g, str) and g.lower().startswith('authentication') for g in groups)
    if not auth and vuln is None and 'vulnerability-detector' not in groups:
        return None
    status = str(vuln.get('status', '')) if vuln else ''
    return (str(dec.get('name', '')), str(rule.get('id', '')), status)


def sample_plan(path, per_group):
    """Picks per_group events spread evenly through the file for each decoder, rule and vulnerability status."""
    counts, total, relevant = {}, 0, 0
    for ev in events(path, [0]):
        total += 1
        k = sample_key(ev)
        if k is None:
            continue
        relevant += 1
        counts[k] = counts.get(k, 0) + 1
    plan = {k: {(i * c) // per_group for i in range(min(per_group, c))} for k, c in counts.items()}
    return plan, total, relevant


def sampled(stream, plan):
    seen = {}
    for ev in stream:
        k = sample_key(ev)
        if k is None or k not in plan:
            continue
        i = seen.get(k, 0)
        seen[k] = i + 1
        if i in plan[k]:
            yield ev


# ---------------------------------------------------------------- leak check
def leak_check(out_path, mapper, anon):
    originals = []
    for h in mapper.m['host']:
        if len(h) >= 3:
            originals.append(('hostname', h))
    for u in mapper.m['user']:
        if len(u) >= 3:
            originals.append(('username', u))
    for d in mapper.m['domain']:
        originals.append(('domain', d[8:] if d.startswith('netbios:') else d))
    for t in mapper.m['term']:
        originals.append(('term', t))
    subs = set(mapper.m['host'].values()) | set(mapper.m['user'].values()) | set(v.lower() for v in mapper.m['domain'].values())
    found = {}
    with open(out_path, encoding='utf-8') as fh:
        data = fh.read()
    if originals:
        rx = re.compile(NAME_BOUND_L + '(' + '|'.join(re.escape(v) for _, v in sorted(originals, key=lambda x: -len(x[1]))) + ')' + NAME_BOUND_R, re.I)
        kinds = {v.lower(): k for k, v in originals}
        for mo in rx.finditer(data):
            v = mo.group(1).lower()
            if v in subs:
                continue
            found[(kinds.get(v, '?'), v)] = found.get((kinds.get(v, '?'), v), 0) + 1
    ips = set(mapper.m['ip'].keys())
    outs = set(mapper.m['ip'].values())
    for rx in (IPV4_RE, IPV6_RE):
        for mo in rx.finditer(data):
            v = mo.group(0).split('%', 1)[0]
            try:
                v = str(ipaddress.ip_address(v))
            except ValueError:
                continue
            if v in ips and v not in outs:
                found[('ip', v)] = found.get(('ip', v), 0) + 1
    return found


def main():
    ap = argparse.ArgumentParser(description='Replace IPs, hostnames, usernames and domains in Wazuh JSON logs with consistent substitutes.')
    ap.add_argument('input', help='Wazuh JSON file: NDJSON, JSON array or pretty JSON, optionally .gz')
    ap.add_argument('-o', '--output', help='output NDJSON file (default: <input>.anon.json)')
    ap.add_argument('--map', help='mapping file, reused across runs (default: wazuh-anon-map.json next to the output). Keep it private.')
    ap.add_argument('--domain', action='append', default=[], help='your own domain(s) to replace everywhere, e.g. yourcompany.com (repeatable)')
    ap.add_argument('--term', action='append', default=[], help='any other word to replace everywhere, even inside names, e.g. your company name (repeatable)')
    ap.add_argument('--internal', action='append', default=[], help='public CIDR that counts as internal for you, e.g. your VPN egress range; mapped into private space (repeatable)')
    ap.add_argument('--keep-user', action='append', default=[], help='username to leave unchanged (repeatable)')
    ap.add_argument('--keep-host', action='append', default=[], help='hostname to leave unchanged (repeatable)')
    ap.add_argument('--user-field', action='append', default=[], help='extra JSON key that holds a username, e.g. teleport_user (repeatable)')
    ap.add_argument('--host-field', action='append', default=[], help='extra dotted path that holds a hostname, e.g. data.client_host (repeatable)')
    ap.add_argument('--no-default-keep', action='store_true', help='replace generic account names such as root and admin too')
    ap.add_argument('--sample', type=int, metavar='N', help='write a small sample instead of the whole file: up to N events per decoder and rule, '
                    'spread through the file, authentication and vulnerability events only (5 is a good size to share)')
    a = ap.parse_args()

    if not os.path.isfile(a.input):
        folder = os.path.dirname(os.path.abspath(a.input))
        found_files = []
        if os.path.isdir(folder):
            for name in sorted(os.listdir(folder)):
                low = name.lower()
                if re.search(r'\.(json|ndjson|jsonl)(\.gz)?$', low) and '.anon.' not in low and name != 'wazuh-anon-map.json':
                    found_files.append(name)
        msg = ['File not found: %s' % a.input, '  (looked in %s)' % folder, '']
        if found_files:
            msg.append('Wazuh JSON files in that folder you could use instead:')
            msg += ['  ' + n for n in found_files[:20]]
            msg.append('')
            rest = [x for x in sys.argv[1:] if x != a.input]
            if a.sample is None:
                rest = ['--sample', '5'] + rest
            if not a.domain:
                rest += ['--domain', 'yourcompany.com']
            cmd = ['python3', os.path.basename(sys.argv[0]), found_files[0]] + rest
            msg.append('For example:')
            msg.append('  ' + ' '.join('"%s"' % x if ' ' in x else x for x in cmd))
        else:
            msg.append('No .json or .json.gz files are in that folder. Copy an alerts or archives file here first.')
            msg.append('On the Wazuh manager they are under /var/ossec/logs/alerts/ and /var/ossec/logs/archives/,')
            msg.append('e.g. /var/ossec/logs/alerts/2026/Sep/ossec-alerts-21.json.gz (or alerts.json for today).')
        print('\n'.join(msg))
        sys.exit(2)
    if a.sample is not None and a.sample < 1:
        sys.exit('--sample must be 1 or more.')

    out_path = a.output or (re.sub(r'(\.json)?(\.gz)?$', '', a.input) + ('.sample' if a.sample else '') + '.anon.json')
    if os.path.abspath(out_path) == os.path.abspath(a.input):
        sys.exit('The output would overwrite the input; choose another name with -o.')
    map_path = a.map or os.path.join(os.path.dirname(os.path.abspath(out_path)), 'wazuh-anon-map.json')
    try:
        extra_internal = [ipaddress.ip_network(c, strict=False) for c in a.internal]
    except ValueError as e:
        sys.exit('Bad --internal range: %s' % e)
    if a.no_default_keep:
        KEEP_USERS.clear()
    mapper = Mapper(map_path, extra_internal, {u.lower() for u in a.keep_user}, {h.lower() for h in a.keep_host})
    anon = Anonymiser(mapper, HOST_PATHS + a.host_field, USER_KEYS + a.user_field, a.term)
    for d in a.domain:
        mapper.register_domain(d)

    plan = None
    if a.sample:
        plan, total, relevant = sample_plan(a.input, a.sample)
        if not plan:
            sys.exit('No authentication or vulnerability events found in %s (%d events read), so there is nothing to sample.' % (a.input, total))

    def stream(bad_counter):
        src = events(a.input, bad_counter)
        return sampled(src, plan) if plan is not None else src

    bad = [0]
    n = 0
    for ev in stream(bad):
        anon.learn(ev)
        n += 1
    anon.compile()
    bad2 = [0]
    written = 0
    tmp = out_path + '.tmp'
    with open(tmp, 'w', encoding='utf-8', newline='\n') as out:
        for ev in stream(bad2):
            out.write(json.dumps(anon.rewrite(ev), ensure_ascii=False, separators=(',', ':')) + '\n')
            written += 1
    os.replace(tmp, out_path)
    mapper.save()

    s = mapper.stats
    if plan is not None:
        print('Sample:              %d events kept, up to %d per decoder and rule, from %d authentication and vulnerability events (%d events in the file)'
              % (written, a.sample, relevant, total))
    print('Events written:      %d  (%s)' % (written, out_path))
    if bad[0]:
        print('Skipped, not JSON:   %d line(s)' % bad[0])
    print('IP addresses:        %d internal and %d public replaced in this file, %d special kept (loopback, multicast, documentation)' % (s['ip_internal'], s['ip_public'], s['ip_kept']))
    pl = lambda n, w: '%d %s%s' % (n, w, '' if n == 1 else 's')
    print('Map totals:          %s, %s, %s, %s, %s (all runs that used this map)' % (pl(len(mapper.m['ip']), 'IP'), pl(len(mapper.m['host']), 'hostname'), pl(len(mapper.m['user']), 'username'), pl(len(mapper.m['domain']), 'domain'), pl(len(mapper.m['term']), 'term')))
    print('Map file:            %s  (private: it turns substitutes back into real values; do not share it)' % map_path)
    found = leak_check(out_path, mapper, anon)
    if found:
        print('\nWARNING: %d original value(s) still appear in the output. Check them before sharing:' % len(found))
        for (kind, v), c in sorted(found.items(), key=lambda x: -x[1])[:30]:
            print('  %-9s %-40s %d time(s)' % (kind, v, c))
        sys.exit(3)
    print('Leak check:          no original hostname, username, domain, term or IP found in the output.')
    print('\nNot covered automatically: names that never appear in a hostname or username field (for example a colleague named only in free text).'
          ' Add them with --term, then look through the output once before sharing.')


if __name__ == '__main__':
    main()
