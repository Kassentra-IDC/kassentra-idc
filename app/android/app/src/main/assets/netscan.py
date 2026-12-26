# Kassentra IDC network analysis. Runs on the owner's computer as "python3 - MODE ARGS" (script on stdin).
# Standard library only; reads the local network, changes nothing. Prints one JSON object.
import json, os, re, socket, struct, subprocess, sys, time, ipaddress
from concurrent.futures import ThreadPoolExecutor

def sh(args, t=10):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=t).stdout
    except Exception:
        return ''

def route():
    out = sh(['ip', '-4', 'route', 'show', 'default'])
    m = re.search(r'default via (\S+) dev (\S+)', out)
    if not m: return None, None, None, None
    gw, dev = m.group(1), m.group(2)
    a = re.search(r'inet (\S+)', sh(['ip', '-4', '-o', 'addr', 'show', 'dev', dev]))
    cidr = a.group(1) if a else None
    mac = ''
    try: mac = open('/sys/class/net/%s/address' % dev).read().strip()
    except Exception: pass
    return gw, dev, cidr, mac

def neigh(dev):
    res = {}
    for l in sh(['ip', '-4', 'neigh', 'show', 'dev', dev]).splitlines():
        p = l.split()
        if len(p) >= 3 and 'lladdr' in p:
            res[p[0]] = (p[p.index('lladdr') + 1].lower(), p[-1])
    return res

def ping1(ip):
    return subprocess.call(['ping', '-c', '1', '-W', '1', '-n', '-q', ip], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4) == 0

def rdns(ip):
    try:
        n = socket.gethostbyaddr(ip)[0]
        return '' if n == ip or n.lower().startswith('unknow') else n
    except Exception:
        return ''

def netbios(ip):
    q = struct.pack('>HHHHHH', 0x1234, 0, 1, 0, 0, 0) + b'\x20' + b'CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' + b'\x00' + struct.pack('>HH', 0x21, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(0.8)
    try:
        s.sendto(q, (ip, 137)); d, _ = s.recvfrom(1024)
        n = d[56]
        for i in range(n):
            e = d[57 + i * 18: 57 + i * 18 + 18]
            name, flags = e[:15].decode('ascii', 'replace').strip(), e[16]
            if e[15] == 0 and not (flags & 0x80): return name
    except Exception:
        pass
    finally:
        s.close()
    return ''

def mdns(ip):
    rev = '.'.join(reversed(ip.split('.'))) + '.in-addr.arpa'
    q = struct.pack('>HHHHHH', 0, 0, 1, 0, 0, 0)
    for part in rev.split('.'): q += bytes([len(part)]) + part.encode()
    q += b'\x00' + struct.pack('>HH', 12, 0x8001)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(0.8)
    try:
        s.sendto(q, (ip, 5353)); d, _ = s.recvfrom(2048)
        m = re.findall(rb'([A-Za-z0-9\-]{2,63})\x05local\x00', d)
        if m: return m[0].decode()
    except Exception:
        pass
    finally:
        s.close()
    return ''

def names(ip):
    return {'dns': rdns(ip), 'nb': netbios(ip), 'mdns': mdns(ip)}

def scan():
    gw, dev, cidr, mymac = route()
    if not dev: return {'error': 'no_route'}
    net = ipaddress.ip_interface(cidr).network
    hosts = [str(h) for h in net.hosts()]
    if len(hosts) > 1024: hosts = [str(h) for h in ipaddress.ip_interface(cidr).network.supernet(new_prefix=max(net.prefixlen, 22)).hosts()][:1024]
    me = cidr.split('/')[0]
    with ThreadPoolExecutor(64) as ex: alive = dict(zip(hosts, ex.map(ping1, hosts)))
    nb = neigh(dev)
    ips = sorted(({ip for ip, ok in alive.items() if ok} | {ip for ip, (mac, st) in nb.items() if st not in ('FAILED', 'INCOMPLETE')}) - {me},
                 key=lambda x: tuple(int(p) for p in x.split('.')))
    with ThreadPoolExecutor(32) as ex: nm = dict(zip(ips, ex.map(names, ips)))
    devs = [{'ip': ip, 'mac': nb.get(ip, ('', ''))[0], 'up': bool(alive.get(ip)) or nb.get(ip, ('', ''))[1] == 'REACHABLE', 'state': nb.get(ip, ('', ''))[1], **nm[ip]} for ip in ips]
    return {'self': {'ip': me, 'mac': mymac, 'host': socket.gethostname()}, 'gw': gw, 'dev': dev, 'cidr': str(net), 'devices': devs, 'time': int(time.time())}

PORTS = [22, 53, 80, 139, 443, 445, 548, 554, 631, 3389, 5000, 5353, 5555, 5900, 8008, 8009, 8080, 8443, 9100, 32400, 62078]
def ports(ip):
    def one(p):
        s = socket.socket(); s.settimeout(0.8)
        try: return p if s.connect_ex((ip, p)) == 0 else None
        finally: s.close()
    with ThreadPoolExecutor(len(PORTS)) as ex: return {'open': [p for p in ex.map(one, PORTS) if p]}

def ping(ip, n=4):
    out = sh(['ping', '-c', str(n), '-W', '1', '-n', ip], n + 6)
    r = {'sent': n, 'recv': 0, 'min': None, 'avg': None, 'max': None}
    m = re.search(r'(\d+) packets transmitted, (\d+) (?:packets )?received', out)
    if m: r['sent'], r['recv'] = int(m.group(1)), int(m.group(2))
    m = re.search(r'= ([\d.]+)/([\d.]+)/([\d.]+)', out)
    if m: r['min'], r['avg'], r['max'] = (float(x) for x in m.groups())
    return r

def trace(ip):
    out = sh(['traceroute', '-n', '-w', '1', '-q', '1', '-m', '20', ip], 45) if os.path.exists('/usr/bin/traceroute') or os.path.exists('/usr/sbin/traceroute') \
        else sh(['tracepath', '-n', '-m', '20', ip], 45)
    hops = []
    for l in out.splitlines()[1:]:
        m = re.match(r'\s*(\d+):?\s+(\S+)(?:\s+([\d.]+)\s*ms)?', l)
        if m: hops.append({'n': int(m.group(1)), 'ip': '' if m.group(2) in ('*', 'no') else m.group(2), 'ms': float(m.group(3)) if m.group(3) else None})
    return {'hops': hops}

def wol(mac):
    h = re.sub(r'[^0-9a-fA-F]', '', mac)
    if len(h) != 12: return {'error': 'bad_mac'}
    pkt = b'\xff' * 6 + bytes.fromhex(h) * 16
    gw, dev, cidr, _ = route()
    bc = str(ipaddress.ip_interface(cidr).network.broadcast_address) if cidr else '255.255.255.255'
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    for _ in range(3):
        for target in (bc, '255.255.255.255'): s.sendto(pkt, (target, 9))
    s.close()
    return {'sent': True, 'to': bc}

def health():
    gw = route()[0]
    t = time.time()
    try: socket.getaddrinfo('example.com', 443); dns = round((time.time() - t) * 1000)
    except Exception: dns = None
    with ThreadPoolExecutor(3) as ex:
        a, b, c = ex.map(lambda h: ping(h, 4) if h else None, [gw, '1.1.1.1', '8.8.8.8'])
    return {'gw': gw, 'router': a, 'net1': b, 'net2': c, 'dns_ms': dns}

mode = sys.argv[1] if len(sys.argv) > 1 else 'scan'
arg = sys.argv[2] if len(sys.argv) > 2 else ''
if mode not in ('scan', 'health') and not re.fullmatch(r'[0-9A-Fa-f:.\-]{7,17}', arg):
    print(json.dumps({'error': 'bad_arg'})); sys.exit(0)
res = {'scan': lambda: scan(), 'ports': lambda: ports(arg), 'ping': lambda: ping(arg, 5), 'trace': lambda: trace(arg),
       'wol': lambda: wol(arg), 'health': lambda: health()}.get(mode, lambda: {'error': 'bad_mode'})()
print(json.dumps(res, ensure_ascii=False))
