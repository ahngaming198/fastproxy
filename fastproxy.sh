#!/usr/bin/env bash
# fastproxy: one fast SOCKS5 + HTTP proxy port for Linux.
#   sudo bash fastproxy.sh            open port 6920
#   sudo bash fastproxy.sh 8000       open another port instead
#   sudo bash fastproxy.sh uninstall  remove everything
# Tested targets: Ubuntu 22.04+ / Debian 12+
set -euo pipefail

ARG="${1:-6920}"
DIR=/etc/fastproxy
BIN=/usr/local/bin/fastproxy
NET=/usr/local/sbin/fastproxy-net
UNIT=/etc/systemd/system/fastproxy.service
SYSCTL=/etc/sysctl.d/90-fastproxy.conf

[ "$(id -u)" = 0 ] || { echo "Run with sudo/root."; exit 1; }

if [ "$ARG" = uninstall ]; then
  systemctl disable --now fastproxy 2>/dev/null || true
  rm -rf "$UNIT" "$BIN" "$NET" "$SYSCTL" /etc/modules-load.d/fastproxy.conf "$DIR"
  systemctl daemon-reload
  userdel fastproxy 2>/dev/null || true
  echo "Removed. Reboot to return the network settings to their defaults."
  exit 0
fi

PORT="$ARG"
if ! [[ "$PORT" =~ ^[0-9]{1,5}$ ]] || ((10#$PORT < 1 || 10#$PORT > 65535)); then
  echo "Bad port: $PORT"; exit 1
fi
PORT=$((10#$PORT))

if ss -Hltnp "sport = :$PORT" | grep -v '"fastproxy"' | grep -q .; then
  echo "Port $PORT is already used by another program."; exit 1
fi

echo "[1/4] Building"
if ! command -v go >/dev/null; then
  apt-get update -qq </dev/null
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends golang-go </dev/null >/dev/null
fi
SRC=$(mktemp -d)
trap 'rm -rf "$SRC"' EXIT
cat > "$SRC/main.go" <<'GO'
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var (
	errBlocked = errors.New("destination not allowed")
	users      = map[string][32]byte{}
	allowLocal = os.Getenv("FASTPROXY_ALLOW_LOCAL") == "1" // testing only
	ownIPs     atomic.Value                                // map[string]bool
	reserved   []*net.IPNet
	dialer     = net.Dialer{Timeout: 4 * time.Second, KeepAlive: 30 * time.Second, Control: checkDest}
)

var transport = &http.Transport{
	DialContext:        func(_ context.Context, _, addr string) (net.Conn, error) { return dial(addr) },
	DisableKeepAlives:  true,
	DisableCompression: true,
}

func init() {
	for _, c := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16"} {
		_, n, _ := net.ParseCIDR(c)
		reserved = append(reserved, n)
	}
}

func refreshOwnIPs() {
	m := map[string]bool{}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			m[n.IP.String()] = true
		}
	}
	ownIPs.Store(m)
}

// checkDest runs on the real IP just before connecting, so DNS tricks cannot
// be used to reach this server or its private network.
func checkDest(_, address string, _ syscall.RawConn) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if port == "25" {
		return errBlocked
	}
	if allowLocal {
		return nil
	}
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ownIPs.Load().(map[string]bool)[ip.String()] {
		return errBlocked
	}
	for _, n := range reserved {
		if n.Contains(ip) {
			return errBlocked
		}
	}
	return nil
}

// DNS answers are remembered for a minute, so repeat visits skip the lookup.
type dnsEntry struct {
	ips     []string
	expires time.Time
}

var (
	dnsMu    sync.RWMutex
	dnsCache = map[string]dnsEntry{}
)

func lookup(ctx context.Context, host string) ([]string, error) {
	if net.ParseIP(host) != nil {
		return []string{host}, nil
	}
	host = strings.ToLower(host)
	dnsMu.RLock()
	e, ok := dnsCache[host]
	dnsMu.RUnlock()
	if ok && time.Now().Before(e.expires) {
		return e.ips, nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	var v4, v6 []string
	for _, a := range addrs {
		if a.IP.To4() != nil {
			v4 = append(v4, a.IP.String())
		} else {
			v6 = append(v6, a.String())
		}
	}
	ips := append(v4, v6...) // IPv4 first: many servers have broken IPv6
	dnsMu.Lock()
	if len(dnsCache) >= 50000 {
		dnsCache = map[string]dnsEntry{}
	}
	dnsCache[host] = dnsEntry{ips, time.Now().Add(time.Minute)}
	dnsMu.Unlock()
	return ips, nil
}

func dial(addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	ips, err := lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	err = errors.New("no address")
	for _, ip := range ips {
		var c net.Conn
		if c, err = dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, port)); err == nil {
			return c, nil
		}
	}
	// Every address failed: look the name up afresh next time.
	dnsMu.Lock()
	delete(dnsCache, strings.ToLower(host))
	dnsMu.Unlock()
	return nil, err
}

// Password guessing: 20 wrong logins from one IP locks it out for 10 minutes.
type failure struct {
	n     int
	since time.Time
}

var (
	failMu sync.Mutex
	fails  = map[string]*failure{}
)

func lockedOut(ip string) bool {
	failMu.Lock()
	defer failMu.Unlock()
	f := fails[ip]
	return f != nil && f.n >= 20 && time.Since(f.since) < 10*time.Minute
}

func login(ip, user, pass string) bool {
	want, ok := users[user]
	got := sha256.Sum256([]byte(pass))
	if subtle.ConstantTimeCompare(got[:], want[:]) == 1 && ok {
		return true
	}
	failMu.Lock()
	defer failMu.Unlock()
	f := fails[ip]
	if f == nil || time.Since(f.since) > 10*time.Minute {
		f = &failure{since: time.Now()}
		fails[ip] = f
	}
	f.n++
	return false
}

func janitor() {
	for range time.Tick(time.Minute) {
		refreshOwnIPs()
		failMu.Lock()
		for ip, f := range fails {
			if time.Since(f.since) > 10*time.Minute {
				delete(fails, ip)
			}
		}
		failMu.Unlock()
		dnsMu.Lock()
		for h, e := range dnsCache {
			if time.Now().After(e.expires) {
				delete(dnsCache, h)
			}
		}
		dnsMu.Unlock()
	}
}

func handle(c *net.TCPConn) {
	defer c.Close()
	ip := c.RemoteAddr().(*net.TCPAddr).IP.String()
	if lockedOut(ip) {
		return
	}
	c.SetDeadline(time.Now().Add(20 * time.Second))
	// No more than 64 KB may be sent before the tunnel opens.
	lim := &io.LimitedReader{R: c, N: 64 << 10}
	br := bufio.NewReaderSize(lim, 4096)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 5 {
		socks5(c, br, ip)
	} else {
		httpProxy(c, br, lim, ip)
	}
}

func socks5(c *net.TCPConn, br *bufio.Reader, ip string) {
	read := func(n int) []byte {
		b := make([]byte, n)
		if _, err := io.ReadFull(br, b); err != nil {
			return nil
		}
		return b
	}
	reply := func(code byte) { c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}) }

	h := read(2)
	if h == nil {
		return
	}
	methods := read(int(h[1]))
	if methods == nil {
		return
	}
	if !strings.Contains(string(methods), "\x02") { // 2 = username/password
		c.Write([]byte{5, 0xff})
		return
	}
	c.Write([]byte{5, 2})
	if h = read(2); h == nil || h[0] != 1 {
		return
	}
	user := read(int(h[1]))
	if user == nil {
		return
	}
	n := read(1)
	if n == nil {
		return
	}
	pass := read(int(n[0]))
	if pass == nil {
		return
	}
	if !login(ip, string(user), string(pass)) {
		c.Write([]byte{1, 1})
		return
	}
	c.Write([]byte{1, 0})

	if h = read(4); h == nil || h[0] != 5 {
		return
	}
	var host []byte
	name := ""
	switch h[3] {
	case 1:
		host = read(4)
		name = net.IP(host).String()
	case 4:
		host = read(16)
		name = net.IP(host).String()
	case 3:
		if n = read(1); n == nil {
			return
		}
		host = read(int(n[0]))
		name = string(host)
	default:
		reply(8)
		return
	}
	p := read(2)
	if host == nil || p == nil {
		return
	}
	if h[1] != 1 { // only CONNECT
		reply(7)
		return
	}
	d, err := dial(net.JoinHostPort(name, strconv.Itoa(int(binary.BigEndian.Uint16(p)))))
	if err != nil {
		if errors.Is(err, errBlocked) {
			reply(2)
		} else {
			reply(5)
		}
		return
	}
	reply(0)
	tunnel(c, br, d.(*net.TCPConn))
}

func httpProxy(c *net.TCPConn, br *bufio.Reader, lim *io.LimitedReader, ip string) {
	fail := func(status, extra string) {
		io.WriteString(c, "HTTP/1.1 "+status+"\r\n"+extra+"Content-Length: 0\r\nConnection: close\r\n\r\n")
	}
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	auth := req.Header.Get("Proxy-Authorization")
	ok := false
	if len(auth) > 6 && strings.EqualFold(auth[:6], "basic ") {
		raw, _ := base64.StdEncoding.DecodeString(auth[6:])
		if i := strings.IndexByte(string(raw), ':'); i >= 0 {
			ok = login(ip, string(raw[:i]), string(raw[i+1:]))
		}
	}
	if !ok {
		fail("407 Proxy Authentication Required", "Proxy-Authenticate: Basic realm=\"proxy\"\r\n")
		return
	}
	open := func(addr string) net.Conn {
		d, err := dial(addr)
		if errors.Is(err, errBlocked) {
			fail("403 Forbidden", "")
		} else if err != nil {
			fail("502 Bad Gateway", "")
		} else {
			return d
		}
		return nil
	}
	if req.Method == http.MethodConnect {
		if d := open(req.Host); d != nil {
			io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
			tunnel(c, br, d.(*net.TCPConn))
		}
		return
	}

	// Plain http:// pages.
	if req.URL.Scheme != "http" || req.URL.Host == "" {
		fail("400 Bad Request", "")
		return
	}
	for _, v := range strings.Split(req.Header.Get("Connection"), ",") {
		if v = strings.TrimSpace(v); v != "" {
			req.Header.Del(v)
		}
	}
	for _, v := range []string{"Connection", "Proxy-Connection", "Proxy-Authorization", "Keep-Alive", "Te", "Upgrade"} {
		req.Header.Del(v)
	}
	req.RequestURI = ""
	if _, set := req.Header["User-Agent"]; !set {
		req.Header.Set("User-Agent", "") // do not add Go's own
	}
	// The upload may be larger than the handshake limit.
	lim.N = 1 << 62
	c.SetDeadline(time.Time{})
	res, err := transport.RoundTrip(req)
	if errors.Is(err, errBlocked) {
		fail("403 Forbidden", "")
		return
	} else if err != nil {
		fail("502 Bad Gateway", "")
		return
	}
	defer res.Body.Close()
	res.Header.Del("Connection")
	res.Header.Del("Keep-Alive")
	res.Close = true
	res.Write(c)
}

// tunnel joins the two connections. io.Copy between TCP sockets uses Linux
// splice(), so data moves inside the kernel without passing through this
// program's memory.
func tunnel(c *net.TCPConn, br *bufio.Reader, d *net.TCPConn) {
	defer d.Close()
	c.SetDeadline(time.Time{})
	if n := br.Buffered(); n > 0 {
		early, _ := br.Peek(n)
		if _, err := d.Write(early); err != nil {
			return
		}
	}
	go func() {
		if _, err := io.Copy(d, c); err != nil {
			d.Close()
			return
		}
		d.CloseWrite()
		// Client has left; do not hold a silent site open forever.
		d.SetReadDeadline(time.Now().Add(time.Hour))
	}()
	if _, err := io.Copy(c, d); err != nil {
		return
	}
	// The site finished; give the client a moment to finish too.
	c.CloseWrite()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	io.Copy(io.Discard, c)
}

func main() {
	log.SetFlags(0)
	if len(os.Args) != 3 {
		log.Fatal("usage: fastproxy PORT USERS_FILE")
	}
	data, err := os.ReadFile(os.Args[2])
	if err != nil {
		log.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		i := strings.IndexByte(line, ':')
		if line == "" || line[0] == '#' {
			continue
		}
		if i < 1 || len(line)-i-1 < 8 {
			log.Fatal("users file: each line must be name:password, password 8+ characters")
		}
		users[line[:i]] = sha256.Sum256([]byte(line[i+1:]))
	}
	if len(users) == 0 {
		log.Fatal("users file has no logins; refusing to run an open proxy")
	}
	refreshOwnIPs()
	go janitor()
	l, err := net.Listen("tcp", ":"+os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("listening on port %s, %d login(s)", os.Args[1], len(users))
	for {
		c, err := l.Accept()
		if err != nil {
			log.Print(err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go handle(c.(*net.TCPConn))
	}
}
GO

printf 'module fastproxy\n\ngo 1.18\n' > "$SRC/go.mod"
(cd "$SRC" && HOME="$SRC" GOCACHE="$SRC/cache" GOFLAGS=-mod=mod CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "$SRC/fastproxy" .)
install -m 755 "$SRC/fastproxy" "$BIN"

echo "[2/4] Login"
id fastproxy >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin fastproxy
install -d -m 750 -o root -g fastproxy "$DIR"
if [ ! -s "$DIR/users" ]; then
  (umask 077; echo "user1:$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')" > "$DIR/users")
fi
chown root:fastproxy "$DIR/users"
chmod 640 "$DIR/users"

echo "[3/4] Tuning Linux networking"
modprobe tcp_bbr 2>/dev/null || true
{
  if grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control; then
    echo "net.core.default_qdisc = fq"
    echo "net.ipv4.tcp_congestion_control = bbr"
  fi
  cat <<SYS
net.core.somaxconn = 65535
net.core.netdev_max_backlog = 65536
net.ipv4.tcp_max_syn_backlog = 65535
net.core.rmem_max = 67108864
net.core.wmem_max = 67108864
net.ipv4.tcp_rmem = 4096 131072 67108864
net.ipv4.tcp_wmem = 4096 65536 67108864
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_mtu_probing = 1
net.ipv4.ip_local_port_range = 10240 65535
SYS
} > "$SYSCTL"
echo tcp_bbr > /etc/modules-load.d/fastproxy.conf
sysctl -q -e -p "$SYSCTL" || echo "  (some settings are not allowed on this VPS; continuing)"

# Runs as root at every start: use every CPU core for network packets.
cat > "$NET" <<'NETEOF'
#!/usr/bin/env bash
cores=$(nproc)
dev=$(ip -4 route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n1)
queues=(/sys/class/net/"$dev"/queues/rx-*)
if [ -n "$dev" ] && [ "$cores" -gt 1 ] && [ "$cores" -le 32 ] && [ "${#queues[@]}" -lt "$cores" ]; then
  mask=$(printf '%x' $(((1 << cores) - 1)))
  echo 32768 > /proc/sys/net/core/rps_sock_flow_entries
  for q in "${queues[@]}"; do
    echo "$mask" > "$q/rps_cpus"
    echo $((32768 / ${#queues[@]})) > "$q/rps_flow_cnt"
  done
fi
# The firewall's connection table is small on small servers; a full one drops users.
ct=/proc/sys/net/netfilter/nf_conntrack_max
if [ -w "$ct" ] && [ "$(cat "$ct")" -lt 262144 ]; then echo 262144 > "$ct"; fi
exit 0
NETEOF
chmod 755 "$NET"

echo "[4/4] Opening port $PORT"
cat > "$UNIT" <<UNITEOF
[Unit]
Description=fastproxy SOCKS5/HTTP proxy port
After=network-online.target
Wants=network-online.target

[Service]
ExecStartPre=+-$NET
ExecStart=$BIN $PORT $DIR/users
User=fastproxy
Restart=always
RestartSec=2
LimitNOFILE=1048576
Nice=-10
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes

[Install]
WantedBy=multi-user.target
UNITEOF
systemctl daemon-reload
systemctl enable -q fastproxy
systemctl restart fastproxy
if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
  ufw allow "$PORT/tcp" >/dev/null
fi
sleep 1
systemctl is-active -q fastproxy || { journalctl -u fastproxy -n 20 --no-pager; exit 1; }

IP=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')
# Behind NAT the server only knows its private IP, so ask outside.
if [[ -z "$IP" || "$IP" =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.) ]]; then
  OUT=$(curl -4 -fsS -m 5 https://api.ipify.org 2>/dev/null || wget -4 -qO- -T 5 https://api.ipify.org 2>/dev/null || true)
  if [[ "$OUT" =~ ^[0-9]+(\.[0-9]+){3}$ ]]; then IP="$OUT"; fi
fi
IP=${IP:-YOUR_SERVER_IP}
echo
echo "Proxy is running (works as SOCKS5 and HTTP). ip:port:username:password"
grep -v '^[[:space:]]*\(#\|$\)' "$DIR/users" | while IFS=: read -r U P; do
  echo "$IP:$PORT:$U:$P"
done
echo
echo "Add logins: put name:password lines in $DIR/users, then: systemctl restart fastproxy"
