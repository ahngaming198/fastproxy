# fastproxy

A fast SOCKS5 + HTTP proxy on a single port for Linux. One script installs it, tunes the network and prints a ready-to-use login.

## Install

Works on Ubuntu 22.04+ and Debian 12+. Run as root or with `sudo`:

```bash
wget -O fastproxy.sh https://raw.githubusercontent.com/ahngaming198/fastproxy/main/fastproxy.sh
sudo bash fastproxy.sh
```

At the end it prints your proxy:

```
ip:port:username:password
```

The default port is **6920**. To use another one:

```bash
sudo bash fastproxy.sh 8000
```

If your provider has its own firewall, open the port (TCP) there too.

## Features

- SOCKS5 and HTTP/HTTPS proxy on the same port
- Password login always required
- Uses all CPU cores, with no speed limit
- BBR (where the kernel supports it) and larger network buffers
- DNS cache for faster repeat visits
- Starts again automatically after a reboot
- Locks out an IP for 10 minutes after 20 wrong passwords
- Blocks email port 25, private networks and the server itself

## Test it

Run this from your own computer:

```bash
curl -x socks5h://USERNAME:PASSWORD@SERVER_IP:6920 https://api.ipify.org
```

It should print your server's IP.

## Add or remove users

Logins are in `/etc/fastproxy/users`, one `name:password` per line. Passwords need at least 8 characters.

```bash
echo "newuser:StrongPass123" | sudo tee -a /etc/fastproxy/users
sudo systemctl restart fastproxy
```

To remove a user, delete their line and restart. A restart briefly disconnects everyone.

## Useful commands

| Task | Command |
|---|---|
| Show logins | `sudo cat /etc/fastproxy/users` |
| Check status | `sudo systemctl status fastproxy` |
| See errors | `sudo journalctl -u fastproxy -n 50` |
| Restart | `sudo systemctl restart fastproxy` |
| Uninstall | `sudo bash fastproxy.sh uninstall` |

## Good to know

- SOCKS5 supports TCP only, not UDP.
- There are no per-user speed or data limits.
- Connections are not logged.
- The login is not encrypted between you and the proxy. HTTPS websites stay encrypted as usual.
