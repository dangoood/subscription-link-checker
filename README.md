# subscription-link-checker

Zero-dependency checker for proxy subscription links. It validates
vless, vmess, trojan, ss, hysteria2 and tuic links and prints the host,
port, transport and security of each one.

## Usage

```bash
python3 checker.py links.txt
cat links.txt | python3 checker.py -
```
