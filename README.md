# CIDR Lens

Edge-native **IPv4 & IPv6 CIDR Inspector, Subnet Splitter, and VPC Overlap Detector** running on Cloudflare Workers with zero external dependencies.

## Features
- **Inspect CIDR (`POST /api/inspect`)**: Computes canonical network, broadcast/end address, first/last usable host, netmask, wildcard mask, binary representation, and RFC scope classification (RFC 1918, CGNAT, Link-Local, Documentation, Multicast, Global Unicast).
- **Split Subnets (`POST /api/split`)**: Splits any IPv4 or IPv6 CIDR block into smaller subnets (up to 256 per request) using exact 128-bit `BigInt` math.
- **Overlap & Match (`POST /api/overlap`)**: Detects identical, containing, or overlapping CIDR pairs across VPC/Kubernetes ranges and checks IP membership.
- **Health Check (`GET /health`)**: Returns `{"ok":true}`.

## API Examples
```bash
curl -s -X POST https://<worker>/api/inspect \
  -H 'Content-Type: application/json' \
  -d '{"cidr":"10.42.16.5/20"}'

curl -s -X POST https://<worker>/api/split \
  -H 'Content-Type: application/json' \
  -d '{"cidr":"10.20.0.0/22","targetPrefix":24}'
```