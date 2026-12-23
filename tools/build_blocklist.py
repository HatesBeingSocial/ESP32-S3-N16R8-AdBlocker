#!/usr/bin/env python3
"""Preprocess hosts/domain blocklists into a sorted truncated-FNV-1a hash blob
for the ESP32-S3 (N16R8) ad-blocker.

The output file format (v1):

  Header (20 bytes):
    [0..3]   magic 'CADB' (0x43 0x41 0x44 0x42)
    [4]      version (1)
    [5]      hash_bytes (5 — must match firmware)
    [6..9]   num_hashes  (uint32 LE) — number of sorted hash entries
    [10..13] bloom_bits  (uint32 LE) — 0 for PSRAM-built bloom (default), or embedded size
    [14]     bloom_k     (uint8)     — hash functions per insert (0 when bloom_bits=0)
    [15..19] reserved    (5 zero bytes)

  Bloom filter: ceil(bloom_bits / 8) bytes (empty by default on S3!)
  Hash table:   num_hashes * hash_bytes bytes (sorted, little-endian)

By default, bloom_bits=0 so LittleFS stores ONLY the sorted 40-bit hash table.
The ESP32-S3 firmware builds a PSRAM-only Bloom filter (up to 2 MB, ~1% FPR
target) directly from the flash hash table at boot/swap.

Usage: build_blocklist.py [out.bin] [src ...]
  src = local file or URL. With none given, downloads DEFAULT_SOURCES
  (the aggressive set: StevenBlack fakenews-gambling-porn-social + Hagezi
  ultimate + BaDomain extras — blocks ads/trackers/malware plus
  gambling/piracy/NSFW/social-media domains).

  --bloom-bits N   embed a legacy v1 Bloom filter inside the .bin (default: 0 = PSRAM-only)
  --no-bloom       explicitly skip embedding a Bloom filter (default)
  --strict         fail (exit 1) if any source fails to download or read

  NOTE: Hagezi's domains/ultimate.txt no longer exists;
  wildcard/ultimate-onlydomains.txt is its successor but much smaller
  (~295k vs ~1.5M), so fresh builds land well under the committed
  tools/blocklist.bin's 1.7M domains. Add more wildcard/*-onlydomains.txt
  sources (tif, gambling, nsfw, pro.plus, multi, social, native.*) to
  approach the old coverage.
"""
import sys, os, re, math, time, urllib.request, argparse

HASH_BYTES = 5                          # 40-bit hashes — must match firmware
MASK = (1 << (HASH_BYTES * 8)) - 1
FNV_OFFSET = 0xcbf29ce484222325
FNV_PRIME  = 0x100000001b3
U64 = (1 << 64) - 1
MAGIC = b'CADB'
VERSION = 1
HEADER_SIZE = 20

DEFAULT_BLOOM_BITS = 0                  # 0 = firmware builds PSRAM-only Bloom (up to 2 MB)
LITTLEFS_TOTAL_BYTES = 0xBF0000         # 11.94 MB (from partitions.csv)
LITTLEFS_OTA_LIMIT = int(LITTLEFS_TOTAL_BYTES * 0.95)  # ~1x staging: live list deleted before swap
LABEL_RE = re.compile(r'^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$')
IPV4_RE = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}$')
USER_AGENT = 'ESP32-S3-AdBlocker/build_blocklist'

DEFAULT_SOURCES = [
    # StevenBlack "fakenews-gambling-porn-social" alternates hosts file
    'https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews-gambling-porn-social/hosts',
    # Hagezi ultimate (successor of the retired domains/ultimate.txt mega-list)
    'https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/ultimate-onlydomains.txt',
    'https://raw.githubusercontent.com/mdp43140/BaDomain/main/misc/NoTikTok_hosts.txt',
    'https://raw.githubusercontent.com/mdp43140/BaDomain/main/misc/NoFreeFire_hosts.txt',
    'https://raw.githubusercontent.com/mdp43140/BaDomain/main/misc/NoGambling_hosts.txt',
]

def fnv64(b: bytes) -> int:
    """Full 64-bit FNV-1a hash (used for Bloom filter double-hashing)."""
    h = FNV_OFFSET
    for c in b:
        h = ((h ^ c) * FNV_PRIME) & U64
    return h

def fnv40(b: bytes) -> int:
    """40-bit truncated FNV-1a hash (used for the sorted flash hash table)."""
    return fnv64(b) & MASK

def norm(d: str) -> str:
    d = d.strip().lower().lstrip('*').lstrip('.').rstrip('.')
    if d.startswith('www.') and d.count('.') >= 2:
        d = d[4:]
    return d

def is_valid_domain(d: str) -> bool:
    if not d or len(d) > 253 or '.' not in d or '..' in d or ' ' in d:
        return False
    if IPV4_RE.match(d):
        return False
    return all(LABEL_RE.match(lbl) for lbl in d.split('.'))

def collapse_subdomains(domains: set) -> tuple:
    """Drop subdomains whose parent suffix is already blocked.
    Matches firmware isBlocked(), which walks parent suffixes down to (not including) TLD."""
    kept = []
    dropped = 0
    for d in domains:
        idx = d.find('.')
        redundant = False
        while idx != -1:
            parent = d[idx + 1:]
            if '.' not in parent:
                break
            if parent in domains:
                redundant = True
                break
            idx = d.find('.', idx + 1)
        if redundant:
            dropped += 1
        else:
            kept.append(d)
    return kept, dropped

def read_source(src: str, retries: int = 2) -> str:
    if os.path.exists(src):
        with open(src, 'r', encoding='utf-8', errors='ignore') as f:
            return f.read()
    last_err = None
    for attempt in range(retries + 1):
        try:
            if attempt == 0:
                print(f'  downloading {src} ...', file=sys.stderr)
            else:
                print(f'  retrying ({attempt}/{retries}) {src} ...', file=sys.stderr)
                time.sleep(2)
            req = urllib.request.Request(src, headers={'User-Agent': USER_AGENT})
            with urllib.request.urlopen(req, timeout=180) as resp:
                return resp.read().decode('utf-8', 'ignore')
        except Exception as e:
            last_err = e
    raise last_err

def optimal_k(num_items: int, bloom_bits: int) -> int:
    if num_items == 0 or bloom_bits == 0:
        return 0
    k = round((bloom_bits / num_items) * math.log(2))
    return max(1, min(k, 30))

def fpr_estimate(num_items: int, bloom_bits: int, k: int) -> float:
    """Per-suffix false-positive rate: (1 - e^(-k*n/m))^k."""
    if num_items == 0 or bloom_bits == 0 or k == 0:
        return 0.0
    return (1 - math.exp(-k * num_items / bloom_bits)) ** k

def per_query_fpr(p_suffix: float, suffixes: int = 2) -> float:
    """User-visible rate: P(any of s suffix checks hits) = 1-(1-p)^s.
    Most queries test ~2 suffixes (host + parent, stopping before TLD)."""
    return 1 - (1 - p_suffix) ** suffixes

def max_domains_for_fpr(bloom_bits: int, target: float) -> int:
    """Largest n whose optimal-k FPR stays under target (binary search)."""
    lo, hi, best = 1, 2000000, 0
    while lo <= hi:
        mid = (lo + hi) // 2
        k = optimal_k(mid, bloom_bits)
        if fpr_estimate(mid, bloom_bits, k) <= target:
            best, lo = mid, mid + 1
        else:
            hi = mid - 1
    return best

def bloom_positions(h64: int, bloom_bits: int, k: int):
    """Double hashing: g_i = (h1 + i * h2) % m."""
    h1 = h64 & 0xFFFFFFFF
    h2 = (h64 >> 32) & 0xFFFFFFFF
    if h2 == 0:
        h2 = 0xFFFFFFFF
    for i in range(k):
        yield (h1 + i * h2) % bloom_bits

def main():
    ap = argparse.ArgumentParser(description='Build ESP32-S3 ad-blocker blocklist.bin')
    ap.add_argument('out', nargs='?', default='blocklist.bin', help='output file')
    ap.add_argument('sources', nargs='*', help='local files or URLs (default: DEFAULT_SOURCES)')
    ap.add_argument('--bloom-bits', type=int, default=DEFAULT_BLOOM_BITS,
                    help='embed legacy v1 Bloom filter of N bits (default: 0 = PSRAM-only on S3)')
    ap.add_argument('--no-bloom', action='store_true',
                    help='skip embedding Bloom filter (default)')
    ap.add_argument('--no-collapse', action='store_true',
                    help='keep redundant subdomains even when a parent domain is blocked')
    ap.add_argument('--strict', action='store_true',
                    help='exit non-zero if any source fails to load')
    ap.add_argument('--target-fpr', type=float, default=None, metavar='P',
                    help='warn if per-suffix FPR exceeds P (e.g. 0.05; embedded bloom only)')
    ap.add_argument('--max-domains', type=int, default=None, metavar='N',
                    help='cap the list at N domains (first N sorted; prefer smaller sources)')
    ap.add_argument('--truncate', action='store_true',
                    help='with --target-fpr and --bloom-bits, auto-cap to max domains meeting target')
    ap.add_argument('--sign-key', default=None, metavar='PRIVKEY_PEM',
                    help='also write OUT.sig: DER ECDSA P-256 signature over the .bin '
                         '(verified by firmware against src/blocklist_pubkey.h)')
    args = ap.parse_args()

    sources = args.sources if args.sources else DEFAULT_SOURCES
    bloom_bits = 0 if args.no_bloom else args.bloom_bits
    if bloom_bits < 0:
        ap.error('--bloom-bits must be >= 0')

    domain_owner = {}
    source_stats = []
    failed_sources = []
    for src_idx, src in enumerate(sources):
        try:
            data = read_source(src)
        except Exception as e:
            print(f'  !! skipped {src}: {e}', file=sys.stderr)
            failed_sources.append(src)
            continue
        parsed = 0
        before = len(domain_owner)
        for line in data.splitlines():
            line = line.split('#', 1)[0].strip()
            if not line or line[0] in '!/[':
                continue
            parts = line.split()
            d = parts[1] if len(parts) >= 2 and parts[0] in ('0.0.0.0','127.0.0.1','::1','::') \
                else parts[0] if len(parts) == 1 else None
            if d:
                d = norm(d)
                if is_valid_domain(d):
                    parsed += 1
                    if d not in domain_owner:
                        domain_owner[d] = src_idx
        added = len(domain_owner) - before
        dupes = parsed - added
        source_stats.append((src_idx, src, parsed, added, dupes))

    if failed_sources and args.strict:
        print(f'error: {len(failed_sources)} source(s) failed under --strict', file=sys.stderr)
        sys.exit(1)

    # Collapse redundant subdomains (firmware checks all parent suffixes)
    raw_unique = len(domain_owner)
    collapsed_count = 0
    if args.no_collapse:
        kept_domains = list(domain_owner.keys())
    else:
        kept_domains, collapsed_count = collapse_subdomains(domain_owner)
    kept_per_source = {}
    for d in kept_domains:
        idx = domain_owner[d]
        kept_per_source[idx] = kept_per_source.get(idx, 0) + 1
    domain_list = sorted(kept_domains)

    if args.max_domains and len(domain_list) > args.max_domains:
        print(f'  !! capping {len(domain_list):,} -> {args.max_domains:,} domains '
              f'(--max-domains; for quality prefer smaller sources)', file=sys.stderr)
        domain_list = domain_list[:args.max_domains]
    if args.truncate and args.target_fpr and bloom_bits > 0:
        cap = max_domains_for_fpr(bloom_bits, args.target_fpr)
        if len(domain_list) > cap:
            print(f'  !! truncating {len(domain_list):,} -> {cap:,} domains '
                  f'to meet target FPR {args.target_fpr:.1%}', file=sys.stderr)
            domain_list = domain_list[:cap]

    # Single-pass 64-bit FNV-1a: reuse for both 40-bit table and optional embedded Bloom
    hash_to_domains = {}
    h64_list = [] if bloom_bits > 0 else None
    for d in domain_list:
        h64 = fnv64(d.encode('ascii'))
        h40 = h64 & MASK
        hash_to_domains.setdefault(h40, []).append(d)
        if h64_list is not None:
            h64_list.append(h64)

    uniq_hashes = sorted(hash_to_domains.keys())
    num_hashes = len(uniq_hashes)
    num_collisions = len(domain_list) - num_hashes
    colliding_domains = sorted((h, doms) for h, doms in hash_to_domains.items() if len(doms) > 1)

    # Build optional legacy embedded Bloom filter (disabled by default on S3)
    k = optimal_k(num_hashes, bloom_bits) if bloom_bits > 0 and num_hashes > 0 else 0
    bloom_bytes = bytearray()
    if bloom_bits > 0 and k > 0:
        bloom_arr = bytearray((bloom_bits + 7) // 8)
        for h64 in h64_list:
            for pos in bloom_positions(h64, bloom_bits, k):
                bloom_arr[pos >> 3] |= (1 << (pos & 7))
        bloom_bytes = bloom_arr

    # Write binary: header + optional bloom + hash table
    with open(args.out, 'wb') as f:
        header = bytearray(HEADER_SIZE)
        header[0:4] = MAGIC
        header[4] = VERSION
        header[5] = HASH_BYTES
        header[6:10] = num_hashes.to_bytes(4, 'little')
        header[10:14] = bloom_bits.to_bytes(4, 'little')
        header[14] = k
        f.write(header)
        if bloom_bytes:
            f.write(bloom_bytes)
        for h in uniq_hashes:
            f.write(h.to_bytes(HASH_BYTES, 'little'))

    blob_size = HEADER_SIZE + len(bloom_bytes) + num_hashes * HASH_BYTES
    bloom_kb = len(bloom_bytes) / 1024
    fpr = 0.0
    if bloom_bits > 0 and k > 0 and num_hashes > 0:
        fpr = (1 - math.exp(-k * num_hashes / bloom_bits)) ** k

    print('sources          :')
    for src_idx, src, parsed, added, dupes in source_stats:
        label = os.path.basename(src.rstrip('/')) or src
        if args.no_collapse:
            print(f'  - {label:42s} {parsed:>9,} parsed | +{added:>9,} new ({dupes:,} dup)')
        else:
            kept_n = kept_per_source.get(src_idx, 0)
            coll_n = added - kept_n
            print(f'  - {label:42s} {parsed:>9,} parsed | +{added:>9,} new ({dupes:,} dup) | {kept_n:>9,} kept (-{coll_n:,} collapsed)')
    if failed_sources:
        print(f'  !! failed ({len(failed_sources)}): {", ".join(failed_sources)}')
    print(f'source domains   : {raw_unique:,}')
    if not args.no_collapse:
        print(f'subdomain collapse: {raw_unique:,} -> {len(domain_list):,} (-{collapsed_count:,} redundant)')
    print(f'hash entries     : {num_hashes:,}  ({HASH_BYTES}-byte / {HASH_BYTES*8}-bit)')
    print(f'collisions       : {len(colliding_domains)} groups, {num_collisions} extra domains sharing a 40-bit hash -> over-block')
    if colliding_domains:
        coll_path = args.out + '.collisions.txt'
        with open(coll_path, 'w') as cf:
            for h, doms in colliding_domains:
                cf.write(f'0x{h:010x}: {", ".join(doms)}\n')
        print(f'  (details -> {coll_path})')
    if bloom_bits > 0:
        print(f'embedded bloom   : {bloom_kb:.0f} KB, k={k}, FPR(suffix)~{fpr:.2%}, '
              f'FPR(query,~2 suffixes)~{per_query_fpr(fpr):.2%}')
    else:
        print('embedded bloom   : none (0 bytes on LittleFS; firmware builds PSRAM-only bloom at boot, cap 2 MB)')
    print(f'flash blob       : {blob_size:,} bytes  ({blob_size/1024/1024:.2f} MB)  -> {args.out}')
    print(f'lookup           : ~{math.ceil(math.log2(max(num_hashes,2)))} flash reads/query (bloom miss = 0)')
    if blob_size > LITTLEFS_TOTAL_BYTES:
        print(f'  !! ERROR: {blob_size/1024/1024:.2f} MB exceeds LittleFS partition '
              f'({LITTLEFS_TOTAL_BYTES/1024/1024:.2f} MB)! Trim sources.', file=sys.stderr)
    elif blob_size > LITTLEFS_OTA_LIMIT:
        print(f'  !! NOTE: {blob_size/1024/1024:.2f} MB exceeds ~{LITTLEFS_OTA_LIMIT/1024/1024:.2f} MB '
              f'remote/dashboard OTA limit (~1x staging, live list dropped first); '
              f'flash via USB uploadfs or trim sources.',
              file=sys.stderr)
    if bloom_bits > 0 and args.target_fpr is not None and fpr > args.target_fpr:
        cap = max_domains_for_fpr(bloom_bits, args.target_fpr)
        print(f'  !! WARNING: FPR {fpr:.2%} exceeds target {args.target_fpr:.2%} '
              f'for {bloom_kb:.0f} KB bloom; max ~{cap:,} domains meet it '
              f'(re-run with --truncate or --max-domains {cap})', file=sys.stderr)

    if args.sign_key:
        from sign_blocklist import sign_file
        sign_file(args.out, args.sign_key)

if __name__ == '__main__':
    main()
