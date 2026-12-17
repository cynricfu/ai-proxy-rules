"""Build two policy-free text rule sets for Mihomo and Shadowrocket."""
import argparse
import ipaddress
import json
from pathlib import Path
import re
import time
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
UPSTREAM = "https://raw.githubusercontent.com/iab0x00/ProxyRules/main/Rule/AI.txt"
VOICE = "https://openai.com/chatgpt-voice.json"
LIMIT = 2_000_000
CORE = {"DOMAIN-SUFFIX," + d for d in ("chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com")}


def fetch(url):
    for attempt in range(3):
        try:
            req = Request(url, headers={"User-Agent": "AI-rules-sync/1.0"})
            with urlopen(req, timeout=30) as response:
                if response.status != 200 or response.url.split("/")[0:3] != url.split("/")[0:3]:
                    raise ValueError("unexpected response for " + url)
                data = response.read(LIMIT + 1)
                if len(data) > LIMIT:
                    raise ValueError("input too large")
                return data.decode("utf-8-sig")
        except OSError:
            if attempt == 2:
                raise
            time.sleep(3 * (attempt + 1))


def domains(text):
    rules = set()
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        kind, _, host = line.partition(",")
        host = host.lower()
        if kind == "DOMAIN-KEYWORD":
            valid = re.fullmatch(r"[a-z0-9][a-z0-9.-]{2,62}", host)
        elif kind in ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-WILDCARD"):
            labels = host.split(".")
            valid = (len(host) <= 253 and len(labels) >= 2
                     and re.fullmatch(r"[a-z]{2,63}", labels[-1])
                     and all(re.fullmatch(r"[a-z0-9*-]{1,63}", part) for part in labels)
                     and ("*" not in host or (kind == "DOMAIN-WILDCARD" and len(labels) >= 3
                                               and "*" not in labels[-2])))
        else:
            valid = False
        if not valid:
            raise ValueError(f"unsupported or invalid domain rule at line {number}")
        rules.add(kind + "," + host)
    return rules


def voice_rules(text):
    rows = json.loads(text)["prefixes"]
    addresses = set()
    for row in rows:
        if not isinstance(row, dict) or len(row) != 1:
            raise ValueError("bad voice record")
        key, prefix = next(iter(row.items()))
        network = ipaddress.ip_network(prefix, strict=True)
        if (key != f"ipv{network.version}Prefix" or not network.is_global
                or network.is_multicast or network.num_addresses != 1):
            raise ValueError("unexpected voice address or subnet, review before publishing")
        addresses.add(network)
    return [f"{'IP-CIDR' if n.version == 4 else 'IP-CIDR6'},{n},no-resolve"
            for n in sorted(addresses, key=lambda n: (n.version, int(n.network_address)))]


def build_variants(upstream, custom, voice):
    base = domains(upstream)
    if not CORE <= base or not 40 <= len(base) <= 5000:
        raise ValueError("incomplete or abnormal upstream rules")
    merged = sorted(base | domains(custom))
    ips = voice_rules(voice)
    if not 100 <= len(ips) <= 10000:
        raise ValueError("unexpected voice address count")
    lines = ["# Generated from iab0x00/ProxyRules, Source/AI-custom.txt and OpenAI Voice.",
             "# Edit Source/AI-custom.txt to add domains.", *merged,
             "# ChatGPT Voice", *ips]
    full = "\n".join(lines) + "\n"
    domain_only = "\n".join(["# Domain rules from iab0x00/ProxyRules and Source/AI-custom.txt.",
                             "# Edit Source/AI-custom.txt to add domains.", *merged]) + "\n"
    return full, domain_only


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--inputs", type=Path, help="offline folder containing main.txt and voice.json")
    parser.add_argument("--output", type=Path, default=ROOT / "Rule/AI.txt",
                        help="full output path; the domain-only sibling gets a -NoVoice suffix")
    args = parser.parse_args()
    upstream, voice = ((args.inputs / name).read_text(encoding="utf-8-sig")
                       for name in ("main.txt", "voice.json")) if args.inputs else (fetch(UPSTREAM), fetch(VOICE))
    custom = (ROOT / "Source/AI-custom.txt").read_text(encoding="utf-8-sig")
    full, domain_only = build_variants(upstream, custom, voice)
    full_path = args.output
    domains_path = full_path.with_name(full_path.stem + "-NoVoice" + full_path.suffix)
    outputs = [(full_path, full), (domains_path, domain_only)]
    # Check both before replacing either file.
    for output, result in outputs:
        if not output.exists():
            continue
        old = output.read_text(encoding="utf-8")
        for prefix in ("DOMAIN", "IP-CIDR"):
            before, after = (sum(l.startswith(prefix) for l in s.splitlines()) for s in (old, result))
            if after < before * 0.7:
                raise ValueError(f"unexpected drop in {prefix} count: {before} -> {after}")
    full_path.parent.mkdir(parents=True, exist_ok=True)
    for path, result in outputs:
        path.with_name(path.name + ".tmp").write_text(result, encoding="utf-8")
    for path, result in outputs:
        path.with_name(path.name + ".tmp").replace(path)
        print(path.name, "Domain rules:", result.count("\nDOMAIN"), "Voice IPs:", result.count("\nIP-CIDR"))


if __name__ == "__main__":
    main()
