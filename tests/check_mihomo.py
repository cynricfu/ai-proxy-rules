"""Offline import test with an isolated, short-lived Mihomo process."""
import json
from pathlib import Path
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
CORE = Path("/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo")


def check(filename):
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="ai-check-") as tmp:
        home = Path(tmp)
        socket = home / "check.sock"
        rules = (ROOT / "Rule" / filename).read_text()
        count = sum(1 for s in rules.splitlines() if s and not s.startswith("#"))
        (home / "ai.txt").write_text(rules)
        (home / "config.yaml").write_text(f"""mode: rule
allow-lan: false
external-controller-unix: {socket}
tun:
  enable: false
dns:
  enable: false
rule-providers:
  ai:
    type: file
    behavior: classical
    format: text
    path: ./ai.txt
proxy-groups:
  - name: AI
    type: select
    proxies: [DIRECT]
rules:
  - RULE-SET,ai,AI
  - MATCH,DIRECT
""")
        cmd = [str(CORE), "-d", tmp]
        subprocess.run(cmd + ["-t"], check=True)
        with (home / "check.log").open("w") as log:
            proc = subprocess.Popen(cmd, stdout=log, stderr=log)
            try:
                diagnostics = "No response"
                for _ in range(40):
                    if proc.poll() is not None:
                        break
                    time.sleep(0.1)
                    if not socket.exists():
                        continue
                    r = subprocess.run(["curl", "-q", "-fsS", "--max-time", "2",
                                        "--unix-socket", str(socket), "http://localhost/providers/rules"],
                                       capture_output=True)
                    if r.returncode == 0:
                        item = json.loads(r.stdout)["providers"]["ai"]
                        diagnostics = str(item)[:300]
                        if item.get("ruleCount") == count:
                            print(f"{filename}: Mihomo imported {count}/{count} rules.")
                            return
                print(diagnostics)
                raise RuntimeError((home / "check.log").read_text()[-1600:])
            finally:
                proc.terminate()
                proc.wait(timeout=6)


if __name__ == "__main__":
    for filename in ("AI.txt", "AI-NoVoice.txt"):
        check(filename)
