"""Keep the Windows release dependency graph on a single rustls provider."""

import subprocess

tree = subprocess.check_output(
    ["cargo", "tree", "--workspace", "--locked", "--edges", "normal", "--prefix", "none"],
    text=True,
)
packages = {line.split()[0] for line in tree.splitlines() if line.strip()}
providers = packages & {"ring", "aws-lc-rs"}
print("TLS providers:", ", ".join(sorted(providers)))
if providers != {"ring"}:
    raise SystemExit("Expected ring as the only rustls provider")
