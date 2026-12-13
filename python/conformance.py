import json
import sys
from argus_csrf import sign_nonce, verify

v = json.load(open(sys.argv[1]))
fails = 0
for c in v["signatures"]:
    if sign_nonce(c["secret"], c["nonce"]) != c["sig"]:
        print(f"  FAIL sig {c['nonce']}"); fails += 1
print("CSRF (python): all signatures matched" if fails == 0 else f"CSRF (python): {fails} failures")
sys.exit(0 if fails == 0 else 1)
