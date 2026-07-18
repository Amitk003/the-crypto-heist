# Challenge 6: CipherLock Ransomware

Ransomware used Python's `random` module seeded with the system clock. That's 524 possible seeds for the ~9 minute window when the infection happened. Easy brute force.

**The window**

From incident_log.txt:
- 2026-07-15 08:00:55 UTC to 08:09:38 UTC
- Unix timestamps 1784102455 to 1784102978
- 524 seeds total

**How it works**

The malware called `random.getrandbits(8)` 32 times:
- First 16 bytes = AES key
- Next 16 bytes = CBC IV

Try every seed until one decrypts correctly:

```
for seed in range(1784102455, 1784102979):
    random.seed(seed)
    key = bytes([random.getrandbits(8) for _ in range(16)])
    iv  = bytes([random.getrandbits(8) for _ in range(16)])
    # try decrypting flag.txt.enc with AES-128-CBC
    # if readable text with "ThunderCipher" -> found it
```

**Result**

Seed = 1784102848 (about 08:07:28 UTC)

```
Key:  90beef057234b074cee246d3cfa0ac82
IV:   8425099e2a2fff691df6336fc6922a4f

flag.txt:    ThunderCipher{n3v3r_r0ll_y0ur_0wn_crypt0}
backup_notes.txt:  database backup placeholder
photo_notes.txt:   family photo placeholder data
report.txt:  Q3 financial projections - CONFIDENTIAL
```

```
ThunderCipher{n3v3r_r0ll_y0ur_0wn_crypt0}
```

Don't seed Python's random module with the clock. Use os.urandom() or secrets.token_bytes(). Mersenne Twister isn't crypto-safe and a 1-second resolution timestamp is trivially brute-forceable.
