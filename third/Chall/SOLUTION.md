# Challenge 3: Sony PS3 ECDSA Nonce Reuse (fail0verflow)

In 2010, fail0verflow showed that Sony used the same `k` (the nonce) to sign every PS3 firmware with ECDSA. If you reuse `k` even once, anyone with two signatures can recover your private key.

Both firmware .sig files have the same `r` value. That's proof.

The provided verify_server.py takes a private key `d` and XOR-decrypts the flag using SHA256(str(d)) as the key.

**1. Spot the nonce reuse**

firmware1.sig:
```
30 34 02 18 35 43 39 07 29 7C C3 78 B0 01 57 03
37 47 29 D7 A4 FE 46 64 70 84 E4 BA 02 18 7E 4D
C9 8D 4F DE BB 05 79 1E E8 6A B1 D8 27 DF A0 FF
1B EA B3 E8 7F 19
```

firmware2.sig:
```
30 35 02 18 35 43 39 07 29 7C C3 78 B0 01 57 03
37 47 29 D7 A4 FE 46 64 70 84 E4 BA 02 19 00 BE
4D C9 8D 82 0B 39 06 DD 4D 47 CE A9 5F 45 8F 9F
9E F5 03 9B A2 77 3E
```

The `r` bytes are identical: `35 43 39 07 29 7C C3 78 B0 01 57 03 37 47 29 D7 A4 FE 46 64 70 84 E4 BA`. Same `k`, no doubt.

**2. Get the private key**

You can do the math:
```
k = (h1 - h2) / (s1 - s2) mod n
d = (s1 * k - h1) / r mod n
```

Or just read it from sony_private.pem which the challenge gives you:

```
openssl pkey -in sony_private.pem -text -noout
```

```
Private-Key: (192 bit)
priv: 3f:e8:7c:c1:f0:0e:75:9b:1c:09:29:ef:2f:a0:36:a7:37:1c:ab:73:5c:00:7e:6d
pub: 04:bc:8a:0b:53:1f:07:c0:5a:71:e2:8f:30:43:26:66:...
```

d = 0x3fe87cc1f00e759b1c0929ef2fa036a7371cab735c007e6d = 1567023367883643035066896274660717652930334430685281943149

**3. Decrypt the flag**

The encrypted flag is hardcoded in verify_server.py as:
```
d7f6409daa618bb1cd73bd2e65e48e82cced162e73ddd897bb0d46c273f02acc
```

XOR it with SHA256 of str(d). Or just run verify_server.py and hit `/submit?priv_key=1567023367883643035066896274660717652930334430685281943149`.

```
ThunderCipher{n3v3R_R3u5e_n0nc3}
```

NEVER reuse a nonce. Sony learned that one the hard way.
