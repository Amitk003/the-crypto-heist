# Challenge 4: Infineon ROCA (CVE-2017-15361)

Infineon's RSA library generates primes using a fixed pattern: `p = k * M + (65537^a mod M)`. This means the primes aren't really random. The ROCA vulnerability used this to break ~760,000 Estonian ID cards.

**The key**

```
openssl pkey -pubin -in public_key.pem -text -noout
```

```
RSA Public-Key: (69 bit)
Modulus: 394261996058655985789 (0x155C2E5E7A740117FD)
Exponent: 65537 (0x10001)
```

69 bits. That's comically small. Even without the ROCA bug, that's factorable in seconds.

**Factor it**

Paste the modulus into factordb.com:
```
https://factordb.com/index.php?query=394261996058655985789
```

Returns:
```
394261996058655985789 = 17863243399 * 22071131611
```

p = 17863243399
q = 22071131611

**File layout**

encrypted_flag.bin is 80 bytes. First 16 bytes = "ThunderCipherIV0" -- that's your IV, just sitting there pretending to be a file header.

IV hex = 5468756e646572436970686572495630
Ciphertext = bytes 16 onward.

**Derive the AES key**

key = SHA256("22071131611:17863243399")[:16]

On Linux:
```
echo -n "22071131611:17863243399" | openssl dgst -sha256
```

On Windows:
```
$hash = [System.Security.Cryptography.SHA256]::Create().ComputeHash([System.Text.Encoding]::ASCII.GetBytes("22071131611:17863243399"))
$hex = [System.BitConverter]::ToString($hash).Replace("-","").ToLower()
$key = $hex.Substring(0, 32)
```

Take the first 32 hex chars.

**Decrypt**

On Linux:
```
openssl enc -aes-128-cbc -d -in encrypted_flag.bin -K <key_hex> -iv 5468756e646572436970686572495630 -provider legacy -provider default
```

On Windows:
```
openssl enc -aes-128-cbc -d -in encrypted_flag.bin -K <key_hex> -iv 5468756e646572436970686572495630
```

```
ThunderCipher{1nf1n30n_pr1m3s_4r3_pr3d1ct4bl3_pr1m3s}
```

If your primes are predictable, nothing else matters.
