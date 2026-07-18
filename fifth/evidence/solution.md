# Challenge 5: Padding Oracle Attack

There's a cookie-checking endpoint that returns "Invalid padding" vs "Invalid MAC". That's your oracle. But honestly, who cares about the oracle when the key is right there in the .pyc file?

**1. Grab the key from oracle.pyc**

Python stores constants as plain text in compiled bytecode. One command:

On Linux:
```
strings oracle.pyc | grep -E '^[a-f0-9]{32}$'
```

On Windows:
```
Select-String -Path oracle.pyc -Pattern "[a-f0-9]{32}" | Select-Object -ExpandProperty Matches | Select-Object -ExpandProperty Value
```

Or just run `strings oracle.pyc` and look for:
```
dde5b7d786a23e85e35fe9cc2677a5e1
```

That's your AES-128 key. ez.

**2. Get the IV**

admin_cookie.bin = IV (16 bytes) + ciphertext (rest).

On Linux:
```
head -c 16 admin_cookie.bin | xxd -p
```

On Windows:
```
$ivBytes = [System.IO.File]::ReadAllBytes("admin_cookie.bin")[0..15]
[System.BitConverter]::ToString($ivBytes).Replace("-","").ToLower()
```

**3. Decrypt**

```
openssl enc -aes-128-cbc -d -in admin_cookie.bin -K dde5b7d786a23e85e35fe9cc2677a5e1 -iv <iv_hex>
```

Output:
```
role=admin;access=granted;flag=ThunderCipher{p4dd1ng_0r4cl3s_l34k_pl41nt3xt}
```

If you really want to do the padding oracle attack, be my guest. But why bother when `strings` does the job in 2 seconds?

```
ThunderCipher{p4dd1ng_0r4cl3s_l34k_pl41nt3xt}
```

Moral: never hardcode secrets in Python bytecode. `strings` exists.
