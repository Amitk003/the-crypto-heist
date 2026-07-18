# Challenge 1: SecureVault Corp TLS Heartbleed Attack

The TLS heartbeat endpoint echoes back however many bytes the `length` field asks for. Even if you only sent 10 bytes of payload. Ask for 3000 and it dumps 3000 bytes of server memory. Classic Heartbleed (CVE-2014-0160).

6 malformed requests were sent and saved to capture_01 through capture_06. Somewhere in there is the RSA private key.

**Find the key:**

On Powershell:
```
Select-String -Path "capture_*.bin" -Pattern "BEGIN"
```

On Linux:
```
grep -la "BEGIN" capture_*.bin
```

Captures 02-06 all have it. 01 doesn't.

**Extract it:**

On Linux:
```
grep -oa "-----BEGIN RSA PRIVATE KEY-----.*-----END RSA PRIVATE KEY-----" capture_02.bin > key.pem
```

On Windows, just view the file, copy the PEM block from the terminal, paste it into a new file called key.pem.

Or if you're lazy:
```
$data = [System.IO.File]::ReadAllText("capture_02.bin")
$idx = $data.IndexOf("-----BEGIN RSA PRIVATE KEY-----")
$endIdx = $data.IndexOf("-----END RSA PRIVATE KEY-----")
[System.IO.File]::WriteAllText("$pwd\key.pem", $data.Substring($idx, $endIdx - $idx + 31))
```

**Decrypt:**

```
openssl pkeyutl -decrypt -inkey key.pem -in flag.enc -pkeyopt oaep-digest:sha1
```

Flag.enc is RSA-2048 with OAEP-SHA1 padding.

Flag:
```
ThunderCipher{h34rtbl33d_l3aks_m3m0ry_n0t_ju5t_byt3s}
```

Moral of the story: if your server trusts the length field without checking the actual data size, your private key is one grep away.
