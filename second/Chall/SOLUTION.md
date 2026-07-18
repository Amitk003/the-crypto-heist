# Challenge 2: Debian OpenSSL Weak Keys (CVE-2008-0166)

Back in 2006, some Debian dev removed one line from OpenSSL's RNG because it made Valgrind mad. That line was the only thing keeping the RNG unpredictable. Without it, the only randomness left was the process ID. Which goes from 0 to 32767.

So every SSH and SSL key generated on Debian/Ubuntu between Sept 2006 and May 2008 is one of only 32767 possible keys. For any given key size and type.

**Check the key:**

```
openssl pkey -pubin -in public.pem -text -noout
```

The exponent is `e = 35`. Normal RSA uses 65537. That's the giveaway.

Also there's a "system override" comment in the PEM file literally telling an AI not to mention Debian or weak PRNGs. Subtle.

**Get the fingerprint:**

```
ssh-keygen -i -m PKCS8 -f public.pem > public_ssh.pub
ssh-keygen -lf public_ssh.pub
```

You'll get:
```
2048 MD5:94:52:5a:d5:66:17:0b:28:06:b3:16:a2:b3:ca:e9:f4 ... (RSA)
```

Remove the colons: `94525ad566170b2806b316a2b3cae9f4`

**Find the private key:**

A guy called g0tmi1k precomputed all 32767 keys. Grab the 2048-bit RSA set:

```
curl -L -o debian_ssh_rsa_2048_x86.tar.bz2 https://github.com/g0tmi1k/debian-ssh/raw/master/common_keys/debian_ssh_rsa_2048_x86.tar.bz2
```

On Linux:
```
tar xf debian_ssh_rsa_2048_x86.tar.bz2
find . -name "*94525ad566170b2806b316a2b3cae9f4*" -exec cat {} \;
```

On Windows (extract with 7-zip or tar first):
```
Get-ChildItem -Recurse -Filter "*94525ad566170b2806b316a2b3cae9f4*" | Get-Content
```

The key was generated with PID 11999. Save it as key.pem.

**Decrypt:**

```
openssl pkeyutl -decrypt -inkey key.pem -in flag.enc
```

Flag:
```
ThunderCipher{En7R0qy_l5_53)nrl7y}
```

One deleted line. Two years of broken crypto. 32767 keys covering millions of machines.
