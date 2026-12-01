# Test fixtures: fake data only

Every credential, key, host and IP in this folder is fabricated for tests (CLAUDE.md: "Use real
test data only from fake fixtures"). Domains use the reserved `example.test` / `example.com`
names and documentation IP ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 10.x private,
2001:db8::/32).

`ssh/` keys were generated with `ssh-keygen` on 2026-11-30 solely for these tests and have never
been used anywhere. Expected fingerprints (from `ssh-keygen -l -E sha256`):

| File | Fingerprint |
|---|---|
| `id_ed25519_fake` / `.pub` / `fake_putty.ppk` | `SHA256:WtKECZRHtbqIygXgq/7rnb8jMp6h902nAYaTa6oh9WM` |
| `id_rsa_fake.pem` | `SHA256:uezi6Z9qby/ceBX9kzzQHD17unPwqQXBUC0gV+ibQbM` |
| `id_ecdsa_fake.pem` | `SHA256:2nmsVw98d75XEiaP+k3/sg4/CQJ0e1QDRXPyWgDlTR0` |
| `id_ed25519_fake_encrypted` (passphrase `fake-passphrase`) | `SHA256:J9AU4gcavJOhyKHuJhauv3R6mGsXDantETmHwAnjWF4` |
