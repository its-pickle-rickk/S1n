# s1n-1.5 — a modular Python post-exploitation framework

*Phoenix A honeypot project — technical malware analysis*
*Captured on our own sensor. Published 2026-12-05.*

---

## Executive summary

**s1n-1.5** is a modular Linux post-exploitation framework written in Python and shipped as a
single ~8.6 MB PyInstaller ELF. Unlike the C/Go commodity (Mirai/Gafgyt) that dominates honeypot
captures, s1n is a full **RAT + self-propagating exploiter + comprehensive credential/crypto
stealer** under a single encrypted control plane. It is lightly detected (~2/75 on VirusTotal at
capture, 2026-11-07),
undocumented in public reporting (as of 2026-12-05), and — notably — **operationally current**: its exploit set
reaches from the 2011 vsftpd 2.3.4 backdoor to **CVE-2026-98432**, a Linux-kernel TCP use-after-free
(kernel CNA CVSS 9.8) published roughly three weeks before capture.

Its command modules are codenamed after the **deadly sins** — all seven of the classical set
(`avaritia`, `luxuria`, `invidia`, `superbia`, `gula`, `acedia`, `ira`), a distinctive
and so-far-unpublished signature.

The C2 channel is **plaintext JSON over cert-pinned TLS** (TLS 1.3 negotiated in lab; the client
offers 1.0–1.3), with DNS/DoH fallback transports and an **optional** bespoke end-to-end layer
(X25519 + HKDF-SHA256 + AES-GCM, magic `s1n-e2e`) that was *off* in the captured deployment. The bot authenticates with a **PSK** (sent as the
`token` in its beacon) and **pins the C2 certificate**, and it ships an elaborate **deadman self-uninstall**.

> **Scope / confidence note.** This analysis combines **static** evidence (PyInstaller-extracted
> bytecode, disassembly and strings) and a **controlled lab detonation** (isolated VM, no uplink)
> that confirmed the C2 protocol, TLS pinning, and beacon format. The C2 (`87.232.225.129`) is
> config-driven, was recovered from the observed launch command (`./z 87.232.225.129:41443`),
> and went dark by 2026-11-16. CVE
> attributions are verified against the literal identifier strings in the binary. See *Methodology &
> limitations*.

---

## Key findings

- **Framework, not a bot.** Six cooperating modules (`agent`, `exploits`, `steal`, `cryptokeys`,
  `bip39`, `dnsframe`) behind a 92-verb RAT dispatcher with runtime-loadable external modules.
- **34 named CVEs, spanning 2011–2026.** The exploit module explicitly names 34 CVEs —
  14 local privilege escalation (the overlay row covers 3), 10 remote service exploitation, and 10 novel 2026 CVEs
  (including 3 kernel LPEs). The most significant: **CVE-2026-98432** (Linux kernel
  TCP use-after-free, kernel CNA CVSS 9.8, published 2026-10-15 — roughly three weeks before
  capture).
- **12-rung local root ladder** (pre-2026) **+ 3 novel 2026 kernel LPEs** (Copy Fail, pedit COW, OVSwrap).
  `privesc` runs checks for PwnKit, DirtyPipe, Baron Samedit, polkit dbus race, DirtyCow, sudo
  bypass, overlay escapes, sudoedit, nf_tables, Looney Tunables, OverlayFS xattr, and runc escape —
  each with a version check; five with weaponized runners (gcc builds, splice(2) via ctypes,
  madvise+/proc/self/mem race, dbus-send kill).
- **Self-spreads.** SSH `propagate` (peer/direct mode with relay, deadman-provisioned), plus a
  sequential remote exploit chain and a `sprawl` credential-harvesting module → wormable.
- **Process injection without disk or new processes.** `shinject` (ptrace → remote mmap RWX → 
  shellcode, x86_64) and `rop` (ROP-stepped remote syscalls through libc gadgets, no injected code).
  `memexec` (memfd_create → dlopen in-process BOF). All fileless.
- **Modern secret theft.** 7 Chromium-family browsers + Firefox + 9 Android browsers (by package name),
  MetaMask vault decryption (PBKDF2-SHA256 600k + AES-GCM), 9 crypto wallet browser extensions
  (with Chrome extension IDs), SSH/AWS/GCP/Kubernetes/Docker/Git/AI-assistant tokens, 24 API-key
  regex patterns, shell histories, messaging apps (Discord/Slack/Telegram/Steam), and **pure-stdlib
  secp256k1/keccak256/RIPEMD-160/BIP32** for offline key→address derivation (no network calls from
  the victim). Includes **Android/Termux** targeting.
- **Credential spray.** POP3/IMAP/SMTP/HTTP-POST slow spray with lockout detection, 5-second floor
  delay, 1000-entry cap.
- **Bespoke E2E crypto** under TLS, with code-integrity binding and a multi-transport (TLS / DNS /
  DoH / peer) fallback design.
- **Ghost dormancy.** Encrypted knowledge pack (`knowledge.enc`) + manifest; the bot can go dormant
  and wake on operator pull.
- **Anti-forensics.** Deadman switch, encrypted on-disk module store, process/persistence self-wipe,
  and a `troll` command (desktop notification + TTS: "pwned by s1ngularity").

---

## 1. Identification

| Property | Value |
|---|---|
| Internal name / version | `s1n-1.5` (`VER` constant) |
| Packaging | PyInstaller one-file, **Python 3.11**, stripped ELF x86-64 |
| Size | 9,068,800 bytes (~8.6 MB) |
| SHA-256 | `42a822dbb4559f954fb9627d64d8c955f50c63cf49423e1af18e4bd092d89e95` |
| Detection at capture | ~2/75 on VirusTotal (2026-11-07) |
| Public reporting | None found (as of 2026-12-05) |

The low detection rate is consistent with both the PyInstaller format (little native-code signal
for AV) **and** genuine novelty — the framework is undocumented and the control protocol is custom.

> **Naming note.** The `s1ngularity` attribution string collides with an unrelated 2025 Nx
> supply-chain incident that used the same name. We assert **no link** — the shared name is
> coincidental; the codebases, infrastructure, and TTPs are entirely different.

---

## 2. Architecture

s1n is organized as an `agent` core that dispatches to named modules. External modules can be
loaded at runtime (`extload`/`extcall`/`extlist`/`extunload`) from an encrypted on-disk store.

| Module | Role |
|---|---|
| `agent` | C2 beacon, 92-verb RAT dispatch, in-memory execution, persistence, deadman |
| `exploits` | 34-CVE exploit chain (10 remote + 14 local privesc + 10 novel 2026 incl. 3 kernel LPE) |
| `steal` | Browser credentials, cloud/dev secrets, AI-assistant tokens, shell histories |
| `cryptokeys` | Cryptocurrency wallet / keystore / seed extraction |
| `bip39` | Mnemonic detection + 24 API-key regex patterns + classification |
| `dnsframe` | DNS-tunnel (TXT/base32) exfiltration transport |

### RAT command surface (92 verbs — full beacon `modules` array)

The authoritative verb list is the `modules` array in the bot's `hello` beacon, captured decrypted
in the lab. All 92 entries:

`acedia`, `api_keys`, `apikeys`, `avaritia`, `browsers`, `btfrag`, `capab`, `cat`, `chromium`,
`clean`, `clip`, `clipper`, `collect`, `copyfail`, `cryptokeys`, `cryptosteal`, `deadman`, `docker`,
`dockerapi`, `elastic`, `endpoints`, `enum`, `env`, `exploit`, `ext`, `extcall`, `extlist`,
`extload`, `extunload`, `filescan`, `getfile`, `ghost`, `ghost_pull`, `ghost_sleep`, `ghost_status`,
`ghost_wake`, `gula`, `hijack`, `idb`, `identity`, `invidia`, `ira`, `keyloot`, `keys_dump`,
`keys_off`, `keys_on`, `keyscan`, `kill`, `lighttpd`, `lockdown`, `log4shell`, `ls`, `luxuria`,
`mac`, `mem`, `memexec`, `memscrape`, `ocr`, `ovswrap`, `pedit`, `persist`, `persist_status`,
`php2shell`, `plague`, `privesc`, `privesc_check`, `propagate`, `ps`, `putfile`, `pyexec`, `redis`,
`rop`, `screenshot`, `sessions`, `shadow`, `shell`, `shinject`, `silent`, `silenttcp`, `sleep`,
`sprawl`, `spray`, `sshexec`, `standup`, `superbia`, `sysinfo`, `tcprace`, `troll`, `uninstall`,
`vsftpd`, `wallets`, `watch`

Grouped by function:

- **Execution / in-memory:** `memexec` (ELF .so via memfd_create → dlopen, BOF semantics),
  `shinject` (ptrace shellcode injection, x86_64), `rop` (ROP-stepped remote syscalls via libc
  gadgets), `pyexec` (exec pushed Python in-process with agent namespace), `extload`/`extcall`/
  `extlist`/`extunload`/`ext` (runtime extension registry: .so via memfd or .py namespace)
- **Spread / escalate:** `propagate` (SSH lateral, peer/direct modes with relay + deadman TTL),
  `plague`, `sshexec`, `sprawl`, `privesc`/`privesc_check` (12-CVE auto-ladder), `exploit`
  (sequential remote chain), plus 18 named service handlers (`btfrag`, `chromium`, `copyfail`,
  `docker`, `dockerapi`, `elastic`, `lighttpd`, `lockdown`, `log4shell`, `mac`, `ovswrap`, `pedit`,
  `php2shell`, `redis`, `silenttcp`, `tcprace`, `vsftpd`, and the `hijack` browser-extension handler)
- **Steal:** `browsers` (7 Chromium + Firefox, Android), `chromium`, `wallets`, `cryptokeys`,
  `cryptosteal`, `keyscan`/`keyloot` (key-to-address offline derivation), `clipper`/`clip`
  (clipboard hijack), `apikeys`/`api_keys`, `memscrape`/`mem` (memory scraping), `ocr`,
  `sessions`, `filescan`, `collect`, `identity`/`idb`, `cat`, `env`
- **Credential spray:** `spray` (POP3/IMAP/SMTP/HTTP-POST, lockout-aware, capped)
- **Keylogging:** `keys_on`, `keys_off`, `keys_dump`
- **Recon / housekeeping:** `sysinfo`, `enum`, `capab` (capability inventory: cores/mem/GPU/module-hashes),
  `watch`, `shadow`, `clean`, `getfile`, `putfile`, `ls`, `ps`, `screenshot` (→ `/tmp/.ss.png`),
  `kill`, `sleep`, `shell`, `silent`
- **Persistence:** `persist`/`persist_status`, `standup` (arm all mechanisms), `uninstall`, `deadman`
  (view/extend/clear expiry), `endpoints` (rewrite C2 list in-place)
- **Ghost:** `ghost`/`ghost_status`, `ghost_wake`, `ghost_pull`, `ghost_sleep` (dormancy + encrypted knowledge pack)
- **Troll:** `troll` (desktop notify-send + TTS "pwned by s1ngularity")
- **Deadly-sins codenames (all 7):** `avaritia`, `luxuria`, `invidia`, `superbia`, `gula`, `acedia`,
  `ira`. All seven appear in the beacon `modules` array alongside the named modules. Their function
  could not be determined from
  static analysis — the deadly-sin names map to dispatch entries whose handler code is in the
  compressed bytecode (not the extracted strings), so the mapping is confirmed but the behaviour is not

---

## 3. Command-and-control protocol

s1n's control plane runs **plaintext JSON over cert-pinned TLS** (TLS 1.3 negotiated in lab; the
ClientHello offers 1.0–1.3), with DNS/DoH fallback transports and an **optional** bespoke
end-to-end encryption layer that was **disabled** in the captured deployment (the live `hello`
beacon carried `"e2e":null`).

### 3.1 Transports

Five transport schemes are selected by URI prefix:

- **Primary — HTTPS `POST /api/<verb>`** (`https://`) to a **Caddy-fronted endpoint on :443**. The
  client verifies the server certificate **and** hostname against the system CA store (so it blends
  with ordinary HTTPS to a reverse-proxied host).
- **Fallback — cert-pinned TLS** to a **self-signed listener on port 41443**. **(Lab-confirmed:** TLS
  1.3 negotiated (the client offers 1.0–1.3; the server selects the version); the pin is **`sha256(getpeercert(binary_form=True))` in lowercase hex**, compared to the
  config `pin` and **never skipped** — an empty/wrong pin fails with `RuntimeError('pin mismatch')` before
  any data is sent.) The fallback engages when the CA store is "too old" (i.e. the primary path fails).
- **`dns://`** — DNS-over-TCP; JSON messages → lowercase base32 → 48-char labels; a message is
  one or more queries headed by `[rid, seq, n]` labels. Replies are JSON envelopes `{"rid","m"}` in
  TXT answers, matched by `rid` on the implant. Wire format defined in `dnsframe.py` with struct
  `>HHHHHH` (6 × unsigned short big-endian DNS header). Both the implant and the team server
  (`c2d.py`) import the same framing module.
- **`doh://`** — DNS-over-HTTPS `GET <resolver>/dns-query?dns=<base64url RFC1035 query>` with
  `Accept: application/dns-message` and a browser User-Agent. The only resolver IP seen in strings is
  **9.9.9.9 (Quad9)**.

Command verbs on the channel: **`hello`**, **`task`**, **`result`**, **`ask`**, **`off`**.

### 3.2 Optional end-to-end cryptography

> This E2E layer is **optional and was OFF** in the captured deployment. Lab detonation confirmed the
> default C2 channel is **plaintext JSON over the pinned TLS transport** (TLS 1.3 negotiated; the `hello` beacon carried
> `"e2e":null`). The `s1n-e2e` crypto below **exists in the binary** and can be enabled via the config
> `e2e` field, but it is **not** the default channel encryption — TLS is.

When enabled, s1n wraps messages in its own authenticated-encryption layer (`_e2e_init` / `_e2e_key_from`).
The key schedule is grounded in the bytecode (constants read literally; absent items were left out):

- **Key agreement:** ephemeral **X25519** per session — `X25519PrivateKey.generate()`,
  `private_bytes()`, `public_key().public_bytes()`, peer key via `from_public_bytes` (constants
  `E2E_PRIV` / `E2E_PUB`). The handshake carries `epk` (ephemeral public key), `nonce`, `ct`.
- **Key schedule (grounded):** the session key is
  **`HKDF(algorithm=SHA-256, length=32, salt=b"s1n-e2e", info=None).derive(shared_secret)`** — a
  32-byte key from the X25519 shared secret, salted with the protocol magic itself.
- **Record encryption:** **AES-256-GCM** (the 32-byte HKDF output), nonce = **`os.urandom(12)`**
  (a fresh random 12-byte nonce per message); the call also passes an AAD whose value was not
  recoverable from the excerpt.
- **Framing:** records carry the magic `s1n-e2e` (which doubles as the HKDF salt), length-prefixed
  and sequenced. **No single `struct` format string was present** — unlike `dnsframe`'s clean
  `>HHHHHH` DNS header, the `agent` record is assembled field-by-field, so exact byte widths are
  deliberately not asserted here.
- **Code/module-hash labels:** separate HKDF label strings `code_hash`, `modules_hash`, `knowledge`
  appear in the module, but on the C2 session key the derivation uses `info=None`; these labels are
  associated with the encrypted on-disk module store / integrity binding rather than, as far as we
  can confirm, the C2 session key itself.

This is enough to reimplement the handshake: ephemeral X25519 → ECDH → HKDF-SHA256(salt=`"s1n-e2e"`,
32 B) → AES-256-GCM with a random 12-byte nonce.

Compared with Heyiwei/LTM2 (X25519 + BLAKE2b + XChaCha20-Poly1305), s1n uses the same architectural
pattern — ephemeral-DH → KDF → AEAD — on a standard-primitive stack (X25519 + HKDF-SHA256 +
AES-256-GCM). Notable difference: s1n uses a **random per-message GCM nonce** rather than a
sequence-derived one, and binds nothing of the transcript into the KDF beyond the static salt.

### 3.3 Authentication layering

Defense-in-depth: **TLS certificate pinning** (bot verifies the C2) **+** a **PSK** the bot presents as
the `token` field in its `hello` (the C2's registration check; `psk` config key) **+** the optional
X25519 E2E layer when enabled.

### 3.4 Beacon

The **`hello` beacon was captured decrypted** in the lab (plaintext JSON inside the TLS channel):

```json
{"t":"hello","agent":"<bot-id>","token":"<PSK>","ts":<unix>,"ver":"s1n-1.5",
 "meta":{"host":"<hostname>","os":"Linux","arch":"x86_64","user":"<user>","pid":<n>,
   "uid":<n>,"root":0,"input":0,"mesh":0,"e2e":null,"proxy":"","armed":"",
   "cores":<n>,"ram_total_kb":<n>,"ram_avail_kb":<n>,"load":[..],"gpu":[],
   "modules":["acedia","api_keys","apikeys","avaritia","browsers","btfrag",
     "capab","cat","chromium","clean","clip","clipper","collect","copyfail",
     "cryptokeys","cryptosteal","deadman","docker","dockerapi","elastic",
     "endpoints","enum","env","exploit","ext","extcall","extlist","extload",
     "extunload","filescan","getfile","ghost","ghost_pull","ghost_sleep",
     "ghost_status","ghost_wake","gula","hijack","idb","identity","invidia",
     "ira","keyloot","keys_dump","keys_off","keys_on","keyscan","kill",
     "lighttpd","lockdown","log4shell","ls","luxuria","mac","mem","memexec",
     "memscrape","ocr","ovswrap","pedit","persist","persist_status",
     "php2shell","plague","privesc","privesc_check","propagate","ps",
     "putfile","pyexec","redis","rop","screenshot","sessions","shadow",
     "shell","shinject","silent","silenttcp","sleep","sprawl","spray",
     "sshexec","standup","superbia","sysinfo","tcprace","troll",
     "uninstall","vsftpd","wallets","watch"]}}
```

Key points: `t` = verb (`hello`); `token` = the PSK (registration auth); `e2e":null` = the optional
E2E layer is off; `modules` enumerates the bot's full capability set (the sins codenames among
them). **Config fields** (in `agent.json`): `endpoints`, `psk`, `pin`, `pin_web`, `sleep`, `ttl_days`,
`orphan_days`, `id`, `name`, `e2e`.

### 3.5 Configuration & provisioning

s1n **does not fetch its own configuration**. The loader reads `agent.json` from the local
filesystem only — the path in the **`AGENT_CONF`** environment variable, or a file named
**`agent.json`** next to the binary (`CONF = Path(os.environ.get('AGENT_CONF', HERE/'agent.json'))`;
`json.loads(CONF.read_text())`). There is **no network retrieval of config, no hardcoded fallback
C2, and no DGA**: the C2 endpoint(s), the PSK, and the certificate pins all live in that external
file. Provisioning is therefore the operator's responsibility at deploy time — the dropper places
the binary **and** its `agent.json` together. The captured sample contained only the binary, so at
runtime it read no config and **self-exited with no network activity** (confirmed by lab detonation).

**Lab-confirmed:** the binary strictly **requires** `agent.json` — run bare it crashes at import
(`FileNotFoundError: agent.json`). A command-line argument **overrides the endpoint list** but the
config file must still exist (it reads `psk`, `pin`, `sleep`, etc. from the file; the CLI arg only
replaces `endpoints`). The observed Docker-exec drop ran `./z 87.232.225.129:41443` — the binary `z`
plus the C2 endpoint as a launch argument. This is **how we recovered the C2 endpoint** despite never
capturing the operator's `agent.json` (the `pin` and `PSK` still lived in that uncaptured file). So a
configured s1n is observable where the binary is paired with an `agent.json`/`AGENT_CONF`, and the C2
endpoint can leak via the launch command even when the config file does not.

### 3.6 Command channel (lab-driven, end-to-end)

Driving the protocol against a fake server (our sink answering `hello_ok`) exposed the complete message
flow — newline-delimited JSON over the pinned-TLS connection:

- **`hello`** (bot→server) → the server **must** reply **`{"t":"hello_ok"}`**; any other reply is refused
  with `RuntimeError('rejected: …')`. The bot does **not** verify a server signature or echo-token beyond
  the certificate pin.
- **`beat`** (bot→server, ~every 2 s): heartbeat `{"t":"beat","agent","token","ts","tv":"pin","armed",…}`.
  The server **tasks the bot by answering a `beat`** (or `ask`) with a task instead of `{"t":"ok"}`.
- **`note`** (bot→server): status reports — e.g. a `standup` note enumerating the persistence just installed.
- **`task`** (server→bot): **`{"t":"task","id":N,"cmd":"<module>"}`** — **`cmd` is a module name, not a shell
  command**; the bot dispatches it from its module set.
- **`result`** (bot→server): **`{"t":"result","id":N,"exit":<code>,"out"/"err":…,"agent","token",…}`**. An
  unknown module returns `exit:127,"err":"no module id"`, confirming structured module dispatch.

So the C2 is a **JSON command bus with module-based tasking**, and a server needs only `hello_ok` + a `task`
reply to drive a bot. Validated with a benign `id` task (dispatched, structured result returned); no real
capability module was run.

---

## 4. Exploitation

### 4.1 Remote chain

The `exploits` module runs a **sequential "try each service" chain** against discovered targets,
each handler gated by a version check before firing:

```
telnetd → dockerapi → redis → vsftpd → elastic → php2shell → activemq → confluence →
teamcity → spring4shell → struts → phpfpm → node2shell → nginx2shell → lockdown →
lighttpd → silenttcp → tcprace
```

Notable handlers: Redis (6379) unauth Lua escape, exposed Docker API bind-mount root, **vsftpd 2.3.4
backdoor** (full RCE with uid proof), Elasticsearch Groovy, the Java app-server family (ActiveMQ,
Confluence, TeamCity, Spring4Shell, Struts2 OGNL with `Runtime.exec(String[])` array overload to
preserve shell pipelines), PHP (`php2shell` session fixation + raw filename + LFI chain, `phpfpm`),
Node.js, Nginx, and **Log4Shell** (JNDI probe injection across User-Agent/X-Api-Version/Referer headers).
`lockdown` probes port 62078 (Apple mobile-backup service); `lighttpd` checks the lighttpd version banner;
`silenttcp` is an exploit handler (function not fully determined from strings). None of these three
carry a named CVE identifier in the binary — they may target zero-days or proprietary vulns, or simply
undeclared CVEs.

### 4.2 Full CVE list (34 named)

**Local privilege escalation (12):**

| CVE | Component | In s1n as | Weaponized? |
|---|---|---|---|
| CVE-2021-4034 | polkit pkexec (PwnKit) | `exploit_pwnkit` | Yes — builds .so via gcc, GCONV_PATH hijack |
| CVE-2022-0847 | Linux kernel splice (DirtyPipe) | `exploit_dirtypipe` | Yes — splice(2) via ctypes, /etc/passwd overwrite |
| CVE-2021-3156 | sudo heap (Baron Samedit) | `exploit_samedit` | Yes — sudoedit -s crash trigger + heap corruption |
| CVE-2021-3560 | polkit dbus (polkit race) | `exploit_polkit3560` | Yes — dbus-send CreateUser + kill race, chpasswd |
| CVE-2016-5195 | Linux kernel (DirtyCow) | `exploit_dirtycow` | Yes — builds C PoC (madvise + /proc/self/mem race) |
| CVE-2019-14287 | sudo -u#-1 bypass | `check_sudo_bypass` | Check + live -u#-1 attempt |
| CVE-2023-0386/2640/32629 | overlay escape | `check_overlayescape` | Check + userns copy-up chain |
| CVE-2023-22809 | sudoedit bypass | `check_sudoedit` | Check + bounded EDITOR probe |
| CVE-2024-1086 | nf_tables double-free | `check_nf1086` | Check + netns reachability stage |
| CVE-2023-4911 | glibc ld.so (Looney Tunables) | `check_looney` | Check + overflow differential |
| CVE-2021-3493 | Ubuntu OverlayFS xattr | `check_3493` | Check + userns xattr chain |
| CVE-2024-21626 | runc container escape | `check_runc21626` | Version + container detection (no blind breakout) |

**Remote service exploitation (10 CVEs + 3 non-CVE):**

| CVE | Component | In s1n as |
|---|---|---|
| CVE-2021-44228 | Log4j (Log4Shell) | `exploit_log4shell` — JNDI probe across UA/X-Api-Version/Referer |
| CVE-2022-22965 | Spring4Shell | `check_spring4shell` — safe version probe |
| CVE-2017-5638 | Struts2 OGNL | `check_struts5638` — Runtime.exec(String[]) array overload |
| CVE-2019-11043 | php-fpm | `check_phpfpm` |
| CVE-2023-46604 | ActiveMQ | `check_activemq` — safe version probe |
| CVE-2023-22515 | Confluence | `check_confluence` — safe version probe |
| CVE-2024-27198 | TeamCity | `check_teamcity` — safe version probe |
| CVE-2022-0543 | Redis unauth + Lua escape | `check_redis` — full RCE with uid proof |
| CVE-2011-2523 | vsftpd 2.3.4 backdoor | `check_vsftpd` — full RCE with uid proof |
| CVE-2014-3120 | Elasticsearch Groovy | `check_elastic` — full RCE via groovy exec |
| — | Docker API unauth | `check_dockerapi` — bind-mount root |
| — | L2 MAC resolve via ARP/neigh | `check_mac` |
| — | BlueBorne/BlueFrag L2 BT probe | `check_btfrag` — needs BT adapter + proximity |

**Novel 2026 CVEs (10) — the operational-currency signature:**

| CVE | In s1n as | Notes |
|---|---|---|
| **CVE-2026-98432** | `tcprace` | Linux kernel TCP use-after-free — race in inet_opt handling; kernel CNA CVSS 9.8, published 2026-10-15 |
| CVE-2026-24061 | `check_telnetd` | telnetd |
| CVE-2026-109618 | `check_php2shell` | PHP OOM (Oct 2026 emergency release) |
| CVE-2026-109619 | `check_php2shell` | PHP UAF (Oct 2026 emergency release) |
| CVE-2026-111497 | `check_node2shell` | Brotli decoder overflow (handler targets Node.js) |
| CVE-2026-42945 | `check_nginx2shell` | Nginx |
| CVE-2026-42533 | `check_nginx42533` | Nginx (second CVE) |
| CVE-2026-31431 | `check_copyfail` | Linux kernel algif_aead "Copy Fail" (LPE, CVSS 7.8) |
| CVE-2026-46331 | `check_peditcow` | Linux kernel act_pedit "pedit COW" (LPE) |
| CVE-2026-64531 | `check_ovswrap` | Linux kernel openvswitch "OVSwrap" (LPE) |

> **Note:** The binary explicitly contains CVE identifier strings for all 34 CVEs above (e.g.
> `CVE-2026-109618_php2shell_oom`, `CVE-2021-44228` referenced via the `log4shell` handler name).
> These are embedded in the PyInstaller-compressed module bytecode, not the outer ELF.

### 4.3 Local privilege escalation

The `privesc` auto-ladder runs **all 12 local checks in sequence** (`m_privesc`), reporting
each as `vulnerable`/`patched`/`not exploitable` based on version + file-state logic. `m_enum`
gathers the prerequisites: kernel version, sudo version, polkit version, SUID files (`find / -xdev
-perm -4000`), capabilities, cron jobs. Weaponized handlers (PwnKit, DirtyPipe, DirtyCow, Samedit,
polkit3560) build real PoCs via gcc/ctypes and prove root with `uid=0` — no faked success.

### 4.4 Process injection (fileless execution)

Three in-memory execution primitives, all **no disk writes, no new process**:

- **`memexec`** — BOF-style: base64 ELF .so → `memfd_create` → `/proc/self/fd/<n>` → `dlopen` →
  call `entry(const char *args)` with stdout captured. 8 MB cap. Runs inline (a wedged object
  wedges the beacon).
- **`shinject`** — ptrace: attach target, borrow a syscall gadget from vdso/libc, remote-mmap an
  RWX page, write position-independent shellcode, single-step until the flag byte lands, restore
  original registers, release the page. x86_64 targets only. Needs same uid or `CAP_SYS_PTRACE`.
- **`rop`** — ROP-stepped remote syscalls: no fresh executable mappings. Every syscall runs via
  single-step through a validated in-libc gadget, original registers restored. Program shape:
  `{"defs": {name: str}, "calls": [[nr, a1..a6], ...]}` with `$ret`/`$ret2` back-references and
  staged string blobs. x86_64 only.

---

## 5. Credential & cryptocurrency theft

### 5.1 `steal` — credentials & secrets

**Desktop browsers** (Chrome-family "Login Data" + "Safe Storage" keyring; PBKDF2-SHA1 + AES-CBC
decryption, with `peanuts` hardcoded fallback key):
Chrome, Chrome Beta, Chromium, Edge, Vivaldi, Opera, Brave. Collects: decrypted passwords, cookies
(replay-ready export as `cookies.json` + Netscape `cookies.txt` with header `# exported by sky c2`),
browsing history (top 300 by visit count), autofill data (top 200). Session-token extraction identifies
high-value cookies by pattern (`session|auth|token|__Host-|__Secure-`). Firefox (cookies + cert9.db +
key4.db + logins.json) copied but password decryption not attempted.

**Android browsers** (9 targets by package name):
Chrome (`com.android.chrome`), Chrome Beta (`com.chrome.beta`), Brave (`com.brave.browser`),
Edge (`com.microsoft.emmx`), Firefox (`org.mozilla.firefox`), Firefox Nightly (`org.mozilla.fenix`),
Opera (`com.opera.browser`), Samsung Internet (`com.sec.android.app.sbrowser`),
DuckDuckGo (`com.duckduckgo.mobile.android`). Notes "android-keystore (not extracted)" — password
blobs are AES-GCM under an Android Keystore key; raw DBs are copied for later extraction.

**Crypto wallet browser extensions** (9 extensions with Chrome IDs):
MetaMask (`nkbihfbeogaeaoehlefnkodbefgpgknn`), Phantom (`bfnaelmomeimhlpmgjnjophhpkkoljpa`),
Rabby (`acmacodkjbdgmoleebolmdjonilkdbch`), Keplr (`dmkamcknogkgcdfhhbddcghachkejeap`),
CoinbaseWallet (`hnagjhoofiejdgjieacgijcopecmanli` — **incorrect**; the real Coinbase Wallet ID is
`hnfanknocfeofbddgcijnmhnfnkdnaad`; the s1n author embedded the wrong ID), MetaMask-alt (`ejbalbakoplchlghecdalmeeeajnimhm`),
Binance (`fhbohimaelbohpjbbldcngcnapndodjp`), TronLink (`ibnejdfjmmkpcnlpebklmnkoeoihofec`),
TerraStation (`aiifbnbfobpmeekipheeijimdpnlpgpp`). Scans: Local Extension Settings, Extension State,
Local Storage, Session Storage, IndexedDB, Sync Extension Settings. **MetaMask vault decryption**
built in (PBKDF2-SHA256 600k iterations + AES-GCM, per MetaMask vault format).

**Cloud / infra / dev credentials:**
`~/.aws/{credentials,config}`, `~/.config/gcloud/application_default_credentials.json`,
`~/.azure`, `~/.config/gcloud/*.json`, `~/.kube/config`, `~/.docker/config.json`,
`~/.git-credentials`, `~/.gitconfig`, `~/.ssh/*` (keys, certs, known_hosts, config, .ppk),
`~/.npmrc`, `~/.pypirc`, `~/.netrc`, `~/.config/gh/{hosts.yml,config.yml}`,
`~/.terraform.d`, OpenVPN (`*.ovpn`), WireGuard (`*.conf`), `~/.stripe/config`.

**AI-assistant tokens:** `~/.config/openai/config.json`, `~/.openai`, `~/.openai_api_key`,
`~/.config/anthropic/config.json`, `~/.anthropic`, `~/.config/huggingface/token`,
`~/.cache/huggingface/token`, `~/.config/openrouter/config.json`.

**Messaging / apps:** Signal (`~/.config/Signal/config.json`), Bitwarden, Discord, Slack, Telegram
(`~/.local/share/TelegramDesktop/tdata`), Steam (`~/.local/share/Steam/config`), Thunderbird.
Discord token extraction via regex: `[MN][\w-]{23,}\.[\w-]{6}\.[\w-]{27,}` + `mfa\.[\w-]{84}`.
Password manager databases: `*.kdbx` (KeePass).

**Shell histories** (10 files): bash, zsh, zhistory, fish, python, mysql, psql, sh, ash, node_repl.

**Live API-key surface (`m_env`):** scans process `environ`, shell histories, config files, and
`ps -eo args` for active credentials.

### 5.2 `cryptokeys` — offline wallet derivation

**Design philosophy (from the module's own docstring):** "A stealer that asks a balance API from
the victim's own machine leaves a log line, a DNS query and a timestamp on the host that was
otherwise quiet. The operator prices the addresses from his own egress, at his own pace."

Every candidate key is derived **locally and offline** to an address — no network calls, no clock,
no egress. The operator receives addresses they can price themselves.

**Pure-stdlib crypto (no dependencies):** secp256k1 (custom implementation), Keccak-256 (pre-NIST
0x01 padding, as Ethereum uses), RIPEMD-160 (pure Python — OpenSSL 3 dropped it from hashlib),
base58check (sha256d trailer), bech32, BIP32 (hierarchical deterministic derivation along m/... paths),
BIP39 (PBKDF2-HMAC-SHA512 mnemonic→seed), ed25519 (Solana layout).

**Derivation paths:** `m/44'/60'/0'/0/0` (first ETH), `m/44'/0'/0'/0/0` (first BTC legacy),
`m/84'/0'/0'/0/0` (first BTC native segwit). EIP-55 checksummed ETH addresses. P2PKH and P2WPKH
BTC addresses.

**Wallet file targets:** Electrum (`~/.electrum/wallets/*`), Ethereum keystore, Bitcoin `wallet.dat`,
Monero `*.keys`, Exodus, Atomic, Trezor, Ledger Live, Solana (`~/.config/solana/id.json`), Solflare,
Phantom, Keplr. Generic: `wallet.json`, `seed.txt`, `mnemonic*.txt`, `key*.txt`, `*.pem`, `.env*`.
Scan roots: `/root`, `/opt`, `/srv`, `/var/www`, `/home`.

**Android:** `storage/shared/`, `storage/emulated/0/`, Documents/Desktop/Downloads subdirectories.

**Bundle manifest:** per-run keyscan writes `keys.txt`/`keys.json` with per-key type, address,
encrypted flag, plaintext flag, and bundle sha256. `keyloot` re-hashes live and detects if a file
changed between scan and lift.

### 5.3 `bip39` — mnemonic & API-key scanner

Validates BIP-39 mnemonics (wordlist + SHA-256 checksum for windows of 12/15/18/21/24 words —
prose with common words like "word", "one" does not false-positive), classifies hits weak/interesting.

**API-key regex patterns (24):**

| Pattern name | Regex |
|---|---|
| `openai_key` | `sk-(?:proj-\|ant-)?[A-Za-z0-9_-]{20,}` |
| `aws_key` | `AKIA[0-9A-Z]{16}` |
| `aws_secret` | `[A-Za-z0-9/+=]{40}` |
| `github_pat` | `gh[pousr]_[A-Za-z0-9]{36,251}` |
| `gitlab_pat` | `glpat-[A-Za-z0-9_-]{20,}` |
| `hf_token` | `hf_[A-Za-z0-9]{20,}` |
| `groq_key` | `gsk_[A-Za-z0-9]{20,}` |
| `stripe_key` | `(?:sk_live\|sk_test\|rk_live\|rk_test)_[A-Za-z0-9]{20,}` |
| `slack_token` | `xox[abprs]-[A-Za-z0-9-]{10,}` |
| `slack_webhook` | `https://hooks.slack.com/services/T.../B.../...` |
| `sendgrid_key` | `\bSG\.[A-Za-z0-9_\-\.]{20,}\b` |
| `google_api_key` | `AIza[A-Za-z0-9_-]{35}` |
| `telegram_bot` | `\d{8,10}:[A-Za-z0-9_-]{34,45}` |
| `discord_token` | `[MN][\w-]{23,}\.[\w-]{6}\.[\w-]{27,}` |
| `discord_mfa` | `mfa\.[\w-]{84}` |
| `twilio_sid` | `AC[a-f0-9]{32}` |
| `jwt` | `eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}` |
| `pem_block` | `-----BEGIN [A-Z ]+PRIVATE KEY-----` |
| `generic_assignment` | `(?:api[_-]?key\|secret\|passwd\|password\|token\|bearer)\s*[:=\s]\s*['"]?...` |
| `evm_address` | `0x[a-fA-F0-9]{40}` |
| `evm_privkey` | `(?:0x)?[a-fA-F0-9]{64}` |
| `sol_address` | `[1-9A-HJ-NP-Za-km-z]{43,44}` (base58) |
| `btc_address` | `(?:bc1[a-z0-9]{25,62}\|[13][a-km-zA-HJ-NP-Z1-9]{25,34})` |
| `xprv` | `xprv[1-9A-HJ-NP-Za-km-z]{100,112}` |

Context words that elevate a match: `private`, `secret`, `wallet`, `seed`, `mnemonic`, `address`,
`backup`, `token`, `auth`, `password`, `credential`, `bearer`, plus service-specific: `stripe`,
`slack`, `github`, `gitlab`, `openai`, `anthropic`, `hugging`, `sendgrid`, `telegram`, `twilio`,
`google`.

### 5.4 Credential spray (`m_spray`)

Slow credential spray against **POP3, IMAP, SMTP, HTTP-POST** targets. One user × ordered password
list; stops on first hit or lockout signal (regex: `locked|blocked|too many|temporar|suspen|abuse|
throttl|denied.*attempt|try again later`). Floor delay **5 seconds**, list cap **1000**, both
enforced — no caller can accidentally hammer. TLS support for all four protocols. Counts only;
no password ever lands in the detail/error output.

---

## 6. Persistence & anti-forensics

**Five persistence arms** (`standup` tries all; "one arm is a node, three arms is a node that
survives a sweep it was not supposed to survive"):

1. **systemd** (root: `/etc/systemd/system/<name>.service`; user:
   `~/.config/systemd/user/<name>.service` + `loginctl enable-linger`). Unit template:
   `Restart=always, RestartSec=20`, `Environment=AGENT_CONF=<path>`.
2. **crontab** (`@reboot` + `*/5 * * * *` keeper script). Block-delimited (`# >>> … # <<<`).
3. **rc.local** (`/etc/rc.local` append as root).
4. **XDG autostart** (`~/.config/autostart/<name>.desktop`, `NoDisplay=true`).
5. **Android Magisk** (`/data/adb/service.d/<name>.sh` — infinite loop with `sleep 20`).

Each arm uses a **keeper script** that re-starts the agent only if `pgrep` says it's not running —
so a cron keeper and a boot hook racing each other still leave exactly one process.

- **Lab-confirmed install (user-level, on the first check-in):**
  `~/.config/systemd/user/systemd-resolved-helper.service`, a cron keeper
  `/tmp/.systemd-resolved-helper.keeper`, and `~/.config/autostart/systemd-resolved-helper.desktop` —
  all masquerading as `systemd-resolved-helper`; the bot reports the install back to the C2 in a
  `note` (`armed:[systemd-user,cron,autostart]`).

- **Ghost dormancy:** `ghost_pull` downloads `manifest.json` + `knowledge.enc` (encrypted knowledge
  pack) into `ghost_dir`, then enters dormancy. `ghost_wake` revives. `ghost_sleep` controls the
  dormancy interval. This allows the operator to park an implant silently and wake it later.

- **Deadman switch** (`deadman_reason` / `deadman_touch` / `self_destruct`): tracks `first_seen` /
  `last_ok`; triggers on any of: (a) `expire` timestamp reached, (b) `ttl_days` from first run
  exceeded, (c) `orphan_days` without a successful hello. Default when deploying via `propagate`:
  90-day TTL / 30-day orphan. Self-uninstall: kills `service.d/` and `agent.py` processes, strips
  autostart/crontab/rc.local entries, `systemctl disable --now`, removes transient `systemd-run`
  unit (`c2-un-*`), deletes `knowledge.enc`/`ghost_dir`. Operator can view/extend via `m_deadman`
  (`{days:n}` = set new expiry, `{clear:1}` = remove expiry, persisted to `agent.json`).

- **Encrypted module store:** `ghost_dir`, `knowledge.enc`, `manifest.json` — runtime-loaded modules
  stored encrypted on disk with HKDF labels `code_hash`, `modules_hash`, `knowledge`.

---

## 7. Indicators of compromise

**Host / filesystem**
- Install directory: `~/.s1n/` (agent + modules + `agent.json` + `agent.state`)
- `/tmp/.ss.png` (screenshot), `ghost_dir`, `knowledge.enc`, `manifest.json`
- `~/.config/autostart/systemd-resolved-helper.desktop` (masquerade),
  `~/.config/systemd/user/systemd-resolved-helper.service`, `/tmp/.systemd-resolved-helper.keeper` (cron keeper)
- Systemd unit prefix `c2-un-*` (transient self-destruct unit)
- Cron block: `# >>> systemd-resolved-helper` / `# <<< systemd-resolved-helper`
- Process: `python3 agent.py` with `AGENT_CONF` env var
- Cookie export header: `# exported by sky c2` (in Netscape cookies.txt)
- C2 verbs: `hello`/`hello_ok`, `beat`, `note`, `task` (`cmd`=module), `result`; task bus is NDJSON over TLS
- File extensions: `.b64` (base64 chunks during propagation), `c2ssh` (SSH key staging prefix),
  `c2bof` (memfd name prefix), `c2ext-` (extension memfd prefix), `__c2py__` (pyexec module name),
  `c2-un-` (systemd-run unit prefix)

**Network**
- E2E record magic **`s1n-e2e`**; `/api/<verb>` HTTPS POST; cert-pinned **:41443** listener
- DoH `GET /dns-query?dns=<base64url>` to **9.9.9.9**; DNS **TXT**/base32 tunneling
- Caddy-fronted :443 C2 (from code, not observed — config-driven host not in sample)

**Code artifacts / strings**
- `VER=s1n-1.5`, `E2E_PRIV`/`E2E_PUB`, HKDF labels `code_hash`/`modules_hash`/`knowledge`
- Deadly-sins module names (all 7): `avaritia`, `luxuria`, `invidia`, `superbia`, `gula`, `acedia`, `ira`
- Config keys: `psk`, `pin`, `pin_web`, `ttl_days`, `orphan_days`, `endpoints`

**CVEs (34 unique identifiers — the overlay row and php2shell each cover multiple):**
CVE-2026-98432, CVE-2026-24061, CVE-2026-109618, CVE-2026-109619,
CVE-2026-111497, CVE-2026-42945, CVE-2026-42533, CVE-2026-31431, CVE-2026-46331, CVE-2026-64531,
CVE-2021-4034, CVE-2022-0847, CVE-2021-3156, CVE-2021-3560, CVE-2016-5195, CVE-2019-14287,
CVE-2023-0386, CVE-2023-2640, CVE-2023-32629, CVE-2023-22809, CVE-2024-1086, CVE-2023-4911, CVE-2021-3493, CVE-2024-21626,
CVE-2021-44228, CVE-2022-22965, CVE-2017-5638, CVE-2019-11043, CVE-2023-46604, CVE-2023-22515,
CVE-2024-27198, CVE-2022-0543, CVE-2011-2523, CVE-2014-3120.

**C2 / delivery infrastructure:** `87.232.225.129` — loader :80 (observed; `/agent.bin` x86-64,
`/agent.bin.alpine` musl) and C2 (`:41443` observed; `:443` from code, not observed). Delivered via Docker-API exec on
2026-11-07 (the attack campaign used wallet/keystore/seed hunting across privileged container `/host` binds).

**Sample:** SHA-256 `42a822dbb4559f954fb9627d64d8c955f50c63cf49423e1af18e4bd092d89e95`.

---

## 8. Detection guidance

- **Network:** the default channel is **JSON over pinned TLS on :41443** (TLS 1.3 negotiated; client
  offers 1.0–1.3) and HTTPS `/api/<verb>` on :443, so the payload is TLS-encrypted — hunt the **TLS
  behaviour**, not plaintext: a client doing TLS to **:41443** that **pins a self-signed cert**, no SNI,
  a persistent connection with ~2 s heartbeats (the `beat` loop, §3.6). The `s1n-e2e` magic is on the wire **only** when the optional E2E layer is enabled. Also:
  sustained **base32 TXT** volume to one resolver (the `dns://`/`doh://` fallback).
  **TLS fingerprints** (lab-detonated from the glibc x86_64 build `42a822db`; the Alpine/musl
  build bundles a different OpenSSL and may produce different hashes):
  - **JA3:** `c12b4ccd5320bbb380ca1a9df90f771d`
  - **JA4:** `t13i311000_e8f1e7e78f70_d41ae481755e`
  - **Scope: the `:41443` cert-pinned fallback path only.** That path calls `wrap_socket(sock)`
    without a `server_hostname` argument (confirmed in bytecode: `PRECALL 1`, i.e. one positional
    arg), so the ClientHello carries **no SNI**. The `:443` primary path passes `server_hostname`
    to `wrap_socket` (confirmed: `PRECALL 2`), which adds SNI — its JA3/JA4 will differ.
  - **Caveat:** the ClientHello offers TLS 1.0–1.3 and OpenSSL's full default cipher list (31 suites
    including RSA key exchange and CBC-SHA). Stock CPython 3.10+ restricts to TLS 1.2+ and a narrower
    cipher list. The bytecode contains no `set_ciphers` or `minimum_version` override — the wider
    list comes from a CPython build compiled with `--with-ssl-default-suites=openssl` (Fedora/RHEL-family
    packaging does this), which lets OpenSSL's raw defaults through instead of Python's tighter policy.
    This is a build-environment clue: the author's Python 3.11 was built on a Fedora/RHEL-family system.
    The fingerprint is more distinctive than generic Python 3.11 from a Debian/Ubuntu build, but not
    unique to s1n — any application using the same OpenSSL-defaulting Python build without `set_ciphers`
    would match.
  - **Host-dependent:** a bundled libssl can still read the host's `openssl.cnf`, and some distros set
    `MinProtocol` or cipher policy there. The hash above is confirmed on **Ubuntu 24.04 (noble)** in our
    lab VM; a different victim OS may produce a different hash. The Alpine/musl build bundles a
    separate OpenSSL and will almost certainly differ.
  - Combine with destination (`:41443`) + no-SNI + a persistent connection with ~2 s heartbeats (§3.6)
    for high-confidence detection.
  - **Verification:** a sanitized ClientHello PCAP is at [`detection/s1n_clienthello.pcap`](detection/s1n_clienthello.pcap)
    (lab IPs only, MACs zeroed). Open it with any JA3 tool to independently verify the hash.
- **Host/EDR:** the `systemd-resolved-helper.desktop` autostart + a `c2-un-*` transient systemd unit;
  reads of browser "Safe Storage" + `~/.config/{openai,anthropic}` + `~/.aws/credentials` in one
  process; `knowledge.enc` / `ghost_dir` on disk.
- **YARA:** rules in [`detection/s1n.yar`](detection/s1n.yar). **Critical targeting note (validated against the sample):** the
  PyInstaller CArchive is **zlib-compressed**, so none of the s1n identity strings (`s1n-e2e`,
  `E2E_PRIV`, sin-codenames, `knowledge.enc`…) appear in the **packed on-disk ELF** — a string rule
  against the raw binary yields **zero matches** (confirmed). Run the identity rule (`s1n_framework`)
  against **PyInstaller-extracted modules or process memory**; detect the packed file either by the
  generic PyInstaller container (then unpack + rescan) or by hash.
- **Suricata:** rules in [`detection/s1n.rules`](detection/s1n.rules): `s1n-e2e` content match, JA3 + `:41443`
  (high-confidence), JA3-only triage, and fallback-port triage. The JA3 rules require `ja3` fingerprinting
  enabled in `suricata.yaml`. The primary C2 is pinned TLS (TLS 1.3 negotiated; client offers
  1.0–1.3), so the payload is usually encrypted — the content rule fires on the
  `peer://`/plaintext/MITM paths.

---

## 9. Methodology & limitations

- **Four-pass analysis.** (1) **Automated extraction** (2026-11-10 through 2026-11-16): PyInstaller-extracted
  bytecode, disassembly, and strings were processed via an automated pipeline on an isolated box, producing
  the initial IOCs and capability map. (2) **Lab detonation** (2026-11-14): the real sample was run in an
  isolated VM (no uplink) against a local sink — confirming the config schema, pinned TLS 1.3 transport and
  pin format, and capturing the **decrypted `hello` beacon** (which corrected the E2E overstatement). The
  command channel was driven end-to-end with benign tasks. (3) **LLM-assisted review of extracted strings and disassembly** (2026-12-05): all
  six modules' extracted string constants were reviewed, surfacing the complete CVE list (the automated
  pass had missed several), the shinject/rop injection primitives, the credential spray module, full
  wallet-extension IDs, and all API-key regex patterns. Spot-checked by hand against the bytecode.
  (4) **TLS fingerprint capture** (2026-12-05): second lab detonation of the real sample on an isolated
  Ubuntu 24.04 (noble) VM against a TLS sink with tcpdump, capturing the ClientHello for JA3/JA4
  extraction. The PCAP is published for
  independent verification.
- **No live C2 contact.** The C2 endpoint `87.232.225.129` was recovered from the observed launch
  command (`./z 87.232.225.129:41443`), not from a captured config file. The host was down by
  2026-11-16.
- **Decompilation was partial.** The Python decompiler (pycdc) produced stubs for most modules (CPython
  3.11 bytecode); the behavioral detail here comes from the complete **bytecode disassembly** and
  **extracted string constants**, not clean source. The strings were the richest signal — module docstrings,
  function descriptions, error messages, and literal CVE identifiers are all embedded in them.
- **Cross-checked.** CVE claims are verified against the literal identifier strings in the binary
  (e.g. `CVE-2026-109618_php2shell_oom`). The automated extraction pass under-extracted several
  capability modules; the manual review corrected this.

---

## 10. Propagation architecture

SSH lateral movement (`propagate`) operates in two modes:

- **`direct`** — the new node inherits this agent's C2 endpoints and dials the operator directly.
- **`peer`** — the new node's endpoints are set to `peer://<relay>` where the relay is this agent's
  LAN address + `peer_port`. The new node needs **no egress** — it talks only to the relay, which
  forwards to the C2. This builds a mesh behind NAT/firewalled networks.

Deployment: ships `agent.py` + `steal.py` + `exploits.py` + `bip39.py` + wordlist in base64 chunks
via SSH exec, writes a fresh `agent.json` on the target, starts it via `nohup python3 agent.py` +
`pgrep` confirmation. The PyInstaller build includes the `.py` source as data files inside the
CArchive (alongside the `.pyc` bytecode) — the `propagate` module extracts and transmits these
bundled source files, so the propagated copy runs as plain Python (no PyInstaller on the target). Auth: password (via `SSH_ASKPASS` helper, never on a command line), `key_b64`
(staged 0600, unlinked after), or `key_path`. Host keys not pinned (TOFU). Deadman provisioned at
deploy: defaults 90-day TTL / 30-day orphan unless overridden.

The agent install directory is `~/.s1n`.

---

## 11. Assessment

s1n-1.5 is a **broad, modern, and operationally current** post-exploitation framework:

- **34 named CVEs** — 14 pre-2026 local privesc (5 with weaponized runners),
  10 remote service exploits (+ 3 non-CVE), and 10 novel 2026 CVEs (including 3 kernel LPEs)
  demonstrating active development.
- **Fileless execution primitives** (memexec, shinject, rop) that go well beyond the typical Python RAT —
  `shinject` does ptrace-based shellcode injection into a remote process (analogous to Cobalt Strike's
  Windows `shinject`, same idea via ptrace instead of CreateRemoteThread); `memexec` loads ELF .so via
  memfd_create + dlopen (analogous to Sliver's in-memory execution / BOF loading); `rop` runs remote
  syscalls through libc gadgets with no executable mapping at all. Red-team-framework techniques, not
  commodity malware.
- **Offline cryptocurrency derivation** with pure-stdlib secp256k1/keccak256/RIPEMD-160/BIP32 — an
  operationally sophisticated design that avoids leaving network traces on the victim.
- **9 browser wallet extensions targeted by Chrome ID**, with MetaMask vault decryption built in.
- **24 API-key regex patterns** covering every major cloud/AI/payment/messaging service, plus generic
  secret patterns.
- **Credential spray** capability (POP3/IMAP/SMTP/HTTP-POST) with built-in lockout detection.

The Python/PyInstaller form is unusual for this capability level and keeps detection low (~2/75).
The operator ships both a glibc build (needs ≥2.35) and an **`agent.bin.alpine` musl build** (deployed
first in the loader to cover Alpine/older/embedded systems), so runtime reach is broad. The Alpine
build was not captured (the loader URL `87.232.225.129/agent.bin.alpine` returned HTTP 200 at fetch
time but was not saved); only the glibc build (`42a822db…`) is in hand.

The deadly-sins codenames (`avaritia`, `luxuria`, `invidia`, `superbia`, `gula`, `acedia`, `ira`) remain
a distinctive and unpublished signature. All seven appear in the beacon's `modules` array alongside the
named modules; their function could not be determined from static analysis — the sin names map to
dispatch entries whose handler code is in the compressed bytecode, so the mapping is confirmed but the
behaviour is not.

Against our [Heyiwei/LTM2](https://github.com/its-pickle-rickk/Heyiwei) work: s1n is the **broader and
more alarming specimen** — Heyiwei is a 4-service RAT (shell/exec/push/pull) with no exploit chain, no
stealer, and no credential spray; s1n is a full post-exploitation framework. Heyiwei remains the **deeper
protocol analysis** (we broke a bespoke encrypted protocol live); for s1n we validated the protocol by
lab detonation and recovered the C2 endpoint from the launch command. The C2 (`87.232.225.129`) went
dark by 2026-11-16.

---

*TLP:CLEAR. Detection content and IOCs are free to use. No malware binaries are distributed in this
repository.*

## License

[MIT](LICENSE) — the writeup, Suricata rules, and YARA rules are free to use, modify, and redistribute.
