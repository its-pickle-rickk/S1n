# s1n-1.5 — a modular Python post-exploitation framework

*Phoenix A honeypot project — technical malware analysis*
*Captured on my own sensor 2026-11-07. Published 2026-12-05. Revision 6 (2026-12-09); see [Revision history](#revision-history).*

---

## Executive summary

**s1n-1.5** is a modular Linux post-exploitation framework written in Python and shipped as a
single 9.1 MB PyInstaller ELF. Unlike the C/Go commodity (Mirai/Gafgyt) that dominates honeypot
captures, s1n combines a **remote-access agent, an exploit toolkit and a broad credential/crypto
stealer** behind one operator-driven control channel. I found no public reporting on it as of
2026-12-05. My pipeline shared the sample with MalwareBazaar 14 minutes after capture; three weeks
later 24 of 74 VirusTotal engines detected it, under generic labels.

It is **kept current**. Its code references 34 CVEs, from the 2011 vsftpd 2.3.4 backdoor to three
disclosed in October 2026; the newest (the PHP pair CVE-2026-109618/109619) was fixed upstream on
2026-10-21, 17 days before capture. The handlers behind those identifiers range from version checks
to working exploits, and for the newest entries the code mostly detects exposure and stops short of
a finished exploit (see §4).

Seven of its 92 commands are named after the **deadly sins**. Five are aliases for ordinary
handlers (`avaritia` → wallets, `luxuria` → sessions, `invidia` → sprawl, `superbia` → privesc,
`gula` → collect) and two (`acedia`, `ira`) have no handler in this build.

The channel the operator configured, and the one I tested, is **JSON over certificate-pinned
TLS**, on port 41443 in the first deployment and port 80 in the second (TLS 1.3
negotiated in lab; the client offers 1.0–1.3). The code also supports HTTPS, DNS, DoH and
peer-relay transports, and an **optional** end-to-end layer (X25519 + HKDF-SHA256 + AES-GCM) that
was *off* in my lab run. The bot authenticates with a **PSK** (sent as the `token` in its beacon),
**pins the C2 certificate**, and has a **deadman self-uninstall**.

**Evidence labels.** Claims in this report rest on one of three kinds of evidence, and I try to
say which: **sensor** (seen on the honeypot), **lab** (confirmed by running the sample in an
isolated VM against my own listener), and **code** (read from the extracted bytecode and its
strings, including the author's own comments, and not exercised by me).

> **Scope / confidence note.** This analysis combines **static** evidence (PyInstaller-extracted
> bytecode, disassembly and strings) and a **controlled lab detonation** (isolated VM, no uplink)
> that confirmed the C2 protocol, TLS pinning, and beacon format. The C2 address (`87.232.225.129`)
> comes from the sensor records (see *What I saw*) and was unreachable by 2026-11-16. CVE
> attributions are verified against the literal identifier strings in the binary. See *Methodology &
> limitations*.

---

## Key findings

- **Framework, not a bot.** Six Python modules (`agent`, `exploits`, `steal`, `cryptokeys`,
  `bip39`, `dnsframe`) behind a 92-command dispatcher, with runtime-loadable extensions. Three of
  the 92 advertised commands have no handler in this build. *(lab, code)*
- **34 CVEs referenced, 2011–2026.** 14 older local privilege-escalation CVEs (12 handlers),
  10 older remote-service CVEs, and 10 from 2026. All 34 identifiers are literal strings in the
  sample. Handlers range from version checks to exploits that report proof of execution; §4 gives
  a level for each. I ran none of them. *(code)*
- **Operator-driven, not self-spreading.** Exploit handlers stop once they have shown code
  execution. Installing on another host is a separate SSH `propagate` task (direct or relayed)
  that the operator must issue. *(code)*
- **In-memory execution.** `memexec` (shared object loaded from an anonymous memory file),
  `shinject` (ptrace injection, x86_64) and `rop` (system calls driven through existing libc
  code, no new executable memory). *(code)*
- **Broad secret theft.** 7 Chromium-family browsers, Firefox, 9 Android browsers (by package
  name), 9 wallet browser extensions (by Chrome extension ID), SSH/AWS/GCP/Kubernetes/Docker/Git
  and AI-assistant tokens, 24 API-key patterns, shell histories, messaging apps, and
  **pure-Python secp256k1/Keccak-256/RIPEMD-160/BIP32** for offline key-to-address derivation.
  Includes **Android/Termux** targeting. *(code)*
- **Credential spray.** POP3/IMAP/SMTP/HTTP-POST, deliberately slow, with lockout detection. *(code)*
- **Pinned-TLS C2 with alternatives.** Pinned TLS is what I saw (on :41443, then :80) and tested (on :41443); HTTPS,
  DNS, DoH and peer-relay transports and an optional end-to-end layer exist in code. *(sensor, lab, code)*
- **Dormancy and self-removal.** `ghost` commands park and wake an implant; a deadman switch
  removes it after a time limit or a long loss of contact. *(code)*

---

## What I saw

On 2026-11-07 an operator at `87.232.225.129` worked on my Docker API decoy for about ten hours.
The same address served the implant and was named as its C2, so scanning, staging and control all
ran from one host. *(sensor)*

| UTC | What happened |
|---|---|
| 06:04 | Docker API enumeration: version, container list, host info |
| 06:08 | Exec in a container: search for wallet and keystore files |
| 06:08–06:09 | Privileged containers created with the host filesystem mounted; the same search repeated against the host |
| 09:38–09:39 | Short-lived containers that check the machine's public IP address |
| 11:17 | System reconnaissance: user, hostname, OS release, mounts |
| 11:27 | **First deployment.** Implant fetched from `http://87.232.225.129/agent.bin`, saved as `/tmp/z` (SHA-256 `42a822db…`, 9,068,800 bytes) and started as `./z 87.232.225.129:41443`, followed by a check-in request to the loader carrying the hostname (`/p?h=<hostname>`) |
| 11:53 | Identity check and another check-in request |
| 12:24 | Hardware inventory: CPU count, memory, GPU |
| 13:08 | **Second deployment.** Config written to `/tmp/.rr/agent.json`, a fresh copy fetched as `z1` with the build chosen by CPU architecture, and started with `AGENT_CONF` pointing at the config; repeated at 13:09 |
| 13:42–13:45 | The Docker API fingerprinted again: host info and version |
| 16:14 | One more container created, this time from an image of the operator's own. Nothing further |

The entries describe the commands the operator sent to the decoy.

Three things stand out, and they are my reading, not something the records state. The wallet
search came first, hours before any implant: the money was the point and the implant followed. The
hardware inventory, GPU included, came just before the second, more careful deployment. And the
hours-long gaps between steps look like a person or a slow work queue, not one script running end
to end.

**Two deployments, two ports.**

- *First (11:27).* The binary was given nothing but an endpoint argument,
  `87.232.225.129:41443`, with no config file. In my lab the same binary exits at once when it has
  no config file, even with an endpoint argument (§3.5), which may be why the operator came back.
- *Second (13:08).* A config file was written first. It held an agent ID, a
  pre-shared key, a certificate pin (§7), `sleep` of 10 and an endpoint of `87.232.225.129:80` —
  the loader's own port. It set no `name`, so the default persistence name (§6) would have applied.
  The deployment script picks a build by CPU architecture, naming `agent.bin.arm64` and
  `agent.bin.armv7` alongside the x86-64 `agent.bin`.

The config uses the key names `agent_id` and `endpoint`. The code accepts these and normalises
`endpoint` into its internal `endpoints` list *(code)*.

Both endpoints are a bare `host:port`, which the code treats as pinned TLS (§3.1). The port-80
listener would therefore have to answer both plain HTTP (the loader) and TLS. I did not test
that: my protocol testing ran only against my own listener in the lab.

---

## 1. Identification

| Property | Value |
|---|---|
| Internal name / version | `s1n-1.5` (`VER` constant) |
| Packaging | PyInstaller one-file, **Python 3.11**, stripped ELF x86-64 |
| Size | 9,068,800 bytes (9.1 MB / 8.6 MiB) |
| SHA-256 | `42a822dbb4559f954fb9627d64d8c955f50c63cf49423e1af18e4bd092d89e95` |
| VirusTotal | 24/74 on 2026-11-29 (label `trojan.abtrojan/multiverze`). My pipeline does not upload to VirusTotal, but it shared the sample with MalwareBazaar at 11:41 UTC on 2026-11-07; VirusTotal first saw the file three minutes later, most likely through that sharing. I have no recorded reading from the day of capture. |
| Public reporting | None found (as of 2026-12-05) |

Earlier revisions said "~2/75 at capture". I could not find a recorded source for that figure and
have withdrawn it, along with the claim that the sample was lightly detected.

> **Naming note.** The `s1ngularity` string is also the name used in a 2025 supply-chain incident
> affecting Nx packages. I found **no evidence of a link** and make no attribution: the code and
> infrastructure I examined share nothing with that incident beyond the name, and I cannot say
> whether the name is a coincidence or a borrowing.

---

## 2. Architecture

s1n is organized as an `agent` core that dispatches to named modules. External modules can be
loaded at runtime (`extload`/`extcall`/`extlist`/`extunload`) from an encrypted on-disk store.

| Module | Role |
|---|---|
| `agent` | C2 beacon, 92-command dispatch, in-memory execution, persistence, deadman |
| `exploits` | Checks, probes and exploits referencing 34 CVEs (14 older local, 10 older remote, 10 from 2026) |
| `steal` | Browser credentials, cloud/dev secrets, AI-assistant tokens, shell histories |
| `cryptokeys` | Cryptocurrency wallet / keystore / seed extraction |
| `bip39` | Mnemonic detection + 24 API-key regex patterns + classification |
| `dnsframe` | DNS-tunnel (TXT/base32) exfiltration transport |

### Command surface (92 commands — full beacon `modules` array)

Terminology: *modules* here means the six Python files above; *commands* means the 92 names the
bot advertises (confusingly, in a beacon field called `modules`).

The authoritative command list is the `modules` array in the bot's `hello` beacon, captured decrypted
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

Grouped by function. Descriptions marked *(name only)* are inferred from the command name: I
recovered a handler for them but no docstring or status text, so treat them as unconfirmed.

- **Execution / in-memory:** `memexec`, `shinject`, `rop` (see §4.4), `pyexec` (run pushed Python
  in the agent's process), `extload`/`extcall`/`extlist`/`extunload`/`ext` (runtime extensions),
  `shell`
- **Escalate / exploit:** `privesc`/`privesc_check` (the local ladder), `exploit` (sequential
  remote chain), plus per-target handlers: `btfrag`, `copyfail`, `docker`, `dockerapi`, `elastic`,
  `lighttpd`, `lockdown`, `log4shell`, `mac`, `ovswrap`, `pedit`, `php2shell`, `redis`, `tcprace`,
  `vsftpd`
- **Lateral movement:** `propagate` (SSH install, direct or relayed), `sshexec`
- **Steal:** `browsers`, `chromium`, `wallets`, `cryptokeys`, `cryptosteal`, `keyscan`/`keyloot`
  (offline key-to-address derivation), `apikeys`/`api_keys`, `sessions`, `filescan`, `collect`
  (bulk collection), `identity`/`idb`, `cat`, `env`, `sprawl` *(name only; grouped with the
  credential handlers)*
- **Credential spray:** `spray`
- **Keylogging:** `keys_on`, `keys_off`, `keys_dump`
- **Recon / housekeeping:** `sysinfo`, `enum`, `capab` (capability inventory), `clean`, `getfile`,
  `putfile`, `ls`, `ps`, `screenshot` (→ `/tmp/.ss.png`), `kill`, `sleep`
- **Persistence:** `persist`/`persist_status`, `standup`, `uninstall`, `deadman`, `endpoints`
  (rewrite the C2 list)
- **Dormancy:** `ghost`/`ghost_status`, `ghost_wake`, `ghost_pull`, `ghost_sleep`
- **Troll:** `troll` (desktop notification + text-to-speech: "pwned by s1ngularity")
- **Name only:** `clipper`, `clip`, `memscrape`/`mem`, `ocr`, `shadow`, `watch`, `hijack` — each
  has its own handler, none has a recovered description
- **Reachable, purpose not determined:** `silent`, `silenttcp` (both names map to one handler,
  which also sits in the remote exploit chain)
- **No handler found in this build:** `plague`, and the two sin names `acedia` and `ira` (below)

### The deadly sins

All seven names appear in the beacon. The dispatch table maps five of them onto ordinary handlers
and leaves two unassigned *(code)*:

| Command | Sin | Dispatches to |
|---|---|---|
| `avaritia` | greed | wallet and keystore theft (same handler as `wallets`) |
| `luxuria` | lust | session-token theft (same handler as `sessions`) |
| `invidia` | envy | same handler as `sprawl` |
| `superbia` | pride | the local privilege-escalation ladder (same handler as `privesc`) |
| `gula` | gluttony | bulk collection (same handler as `collect`) |
| `acedia` | sloth | no handler in this build |
| `ira` | wrath | no handler in this build |

So the sins are a naming flourish over existing capability, not a hidden second command set.

---

## 3. Command-and-control protocol

The channel I observed and tested is **JSON over certificate-pinned TLS** (TLS 1.3 negotiated in
lab; the ClientHello offers 1.0–1.3). The code supports four other transports and an **optional**
end-to-end encryption layer that was **off** in my lab run (the `hello` beacon carried
`"e2e":null`).

### 3.1 Transports

Five transports are selected by URI scheme *(code, except where noted)*:

- **`tls://` — certificate-pinned TLS** to a self-signed listener. The author's comments use port
  41443; on my sensor the operator used 41443 and then 80.
  A bare `host:port` endpoint defaults to this scheme, which is the form both observed deployments
  used *(sensor)*. **Lab-confirmed:** TLS 1.3 negotiated (the client offers 1.0–1.3; the server
  selects); the pin is **`sha256(getpeercert(binary_form=True))` in lowercase hex**, compared with
  the config `pin` and never skipped — an empty or wrong pin fails with
  `RuntimeError('pin mismatch')` before any data is sent. No SNI is sent.
- **`https://` — `POST /api/<type>`** on port 443, verified against the system CA store and **not
  pinned**. The author's own docstring describes the design: "HTTPS POST /api/<verb> through caddy
  (443, real certificate, SNI) ... The cert pin belongs to the self-signed 41443 listener and does
  NOT match caddy's leaf, so Web relies on PKI. If the target's CA store is too old to build a chain
  we fall back to the pinned tls endpoint instead of dropping the node." So the author treats HTTPS
  as the primary path and pinned TLS as the fallback, but pinned TLS is the only one I saw in use,
  and nothing ties a :443 endpoint to the observed C2 address. A `pin_web` key exists in the config
  schema; I did not find it used on this path.
- **`peer://`** — JSON lines to another implant on the LAN, which relays to the C2.
- **`dns://`** — DNS-over-TCP; JSON messages → lowercase base32 → 48-char labels; a message is
  one or more queries headed by `[rid, seq, n]` labels. Replies are JSON envelopes `{"rid","m"}` in
  TXT answers, matched by `rid` on the implant. The framing lives in `dnsframe.py`.
- **`doh://`** — the same framing over DNS-over-HTTPS
  (`GET <resolver>/dns-query?dns=<base64url RFC1035 query>` with `Accept: application/dns-message`
  and a browser User-Agent). The default resolver is Quad9.

Message types on the channel: **`hello`**, **`beat`**, **`note`**, **`task`**, **`result`** (§3.6).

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
  32-byte key from the X25519 shared secret, salted with a fixed string.
- **Record encryption:** **AES-256-GCM** (the 32-byte HKDF output), nonce = **`os.urandom(12)`**
  (a fresh random 12-byte nonce per message); the call also passes an AAD whose value was not
  recoverable from the excerpt.
- **On the wire:** an E2E-wrapped message is JSON carrying the ephemeral public key, the nonce and
  the ciphertext. The string `s1n-e2e` is used only inside the key derivation and is **not sent on
  the wire**. Earlier revisions of this report called it a "record magic" and shipped a Suricata
  rule for it; that was wrong and the rule is withdrawn.
- **Code/module-hash labels:** separate HKDF label strings `code_hash`, `modules_hash`, `knowledge`
  appear in the module, but on the C2 session key the derivation uses `info=None`; these labels are
  associated with the encrypted on-disk module store / integrity binding rather than, as far as I
  can confirm, the C2 session key itself.

In summary: ephemeral X25519 → ECDH → HKDF-SHA256(salt=`"s1n-e2e"`,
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

Key points: `t` = message type (`hello`); `token` = the PSK (registration auth); `e2e":null` = the optional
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
(`FileNotFoundError: agent.json`). A command-line argument **overrides the endpoint list**, but the
config file must still exist (it supplies `psk`, `pin`, `sleep` and the rest). A bare `host:port`
endpoint selects the pinned-TLS transport.

**On the sensor** the operator tried both ways: first the bare binary with an endpoint argument and
no config file, then, about 100 minutes later, an `agent.json` selected through `AGENT_CONF` (see
*What I saw*). Earlier revisions of this report said the config was never captured. That was
wrong: it is in the sensor's command records.

### 3.6 Command channel (lab-driven)

Running the sample against my own listener showed the message flow — newline-delimited JSON over
the pinned-TLS connection *(lab)*:

- **`hello`** (bot→server): the registration beacon. The server must acknowledge it or the bot
  drops the connection.
- **`beat`** (bot→server): periodic heartbeat. The interval comes from the config `sleep` value
  plus jitter, with a floor of a few seconds in code, so it is **not a fixed indicator**. (Earlier
  revisions quoted "~2 s"; that reflected a lab config value.)
- **`note`** (bot→server): status reports — for example a `standup` note listing the persistence
  just installed.
- **`task`** (server→bot): sent in reply to a heartbeat. It names one of the 92 commands; it is
  **not a shell command line**.
- **`result`** (bot→server): structured result with an exit code and output. An unknown command
  returns an error result, confirming structured dispatch.

I validated this with one benign task; no capability command was run.

---

## 4. Exploitation

### 4.1 Levels

All 34 CVE identifiers appear as literal strings in the sample, usually joined to a handler name.
What sits behind each one varies, so every row below carries a level:

- **Exploit** — the handler attempts exploitation and reports proof of code execution.
- **Probe** — the handler actively tests the target; any follow-on exploitation is a separate or
  unfinished step.
- **Check** — a version or state check, sometimes with a separate exploit mode.

Levels are read from handler names and the author's own status strings *(code)*. **I did not run
any exploit handler**, so they describe what the code claims, not what I saw work.

### 4.2 CVE list (34)

**2026 CVEs (10):**

| CVE | In s1n as | What it is | Level |
|---|---|---|---|
| **CVE-2026-98432** | `tcprace` | Linux kernel TCP use-after-free, fixed upstream 2026-10-15. Public severity scores range from 5.9 to 9.8; the author's string cites 9.8. The author's own status string says reliable exploitation still needs lab work. | Probe |
| CVE-2026-24061 | `check_telnetd` | GNU InetUtils telnetd authentication bypass | Exploit |
| CVE-2026-109618 | `check_php2shell` | PHP "PHP2Shell" pair, fixed 2026-10-21. The author labels this one an out-of-memory bug. | Probe |
| CVE-2026-109619 | `check_php2shell` | Same handler. The author labels this one a use-after-free; public write-ups describe stale global state leading to heap corruption. | Probe |
| CVE-2026-111497 | `check_node2shell` | Brotli decoder out-of-bounds write ("node2shell" / "HTTP2Shell"); the handler targets Node.js | Probe |
| CVE-2026-42945 | `check_nginx2shell` | nginx rewrite-module heap overflow | Probe |
| CVE-2026-42533 | `check_nginx42533` | nginx `map` + regex heap overflow; the author's strings describe a full chain with several preconditions | Exploit |
| CVE-2026-31431 | `check_copyfail` | Linux kernel algif_aead "Copy Fail" (local) | Check + exploit mode |
| CVE-2026-46331 | `check_peditcow` | Linux kernel act_pedit "pedit COW" (local) | Check + exploit mode |
| CVE-2026-64531 | `check_ovswrap` | Linux kernel openvswitch "OVSwrap" (local) | Check + exploit mode |

Handler names such as `php2shell` and `node2shell` follow the public nicknames for those bugs.
Three of the ten are from October 2026, which is what makes the kit current; note that for those
three the level is Probe.

**Older local privilege escalation (12 handlers, 14 CVEs):**

| CVE | Component | Level |
|---|---|---|
| CVE-2021-4034 | polkit pkexec (PwnKit) | Exploit |
| CVE-2022-0847 | Linux kernel (DirtyPipe) | Exploit |
| CVE-2016-5195 | Linux kernel (DirtyCow) | Exploit |
| CVE-2021-3156 | sudo (Baron Samedit) | Check in the ladder; a separate exploit function needs a compiler on the target |
| CVE-2021-3560 | polkit D-Bus race | Exploit |
| CVE-2023-4911 | glibc ld.so (Looney Tunables) | Check + exploit mode |
| CVE-2019-14287 | sudo user-ID bypass | Probe |
| CVE-2023-0386 / CVE-2023-2640 / CVE-2023-32629 | OverlayFS escapes (one handler) | Check + exploit mode |
| CVE-2024-1086 | nf_tables double-free | Check + exploit mode |
| CVE-2021-3493 | Ubuntu OverlayFS | Check + exploit mode |
| CVE-2023-22809 | sudoedit bypass | Check |
| CVE-2024-21626 | runc container escape | Check |

Four handlers here report proof of root in the author's strings: PwnKit, DirtyPipe, DirtyCow and
the polkit race. The others check for the condition and leave exploitation to a separate mode.

**Older remote services (10 CVEs):**

| CVE | Component | Level |
|---|---|---|
| CVE-2022-0543 | Redis Lua sandbox escape | Exploit |
| CVE-2011-2523 | vsftpd 2.3.4 backdoor | Exploit |
| CVE-2014-3120 | Elasticsearch dynamic scripting | Exploit |
| CVE-2021-44228 | Log4j (Log4Shell) | Probe |
| CVE-2022-22965 | Spring4Shell | Probe |
| CVE-2017-5638 | Apache Struts 2 | Probe |
| CVE-2019-11043 | php-fpm | Probe |
| CVE-2023-46604 | Apache ActiveMQ | Probe |
| CVE-2023-22515 | Atlassian Confluence | Probe |
| CVE-2024-27198 | JetBrains TeamCity | Probe |

**Handlers with no CVE string:** an unauthenticated Docker API handler (Exploit; the same kind of
exposure this sample arrived through), a Bluetooth proximity probe (Probe; the author's own string
says it is "not RCE"), a neighbour-table MAC lookup (recon), a lighttpd banner check, a handler named
`lockdown`, and `silenttcp`. All three are reachable from the dispatch table, and the purpose of
`silenttcp` is not determined. My earlier analysis tied `lockdown` to port 62078 (Apple's lockdownd,
the iOS pairing/sync service); I could not re-confirm the port number in the material I kept, so
that link rests on the handler name. I have no evidence about what, if anything, these three are
meant to exploit.

### 4.3 How the handlers are driven

The `exploit` command runs the remote handlers in a fixed sequence against a target the operator
names. The `privesc` command walks the 12 local handlers in sequence and reports each as
vulnerable, patched or not exploitable, after an enumeration step that gathers kernel, sudo and
polkit versions, SUID files, capabilities and cron jobs. In both cases a success ends at proof of
execution; nothing is installed automatically (see §10).

### 4.4 In-memory execution

Three primitives for running operator-supplied code without writing a payload to disk *(code)*.
None is new as a technique. The agent itself is still an ordinary file on disk with ordinary
persistence.

- **`memexec`** — what the author calls a BOF (in practice an ordinary ELF shared object): base64 ELF .so → `memfd_create` → `/proc/self/fd/<n>` → `dlopen` →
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
high-value cookies by pattern (`session|auth|token|__Host-|__Secure-`). Firefox: cookies, cert9.db,
key4.db and logins.json are copied. Passwords are not decrypted on the host, but those files allow
offline decryption when no primary password is set.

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
`hnfanknocfeofbddgcijnmhnfnkdnaad`; the s1n author embedded the wrong ID), MetaMask's Microsoft Edge add-on ID (`ejbalbakoplchlghecdalmeeeajnimhm`),
Binance (`fhbohimaelbohpjbbldcngcnapndodjp`), TronLink (`ibnejdfjmmkpcnlpebklmnkoeoihofec`),
TerraStation (`aiifbnbfobpmeekipheeijimdpnlpgpp`). Scans: Local Extension Settings, Extension State,
Local Storage, Session Storage, IndexedDB, Sync Extension Settings. A **MetaMask vault decryption**
routine is included (PBKDF2-SHA256 600k iterations + AES-GCM), but it works only when the operator
supplies the vault password with the task; otherwise the encrypted vault is taken as-is.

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

Slow credential spray against **POP3, IMAP, SMTP and HTTP-POST** targets: one user against an
ordered password list, stopping on the first hit or on a lockout signal (a pattern matching words
such as "locked", "too many", "try again later"). The code enforces a 5-second minimum delay and a
1000-entry cap, and supports TLS for all four protocols. *(code)*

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

- **Naming.** Every mechanism is named after one configurable value. When the config gives none,
  the built-in default is **`systemd-resolved-helper`** *(code)*. With that default the user-level
  paths are `~/.config/systemd/user/systemd-resolved-helper.service`, a cron keeper at
  `/tmp/.systemd-resolved-helper.keeper`, and
  `~/.config/autostart/systemd-resolved-helper.desktop`. An operator who sets another name changes
  all of them.

- **Lab-confirmed install (user-level):** on first check-in the sample installed three mechanisms
  (systemd user unit, cron keeper, autostart), under the name my lab config set, and reported them to the server in a `note`
  (`armed:[systemd-user,cron,autostart]`).

- **Dormancy:** the `ghost` commands let the operator park an implant and wake it later.
  `ghost_pull` fetches `manifest.json` and `knowledge.enc` and stores them under `~/.s1n/`. I did
  not determine what the encrypted pack contains, or whether it is the same store the `ext*`
  commands load extensions from.

- **Deadman switch** (`deadman_reason` / `deadman_touch` / `self_destruct`): tracks `first_seen` /
  `last_ok`; triggers on any of: (a) `expire` timestamp reached, (b) `ttl_days` from first run
  exceeded, (c) `orphan_days` without a successful hello. Nodes installed by `propagate` default to
  a 90-day TTL and 30-day orphan limit. On trigger it kills its processes, strips
  autostart/crontab/rc.local entries, disables its systemd unit, uses a transient `systemd-run`
  unit (`c2-un-*`) and deletes its files. The operator can view or change the expiry with the
  `deadman` command.

- **`troll`** is the opposite of stealth: a desktop notification and text-to-speech announcing the
  compromise.

---

## 7. Indicators of compromise

**Host / filesystem**
- Install directory: `~/.s1n/` (agent + modules + `agent.json` + `agent.state`; also
  `knowledge.enc` and `manifest.json` when dormancy is used)
- `/tmp/.ss.png` (screenshot)
- With the default name (an operator can change it):
  `~/.config/autostart/systemd-resolved-helper.desktop`,
  `~/.config/systemd/user/systemd-resolved-helper.service`,
  `/tmp/.systemd-resolved-helper.keeper` (cron keeper), and a cron block delimited by
  `# >>> systemd-resolved-helper` / `# <<< systemd-resolved-helper`
- Transient systemd unit prefix `c2-un-*` (during self-uninstall)
- Process: `python3 agent.py` with an `AGENT_CONF` environment variable (nodes installed by
  `propagate`)
- Cookie export header: `# exported by sky c2` (in Netscape cookies.txt)
- Names used at runtime: `.b64` (base64 chunks during propagation), `c2ssh` (SSH key staging
  prefix), `c2bof` (memfd name prefix), `c2ext-` (extension memfd prefix), `__c2py__` (pyexec
  module name)

**Network**
- Certificate-pinned TLS to **:41443** or **:80**, no SNI, long-lived connection with periodic heartbeats
  *(sensor, lab)*. JA3/JA4 in §8.
- `/api/<type>` HTTPS POST on :443 *(code; the host is set by config and was not observed)*
- DoH `GET /dns-query?dns=<base64url>` to Quad9; DNS **TXT**/base32 tunneling *(code)*
- **Not a network indicator:** the string `s1n-e2e`. It is a key-derivation constant and is never
  sent.

**Code artifacts / strings** (extracted modules or process memory)
- `s1n-1.5`, `s1n-e2e`, `E2E_PRIV`/`E2E_PUB`, HKDF labels `code_hash`/`modules_hash`/`knowledge`
- `pwned by s1ngularity`, `exported by sky c2`
- Deadly-sins command names: `avaritia`, `luxuria`, `invidia`, `superbia`, `gula`, `acedia`, `ira`
  (weak alone: any text about the seven sins contains them)
- Config keys: `psk`, `pin`, `pin_web`, `ttl_days`, `orphan_days`, `endpoints`

**CVEs (34 unique identifiers — the overlay row and php2shell each cover multiple):**
CVE-2026-98432, CVE-2026-24061, CVE-2026-109618, CVE-2026-109619,
CVE-2026-111497, CVE-2026-42945, CVE-2026-42533, CVE-2026-31431, CVE-2026-46331, CVE-2026-64531,
CVE-2021-4034, CVE-2022-0847, CVE-2021-3156, CVE-2021-3560, CVE-2016-5195, CVE-2019-14287,
CVE-2023-0386, CVE-2023-2640, CVE-2023-32629, CVE-2023-22809, CVE-2024-1086, CVE-2023-4911, CVE-2021-3493, CVE-2024-21626,
CVE-2021-44228, CVE-2022-22965, CVE-2017-5638, CVE-2019-11043, CVE-2023-46604, CVE-2023-22515,
CVE-2024-27198, CVE-2022-0543, CVE-2011-2523, CVE-2014-3120.

**C2 / delivery infrastructure:** `87.232.225.129` *(sensor)*
- Source address of the whole intrusion (Docker API on 2026-11-07, 06:04–16:14 UTC)
- Loader on `:80`: `/agent.bin` (glibc x86-64, fetched), `/agent.bin.alpine` (musl, offered),
  `/agent.bin.arm64` and `/agent.bin.armv7` (named in the deployment script), and a check-in path
  `/p?h=<hostname>`
- C2 endpoints given to the implant: `:41443` (first deployment, launch argument) and `:80`
  (second deployment, config file), as recorded on the sensor on 2026-11-07.
- C2 certificate pin, from the operator's config (SHA-256 of the certificate; I never saw the
  certificate itself): `59a7c319eab6de76bbf1607f5fa0109173b7eeff780ef7337cec74cdaf3e4d31`
- Staging on the victim: `/tmp/z`; `/tmp/.rr/` holding `agent.json`, `z1` and `log`; process
  started with `AGENT_CONF=/tmp/.rr/agent.json`

**Sample:** SHA-256 `42a822dbb4559f954fb9627d64d8c955f50c63cf49423e1af18e4bd092d89e95`
(shared with MalwareBazaar on 2026-11-07).

---

## 8. Detection guidance

- **Network:** the channel is TLS, so hunt the **handshake and connection behaviour**, not
  plaintext: a client doing TLS to **:41443**, or TLS on **port 80**, with no SNI and a long-lived
  connection with periodic heartbeats. The port is the operator's choice; both were used on my
  sensor. The heartbeat interval follows the config's `sleep` value (10 seconds in the config I
  captured), so it is not a fixed indicator.
  Also: sustained **base32 TXT** volume to one resolver (the `dns://`/`doh://` transports, from
  code).
  **TLS fingerprints** for the pinned-TLS path (lab-captured from the glibc x86_64 build
  `42a822db` on Ubuntu 24.04):
  - **JA3:** `c12b4ccd5320bbb380ca1a9df90f771d`
  - **JA4:** `t13i311000_e8f1e7e78f70_d41ae481755e`
  - **Why no SNI:** that path calls `wrap_socket(sock)` without a `server_hostname` argument. The
    HTTPS path passes `server_hostname`, so it sends SNI whenever the endpoint is a hostname
    (Python does not send SNI for an IP-literal endpoint), and its fingerprint then differs.
  - **What is unusual:** the ClientHello offers TLS 1.0–1.3 and 31 cipher suites including RSA key
    exchange and CBC-SHA. Stock CPython 3.10+ restricts itself to TLS 1.2+ and a narrower list, and
    the bytecode contains no `set_ciphers` or `minimum_version` override. That points to a CPython
    built with `--with-ssl-default-suites=openssl`, which lets OpenSSL's defaults through. Some
    distributions build Python this way, Fedora and RHEL among them. **This is a lead, not a
    finding:** I did not examine the bundled libraries, so I cannot name the build environment.
  - **Not unique:** any application on the same kind of Python build that keeps the defaults will
    match. Combine with the port, no SNI and connection behaviour.
  - **May vary:** the bundled OpenSSL reads its configuration from the path compiled into it; where
    that file exists on a victim and sets protocol or cipher policy, the offer changes. The hash
    above is confirmed only on Ubuntu 24.04. The Alpine/musl build bundles a separate OpenSSL and
    will likely differ.
  - **Verification:** a sanitized ClientHello PCAP is at [`detection/s1n_clienthello.pcap`](detection/s1n_clienthello.pcap)
    (lab IPs only, MACs and timestamps zeroed). Open it with any JA3 tool to check the hash.
- **Host/EDR:** the default-name persistence files (§7); a `c2-un-*` transient systemd unit; one
  process reading browser "Safe Storage", `~/.config/{openai,anthropic}` and `~/.aws/credentials`;
  `~/.s1n/` on disk.
- **YARA:** rules in [`detection/s1n.yar`](detection/s1n.yar). The PyInstaller CArchive is
  **zlib-compressed**, so none of the s1n identity strings appear in the **packed on-disk ELF** — a
  string rule against the raw binary yields zero matches (confirmed). Run `s1n_framework` against
  **PyInstaller-extracted modules or process memory**; detect the packed file by hash, or flag
  PyInstaller containers generically, unpack and rescan. Revision 2 tightened the rule: the sin
  names no longer match on their own, and the bare `s1ngularity` string was dropped because it also
  matches artifacts of the unrelated 2025 incident. The revised rule compiles cleanly (YARA 4.5.0)
  and matches the extracted `agent` and `steal` modules; the other four modules carry no identity
  strings and do not match.
- **Suricata:** rules in [`detection/s1n.rules`](detection/s1n.rules): JA3 + `:41443`, JA3 on
  port 80, JA3-only triage, and port triage. The JA3 rules require `ja3` fingerprinting enabled in `suricata.yaml`.
  **Withdrawn:** sid 9100001, which matched `s1n-e2e` on the wire. That string is never sent, so
  the rule could not fire; remove it if you deployed the earlier file. **Tested** with Suricata 7.0.3:
  the file loads without errors or warnings, and replaying the published capture fires sids 9100003,
  9100004 and 9100002. Sid 9100005 (port 80) loads but is not exercised, because I have no
  port-80 capture.

---

## 9. Methodology & limitations

- **Four-pass analysis.** (1) **Automated extraction** (2026-11-10 through 2026-11-16): PyInstaller-extracted
  bytecode, disassembly, and strings were processed via an automated pipeline on an isolated box, producing
  the initial IOCs and capability map. (2) **Lab detonation** (2026-11-17 per the lab logs; earlier revisions said 2026-11-14): the real sample was run in an
  isolated VM (no uplink) against a local sink — confirming the config schema, pinned TLS 1.3 transport and
  pin format, and capturing the **decrypted `hello` beacon** (which corrected the E2E overstatement). The
  command channel was driven end-to-end with benign tasks. (3) **LLM-assisted review of extracted strings and disassembly** (2026-12-05): all
  six modules' extracted string constants were reviewed, surfacing the complete CVE list (the automated
  pass had missed several), the shinject/rop injection primitives, the credential spray module, full
  wallet-extension IDs, and all API-key regex patterns. Spot-checked by hand against the bytecode.
  (4) **TLS fingerprint capture** (2026-12-05, 19:03 UTC): the glibc x86-64 build ran in the isolated lab on an
  Ubuntu 24.04 (noble) victim VM against a local TLS listener on :41443, recorded with tcpdump on
  the lab gateway, to capture the ClientHello for JA3/JA4 extraction. The published PCAP is the
  first four packets of that capture, with MAC addresses and timestamps zeroed; its ClientHello is
  byte-identical to the original's.
- **Protocol tested in the lab only.** Everything here about the protocol comes from running the
  sample against my own listener. The C2 address `87.232.225.129` comes from the sensor records: it is
  the source of the intrusion, the loader, and the endpoint in the captured config. The host was down by
  2026-11-16.
- **Decompilation was partial.** The Python decompiler (pycdc) produced stubs for most modules (CPython
  3.11 bytecode); the behavioral detail here comes from the **bytecode disassembly** and
  **extracted string constants**, not clean source. For the `exploits` module I worked from its
  strings and the agent's dispatch table only, so handler levels there are the author's wording, not
  behaviour I traced. The strings were the richest signal — module docstrings,
  function descriptions, error messages, and literal CVE identifiers are all embedded in them.
- **Revision 2 review** (2026-12-05): the published report was re-checked claim by claim against
  the extracted bytecode, the lab captures and public CVE records. That pass produced the sin
  dispatch mapping, the per-CVE levels, and the corrections listed under *Revision history*.
- **Revision 3** (2026-12-05): sensor records were queried for the intrusion itself, which
  produced the timeline and the captured config, and the revised YARA rule was run against the
  extracted modules.
- **Still unknown.** Whether either observed deployment would have worked, and whether port 80
  really serves both the loader and the C2; detection on the day of capture; the contents of the
  dormancy pack; the function of the commands marked *name only*; the build environment behind the
  TLS fingerprint.
- **Cross-checked.** CVE claims are verified against the literal identifier strings in the binary
  (e.g. `CVE-2026-109618_php2shell_oom`). The automated extraction pass under-extracted several
  capability modules; the manual review corrected this.

---

## 10. Lateral movement

**Nothing in the code I reviewed spreads on its own** *(code)*. Exploit handlers stop once they
have shown code execution, and installing on a new host is a separate `propagate` task the operator
must issue. A `plague` command is advertised in the beacon but has no handler in this build.

`propagate` works over SSH in two modes:

- **`direct`** — the new node inherits this agent's C2 endpoints and dials the operator directly.
- **`peer`** — the new node's endpoints are set to `peer://<relay>`, where the relay is this
  agent's LAN address. The new node needs no route to the internet: it talks only to the relay,
  which forwards to the C2.

Deployment copies Python source (`agent.py`, `steal.py`, `exploits.py`, `bip39.py`, `dnsframe.py`
where available, and the BIP-39 wordlist) in base64 chunks over SSH, writes a fresh `agent.json` on
the target, and starts it with the target's own `python3`. **`cryptokeys.py` is not copied**, so
nodes installed this way lack offline address derivation. The files I extracted from the captured
PyInstaller build are compiled modules and the wordlist, with no `.py` source among them, so this
particular binary may not be able to propagate itself as shipped.

Authentication is by password (through an `SSH_ASKPASS` helper), supplied key material, or a key
path. Host keys are not pinned. A deadman limit is set at deploy time: 90-day TTL and 30-day orphan
by default.

The install directory is `~/.s1n`.

---

## 11. Assessment

s1n-1.5 is a **broad, maintained, operator-driven** post-exploitation toolkit.

- **Breadth is the story.** One Python codebase covers remote access, 34 CVEs' worth of checks and
  exploits, in-memory execution, a wide stealer, a credential sprayer, five transports and five
  persistence mechanisms.
- **It is kept current, with a caveat.** Three of its CVEs were disclosed in the month before
  capture. For those, the code detects exposure; by the author's own status strings the finished
  exploits are mostly the older, public ones.
- **It needs an operator.** Nothing spreads automatically. Tasks, lateral movement and even
  MetaMask decryption wait on someone at the other end.
- **The stealer is the most finished part.** Offline address derivation in pure Python, so the
  victim host makes no balance lookups, shows attention to staying quiet.
- **The sins are branding.** Five aliases and two empty names.
- **The intrusion matched the tool.** On my sensor the operator hunted wallets first, sized the
  hardware, and only then installed the implant, by hand, over about ten hours.

The Python/PyInstaller form is unusual for this capability level. The operator serves both a glibc build (needs ≥2.35) and an
**`agent.bin.alpine` musl build**. The musl build was offered by the loader but I did not save it;
only the glibc build (`42a822db…`) is in hand.

Against my [Heyiwei/LTM2](https://github.com/its-pickle-rickk/Heyiwei) work: s1n is the **broader
specimen** — Heyiwei is a 4-service RAT (shell/exec/push/pull) with no exploit chain, no stealer and
no credential spray. Heyiwei remains the **deeper protocol analysis** (I broke a bespoke encrypted
protocol in the lab); for s1n I validated the protocol in the lab and recovered the C2 address from the
sensor records. The C2 (`87.232.225.129`) was unreachable by 2026-11-16.

---

## Revision history

- **Revision 6 (2026-12-09).**
  - Corrected: `silent` and `silenttcp` were listed as having no handler. Both map to one handler
    that is reachable; its purpose is not determined. The three commands with no handler are
    `plague`, `acedia` and `ira`.
  - Corrected: the Heyiwei protocol work was done in the lab, not "live".
  - Narrowed: the port 62078 link for the `lockdown` handler was not re-confirmed, and the
    `exploits` module was read from strings and the dispatch table, not a full disassembly.
  - Confirmed: the TLS fingerprint capture date and method, against the original capture file.
  - Key findings now name both ports the operator used.
  - Reworded: the limits of the protocol testing, which ran only against my own listener in the lab.
- **Revision 5 (2026-12-06).** Corrected the length of the intrusion. Earlier revisions ended the
  timeline at 13:09 and said "about seven hours". The sensor recorded the same source fingerprinting
  the Docker API again at 13:42–13:45 and creating one last container from its own image at 16:14,
  so the activity spanned about ten hours.

- **Revision 4 (2026-12-05).**
  - Resolved the port question from the sensor records: the operator deployed twice, first with a
    launch argument naming port 41443 and no config, then with a config file naming port 80.
  - Added: the C2 certificate pin, the ARM loader paths, staging files, a JA3 rule for port 80,
    and the MalwareBazaar sharing that explains VirusTotal's first-seen time.
  - Corrected: the lab run date (2026-11-17 per the lab logs).
  - Validated: the Suricata rules (Suricata 7.0.3, replay of the published capture).
- **Revision 3 (2026-12-05).**
  - Added: the intrusion timeline and the captured config, from the sensor records; YARA
    validation results.
  - Corrected: the operator's config file **was** captured (earlier revisions said it was not);
    the "~2/75 at capture" detection figure had no recorded source and is withdrawn, as is the
    claim that the sample was lightly detected; the attacker's source address is the C2 address.
  - Resolved: the two exploit levels marked unresolved in revision 2.
- **Revision 2 (2026-12-05).**
  - Corrected: `e2e` sits inside `meta` in the beacon; `s1n-e2e` is a key-derivation constant and
    not a network marker (Suricata sid 9100001 withdrawn); the HTTPS transport is CA-validated and
    not pinned; nothing ties port 443 to the observed C2 address; the heartbeat interval is
    config-driven; port 62078 is Apple's lockdownd.
  - Added: the sin-to-handler mapping; a level (exploit / probe / check) for every CVE; evidence
    labels; a list of what remains unknown.
  - Removed or softened: the claims that the framework is self-propagating or "wormable"; the
    description of 2026 CVEs as "novel"; speculation about zero-days; the assertion that the
    `s1ngularity` name is coincidental; the statement that the author's Python was built on a
    Fedora/RHEL system (now a lead); descriptions of commands known only by name.
  - Detection: YARA sin names no longer match alone; bare `s1ngularity` string dropped.
- **Revision 1 (2026-12-05).** Initial publication.

---

*TLP:CLEAR. Detection content and IOCs are free to use. No malware binaries are distributed in this
repository.*

## License

[MIT](LICENSE) — the writeup, Suricata rules, and YARA rules are free to use, modify, and redistribute.
