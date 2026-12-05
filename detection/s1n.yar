/*
    s1n-1.5 — modular Python/PyInstaller post-exploitation framework
    Phoenix A honeypot project, 2026-11-16 (revision 2, 2026-12-05)
    Sample SHA-256: 42a822dbb4559f954fb9627d64d8c955f50c63cf49423e1af18e4bd092d89e95

    TARGETING:
      The PyInstaller CArchive is zlib-compressed, so none of the s1n identity strings
      appear in the packed on-disk ELF (confirmed on the sample: 0 matches). Scanning the
      packed binary with s1n_framework will NOT match.
      -> Run s1n_framework against PyInstaller-extracted modules (.pyc), process memory
         of a running sample, or plain-Python copies installed by the propagate command.
      -> To catch the packed file on disk, match the file hash, or flag PyInstaller ELFs
         generically (s1n_pyinstaller_container, weak triage only), unpack and rescan.

    REVISION 2 CHANGES:
      - The seven "deadly sins" command names no longer match on their own. "ira" and
        "gula" are dropped (they occur as substrings of ordinary words), and the other
        five must be accompanied by another s1n string. Before this, any text listing the
        sins in Latin could match.
      - The bare string "s1ngularity" is dropped. It is also the name of an unrelated
        2025 supply-chain incident and matched artifacts from it.
      - "s1n-e2e" is a key-derivation constant, not a network marker. It is still a good
        string for memory and extracted modules.
      Validated 2026-12-05 with YARA 4.5.0: compiles without warnings and matches the
      extracted agent and steal modules. The exploits, cryptokeys, bip39 and dnsframe
      modules carry no identity strings and do not match.

    These rules will also match this repository's own report text and rule files.
*/

rule s1n_framework
{
    meta:
        description = "s1n-1.5 post-ex framework (extracted modules / memory, NOT packed ELF)"
        author      = "Phoenix A honeypot project"
        date        = "2026-12-05"
        sha256      = "42a822dbb4559f954fb9627d64d8c955f50c63cf49423e1af18e4bd092d89e95"
        target      = "extracted .pyc / process memory / plain-Python install"
        tlp         = "CLEAR"

    strings:
        $ver      = "s1n-1.5" ascii
        $kdf      = "s1n-e2e" ascii
        $e2e_priv = "E2E_PRIV" ascii
        $e2e_pub  = "E2E_PUB" ascii

        // self-identifying strings, specific enough to stand alone
        $attr1 = "exported by sky c2" ascii nocase
        $attr2 = "pwned by s1ngularity" ascii nocase

        // deadly-sins command names (the five long ones; never sufficient alone)
        $sin1 = "avaritia" ascii
        $sin2 = "luxuria" ascii
        $sin3 = "invidia" ascii
        $sin4 = "superbia" ascii
        $sin5 = "acedia" ascii

        // in-memory artifact names
        $art1 = "c2bof" ascii
        $art2 = "__c2py__" ascii

        // command / file names
        $m1 = "cryptosteal" ascii
        $m2 = "memscrape" ascii
        $m3 = "shinject" ascii
        $m4 = "knowledge.enc" ascii
        $m5 = "ghost_pull" ascii
        $m6 = "systemd-resolved-helper" ascii

    condition:
        // no file-format gate: match pyc, memory, or plain-Python forms
        any of ($attr*) or
        ( $ver and $kdf ) or
        ( $kdf and ($e2e_priv or $e2e_pub) ) or
        ( $kdf and 2 of ($m*) ) or
        ( 4 of ($sin*) and ( $ver or $kdf or any of ($art*) or 2 of ($m*) ) )
}

rule s1n_pyinstaller_container
{
    meta:
        description = "WEAK TRIAGE: PyInstaller Python-3.11 ELF (matches ANY such app; unpack+rescan)"
        author      = "Phoenix A honeypot project"
        date        = "2026-11-16"
        note        = "not s1n-specific — use only to flag PyInstaller ELFs for unpack + s1n_framework"
        tlp         = "CLEAR"

    strings:
        $mei   = "MEI\x0c\x0b\x0a\x0b\x0e"   // PyInstaller CArchive cookie
        $pyi   = "pyi-" ascii
        $meipass = "_MEIPASS" ascii
        $py311 = "python3.11" ascii

    condition:
        uint32(0) == 0x464c457f and          // ELF
        ( $mei or ( $pyi and $meipass and $py311 ) )
}
