/*
    s1n-1.5 — modular Python/PyInstaller post-exploitation framework
    Phoenix A honeypot project, 2026-11-16
    Sample SHA-256: 42a822dbb4559f954fb9627d64d8c955f50c63cf49423e1af18e4bd092d89e95

    IMPORTANT TARGETING (validated against the real sample):
      The PyInstaller CArchive is zlib-COMPRESSED, so NONE of the s1n identity strings
      appear in the packed on-disk ELF (confirmed: 0 matches on sample.bin). Scanning the
      packed binary with these strings will NOT match.
      -> Run s1n_framework against: PyInstaller-EXTRACTED modules (.pyc / pyi-archive_viewer
         output), process MEMORY of a running sample, or any uncompressed variant.
      -> To catch the packed file on disk, detect the PyInstaller container generically
         (s1n_pyinstaller_container below is a weak TRIAGE helper only) and then unpack +
         rescan, or match the known file hash.
*/

rule s1n_framework
{
    meta:
        description = "s1n-1.5 post-ex framework (extracted modules / memory, NOT packed ELF)"
        author      = "Phoenix A honeypot project"
        date        = "2026-11-16"
        sha256      = "42a822dbb4559f954fb9627d64d8c955f50c63cf49423e1af18e4bd092d89e95"
        target      = "extracted .pyc / process memory"
        tlp         = "CLEAR"

    strings:
        $ver      = "s1n-1.5" ascii
        $magic    = "s1n-e2e" ascii
        $e2e_priv = "E2E_PRIV" ascii
        $e2e_pub  = "E2E_PUB" ascii

        // deadly-sins module codenames (6 of 7; ira absent)
        $sin1 = "avaritia" ascii
        $sin2 = "luxuria" ascii
        $sin3 = "invidia" ascii
        $sin4 = "superbia" ascii
        $sin5 = "gula" ascii
        $sin6 = "acedia" ascii

        // attribution strings
        $attr1 = "exported by sky c2" ascii nocase
        $attr2 = "pwned by s1ngularity" ascii nocase
        $attr3 = "s1ngularity" ascii
        $attr4 = "c2bof" ascii
        $attr5 = "__c2py__" ascii

        // module / capability names
        $m1 = "cryptosteal" ascii
        $m2 = "memscraper" ascii
        $m3 = "shinject" ascii
        $m4 = "knowledge.enc" ascii
        $m5 = "ghost_dir" ascii
        $m6 = "systemd-resolved-helper" ascii

    condition:
        // no file-format gate: match pyc, memory, or uncompressed forms
        ( $ver and $magic ) or
        ( $magic and ($e2e_priv or $e2e_pub) ) or
        ( 4 of ($sin1, $sin2, $sin3, $sin4, $sin6) ) or
        ( any of ($attr*) and any of ($sin*) ) or
        ( $magic and 2 of ($m*) )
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
