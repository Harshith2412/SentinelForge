// Equivalent of the Python canary classifier in providers/labfs.py (yara binary unavailable in build env; NOT executed).
rule SF_Synthetic_Canary
{
    meta:
        description = "Benign synthetic sensitive-data canary used in SentinelForge lab shares"
        classification = "synthetic, not real data"
    strings:
        $c = /SFCANARY-[0-9a-f]{4}-SYNTHETIC/
    condition:
        $c and filesize < 1MB
}
