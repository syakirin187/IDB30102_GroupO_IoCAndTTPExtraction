rule CTI_Verify_AA26_222A_gunra_ransomware
{
    meta:
        description = "Verified indicators extracted from AA26_222A_gunra_ransomware by CTI-Verify v4.5"
        author = "CTI-Verify v4.5 (IDB30102 Group O)"
        date = "2027-01-01"
        source_advisory = "AA26_222A_gunra_ransomware"
        mitre_attack = "T1003, T1003.003, T1005, T1021.001, T1021.002, T1027, T1040, T1047, T1048, T1049, T1059.001, T1059.003, T1070.003, T1078.001, T1078.002, T1083, T1098, T1105, T1106, T1114, T1114.001, T1114.002, T1133, T1190, T1486"
        status = "preliminary_proof_of_concept"
    strings:
        $domain_1 = "datapub.news" ascii wide nocase
        $ipv4_2 = "23.239.119.2" ascii wide nocase
        $ipv4_3 = "23.239.119.3" ascii wide nocase
        $ipv4_4 = "23.239.119.4" ascii wide nocase
        $ipv4_5 = "23.239.119.5" ascii wide nocase
        $ipv4_6 = "23.239.119.6" ascii wide nocase
        $ipv4_7 = "86.54.28.216" ascii wide nocase
        $ipv4_8 = "103.125.234.14" ascii wide nocase
        $ipv4_9 = "70.36.99.82" ascii wide nocase
        $ipv4_10 = "211.21.210.181" ascii wide nocase
        $ipv4_11 = "123.184.143.105" ascii wide nocase
        $ipv4_12 = "182.204.21.240" ascii wide nocase
        $ipv4_13 = "182.204.16.112" ascii wide nocase
        $ipv4_14 = "123.244.187.144" ascii wide nocase
        $ipv4_15 = "182.204.39.118" ascii wide nocase
        $ipv4_16 = "67.43.53.10" ascii wide nocase
        $ipv4_17 = "123.246.37.108" ascii wide nocase
        $ipv4_18 = "91.201.66.146" ascii wide nocase
        $domain_19 = "gunrabxbig445sjqa535uaymzerj6fp4nwc6ngc2xughf2pedjdhk4ad.onion" ascii wide nocase
        $domain_20 = "lgiil72vkmdtbc3qv4tyq6wedyjxqr2qd4ze7xl2cxgerdnymxj7soqd.onion" ascii wide nocase
        $domain_21 = "nsnhzysbntsqdwpys6mhml33muccsvterxewh5rkbmcab7bg2ttevjqd.onion" ascii wide nocase
        $sha256_22 = "2dc70a12d158d437e45a55b1d52f3d61c6082a1e1667573302ba3b62813e2751" ascii wide nocase
        $sha256_23 = "834efe9b392c6c000877ea5613a079445affc16fe8af5997d68c55cafc95e5d1" ascii wide nocase
        $sha256_24 = "91f8fc7a3290611e28a35a403fd815554d9d856006cc2ee91ccdb64057ae53b0" ascii wide nocase
        $sha256_25 = "a82e496b7b5279cb6b93393ec167dd3f50aff1557366784b25f9e51cb23689d9" ascii wide nocase
        $url_26 = "https://intel.breakglass.tech/post/gunra-ransomware-s-linux-variant-has-a-fatal-flaw-time-seeded-rand-makes-encrypted-files-recoverable-without-paying" ascii wide nocase
    condition:
        any of them
}
