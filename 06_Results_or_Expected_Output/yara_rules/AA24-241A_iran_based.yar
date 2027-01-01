rule CTI_Verify_AA24_241A_iran_based
{
    meta:
        description = "Verified indicators extracted from AA24-241A_iran_based by CTI-Verify v3.0"
        author = "CTI-Verify v3.0 (IDB30102 Group O)"
        date = "2027-01-01"
        source_advisory = "AA24-241A_iran_based"
        mitre_attack = "T1012, T1053, T1053.005, T1056, T1059.001, T1078.002, T1078.003, T1098, T1133, T1136.001, T1190, T1219, T1482, T1505, T1505.003, T1572, T1596, T1657, T1689"
        status = "preliminary_proof_of_concept"
    strings:
        $ipv4_1 = "138.68.90.19" ascii wide nocase
        $ipv4_2 = "167.99.202.130" ascii wide nocase
        $ipv4_3 = "78.141.238.182" ascii wide nocase
        $ipv4_4 = "51.16.51.81" ascii wide nocase
        $ipv4_5 = "51.20.138.134" ascii wide nocase
        $ipv4_6 = "134.209.30.220" ascii wide nocase
        $ipv4_7 = "13.53.124.246" ascii wide nocase
        $domain_8 = "api.gupdate.net" ascii wide nocase
        $domain_9 = "githubapp.net" ascii wide nocase
        $ipv4_10 = "18.134.0.66" ascii wide nocase
        $ipv4_11 = "193.149.190.248" ascii wide nocase
        $ipv4_12 = "45.76.65.42" ascii wide nocase
        $ipv4_13 = "206.71.148.78" ascii wide nocase
        $ipv4_14 = "193.149.187.41" ascii wide nocase
        $domain_15 = "login.forticloud.online" ascii wide nocase
        $domain_16 = "cloud.sophos.one" ascii wide nocase
        $sha256_17 = "ea2ec0c3859d8d8c36d95a298beef6d7add17856655bfbea2554b8714f7c7c69" ascii wide nocase
        $sha256_18 = "b761680e23f2ebb5f6887d315ebd05b2d7c365731e093b49adb059c3dccaa30c" ascii wide nocase
        $sha256_19 = "185ada4556737a4f26ae16f1a99ca82ab5684c32719ee426c420c0bc14384a0a" ascii wide nocase
        $sha256_20 = "3488458145eb62d7d3947e3811234f4663d9b5aeef6584ab08a2099a7f946664" ascii wide nocase
        $sha256_21 = "0a6f992e1372db4f245595424a7436ebb610775d6addc4d568acc2af5d315221" ascii wide nocase
        $sha256_22 = "14f8ad7d1553d1a47cf4c9e7bedabcc5b759c86e54c636175a472c11d7dec70f" ascii wide nocase
        $sha256_23 = "2c76104c9aaaf32453a814c227e7d9d755451b551a3fd30d2ea332df396b3a31" ascii wide nocase
    condition:
        any of them
}
