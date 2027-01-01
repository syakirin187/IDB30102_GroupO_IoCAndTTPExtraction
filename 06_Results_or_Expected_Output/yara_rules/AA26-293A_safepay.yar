rule CTI_Verify_AA26_293A_safepay
{
    meta:
        description = "Verified indicators extracted from AA26_293A_safepay by CTI-Verify v4.0"
        author = "CTI-Verify v4.0 (IDB30102 Group O)"
        date = "2027-01-01"
        source_advisory = "AA26_293A_safepay"
        mitre_attack = "T1003.001, T1003.004, T1011, T1021, T1021.001, T1021.002, T1021.006, T1027, T1027.002, T1041, T1048, T1059, T1059.001, T1059.003, T1070.004, T1098, T1110, T1133, T1134.001, T1136, T1190, T1218, T1219.002, T1486, T1490"
        status = "preliminary_proof_of_concept"
    strings:
        $ipv4_1 = "104.26.2.223" ascii wide nocase
        $ipv4_2 = "140.82.114.4" ascii wide nocase
        $ipv4_3 = "185.199.108.133" ascii wide nocase
        $ipv4_4 = "77.37.49.40" ascii wide nocase
        $ipv4_5 = "173.194.194.94" ascii wide nocase
        $ipv4_6 = "167.235.225.149" ascii wide nocase
        $ipv4_7 = "5.255.11.134" ascii wide nocase
        $ipv4_8 = "88.119.167.239" ascii wide nocase
        $ipv4_9 = "37.10.71.188" ascii wide nocase
        $sha1_10 = "07353237350c35d6dc2c8f143b649cd07c71f62b" ascii wide nocase
        $sha1_11 = "b498a2683640c983bb069fa2ea9e67cef4a3797d" ascii wide nocase
        $sha1_12 = "bbfed53e3bb1f306f4da97d995cf4ae5b73ad081" ascii wide nocase
        $sha1_13 = "d711a5af5aed48a3b36b98f4fcf52809aebef7a2" ascii wide nocase
        $sha256_14 = "921df888aaabcd828a3723f4c9f5fe8b8379c6b7067d16b2ea10152300417eae" ascii wide nocase
        $sha256_15 = "6c1d36df94ebe367823e73ba33cfb4f40756a5e8ee1e30e8f0ae55d47e220a6a" ascii wide nocase
        $sha256_16 = "e79608cf1d6b51324c14bef8883054c1238ed5f080222cc464810e6e14adc346" ascii wide nocase
        $sha256_17 = "327b8b61eb446cc4f710771e44484f62b804ae3d262b57a56575053e2df67917" ascii wide nocase
        $sha256_18 = "a0dc80a37eb7e2716c02a94adc8df9baedec192a77bde31669faed228d9ff526" ascii wide nocase
        $sha256_19 = "bbdd3620a67aedec4b9a68b2c9cc880b6631215e129816aea19902a6f4bc6f41" ascii wide nocase
    condition:
        any of them
}
