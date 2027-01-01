rule CTI_Verify_AA24_131A_blackbasta
{
    meta:
        description = "Verified indicators extracted from AA24_131A_blackbasta by CTI-Verify v4.0"
        author = "CTI-Verify v4.0 (IDB30102 Group O)"
        date = "2027-01-01"
        source_advisory = "AA24_131A_blackbasta"
        mitre_attack = "T1021.001, T1036, T1059.001, T1068, T1078, T1111, T1190, T1204, T1219.002, T1486, T1490, T1556.006, T1563.002, T1566, T1566.004, T1595.002, T1621, T1685"
        status = "preliminary_proof_of_concept"
    strings:
        $ipv4_1 = "170.130.165.73" ascii wide nocase
        $ipv4_2 = "45.11.181.44" ascii wide nocase
        $ipv4_3 = "66.42.118.54" ascii wide nocase
        $ipv4_4 = "79.132.130.211" ascii wide nocase
        $domain_5 = "moereng.com" ascii wide nocase
        $domain_6 = "exckicks.com" ascii wide nocase
    condition:
        any of them
}
