rule CTI_Verify_AA26_097A_plc
{
    meta:
        description = "Verified indicators extracted from AA26_097A_plc by CTI-Verify v4.0"
        author = "CTI-Verify v4.0 (IDB30102 Group O)"
        date = "2027-01-01"
        source_advisory = "AA26_097A_plc"
        mitre_attack = "T1021.001, T1029, T1041, T1219, T1565"
        status = "preliminary_proof_of_concept"
    strings:
        $ipv4_1 = "185.82.73.175" ascii wide nocase
        $ipv4_2 = "141.11.164.153" ascii wide nocase
        $ipv4_3 = "175.110.121.42" ascii wide nocase
        $ipv4_4 = "175.110.121.39" ascii wide nocase
        $ipv4_5 = "175.110.121.41" ascii wide nocase
        $ipv4_6 = "175.110.121.107" ascii wide nocase
        $ipv4_7 = "192.142.54.79" ascii wide nocase
        $ipv4_8 = "84.200.205.165" ascii wide nocase
        $ipv4_9 = "185.225.17.225" ascii wide nocase
        $ipv4_10 = "79.133.46.209" ascii wide nocase
        $ipv4_11 = "88.80.150.199" ascii wide nocase
        $ipv4_12 = "88.80.150.200" ascii wide nocase
        $ipv4_13 = "88.80.150.202" ascii wide nocase
        $ipv4_14 = "185.82.73.162" ascii wide nocase
        $ipv4_15 = "185.82.73.164" ascii wide nocase
        $ipv4_16 = "185.82.73.165" ascii wide nocase
        $ipv4_17 = "185.82.73.167" ascii wide nocase
        $ipv4_18 = "185.82.73.168" ascii wide nocase
        $ipv4_19 = "185.82.73.170" ascii wide nocase
        $ipv4_20 = "185.82.73.171" ascii wide nocase
        $ipv4_21 = "135.136.1.133" ascii wide nocase
    condition:
        any of them
}
