rule CTI_Verify_AA25_071A_medusa
{
    meta:
        description = "Verified indicators extracted from AA25_071A_medusa by CTI-Verify v4.0"
        author = "CTI-Verify v4.0 (IDB30102 Group O)"
        date = "2027-01-01"
        source_advisory = "AA25_071A_medusa"
        mitre_attack = "T1003.001, T1003.003, T1006, T1016, T1021.001, T1027, T1027.005, T1027.013, T1033, T1046, T1047, T1049, T1059.001, T1059.003, T1069, T1069.001, T1069.002, T1070, T1070.003, T1071, T1071.001, T1071.002, T1071.003, T1072, T1082"
        status = "preliminary_proof_of_concept"
    strings:
        $ipv4_1 = "83.138.53.139" ascii wide nocase
        $ipv4_2 = "143.244.47.89" ascii wide nocase
        $ipv4_3 = "167.88.166.173" ascii wide nocase
        $url_4 = "https://3324.requestcatcher.com/hihi" ascii wide nocase
        $ipv4_5 = "143.110.243.154" ascii wide nocase
        $domain_6 = "erp.ranasons.com" ascii wide nocase
        $ipv4_7 = "185.238.231.16" ascii wide nocase
        $ipv4_8 = "23.234.89.195" ascii wide nocase
        $ipv4_9 = "146.70.172.247" ascii wide nocase
        $ipv4_10 = "155.2.215.71" ascii wide nocase
        $ipv4_11 = "23.234.106.242" ascii wide nocase
        $ipv4_12 = "23.234.93.112" ascii wide nocase
        $ipv4_13 = "37.19.21.180" ascii wide nocase
        $ipv4_14 = "155.2.215.69" ascii wide nocase
        $ipv4_15 = "185.238.231.98" ascii wide nocase
        $ipv4_16 = "37.221.66.239" ascii wide nocase
        $ipv4_17 = "185.135.86.185" ascii wide nocase
        $ipv4_18 = "185.238.231.4" ascii wide nocase
        $ipv4_19 = "185.238.231.77" ascii wide nocase
        $ipv4_20 = "185.238.231.85" ascii wide nocase
        $ipv4_21 = "85.155.186.121" ascii wide nocase
        $ipv4_22 = "94.156.67.145" ascii wide nocase
        $md5_23 = "2c7f328feeb94608aaaf99ec70cb0323" ascii wide nocase
        $md5_24 = "d796259c44be852327623fd2e40c47f2" ascii wide nocase
        $md5_25 = "4d0b6e3c9c33550a005e41663a1977cb" ascii wide nocase
        $md5_26 = "eb05429d25fc57b476428cdb0a134b2f" ascii wide nocase
        $md5_27 = "44370f5c977e415981febf7dbb87a85c" ascii wide nocase
        $md5_28 = "8f11d9067da087cb4185fa804caac2df" ascii wide nocase
        $sha1_29 = "2df705c9be0465f1c73a9f5d35147723deb16b5e" ascii wide nocase
        $url_30 = "http://45.61.150.94:8000/storm.exe" ascii wide nocase
    condition:
        any of them
}
