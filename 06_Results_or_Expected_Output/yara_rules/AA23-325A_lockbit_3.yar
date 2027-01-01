rule CTI_Verify_AA23_325A_lockbit_3
{
    meta:
        description = "Verified indicators extracted from AA23-325A_lockbit_3 by CTI-Verify v3.0"
        author = "CTI-Verify v3.0 (IDB30102 Group O)"
        date = "2027-01-01"
        source_advisory = "AA23-325A_lockbit_3"
        mitre_attack = "T1003.001, T1003.002, T1021.001, T1021.006, T1053.005, T1082, T1218.005, T1539, T1550.004, T1556.006, T1563, T1685.001, T1685.005"
        status = "preliminary_proof_of_concept"
    strings:
        $domain_1 = "system.io" ascii wide nocase
        $url_2 = "https://adobe-us-updatefiles.digital/index.php" ascii wide nocase
        $domain_3 = "adobe-us-updatefiles.digital" ascii wide nocase
        $ipv4_4 = "172.67.129.176" ascii wide nocase
        $ipv4_5 = "104.21.1.180" ascii wide nocase
        $ipv4_6 = "192.229.221.95" ascii wide nocase
        $ipv4_7 = "193.201.9.224" ascii wide nocase
        $ipv4_8 = "62.233.50.25" ascii wide nocase
        $ipv4_9 = "70.37.82.20" ascii wide nocase
        $ipv4_10 = "185.17.40.178" ascii wide nocase
        $ipv4_11 = "185.229.191.41" ascii wide nocase
        $ipv4_12 = "81.19.135.219" ascii wide nocase
        $url_13 = "http://81.19.135.219/F8PtZ87fE8dJWqe.hta" ascii wide nocase
        $ipv4_14 = "45.129.137.233" ascii wide nocase
        $sha256_15 = "9b6b722ba4a691a2fe21747cd5b8a2d18811a173413d4934949047e04e40b30a" ascii wide nocase
        $sha256_16 = "498ba0afa5d3b390f852af66bd6e763945bf9b6bff2087015ed8612a18372155" ascii wide nocase
        $sha256_17 = "cc21c77e1ee7e916c9c48194fad083b2d4b2023df703e544ffb2d6a0bfc90a63" ascii wide nocase
        $sha256_18 = "ed5d694d561c97b4d70efe934936286fe562addf7d6836f795b336d9791a5c44" ascii wide nocase
        $ipv4_19 = "81.19.135.220" ascii wide nocase
        $ipv4_20 = "81.19.135.226" ascii wide nocase
        $ipv4_21 = "101.97.36.61" ascii wide nocase
        $ipv4_22 = "168.100.9.137" ascii wide nocase
        $ipv4_23 = "185.20.209.127" ascii wide nocase
        $ipv4_24 = "185.230.212.83" ascii wide nocase
        $ipv4_25 = "206.188.197.22" ascii wide nocase
        $ipv4_26 = "54.84.248.205" ascii wide nocase
        $ipv4_27 = "141.98.9.137" ascii wide nocase
        $sha256_28 = "98e79f95cf8de8ace88bf223421db5dce303b112152d66ffdf27ebdfcdf967e9" ascii wide nocase
        $sha256_29 = "e557e1440e394537cca71ed3d61372106c3c70eb6ef9f07521768f23a0974068" ascii wide nocase
        $md5_30 = "6e8ca501c45a9b85fff2378cffaa24b2" ascii wide nocase
        $sha256_31 = "17a27b1759f10d1f6f1f51a11c0efea550e2075c2c394259af4d3f855bbcc994" ascii wide nocase
        $sha256_32 = "906602ea3c887af67bcb4531bbbb459d7c24a2efcb866bcb1e3b028a51f12ae6" ascii wide nocase
        $md5_33 = "eb842a9509dece779d138d2e6b0f6949" ascii wide nocase
    condition:
        any of them
}
