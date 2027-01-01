rule CTI_Verify_AA24_060A_phobos_ransomware
{
    meta:
        description = "Verified indicators extracted from AA24_060A_phobos_ransomware by CTI-Verify v4.0"
        author = "CTI-Verify v4.0 (IDB30102 Group O)"
        date = "2027-01-01"
        source_advisory = "AA24_060A_phobos_ransomware"
        mitre_attack = "T1001, T1001.003, T1003.001, T1003.004, T1003.005, T1027.002, T1027.009, T1047, T1048, T1055.002, T1055.004, T1057, T1059.001, T1059.003, T1071.002, T1078, T1082, T1083, T1087.002, T1105, T1106, T1110, T1110.001, T1133, T1134.001"
        status = "preliminary_proof_of_concept"
    strings:
        $domain_1 = "mega.io" ascii wide nocase
        $domain_2 = "adstat477d.xyz" ascii wide nocase
        $domain_3 = "demstat577d.xyz" ascii wide nocase
        $domain_4 = "serverxlogs21.xyz" ascii wide nocase
        $ipv4_5 = "194.165.16.4" ascii wide nocase
        $sha256_6 = "0000599cbc6e5b0633c5a6261c79e4d3d81005c77845c6b0679d854884a8e02f" ascii wide nocase
        $ipv4_7 = "45.9.74.14" ascii wide nocase
        $ipv4_8 = "147.78.47.224" ascii wide nocase
        $sha256_9 = "7451be9b65b956ee667081e1141531514b1ec348e7081b5a9cd1308a98eec8f0" ascii wide nocase
        $ipv4_10 = "185.202.0.111" ascii wide nocase
        $sha256_11 = "f1425cff3d28afe5245459afa6d7985081bc6a62f86dce64c63daeb2136d7d2c" ascii wide nocase
        $sha256_12 = "518544e56e8ccee401ffa1b0a01a10ce23e49ec21ec441c6c7c3951b01c1b19c" ascii wide nocase
        $sha256_13 = "9215550ce3b164972413a329ab697012e909d543e8ac05d9901095016dd3fc6c" ascii wide nocase
        $sha256_14 = "482754d66d01aa3579f007c2b3c3d0591865eb60ba60b9c28c66fe6f4ac53c52" ascii wide nocase
        $sha256_15 = "c0539fd02ca0184925a932a9e926c681dc9c81b5de4624250f2dd885ca5c4763" ascii wide nocase
        $sha256_16 = "58626a9bfb48cd30acd0d95debcaefd188ae794e1e0072c5bde8adae9bccafa6" ascii wide nocase
        $sha256_17 = "f3be35f8b8301e39dd3dffc9325553516a085c12dc15494a5e2fce73c77069ed" ascii wide nocase
        $sha256_18 = "32a674b59c3f9a45efde48368b4de7e0e76c19e06b2f18afb6638d1a080b2eb3" ascii wide nocase
        $sha256_19 = "2704e269fb5cf9a02070a0ea07d82dc9d87f2cb95e60cb71d6c6d38b01869f66" ascii wide nocase
        $sha256_20 = "fc4b14250db7f66107820ecc56026e6be3e8e0eb2d428719156cf1c53ae139c6" ascii wide nocase
        $sha256_21 = "a91491f45b851a07f91ba5a200967921bf796d38677786de51a4a8fe5ddeafd2" ascii wide nocase
    condition:
        any of them
}
