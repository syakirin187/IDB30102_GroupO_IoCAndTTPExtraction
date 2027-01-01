rule CTI_Verify_AA23_284A_avoslocker_ransomware
{
    meta:
        description = "Verified indicators extracted from AA23-284A_avoslocker_ransomware by CTI-Verify v3.0"
        author = "CTI-Verify v3.0 (IDB30102 Group O)"
        date = "2027-01-01"
        source_advisory = "AA23-284A_avoslocker_ransomware"
        mitre_attack = "T1021.001, T1047, T1059.001, T1059.003, T1133, T1505.003, T1555, T1563.002, T1572, T1685.001, T1685.005"
        status = "preliminary_proof_of_concept"
    strings:
        $md5_1 = "829f2233a1cd77e9ec7de98596cd8165" ascii wide nocase
        $md5_2 = "6ebd7d7473f0ace3f52c483389cab93f" ascii wide nocase
        $md5_3 = "10ef090d2f4c8001faadb0a833d60089" ascii wide nocase
        $md5_4 = "8227af68552198a2d42de51cded2ce60" ascii wide nocase
        $md5_5 = "9d0b3796d1d174080cdfdbd4064bea3a" ascii wide nocase
        $domain_6 = "psscriptpolicytest_te5sbsfv.new" ascii wide nocase
        $md5_7 = "af31b5a572b3208f81dbf42f6c143f99" ascii wide nocase
        $md5_8 = "1892bd45671f17e9f7f63d3ed15e348e" ascii wide nocase
        $md5_9 = "cc68eaf36cb90c08308ad0ca3abc17c1" ascii wide nocase
        $md5_10 = "646dc0b7335cffb671ae3dfd1ebefe47" ascii wide nocase
        $md5_11 = "609a925fd253e82c80262bad31637f19" ascii wide nocase
        $md5_12 = "c6a667619fff6cf44f447868d8edd681" ascii wide nocase
        $md5_13 = "3222c60b10e5a7c3158fd1cb3f513640" ascii wide nocase
        $md5_14 = "90ce10d9aca909a8d2524bc265ef2fa4" ascii wide nocase
        $md5_15 = "44a3561fb9e877a2841de36a3698abc0" ascii wide nocase
        $md5_16 = "5cb3f10db11e1795c49ec6273c52b5f1" ascii wide nocase
        $md5_17 = "122ea6581a36f14ab5ab65475370107e" ascii wide nocase
        $md5_18 = "c82d7be7afdc9f3a0e474f019fb7b0f7" ascii wide nocase
        $sha256_19 = "e68f9c3314beee640cc32f08a8532aa8dcda613543c54a83680c21d7cd49ca0f" ascii wide nocase
        $sha256_20 = "ad5fd10aa2dc82731f3885553763dfd4548651ef3e28c69f77ad035166d63db7" ascii wide nocase
        $sha256_21 = "48dd7d519dbb67b7a2bb2747729fc46e5832c30cafe15f76c1dbe3a249e5e731" ascii wide nocase
        $sha1_22 = "2d1ce0231cf8ff967c36bbfc931f3807ddba765c" ascii wide nocase
        $sha256_23 = "a6dedd35ad745641c52d6a9f8da1fb09101d152f01b4b0e85a64d21c2a0845ee" ascii wide nocase
        $sha256_24 = "bfacebcafff00b94ad2bff96b718a416c353a4ae223aa47d4202cdbc31e09c92" ascii wide nocase
        $sha256_25 = "418748c1862627cf91e829c64df9440d19f67f8a7628471d4b3a6cc5696944dd" ascii wide nocase
    condition:
        any of them
}
