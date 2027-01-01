rule CTI_Verify_AA26_204A_russian_state
{
    meta:
        description = "Verified indicators extracted from AA26_204A_russian_state by CTI-Verify v4.0"
        author = "CTI-Verify v4.0 (IDB30102 Group O)"
        date = "2027-01-01"
        source_advisory = "AA26_204A_russian_state"
        mitre_attack = "T1027.010, T1027.013, T1027.017, T1048, T1048.002, T1048.003, T1074, T1074.002, T1078, T1087, T1098, T1114, T1114.002, T1119, T1185, T1199, T1203, T1550.004, T1556.006, T1557, T1560, T1566, T1583, T1583.003, T1586.002"
        status = "preliminary_proof_of_concept"
    strings:
        $domain_1 = "window.top" ascii wide nocase
        $sha256_2 = "ef1955ae757c8b966c83248350331bd3a30f658ced11f387f8ebf05ab3368629" ascii wide nocase
        $domain_3 = "zmailanalytics.com" ascii wide nocase
        $ipv4_4 = "216.252.238.104" ascii wide nocase
        $domain_5 = "zimbra-metadata.com" ascii wide nocase
        $ipv4_6 = "216.252.238.18" ascii wide nocase
        $domain_7 = "analyticemailmeter.com" ascii wide nocase
        $ipv4_8 = "37.120.247.228" ascii wide nocase
        $domain_9 = "emailanalytics.com.ua" ascii wide nocase
        $ipv4_10 = "185.86.79.95" ascii wide nocase
        $domain_11 = "mailnalysis.com" ascii wide nocase
        $ipv4_12 = "104.248.134.194" ascii wide nocase
        $domain_13 = "zimbrastat.com" ascii wide nocase
        $ipv4_14 = "64.226.124.190" ascii wide nocase
        $domain_15 = "zimbrasoft.com.ua" ascii wide nocase
        $ipv4_16 = "193.238.152.66" ascii wide nocase
        $domain_17 = "synacorzimbra.nl" ascii wide nocase
        $ipv4_18 = "216.252.238.64" ascii wide nocase
        $domain_19 = "istc-cloud.com" ascii wide nocase
        $ipv4_20 = "194.156.103.193" ascii wide nocase
        $sha1_21 = "2e4f314bc9943cab5005d6fde0b271c74d47bc9d" ascii wide nocase
        $domain_22 = "i.zmailanalytics.com" ascii wide nocase
        $sha1_23 = "50a87d926621dd06389ba50d86e0ff574ed713a8" ascii wide nocase
        $domain_24 = "i.zimbra-metadata.com" ascii wide nocase
        $sha1_25 = "c5a72420e7bb308d078e62128430897f82194c95" ascii wide nocase
        $domain_26 = "i.analyticemailmeter.com" ascii wide nocase
        $sha1_27 = "8959c4d29e29f02ea94ea8bb21c8df2594c5549d" ascii wide nocase
        $domain_28 = "i.emailanalytics.com.ua" ascii wide nocase
        $sha1_29 = "62eb76432597694edb01c1fe57aab0cfe03a7178" ascii wide nocase
        $domain_30 = "i.mailnalysis.com" ascii wide nocase
        $sha1_31 = "cddf5c3be1e07f28140aed165b929bf2d614922a" ascii wide nocase
        $domain_32 = "i.zimbrastat.com" ascii wide nocase
        $sha1_33 = "18b3ad442ce73cc8656d51d75bbd7c855f2cb7e8" ascii wide nocase
        $domain_34 = "i.zimbrasoft.com.ua" ascii wide nocase
        $sha1_35 = "1b25041ececf2457eef0270fc1d785cec8ec9ded" ascii wide nocase
        $domain_36 = "i.synacorzimbra.nl" ascii wide nocase
        $sha1_37 = "e4fe6466a4f9a4249fe330651e914e45bbdca44a" ascii wide nocase
        $domain_38 = "i.istc-cloud.com" ascii wide nocase
        $sha1_39 = "b6b77c9a455225d525834a403ca9ef5481ed0447" ascii wide nocase
        $domain_40 = "isofts.kiev.ua" ascii wide nocase
        $domain_41 = "navs.edu.ua" ascii wide nocase
        $sha256_42 = "98df604ecc57f884a2e6ce3266a0013ad64455cac48442c2312cfa4765007aaf" ascii wide nocase
        $sha256_43 = "60db9abae75cd8ccc49dd7ea5feb41677566dcd442f12ebc5745ffd2810fb874" ascii wide nocase
        $sha256_44 = "b1f5beb1175fc5c7d1806a2f0d900eb124c54f0286c5c52b66eea7a6633adb1d" ascii wide nocase
        $sha256_45 = "1517b3caa495f6c4e832df9c75fc94667e3c233773f7fa4e056d5e30e5ead760" ascii wide nocase
        $domain_46 = "supo.fi" ascii wide nocase
    condition:
        any of them
}
