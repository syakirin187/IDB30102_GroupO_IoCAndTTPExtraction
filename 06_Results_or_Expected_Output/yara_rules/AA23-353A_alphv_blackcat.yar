rule CTI_Verify_AA23_353A_alphv_blackcat
{
    meta:
        description = "Verified indicators extracted from AA23_353A_alphv_blackcat by CTI-Verify v4.0"
        author = "CTI-Verify v4.0 (IDB30102 Group O)"
        date = "2027-01-01"
        source_advisory = "AA23_353A_alphv_blackcat"
        mitre_attack = "T1016, T1110.002, T1555, T1557, T1558, T1586, T1590.005, T1598"
        status = "preliminary_proof_of_concept"
    strings:
        $md5_1 = "944153fb9692634d6c70899b83676575" ascii wide nocase
        $md5_2 = "341d43d4d5c2e526cadd88ae8da70c1c" ascii wide nocase
        $md5_3 = "34aac5719824e5f13b80d6fe23cbfa07" ascii wide nocase
        $md5_4 = "eea9ab1f36394769d65909f6ae81834b" ascii wide nocase
        $md5_5 = "379bf8c60b091974f856f08475a03b04" ascii wide nocase
        $md5_6 = "ebca4398e949286cb7f7f6c68c28e838" ascii wide nocase
        $md5_7 = "c04c386b945ccc04627d1a885b500edf" ascii wide nocase
        $md5_8 = "824d0e31fd08220a25c06baee1044818" ascii wide nocase
        $md5_9 = "61804a029e9b1753d58a6bf0274c25a6" ascii wide nocase
        $md5_10 = "83deea3b61b6a734e7e4a566dbb6bffa" ascii wide nocase
        $md5_11 = "8738b8637a20fa65c6e64d84d1cfe570" ascii wide nocase
        $sha256_12 = "c64300cf8bacc4e42e74715edf3f8c3287a780c9c0a38b0d9675d01e7e231f16" ascii wide nocase
        $sha256_13 = "1f5e4e2c78451623cfbf32cf517a92253b7abfe0243297c5ddf7dd1448e460d5" ascii wide nocase
        $sha256_14 = "3670dd4663adca40f168f3450fa9e7e84bc1a612d78830004020b73bd40fcd71" ascii wide nocase
        $sha256_15 = "af28b78c64a9effe3de0e5ccc778527428953837948d913d64dbd0fa45942021" ascii wide nocase
        $sha256_16 = "bbfe7289de6ab1f374d0bcbeecf31cad2333b0928ea883ca13b9e733b58e27b1" ascii wide nocase
        $sha256_17 = "5d1df950b238825a36fa6204d1a2935a5fbcfe2a5991a7fc69c74f476df67905" ascii wide nocase
        $sha256_18 = "bd9edc3bf3d45e3cdf5236e8f8cd57a95ca3b41f61e4cd5c6c0404a83519058e" ascii wide nocase
        $sha256_19 = "732e24cb5d7ab558effc6dc88854f756016352c923ff5155dcb2eece35c19bc0" ascii wide nocase
        $sha1_20 = "3dd0f674526f30729bced4271e6b7eb0bb890c52" ascii wide nocase
        $sha1_21 = "d6d442e8b3b0aef856ac86391e4a57bcb93c19ad" ascii wide nocase
        $sha1_22 = "6b52543e4097f7c39cc913d55c0044fcf673f6fc" ascii wide nocase
        $sha1_23 = "004ba0454feb2c4033ff0bdb2ff67388af0c41b6" ascii wide nocase
        $sha1_24 = "430bd437162d4c60227288fa6a82cde8a5f87100" ascii wide nocase
        $sha1_25 = "1376ac8b5a126bb163423948bd1c7f861b4bfe32" ascii wide nocase
        $sha1_26 = "380f941f8047904607210add4c6da2da8f8cd398" ascii wide nocase
        $domain_27 = "resources.docusong.com" ascii wide nocase
        $ipv4_28 = "5.199.168.24" ascii wide nocase
        $ipv4_29 = "91.92.254.193" ascii wide nocase
        $domain_30 = "pcrendal.com" ascii wide nocase
        $ipv4_31 = "5.199.168.233" ascii wide nocase
        $ipv4_32 = "92.223.89.55" ascii wide nocase
        $ipv4_33 = "185.195.59.218" ascii wide nocase
        $ipv4_34 = "51.159.103.112" ascii wide nocase
        $ipv4_35 = "45.32.141.168" ascii wide nocase
        $ipv4_36 = "45.77.0.92" ascii wide nocase
    condition:
        any of them
}
