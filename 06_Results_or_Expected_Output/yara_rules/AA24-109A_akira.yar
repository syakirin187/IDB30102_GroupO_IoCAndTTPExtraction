rule CTI_Verify_AA24_109A_akira
{
    meta:
        description = "Verified indicators extracted from AA24-109A_akira by CTI-Verify v3.0"
        author = "CTI-Verify v3.0 (IDB30102 Group O)"
        date = "2027-01-01"
        source_advisory = "AA24-109A_akira"
        mitre_attack = "T1003, T1003.001, T1003.002, T1003.003, T1016, T1018, T1021, T1021.001, T1021.004, T1027, T1027.015, T1036, T1046, T1047, T1048, T1057, T1059, T1059.001, T1059.003, T1059.005, T1068, T1069, T1069.001, T1069.002, T1078"
        status = "preliminary_proof_of_concept"
    strings:
        $sha256_1 = "d2fd0654710c27dcf37b6c1437880020824e161dd0bf28e3a133ed777242a0ca" ascii wide nocase
        $sha256_2 = "dcfa2800754e5722acf94987bb03e814edcb9acebda37df6da1987bf48e5b05e" ascii wide nocase
        $sha256_3 = "3298d203c2acb68c474e5fdad8379181890b4403d6491c523c13730129be3f75" ascii wide nocase
        $sha256_4 = "0ee1d284ed663073872012c7bde7fac5ca1121403f1a5d2d5411317df282796c" ascii wide nocase
        $sha256_5 = "ffd9f58e5fe8502249c67cad0123ceeeaa6e9f69b4ec9f9e21511809849eb8fc" ascii wide nocase
        $sha256_6 = "dfe6fddc67bdc93b9947430b966da2877fda094edf3e21e6f0ba98a84bc53198" ascii wide nocase
        $sha256_7 = "131da83b521f610819141d5c740313ce46578374abb22ef504a7593955a65f07" ascii wide nocase
        $sha256_8 = "9f393516edf6b8e011df6ee991758480c5b99a0efbfd68347786061f0e04426c" ascii wide nocase
        $sha256_9 = "9585af44c3ff8fd921c713680b0c2b3bbc9d56add848ed62164f7c9b9f23d065" ascii wide nocase
        $sha256_10 = "2f629395fdfa11e713ea8bf11d40f6f240acf2f5fcf9a2ac50b6f7fbc7521c83" ascii wide nocase
        $sha256_11 = "7f731cc11f8e4d249142e99a44b9da7a48505ce32c4ee4881041beeddb3760be" ascii wide nocase
        $sha256_12 = "95477703e789e6182096a09bc98853e0a70b680a4f19fa2bf86cbb9280e8ec5a" ascii wide nocase
        $sha256_13 = "0c0e0f9b09b80d87ebc88e2870907b6cacb4cd7703584baf8f2be1fd9438696d" ascii wide nocase
        $sha256_14 = "c9c94ac5e1991a7db42c7973e328fceeb6f163d9f644031bdfd4123c7b3898b0" ascii wide nocase
        $sha256_15 = "aaa6041912a6ba3cf167ecdb90a434a62feaf08639c59705847706b9f492015d" ascii wide nocase
        $sha256_16 = "18051333e658c4816ff3576a2e9d97fe2a1196ac0ea5ed9ba386c46defafdb88" ascii wide nocase
        $sha256_17 = "5e1e3bf6999126ae4aa52146280fdb913912632e8bac4f54e98c58821a307d32" ascii wide nocase
        $sha256_18 = "58359209e215a9fc0dafd14039121398559790dba9aa2398c457348ee1cb8a4d" ascii wide nocase
        $sha256_19 = "cf3465d7e49b609defa1e2b6cfcc86ffa30c72246cb2744dbf50736c5f3d74d5" ascii wide nocase
        $sha256_20 = "58afef43cec0ee7a2fbfd9cdd5b71f55f971672d5e523a400b82b98c752ca5b7" ascii wide nocase
        $sha256_21 = "bfd5fc6cd3dea74738ac7025fa14ea844f400708df2293572796568f65bd6b61" ascii wide nocase
        $sha256_22 = "8e12c8eb39cec9a414b56a36acbcc1a5b31dc96a38bc668138a00f94f7c26ea5" ascii wide nocase
        $sha256_23 = "4dc9f9684f715f50946e85557b82af80fcb45576efad47eee1bf054c15e570f0" ascii wide nocase
        $sha256_24 = "7266e2afb5c70788c018d684698b0940eded4cb863f2b33f4edd31b59d1eab1d" ascii wide nocase
        $sha256_25 = "c0f706ff43936c1bb19db4f39b11129c3fc8ddafbd159852475ef99a246b2f79" ascii wide nocase
        $sha256_26 = "3a25d3f82651567e5760e48ad06c9f6caab4f9fdc071e98919163b3a71e67168" ascii wide nocase
        $sha256_27 = "cfa209d56e296c40b32815270060e539963d68cda3285c5f393c97eb3c960d37" ascii wide nocase
        $sha256_28 = "77d48e8c13ce066b197905cc8fc69969af69b74d25f5e95dcd1302ada2e7ccec" ascii wide nocase
        $md5_29 = "57d1aeb41d9cfea4d6899724bc4b09a5" ascii wide nocase
        $md5_30 = "17c624693f5dd575485ec4286b0ba786" ascii wide nocase
        $md5_31 = "c56b31c9080b993d57c100b91d096c33" ascii wide nocase
        $md5_32 = "2fed7579556f01161bb1fdfd1c3e9e6c" ascii wide nocase
        $md5_33 = "24e19d29a47b6b5e1a39bf5e4c313194" ascii wide nocase
        $md5_34 = "814310fb7a59f23e3e137ee6fee04fa1" ascii wide nocase
        $sha1_35 = "5961a99181df157b81d35a50eeb27f96577a2fa2" ascii wide nocase
        $sha1_36 = "d5efaa22a74aab87d17f8666686b554e41fb389a" ascii wide nocase
        $sha1_37 = "08cf869a19c76ca718ba80ef73636e7bc38218b8" ascii wide nocase
        $sha1_38 = "ef328f68c6d865ba4ef4223b5d8ee9efb5667420" ascii wide nocase
        $domain_39 = "level.io" ascii wide nocase
        $sha256_40 = "0b5b31af5956158bfbd14f6cbf4f1bca23c5d16a40dbf3758f3289146c565f43" ascii wide nocase
        $sha256_41 = "0d700ca5f6cc093de4abba9410480ee7a8870d5e8fe86c9ce103eec3872f225f" ascii wide nocase
        $sha256_42 = "a2df5477cf924bd41241a3326060cc2f913aff2379858b148ddec455e4da67bc" ascii wide nocase
        $sha256_43 = "03aa12ac2884251aa24bf0ccd854047de403591a8537e6aba19e822807e06a45" ascii wide nocase
        $sha256_44 = "2e88e55cc8ee364bf90e7a51671366efb3dac3e9468005b044164ba0f1624422" ascii wide nocase
        $sha256_45 = "40221e1c2e0c09bc6104548ee847b6ec790413d6ece06ad675fff87e5b8dc1d5" ascii wide nocase
        $sha256_46 = "5ea65e2bb9d245913ad69ce90e3bd9647eb16d992301145372565486c77568a2" ascii wide nocase
        $sha256_47 = "643061ac0b51f8c77f2ed202dc91afb9879f796ddd974489209d45f84f644562" ascii wide nocase
        $sha256_48 = "6f9d50bab16b2532f4683eeb76bd25449d83bdd6c85bf0b05f716a4b49584f84" ascii wide nocase
        $sha256_49 = "fef09b0aa37cbdb6a8f60a6bd8b473a7e5bffdc7fd2e952444f781574abccf64" ascii wide nocase
        $sha256_50 = "e1321a4b2b104f31aceaf4b19c5559e40ba35b73a754d3ae13d8e90c53146c0f" ascii wide nocase
        $sha256_51 = "74f497088b49b745e6377b32ed5d9dfaef3c84c7c0bb50fabf30363ad2e0bfb1" ascii wide nocase
        $sha256_52 = "3d2b58ef6df743ce58669d7387ff94740ceb0122c4fc1c4ffd81af00e72e60a4" ascii wide nocase
        $url_53 = "https://news.sophos.com/en-us/2025/04/16/the-sophos-annual-threat-report-cybercrime-on-main-street-2025/" ascii wide nocase
        $url_54 = "https://news.sophos.com/en-us/2023/12/21/akira-again-the-ransomware-that-keeps-on-taking" ascii wide nocase
        $url_55 = "https://news.sophos.com/en-us/2023/05/09/akira-ransomware-is-bringin-88-back/" ascii wide nocase
        $url_56 = "https://www.netscantools.com/nstpromain.html" ascii wide nocase
    condition:
        any of them
}
