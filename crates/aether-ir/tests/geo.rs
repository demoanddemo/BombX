//! M4.6 T2: GEO database readers (MaxMind DB, v2fly geoip.dat / geosite.dat).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::collections::HashSet;

use aether_ir::geo::{
    GeoFormat, GeoKind, GeoSiteDomain, extract_asn, extract_geoip, extract_geosite, inspect,
};
use support::geo_builder::{MmdbBuilder, geoip_dat, geosite_dat};

fn set(items: &[&str]) -> HashSet<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v
}

fn country_db(ip_version: u16, record_size: u16) -> Vec<u8> {
    let mut b = MmdbBuilder::new(ip_version, record_size);
    let cn = b.add_country("CN");
    let us = b.add_country("US");
    b.insert("1.0.1.0/24", cn);
    b.insert("1.0.2.0/23", cn);
    b.insert("8.8.8.0/24", us);
    b.build()
}

#[test]
fn mmdb_v4_country_extracts_only_wanted_codes_for_every_record_size() {
    for record_size in [24u16, 28, 32] {
        let db = country_db(4, record_size);
        assert_eq!(inspect(&db, GeoKind::GeoIp).unwrap(), GeoFormat::Mmdb);
        let out = extract_geoip(&db, &set(&["cn"])).unwrap();
        assert_eq!(out.len(), 1, "record_size {record_size}");
        assert_eq!(
            sorted(out["CN"].clone()),
            vec!["1.0.1.0/24".to_string(), "1.0.2.0/23".to_string()],
            "record_size {record_size}"
        );
    }
}

#[test]
fn mmdb_v6_reports_ipv4_networks_in_dotted_form_and_skips_aliases() {
    let mut b = MmdbBuilder::new(6, 24);
    let cn = b.add_country("CN");
    b.insert("1.0.1.0/24", cn);
    b.insert("240e::/20", cn);
    b.alias_ipv4("::ffff:0:0/96");
    let db = b.build();
    let out = extract_geoip(&db, &set(&["CN"])).unwrap();
    assert_eq!(
        sorted(out["CN"].clone()),
        vec!["1.0.1.0/24".to_string(), "240e::/20".to_string()]
    );
}

#[test]
fn mmdb_bare_string_records_are_supported() {
    let mut b = MmdbBuilder::new(4, 24);
    let jp = b.add_bare_string("jp");
    b.insert("1.1.1.0/24", jp);
    let out = extract_geoip(&b.build(), &set(&["JP"])).unwrap();
    assert_eq!(out["JP"], vec!["1.1.1.0/24".to_string()]);
}

#[test]
fn mmdb_asn_extracts_wanted_numbers() {
    let mut b = MmdbBuilder::new(4, 28);
    let cf = b.add_asn(13335);
    let goog = b.add_asn(15169);
    b.insert("104.16.0.0/13", cf);
    b.insert("8.8.8.0/24", goog);
    let db = b.build();
    assert_eq!(inspect(&db, GeoKind::Asn).unwrap(), GeoFormat::Mmdb);
    let out = extract_asn(&db, &HashSet::from([13335u32])).unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[&13335], vec!["104.16.0.0/13".to_string()]);
}

#[test]
fn v2fly_geoip_dat_extracts_v4_and_v6() {
    let dat = geoip_dat(&[
        ("CN", &["1.0.1.0/24", "240e::/20"]),
        ("US", &["8.8.8.0/24"]),
    ]);
    assert_eq!(
        inspect(&dat, GeoKind::GeoIp).unwrap(),
        GeoFormat::V2flyGeoIp
    );
    let out = extract_geoip(&dat, &set(&["cn"])).unwrap();
    assert_eq!(
        out["CN"],
        vec!["1.0.1.0/24".to_string(), "240e::/20".to_string()]
    );
    assert!(!out.contains_key("US"));
}

#[test]
fn v2fly_geosite_maps_types_and_filters_attributes() {
    let dat = geosite_dat(&[
        (
            "GOOGLE",
            &[
                (3, "www.google.com", &[]),
                (2, "google.com", &[]),
                (2, "google.cn", &["cn"]),
                (0, "googleapis", &[]),
                (1, "^g[0-9]\\.example$", &[]),
            ],
        ),
        ("cn", &[(2, "baidu.com", &[])]),
    ]);
    assert_eq!(
        inspect(&dat, GeoKind::GeoSite).unwrap(),
        GeoFormat::V2flyGeoSite
    );
    let out = extract_geosite(&dat, &set(&["google", "google@cn"])).unwrap();
    assert_eq!(
        out["google"],
        vec![
            GeoSiteDomain::Full("www.google.com".into()),
            GeoSiteDomain::Suffix("google.com".into()),
            GeoSiteDomain::Suffix("google.cn".into()),
            GeoSiteDomain::Keyword("googleapis".into()),
            GeoSiteDomain::Regex("^g[0-9]\\.example$".into()),
        ]
    );
    assert_eq!(
        out["google@cn"],
        vec![GeoSiteDomain::Suffix("google.cn".into())]
    );
    assert!(!out.contains_key("cn"));
}

#[test]
fn inspect_rejects_wrong_kinds_and_garbage() {
    let mmdb = country_db(4, 24);
    let dat = geosite_dat(&[("cn", &[(2, "baidu.com", &[])])]);
    assert!(inspect(&mmdb, GeoKind::GeoSite).is_err());
    assert!(inspect(&dat, GeoKind::Asn).is_err());
    assert!(inspect(b"definitely not a database", GeoKind::GeoIp).is_err());
    assert!(inspect(&[], GeoKind::GeoSite).is_err());
}

#[test]
fn truncated_and_random_inputs_never_panic() {
    let db = country_db(6, 28);
    for cut in 0..db.len() {
        let slice = &db[..cut];
        let _ = inspect(slice, GeoKind::GeoIp);
        let _ = extract_geoip(slice, &set(&["CN"]));
        let _ = extract_asn(slice, &HashSet::from([1u32]));
    }
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    for len in [1usize, 7, 64, 255, 1024, 4096] {
        let mut buf = Vec::with_capacity(len);
        for _ in 0..len {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            buf.push((x & 0xFF) as u8);
        }
        let _ = extract_geoip(&buf, &set(&["CN"]));
        let _ = extract_geosite(&buf, &set(&["cn"]));
        let _ = extract_asn(&buf, &HashSet::from([1u32]));
    }
}

#[test]
fn ip_asn_rule_parses_with_and_without_as_prefix() {
    use aether_ir::model::{IrRule, RuleTarget};
    use aether_ir::rule_parse::parse_rule_line;

    let r = parse_rule_line("IP-ASN,13335,Proxy,no-resolve").unwrap();
    assert_eq!(
        r,
        IrRule::IpAsn {
            asn: 13335,
            target: RuleTarget::GroupOrNode("Proxy".into()),
            no_resolve: true,
        }
    );
    let r = parse_rule_line("IP-ASN,AS15169,Proxy").unwrap();
    assert!(matches!(
        r,
        IrRule::IpAsn {
            asn: 15169,
            no_resolve: false,
            ..
        }
    ));
    assert!(parse_rule_line("IP-ASN,cloudflare,Proxy").is_err());
}

#[test]
fn lookup_geoip_mmdb_and_dat() {
    use aether_ir::geo::lookup_geoip;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    for rs in [24u16, 28, 32] {
        let db4 = country_db(4, rs);
        assert_eq!(
            lookup_geoip(&db4, IpAddr::V4(Ipv4Addr::new(1, 0, 1, 5))).as_deref(),
            Some("CN")
        );
        assert_eq!(
            lookup_geoip(&db4, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))).as_deref(),
            Some("US")
        );
        let db6 = country_db(6, rs);
        assert_eq!(
            lookup_geoip(&db6, IpAddr::V4(Ipv4Addr::new(1, 0, 1, 5))).as_deref(),
            Some("CN")
        );
    }

    let dat = geoip_dat(&[("jp", &["103.5.140.0/24"]), ("us", &["2001:4860::/32"])]);
    assert_eq!(
        lookup_geoip(&dat, IpAddr::V4(Ipv4Addr::new(103, 5, 140, 77))).as_deref(),
        Some("JP")
    );
    assert_eq!(
        lookup_geoip(&dat, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
        None
    );
    assert_eq!(
        lookup_geoip(
            &dat,
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888))
        )
        .as_deref(),
        Some("US")
    );
}
