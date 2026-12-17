//! The harness's own boundary: the linker, the limits, the host's network checks. typehost's
//! tests are lid-credentials'; these keep the harness honest.

use std::{net::IpAddr, time::Instant};

use lid_gcp_harness::{HttpReq, Needs, Raw, check_request, matches_pattern, non_public, shown_url_ok};

const NEEDS: Needs = Needs {
    instances: 1,
    tables: 0,
    memories: 1,
};

#[test]
fn a_component_importing_wasi_is_refused() {
    let wat = r#"(component (import "wasi:filesystem/types@0.2.0" (instance (export "stat" (func)))))"#;
    assert!(Raw::from_bytes(wat.as_bytes()).is_err());
    let err = lid_gcp_harness::Harness::from_bytes(wat.as_bytes())
        .err()
        .expect("refused");
    assert!(format!("{err:#}").contains("imports"), "{err:#}");
}

const LIMITS: &str = r#"
(component
  (core module $m
    (memory 1)
    (func $spin (export "spin") (loop $l (br $l)))
    (func (export "grow") (drop (memory.grow (i32.const 1100))))
    (func $r (export "recurse") (call $r))
    (func (export "ok"))
  )
  (core instance $i (instantiate $m))
  (func (export "spin") (canon lift (core func $i "spin")))
  (func (export "grow") (canon lift (core func $i "grow")))
  (func (export "recurse") (canon lift (core func $i "recurse")))
  (func (export "ok") (canon lift (core func $i "ok")))
)
"#;

#[test]
fn an_infinite_loop_traps_at_the_deadline_and_the_next_call_works() {
    let raw = Raw::from_bytes(LIMITS.as_bytes()).unwrap();
    let t = Instant::now();
    let err = raw.call("spin", 50, NEEDS).unwrap_err();
    let took = t.elapsed();
    assert!(format!("{err:?}").contains("interrupt"), "{err:?}");
    assert!(took.as_millis() >= 45 && took.as_millis() < 1000, "{took:?}");
    raw.call("ok", 50, NEEDS).unwrap();
}

#[test]
fn memory_over_64_mib_traps() {
    let raw = Raw::from_bytes(LIMITS.as_bytes()).unwrap();
    // 1100 pages of 64 KiB on top of one: just over 64 MiB.
    assert!(raw.call("grow", 50, NEEDS).is_err());
}

#[test]
fn deep_recursion_traps() {
    let raw = Raw::from_bytes(LIMITS.as_bytes()).unwrap();
    let err = raw.call("recurse", 1000, NEEDS).unwrap_err();
    assert!(format!("{err:?}").contains("stack"), "{err:?}");
}

#[test]
fn instance_limits_bind() {
    // The limits are one above `needs`: (0, 0, 0) allows one instance and one memory, too few
    // for a component with two.
    let tight = Needs {
        instances: 0,
        tables: 0,
        memories: 0,
    };
    let two = r#"(component
      (core module $a (memory 1)) (core module $b (memory 1) (func (export "ok")))
      (core instance (instantiate $a)) (core instance $i (instantiate $b))
      (func (export "ok") (canon lift (core func $i "ok"))))"#;
    let raw2 = Raw::from_bytes(two.as_bytes()).unwrap();
    assert!(raw2.call("ok", 50, tight).is_err());
    assert!(
        raw2.call(
            "ok",
            50,
            Needs {
                instances: 2,
                tables: 0,
                memories: 2
            }
        )
        .is_ok()
    );
}

fn req(url: &str) -> HttpReq {
    HttpReq {
        method: "GET".into(),
        url: url.into(),
        headers: vec![],
        body: vec![],
    }
}

/// The `gcp-service-account` type's patterns (#117 contract §4.3): `**.googleapis.com` and `**.gke.goog`.
fn patterns() -> Vec<String> {
    gcp_service_account::host_patterns()
}

#[test]
fn the_network_checks() {
    let patterns = patterns();
    let public = |_: &str| IpAddr::from([142, 250, 80, 42]);
    for good in [
        "https://oauth2.googleapis.com/token",
        "https://oauth2.googleapis.com:443/token",
        "https://OAUTH2.googleapis.com/token",
        "https://storage.googleapis.com/",
        "https://my-bucket.storage.googleapis.com/",
        "https://gke-abc.us-central1.gke.goog/",
    ] {
        assert!(check_request(&req(good), &patterns, &public).is_ok(), "{good}");
    }
    for bad in [
        "http://169.254.169.254/",
        "https://169.254.169.254/",
        "https://evil.example/",
        "https://localhost.googleapis.com.evil.example/",
        "https://oauth2.googleapis.com.evil.example/",
        "https://eviloauth2.googleapis.com.evil.example/",
        "https://evilgoogleapis.com/",
        "https://googleapis.com/",
        "https://gke.goog/",
        "https://evil-gke.goog/",
        "http://oauth2.googleapis.com/token",
        "https://oauth2.googleapis.com:8443/token",
        "https://user:pw@oauth2.googleapis.com/token",
        "https://[::1]/",
        // Pattern misses: names outside the two suffixes, and a trailing dot.
        "https://metadata.google.internal/",
        "https://storage.google.com/",
        "https://oauth2.googleapis.com./token",
    ] {
        assert!(check_request(&req(bad), &patterns, &public).is_err(), "{bad}");
    }
    let private = |_: &str| IpAddr::from([10, 0, 0, 1]);
    assert!(check_request(&req("https://oauth2.googleapis.com/token"), &patterns, &private).is_err());
    let mut big = req("https://oauth2.googleapis.com/token");
    big.body = vec![0; 64 * 1024 + 1];
    assert!(check_request(&big, &patterns, &public).is_err());
    for h in [
        "Host",
        "Cookie",
        "Forwarded",
        "X-Forwarded-For",
        "X-Real-IP",
        "Proxy-Authorization",
        "X-Lid-Sandbox",
        "TE",
        "Upgrade",
        "Expect",
    ] {
        let mut r = req("https://oauth2.googleapis.com/token");
        r.headers.push((h.into(), "x".into()));
        assert!(check_request(&r, &patterns, &public).is_err(), "{h}");
    }
}

#[test]
fn patterns_and_shown_urls() {
    let p = patterns();
    assert!(matches_pattern("oauth2.googleapis.com", &p));
    assert!(matches_pattern("aiplatform.googleapis.com", &p));
    assert!(matches_pattern("us-east5-aiplatform.googleapis.com", &p));
    assert!(matches_pattern("storage.googleapis.com", &p));
    assert!(matches_pattern("a.b.googleapis.com", &p));
    assert!(matches_pattern("x.gke.goog", &p));
    assert!(matches_pattern("gke-1.us-central1.gke.goog", &p));
    for miss in [
        "googleapis.com.evil.example",
        "evilgoogleapis.com",
        ".googleapis.com",
        "googleapis.com",
        "gke.goog",
        "goog",
        "evil-gke.goog",
        "x.gke.goog.evil.example",
        "aiplatform..googleapis.com",
        "a..gke.goog",
        "-.googleapis.com.",
        "Oauth2.googleapis.com",
        "oauth2.googleapis.com.",
        "1.2.3.4",
    ] {
        assert!(!matches_pattern(miss, &p), "{miss}");
    }
    assert!(shown_url_ok("https://oauth2.googleapis.com/x", &p));
    assert!(!shown_url_ok("http://oauth2.googleapis.com/x", &p));
    assert!(shown_url_ok("https://storage.googleapis.com/x", &p));
    assert!(!shown_url_ok("https://storage.google.com/x", &p));
}

#[test]
fn addresses() {
    for ip in [
        "10.1.2.3",
        "127.0.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "192.168.1.1",
        "172.16.0.1",
        "0.0.0.0",
        "::1",
        "fd00::1",
        "fe80::1",
        "::ffff:10.0.0.1",
    ] {
        assert!(non_public(ip.parse().unwrap()), "{ip}");
    }
    for ip in ["52.94.236.248", "2600:1f18::1"] {
        assert!(!non_public(ip.parse().unwrap()), "{ip}");
    }
}
