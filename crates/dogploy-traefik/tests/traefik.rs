use dogploy_traefik::{
    build_app_dynamic_yaml, build_certificates_yaml, build_middlewares_yaml, build_web_server_yaml,
    BasicAuthSpec, CertificateSpec, CertificateType, DomainSpec, RedirectSpec, TraefikError,
};
use serde_yaml_ng::Value;

fn parse_yaml(yaml: &str) -> Value {
    serde_yaml_ng::from_str(yaml).expect("generated output must be valid YAML")
}

fn domain(host: &str, port: u16) -> DomainSpec {
    DomainSpec {
        host: host.to_string(),
        path: None,
        internal_path: None,
        strip_path: false,
        port,
        https: false,
        certificate_type: CertificateType::None,
        custom_cert_resolver: None,
        service_name: "my-app".to_string(),
        middlewares: Vec::new(),
    }
}

fn seq_strings(val: &Value) -> Vec<&str> {
    val.as_sequence()
        .expect("expected YAML sequence")
        .iter()
        .map(|v| v.as_str().expect("expected string item"))
        .collect()
}

#[test]
fn test_app_dynamic_yaml_http_https_and_letsencrypt_matches_dokploy() {
    let mut http_only = domain("http.example.com", 3000);
    http_only.middlewares = vec!["custom-headers@file".to_string()];

    let mut https_le = domain("app.example.com", 8080);
    https_le.https = true;
    https_le.certificate_type = CertificateType::LetsEncrypt;
    https_le.service_name = "web-backend".to_string();
    https_le.middlewares = vec!["compress@file".to_string()];

    let mut https_custom = domain("custom.example.com", 4000);
    https_custom.https = true;
    https_custom.certificate_type = CertificateType::Custom;
    https_custom.custom_cert_resolver = Some("my-resolver".to_string());

    let mut https_none = domain("self.example.com", 5000);
    https_none.https = true;
    https_none.certificate_type = CertificateType::None;

    let yaml = build_app_dynamic_yaml(
        "my-app",
        &[http_only, https_le, https_custom, https_none],
        &[],
        &[],
    )
    .expect("valid domains must render YAML");
    let doc = parse_yaml(&yaml);

    let routers = doc["http"]["routers"]
        .as_mapping()
        .expect("http.routers map");
    let services = doc["http"]["services"]
        .as_mapping()
        .expect("http.services map");

    // Domain 1: HTTP only (no websecure router)
    let r1 = &routers[&Value::from("my-app-router-1")];
    assert_eq!(r1["rule"].as_str(), Some("Host(`http.example.com`)"));
    assert_eq!(r1["service"].as_str(), Some("my-app-service-1"));
    assert_eq!(seq_strings(&r1["entryPoints"]), vec!["web"]);
    assert_eq!(seq_strings(&r1["middlewares"]), vec!["custom-headers@file"]);
    assert!(r1.get("tls").is_none());
    assert!(!routers.contains_key(Value::from("my-app-router-websecure-1")));

    let s1 = &services[&Value::from("my-app-service-1")]["loadBalancer"];
    assert_eq!(s1["passHostHeader"].as_bool(), Some(true));
    assert_eq!(
        s1["servers"][0]["url"].as_str(),
        Some("http://my-app:3000")
    );

    // Domain 2: HTTPS with Let's Encrypt
    let r2_web = &routers[&Value::from("my-app-router-2")];
    assert_eq!(r2_web["rule"].as_str(), Some("Host(`app.example.com`)"));
    assert_eq!(r2_web["service"].as_str(), Some("my-app-service-2"));
    assert_eq!(seq_strings(&r2_web["entryPoints"]), vec!["web"]);
    // Web router on HTTPS domains only carries redirect-to-https.
    assert_eq!(seq_strings(&r2_web["middlewares"]), vec!["redirect-to-https"]);
    assert!(r2_web.get("tls").is_none());

    let r2_tls = &routers[&Value::from("my-app-router-websecure-2")];
    assert_eq!(r2_tls["rule"].as_str(), Some("Host(`app.example.com`)"));
    assert_eq!(r2_tls["service"].as_str(), Some("my-app-service-2"));
    assert_eq!(seq_strings(&r2_tls["entryPoints"]), vec!["websecure"]);
    assert_eq!(seq_strings(&r2_tls["middlewares"]), vec!["compress@file"]);
    assert_eq!(r2_tls["tls"]["certResolver"].as_str(), Some("letsencrypt"));

    let s2 = &services[&Value::from("my-app-service-2")]["loadBalancer"];
    assert_eq!(
        s2["servers"][0]["url"].as_str(),
        Some("http://web-backend:8080")
    );
    assert_eq!(s2["passHostHeader"].as_bool(), Some(true));

    // Domain 3: HTTPS with custom cert resolver
    let r3_tls = &routers[&Value::from("my-app-router-websecure-3")];
    assert_eq!(r3_tls["tls"]["certResolver"].as_str(), Some("my-resolver"));

    // Domain 4: HTTPS with CertificateType::None omits tls section
    let r4_tls = &routers[&Value::from("my-app-router-websecure-4")];
    assert!(r4_tls.get("tls").is_none());

    // Zero proprietary forward-auth references
    assert!(!yaml.to_ascii_lowercase().contains("forwardauth"));
    assert!(!yaml.to_ascii_lowercase().contains("forward-auth"));
}

#[test]
fn test_strip_path_and_internal_path_middlewares_wired() {
    let mut d1 = domain("api.example.com", 3000);
    d1.path = Some("/v1".to_string());
    d1.internal_path = Some("/internal".to_string());
    d1.strip_path = true;
    d1.https = true;
    d1.certificate_type = CertificateType::LetsEncrypt;
    d1.middlewares = vec!["custom-mw@file".to_string()];

    // Root path "/" should NOT add PathPrefix or stripprefix, and matching internal_path skips addprefix.
    let mut d2 = domain("root.example.com", 3000);
    d2.path = Some("/".to_string());
    d2.internal_path = Some("/".to_string());
    d2.strip_path = true;

    let mut d3 = domain("same.example.com", 3000);
    d3.path = Some("/app".to_string());
    d3.internal_path = Some("/app".to_string());
    d3.strip_path = false;

    let redirects = vec![RedirectSpec {
        id: "1".to_string(),
        regex: "^https://api\\.example\\.com/old/(.*)".to_string(),
        replacement: "https://api.example.com/new/${1}".to_string(),
        permanent: true,
    }];
    let auth = vec![BasicAuthSpec {
        id: "1".to_string(),
        users: vec!["admin:$2b$10$abcdef0123456789abcdef0123456789".to_string()],
    }];

    let yaml = build_app_dynamic_yaml("demo", &[d1, d2, d3], &redirects, &auth)
        .expect("path middlewares must succeed");
    let doc = parse_yaml(&yaml);

    let r1_web = &doc["http"]["routers"]["demo-router-1"];
    assert_eq!(
        r1_web["rule"].as_str(),
        Some("Host(`api.example.com`) && PathPrefix(`/v1`)")
    );
    assert_eq!(seq_strings(&r1_web["middlewares"]), vec!["redirect-to-https"]);

    // Order matches Dokploy: stripPrefix -> addPrefix -> redirects -> auth -> custom middlewares
    let r1_tls = &doc["http"]["routers"]["demo-router-websecure-1"];
    assert_eq!(
        seq_strings(&r1_tls["middlewares"]),
        vec![
            "stripprefix-demo-1",
            "addprefix-demo-1",
            "redirect-demo-1",
            "auth-demo-1",
            "custom-mw@file",
        ]
    );

    let mws = &doc["http"]["middlewares"];
    assert_eq!(
        seq_strings(&mws["stripprefix-demo-1"]["stripPrefix"]["prefixes"]),
        vec!["/v1"]
    );
    assert_eq!(
        mws["addprefix-demo-1"]["addPrefix"]["prefix"].as_str(),
        Some("/internal")
    );
    assert_eq!(
        mws["redirect-demo-1"]["redirectRegex"]["permanent"].as_bool(),
        Some(true)
    );
    assert_eq!(
        mws["auth-demo-1"]["basicAuth"]["removeHeader"].as_bool(),
        Some(true)
    );
    assert_eq!(
        seq_strings(&mws["auth-demo-1"]["basicAuth"]["users"]),
        vec!["admin:$2b$10$abcdef0123456789abcdef0123456789"]
    );

    // d2: "/" produces bare Host rule and no strip/add prefix middlewares
    let r2 = &doc["http"]["routers"]["demo-router-2"];
    assert_eq!(r2["rule"].as_str(), Some("Host(`root.example.com`)"));
    assert_eq!(
        seq_strings(&r2["middlewares"]),
        vec!["redirect-demo-1", "auth-demo-1"]
    );
    assert!(mws.get("stripprefix-demo-2").is_none());
    assert!(mws.get("addprefix-demo-2").is_none());

    // d3: internal_path == path skips addprefix
    let r3 = &doc["http"]["routers"]["demo-router-3"];
    assert_eq!(
        r3["rule"].as_str(),
        Some("Host(`same.example.com`) && PathPrefix(`/app`)")
    );
    assert!(mws.get("addprefix-demo-3").is_none());
    assert!(mws.get("stripprefix-demo-3").is_none());
}

#[test]
fn test_redirects_and_basic_auth_yaml() {
    let redirects = vec![RedirectSpec {
        id: "app-1".to_string(),
        regex: "^https?://www\\.(.+)".to_string(),
        replacement: "https://${1}".to_string(),
        permanent: false,
    }];
    let auth = vec![BasicAuthSpec {
        id: "app".to_string(),
        users: vec![
            "alice:$apr1$salt$hashvalue".to_string(),
            "bob:$2y$10$abcdefghijklmnopqrstuv".to_string(),
        ],
    }];
    let strip_paths = vec![("app-2".to_string(), "/api".to_string())];
    let add_prefixes = vec![("app-2".to_string(), "/backend".to_string())];

    let yaml = build_middlewares_yaml(&redirects, &auth, &strip_paths, &add_prefixes)
        .expect("middlewares YAML must succeed");
    let doc = parse_yaml(&yaml);
    let mws = &doc["http"]["middlewares"];

    let redir = &mws["redirect-app-1"]["redirectRegex"];
    assert_eq!(redir["regex"].as_str(), Some("^https?://www\\.(.+)"));
    assert_eq!(redir["replacement"].as_str(), Some("https://${1}"));
    assert_eq!(redir["permanent"].as_bool(), Some(false));

    let basic = &mws["auth-app"]["basicAuth"];
    assert_eq!(basic["removeHeader"].as_bool(), Some(true));
    assert_eq!(
        seq_strings(&basic["users"]),
        vec!["alice:$apr1$salt$hashvalue", "bob:$2y$10$abcdefghijklmnopqrstuv"]
    );

    assert_eq!(
        seq_strings(&mws["stripprefix-app-2"]["stripPrefix"]["prefixes"]),
        vec!["/api"]
    );
    assert_eq!(
        mws["addprefix-app-2"]["addPrefix"]["prefix"].as_str(),
        Some("/backend")
    );
}

#[test]
fn test_rejects_rule_injection_in_host_and_path() {
    let bad_hosts = [
        "",
        "example.com`) || PathPrefix(`/",
        "example.com`",
        "example.com'",
        "example.com\"",
        "example.com\\evil",
        "example.com evil",
        "example.com\nevil",
        "example.com\0",
        "example.com()",
        "example.com|other",
        "example.com&&other",
        "-bad.example.com",
        "bad..example.com",
        "bad.example.com.",
    ];
    for host in bad_hosts {
        let res = build_app_dynamic_yaml("app", &[domain(host, 3000)], &[], &[]);
        assert!(
            matches!(res, Err(TraefikError::InvalidHost(_))),
            "expected InvalidHost for {host:?}, got {res:?}"
        );
        let ws = build_web_server_yaml(host, 3000, true, CertificateType::LetsEncrypt);
        assert!(
            matches!(ws, Err(TraefikError::InvalidHost(_))),
            "expected web server InvalidHost for {host:?}, got {ws:?}"
        );
    }

    let bad_paths = [
        "",
        "no-leading-slash",
        "/api`) || Host(`evil.com",
        "/api`",
        "/api'",
        "/api\"",
        "/api\\x",
        "/api with space",
        "/api\nbar",
        "/api\0",
        "/api(foo)",
        "/api/../secret",
    ];
    for path in bad_paths {
        let mut d = domain("ok.example.com", 3000);
        d.path = Some(path.to_string());
        let res = build_app_dynamic_yaml("app", &[d], &[], &[]);
        assert!(
            matches!(res, Err(TraefikError::InvalidPath(_))),
            "expected InvalidPath for {path:?}, got {res:?}"
        );

        let mut d_int = domain("ok.example.com", 3000);
        d_int.internal_path = Some(path.to_string());
        let res_int = build_app_dynamic_yaml("app", &[d_int], &[], &[]);
        assert!(
            matches!(res_int, Err(TraefikError::InvalidPath(_))),
            "expected InvalidPath for internal_path {path:?}, got {res_int:?}"
        );
    }

    // Invalid port 0
    assert_eq!(
        build_app_dynamic_yaml("app", &[domain("ok.example.com", 0)], &[], &[]),
        Err(TraefikError::InvalidPort(0))
    );
    assert_eq!(
        build_web_server_yaml("ok.example.com", 0, false, CertificateType::None),
        Err(TraefikError::InvalidPort(0))
    );

    // Invalid regex / replacement control characters & NUL
    let bad_redir = RedirectSpec {
        id: "r1".to_string(),
        regex: "^/foo\0bar".to_string(),
        replacement: "/baz".to_string(),
        permanent: true,
    };
    assert!(matches!(
        build_middlewares_yaml(&[bad_redir], &[], &[], &[]),
        Err(TraefikError::InvalidRedirect(_))
    ));
    let bad_repl = RedirectSpec {
        id: "r1".to_string(),
        regex: "^/foo".to_string(),
        replacement: "/baz\nqux".to_string(),
        permanent: true,
    };
    assert!(matches!(
        build_middlewares_yaml(&[bad_repl], &[], &[], &[]),
        Err(TraefikError::InvalidRedirect(_))
    ));

    // Invalid basic auth entries
    let bad_auth = BasicAuthSpec {
        id: "a1".to_string(),
        users: vec!["not-htpasswd".to_string()],
    };
    assert!(matches!(
        build_middlewares_yaml(&[], &[bad_auth], &[], &[]),
        Err(TraefikError::InvalidBasicAuth(_))
    ));
    let bad_auth_ctrl = BasicAuthSpec {
        id: "a1".to_string(),
        users: vec!["user:$2b$10$hash\nline".to_string()],
    };
    assert!(matches!(
        build_middlewares_yaml(&[], &[bad_auth_ctrl], &[], &[]),
        Err(TraefikError::InvalidBasicAuth(_))
    ));

    // Invalid cert traversal / control char
    let bad_cert = CertificateSpec {
        cert_file: "/etc/traefik/../../etc/shadow".to_string(),
        key_file: "/etc/traefik/site.key".to_string(),
    };
    assert!(matches!(
        build_certificates_yaml(&[bad_cert]),
        Err(TraefikError::InvalidCertificatePath(_))
    ));
    let bad_cert_ctrl = CertificateSpec {
        cert_file: "/etc/traefik/site.crt\0".to_string(),
        key_file: "/etc/traefik/site.key".to_string(),
    };
    assert!(matches!(
        build_certificates_yaml(&[bad_cert_ctrl]),
        Err(TraefikError::InvalidCertificatePath(_))
    ));
}

#[test]
fn test_certificates_and_web_server_yaml() {
    let certs = vec![
        CertificateSpec {
            cert_file: "/etc/dokploy/traefik/dynamic/certificates/a.crt".to_string(),
            key_file: "/etc/dokploy/traefik/dynamic/certificates/a.key".to_string(),
        },
        CertificateSpec {
            cert_file: "/etc/dokploy/traefik/dynamic/certificates/b.crt".to_string(),
            key_file: "/etc/dokploy/traefik/dynamic/certificates/b.key".to_string(),
        },
    ];
    let cert_yaml = build_certificates_yaml(&certs).expect("certificates YAML must succeed");
    let cert_doc = parse_yaml(&cert_yaml);
    let cert_list = cert_doc["tls"]["certificates"]
        .as_sequence()
        .expect("tls.certificates sequence");
    assert_eq!(cert_list.len(), 2);
    assert_eq!(
        cert_list[0]["certFile"].as_str(),
        Some("/etc/dokploy/traefik/dynamic/certificates/a.crt")
    );
    assert_eq!(
        cert_list[0]["keyFile"].as_str(),
        Some("/etc/dokploy/traefik/dynamic/certificates/a.key")
    );
    assert_eq!(
        cert_list[1]["certFile"].as_str(),
        Some("/etc/dokploy/traefik/dynamic/certificates/b.crt")
    );
    assert_eq!(
        cert_list[1]["keyFile"].as_str(),
        Some("/etc/dokploy/traefik/dynamic/certificates/b.key")
    );

    // Web server HTTPS + LetsEncrypt
    let ws_https =
        build_web_server_yaml("panel.example.com", 3000, true, CertificateType::LetsEncrypt)
            .expect("web server HTTPS YAML must succeed");
    let doc = parse_yaml(&ws_https);
    let r_web = &doc["http"]["routers"]["dokploy-router-app"];
    assert_eq!(r_web["rule"].as_str(), Some("Host(`panel.example.com`)"));
    assert_eq!(r_web["service"].as_str(), Some("dokploy-service-app"));
    assert_eq!(seq_strings(&r_web["entryPoints"]), vec!["web"]);
    assert_eq!(seq_strings(&r_web["middlewares"]), vec!["redirect-to-https"]);
    assert!(r_web.get("tls").is_none());

    let r_sec = &doc["http"]["routers"]["dokploy-router-app-secure"];
    assert_eq!(r_sec["rule"].as_str(), Some("Host(`panel.example.com`)"));
    assert_eq!(r_sec["service"].as_str(), Some("dokploy-service-app"));
    assert_eq!(seq_strings(&r_sec["entryPoints"]), vec!["websecure"]);
    assert_eq!(r_sec["tls"]["certResolver"].as_str(), Some("letsencrypt"));

    let svc = &doc["http"]["services"]["dokploy-service-app"]["loadBalancer"];
    assert_eq!(svc["servers"][0]["url"].as_str(), Some("http://dokploy:3000"));
    assert_eq!(svc["passHostHeader"].as_bool(), Some(true));

    // Web server HTTPS + None (no certResolver/tls)
    let ws_none =
        build_web_server_yaml("panel.example.com", 3001, true, CertificateType::None)
            .expect("web server HTTPS none cert YAML must succeed");
    let doc_none = parse_yaml(&ws_none);
    assert!(doc_none["http"]["routers"]["dokploy-router-app-secure"]
        .get("tls")
        .is_none());

    // Web server HTTP only
    let ws_http =
        build_web_server_yaml("panel.example.com", 3000, false, CertificateType::None)
            .expect("web server HTTP YAML must succeed");
    let doc_http = parse_yaml(&ws_http);
    let routers_http = doc_http["http"]["routers"]
        .as_mapping()
        .expect("http routers");
    assert!(routers_http.contains_key(Value::from("dokploy-router-app")));
    assert!(!routers_http.contains_key(Value::from("dokploy-router-app-secure")));
    assert!(routers_http[&Value::from("dokploy-router-app")]
        .get("middlewares")
        .is_none());
}
