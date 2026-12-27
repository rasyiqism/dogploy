use std::collections::BTreeMap;

use crate::middleware::{insert_basic_auth_middleware, insert_redirect_middleware};
use crate::types::{
    is_valid_ident, to_yaml, validate_cert_path, validate_host, validate_middleware_ref,
    validate_path, validate_port, AppFileConfig, AppHttpConfig, BasicAuthSpec, CertificateSpec,
    CertificateType, CertificatesFileConfig, DomainSpec, HttpMiddleware, HttpRouter, HttpService,
    LoadBalancerService, RedirectSpec, RouterTls, ServerUrl, TlsCertificate,
    TlsCertificatesSection, TraefikError, DEFAULT_CERT_RESOLVER, REDIRECT_TO_HTTPS_MIDDLEWARE,
};

const WEB_SERVER_APP_NAME: &str = "dokploy";

/// Builds a self-contained dynamic Traefik YAML file for an application.
///
/// Router/service/middleware names match Dokploy's Apache-2.0 conventions:
/// - `{app_name}-router-{idx}` (entrypoint `web`, 1-indexed)
/// - `{app_name}-router-websecure-{idx}` (entrypoint `websecure`, emitted when `https == true`)
/// - `{app_name}-service-{idx}` (loadBalancer targeting `service_name` or `app_name`)
/// - `redirect-to-https` on `web` routers when `https == true`
/// - `stripprefix-{app_name}-{idx}`, `addprefix-{app_name}-{idx}`,
///   `redirect-{app_name}-{redirect.id}`, `auth-{app_name}-{auth.id}`, then custom middlewares
pub fn build_app_dynamic_yaml(
    app_name: &str,
    domains: &[DomainSpec],
    redirects: &[RedirectSpec],
    basic_auth: &[BasicAuthSpec],
) -> Result<String, TraefikError> {
    if !is_valid_ident(app_name) {
        return Err(TraefikError::InvalidAppName(app_name.to_string()));
    }

    let mut routers = BTreeMap::new();
    let mut services = BTreeMap::new();
    let mut middlewares = BTreeMap::new();

    let mut redirect_names = Vec::with_capacity(redirects.len());
    for redirect in redirects {
        let name = format!("redirect-{app_name}-{}", redirect.id);
        insert_redirect_middleware(&mut middlewares, name.clone(), redirect)?;
        redirect_names.push(name);
    }

    let mut auth_names = Vec::with_capacity(basic_auth.len());
    for auth in basic_auth {
        let name = format!("auth-{app_name}-{}", auth.id);
        insert_basic_auth_middleware(&mut middlewares, name.clone(), auth)?;
        auth_names.push(name);
    }

    for (i, domain) in domains.iter().enumerate() {
        let idx = i + 1;
        validate_host(&domain.host)?;
        validate_port(domain.port)?;

        if let Some(path) = domain.path.as_deref() {
            validate_path(path)?;
        }
        if let Some(internal_path) = domain.internal_path.as_deref() {
            validate_path(internal_path)?;
        }
        if !domain.service_name.is_empty() && !is_valid_ident(&domain.service_name) {
            return Err(TraefikError::InvalidServiceName(domain.service_name.clone()));
        }
        if let Some(resolver) = domain.custom_cert_resolver.as_deref() {
            if !is_valid_ident(resolver) {
                return Err(TraefikError::InvalidCertResolver(resolver.to_string()));
            }
        }
        for mw in &domain.middlewares {
            validate_middleware_ref(mw)?;
        }

        let rule = match domain.path.as_deref() {
            Some(path) if path != "/" => {
                format!("Host(`{}`) && PathPrefix(`{path}`)", domain.host)
            }
            _ => format!("Host(`{}`)", domain.host),
        };

        let service_key = format!("{app_name}-service-{idx}");
        let router_key = format!("{app_name}-router-{idx}");
        let router_secure_key = format!("{app_name}-router-websecure-{idx}");

        let target_host = if domain.service_name.is_empty() {
            app_name
        } else {
            domain.service_name.as_str()
        };

        services.insert(
            service_key.clone(),
            HttpService {
                load_balancer: LoadBalancerService {
                    servers: vec![ServerUrl {
                        url: format!("http://{target_host}:{}", domain.port),
                    }],
                    pass_host_header: true,
                },
            },
        );

        let mut app_middlewares = Vec::new();

        // stripPrefix runs before addPrefix so Traefik removes the public path
        // before prepending the internal path.
        if domain.strip_path {
            if let Some(path) = domain.path.as_deref() {
                if path != "/" {
                    let mw_name = format!("stripprefix-{app_name}-{idx}");
                    middlewares.insert(mw_name.clone(), HttpMiddleware::strip_prefix(vec![path.to_string()]));
                    app_middlewares.push(mw_name);
                }
            }
        }

        if let Some(internal_path) = domain.internal_path.as_deref() {
            if internal_path != "/" && Some(internal_path) != domain.path.as_deref() {
                let mw_name = format!("addprefix-{app_name}-{idx}");
                middlewares.insert(mw_name.clone(), HttpMiddleware::add_prefix(internal_path.to_string()));
                app_middlewares.push(mw_name);
            }
        }

        app_middlewares.extend(redirect_names.iter().cloned());
        app_middlewares.extend(auth_names.iter().cloned());
        app_middlewares.extend(domain.middlewares.iter().cloned());

        if domain.https {
            routers.insert(
                router_key,
                HttpRouter {
                    rule: rule.clone(),
                    service: service_key.clone(),
                    entry_points: vec!["web".to_string()],
                    middlewares: vec![REDIRECT_TO_HTTPS_MIDDLEWARE.to_string()],
                    tls: None,
                },
            );

            let tls = match domain.certificate_type {
                CertificateType::LetsEncrypt => Some(RouterTls {
                    cert_resolver: DEFAULT_CERT_RESOLVER.to_string(),
                }),
                CertificateType::Custom => domain.custom_cert_resolver.as_ref().map(|r| {
                    RouterTls {
                        cert_resolver: r.clone(),
                    }
                }),
                CertificateType::None => None,
            };

            routers.insert(
                router_secure_key,
                HttpRouter {
                    rule,
                    service: service_key,
                    entry_points: vec!["websecure".to_string()],
                    middlewares: app_middlewares,
                    tls,
                },
            );
        } else {
            routers.insert(
                router_key,
                HttpRouter {
                    rule,
                    service: service_key,
                    entry_points: vec!["web".to_string()],
                    middlewares: app_middlewares,
                    tls: None,
                },
            );
        }
    }

    to_yaml(&AppFileConfig {
        http: AppHttpConfig {
            routers,
            services,
            middlewares,
        },
    })
}

/// Builds a Traefik dynamic TLS certificates YAML document.
pub fn build_certificates_yaml(certs: &[CertificateSpec]) -> Result<String, TraefikError> {
    let mut certificates = Vec::with_capacity(certs.len());
    for cert in certs {
        validate_cert_path(&cert.cert_file)?;
        validate_cert_path(&cert.key_file)?;
        certificates.push(TlsCertificate {
            cert_file: cert.cert_file.clone(),
            key_file: cert.key_file.clone(),
        });
    }

    to_yaml(&CertificatesFileConfig {
        tls: TlsCertificatesSection { certificates },
    })
}

/// Builds the Traefik dynamic YAML config for the control-plane web server (`dokploy`).
pub fn build_web_server_yaml(
    host: &str,
    port: u16,
    https: bool,
    cert_type: CertificateType,
) -> Result<String, TraefikError> {
    validate_host(host)?;
    validate_port(port)?;

    let rule = format!("Host(`{host}`)");
    let service_key = format!("{WEB_SERVER_APP_NAME}-service-app");
    let router_key = format!("{WEB_SERVER_APP_NAME}-router-app");
    let router_secure_key = format!("{WEB_SERVER_APP_NAME}-router-app-secure");

    let mut routers = BTreeMap::new();
    let mut services = BTreeMap::new();

    services.insert(
        service_key.clone(),
        HttpService {
            load_balancer: LoadBalancerService {
                servers: vec![ServerUrl {
                    url: format!("http://{WEB_SERVER_APP_NAME}:{port}"),
                }],
                pass_host_header: true,
            },
        },
    );

    if https {
        routers.insert(
            router_key,
            HttpRouter {
                rule: rule.clone(),
                service: service_key.clone(),
                entry_points: vec!["web".to_string()],
                middlewares: vec![REDIRECT_TO_HTTPS_MIDDLEWARE.to_string()],
                tls: None,
            },
        );

        let tls = match cert_type {
            CertificateType::LetsEncrypt => Some(RouterTls {
                cert_resolver: DEFAULT_CERT_RESOLVER.to_string(),
            }),
            CertificateType::None | CertificateType::Custom => None,
        };

        routers.insert(
            router_secure_key,
            HttpRouter {
                rule,
                service: service_key,
                entry_points: vec!["websecure".to_string()],
                middlewares: Vec::new(),
                tls,
            },
        );
    } else {
        routers.insert(
            router_key,
            HttpRouter {
                rule,
                service: service_key,
                entry_points: vec!["web".to_string()],
                middlewares: Vec::new(),
                tls: None,
            },
        );
    }

    to_yaml(&AppFileConfig {
        http: AppHttpConfig {
            routers,
            services,
            middlewares: BTreeMap::new(),
        },
    })
}
