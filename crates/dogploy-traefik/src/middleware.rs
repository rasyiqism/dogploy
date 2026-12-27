use std::collections::BTreeMap;

use crate::types::{
    is_valid_ident, to_yaml, validate_basic_auth, validate_path, validate_redirect, BasicAuthSpec,
    HttpMiddleware, MiddlewaresFileConfig, MiddlewaresHttpConfig, RedirectSpec, TraefikError,
};

pub(crate) fn insert_redirect_middleware(
    middlewares: &mut BTreeMap<String, HttpMiddleware>,
    name: String,
    spec: &RedirectSpec,
) -> Result<(), TraefikError> {
    validate_redirect(spec)?;
    if middlewares.contains_key(&name) {
        return Err(TraefikError::InvalidRedirect(format!(
            "duplicate redirect middleware: {name}"
        )));
    }
    middlewares.insert(
        name,
        HttpMiddleware::redirect_regex(spec.regex.clone(), spec.replacement.clone(), spec.permanent),
    );
    Ok(())
}

pub(crate) fn insert_basic_auth_middleware(
    middlewares: &mut BTreeMap<String, HttpMiddleware>,
    name: String,
    spec: &BasicAuthSpec,
) -> Result<(), TraefikError> {
    validate_basic_auth(spec)?;
    if middlewares.contains_key(&name) {
        return Err(TraefikError::InvalidBasicAuth(format!(
            "duplicate basic auth middleware: {name}"
        )));
    }
    middlewares.insert(name, HttpMiddleware::basic_auth(spec.users.clone()));
    Ok(())
}

/// Renders a Traefik `middlewares.yml` dynamic configuration document.
///
/// Middleware keys follow Dokploy's prefix conventions:
/// - redirects: `redirect-{id}`
/// - basic auth: `auth-{id}` (with `removeHeader: true`)
/// - strip paths: `stripprefix-{id}`
/// - add prefixes: `addprefix-{id}`
pub fn build_middlewares_yaml(
    redirects: &[RedirectSpec],
    basic_auth: &[BasicAuthSpec],
    strip_paths: &[(String, String)],
    add_prefixes: &[(String, String)],
) -> Result<String, TraefikError> {
    let mut middlewares = BTreeMap::new();

    for redirect in redirects {
        insert_redirect_middleware(
            &mut middlewares,
            format!("redirect-{}", redirect.id),
            redirect,
        )?;
    }

    for auth in basic_auth {
        insert_basic_auth_middleware(&mut middlewares, format!("auth-{}", auth.id), auth)?;
    }

    for (id, path) in strip_paths {
        if !is_valid_ident(id) {
            return Err(TraefikError::InvalidMiddlewareName(id.clone()));
        }
        validate_path(path)?;
        let key = format!("stripprefix-{id}");
        if middlewares.contains_key(&key) {
            return Err(TraefikError::InvalidMiddlewareName(format!(
                "duplicate middleware: {key}"
            )));
        }
        middlewares.insert(key, HttpMiddleware::strip_prefix(vec![path.clone()]));
    }

    for (id, prefix) in add_prefixes {
        if !is_valid_ident(id) {
            return Err(TraefikError::InvalidMiddlewareName(id.clone()));
        }
        validate_path(prefix)?;
        let key = format!("addprefix-{id}");
        if middlewares.contains_key(&key) {
            return Err(TraefikError::InvalidMiddlewareName(format!(
                "duplicate middleware: {key}"
            )));
        }
        middlewares.insert(key, HttpMiddleware::add_prefix(prefix.clone()));
    }

    to_yaml(&MiddlewaresFileConfig {
        http: MiddlewaresHttpConfig { middlewares },
    })
}
