use crate::RuntimeError;

/// Wraps a single argument in POSIX single quotes, escaping embedded `'` as `'\''`.
///
/// Rejects arguments containing NUL bytes (`\0`) so values are never truncated.
pub fn shell_quote(arg: &str) -> Result<String, RuntimeError> {
    if arg.contains('\0') {
        return Err(RuntimeError::InvalidShellArg);
    }

    if arg.is_empty() {
        return Ok("''".to_owned());
    }

    let mut out = String::with_capacity(arg.len() + 2);
    out.push('\'');
    for ch in arg.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    Ok(out)
}

/// Quotes each argument with [`shell_quote`] and joins them with a single ASCII space.
pub fn shell_join(args: &[&str]) -> Result<String, RuntimeError> {
    let mut quoted = Vec::with_capacity(args.len());
    for arg in args {
        quoted.push(shell_quote(arg)?);
    }
    Ok(quoted.join(" "))
}
