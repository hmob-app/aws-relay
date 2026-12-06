//! The connect authorizer's decision, with no AWS types in it.
//!
//! The relay credential never reaches AWS: the authorizer holds the SHA-256
//! digest of the exact `Authorization` header value a client sends
//! (`"Bearer " + credential`), and the digests of the `x-hmob-origin` values it
//! accepts. A connect is allowed only when both headers are present, each
//! appears once, and their digests match. Comparing digests in constant time
//! means neither the content nor the length of a guess shows in the timing.

use sha2::{Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};

/// The header carrying `Bearer <credential>`.
const AUTHORIZATION: &str = "authorization";
/// The header CloudFront adds to prove the request came through it.
const ORIGIN: &str = "x-hmob-origin";

/// What the authorizer accepts. Digests are not secrets: the credential and the
/// origin value are 256-bit random values, so their digests cannot be turned
/// back into them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthConfig {
    /// SHA-256 of `"Bearer " + credential`.
    pub token_digest: [u8; 32],
    /// SHA-256 of each accepted origin value (the current one, and the previous
    /// one while an origin rotation is in flight).
    pub origin_digests: Vec<[u8; 32]>,
    /// Names the credential generation; see [`gen_of`].
    pub gen: String,
}

impl AuthConfig {
    /// Reads `TOKEN_DIGEST` (64 hex characters) and `ORIGIN_DIGESTS` (a
    /// comma-separated list of 64-hex-character digests). A missing, empty or
    /// malformed value is an error, so the function refuses to start rather
    /// than run with an authorizer that accepts nothing it can check. The error
    /// names the variable, never its value.
    pub fn from_env() -> Result<AuthConfig, String> {
        let token = std::env::var("TOKEN_DIGEST").ok();
        let origins = std::env::var("ORIGIN_DIGESTS").ok();
        AuthConfig::parse(token.as_deref(), origins.as_deref())
    }

    fn parse(token: Option<&str>, origins: Option<&str>) -> Result<AuthConfig, String> {
        let token_digest = parse_digest("TOKEN_DIGEST", token.ok_or("TOKEN_DIGEST is not set")?)?;
        let origins = origins.ok_or("ORIGIN_DIGESTS is not set")?;
        let origin_digests = origins
            .split(',')
            .map(|entry| parse_digest("ORIGIN_DIGESTS", entry))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(AuthConfig {
            gen: gen_of(&token_digest),
            token_digest,
            origin_digests,
        })
    }
}

fn parse_digest(name: &str, value: &str) -> Result<[u8; 32], String> {
    hex::decode(value.trim())
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or_else(|| format!("{name} must be 64 hex characters per digest"))
}

/// SHA-256 of `s`.
pub fn digest(s: &[u8]) -> [u8; 32] {
    Sha256::digest(s).into()
}

/// The credential generation: the first 16 hex digits of the credential's
/// digest. The relay compares it with its own to refuse a connect that an
/// authorizer still on the old credential let through during a rotation.
pub fn gen_of(token_digest: &[u8; 32]) -> String {
    hex::encode(&token_digest[..8])
}

/// `Some(gen)` when the connect may proceed. `headers` is every header of the
/// request as (name, value); names are matched without regard to letter case.
/// A header that appears twice is ambiguous, so it denies.
pub fn authorize<'a>(
    headers: impl Iterator<Item = (&'a str, &'a str)>,
    cfg: &AuthConfig,
) -> Option<String> {
    // [Authorization, x-hmob-origin]
    let mut presented: [Option<&str>; 2] = [None, None];
    let mut repeated = false;
    for (name, value) in headers {
        let slot = if name.eq_ignore_ascii_case(AUTHORIZATION) {
            0
        } else if name.eq_ignore_ascii_case(ORIGIN) {
            1
        } else {
            continue;
        };
        repeated |= presented[slot].replace(value).is_some();
    }
    let [Some(authorization), Some(origin)] = presented else {
        return None;
    };
    if repeated {
        return None;
    }

    // Both comparisons always run, over every accepted origin, so the time does
    // not say which header was wrong or which digest matched.
    let token_ok = digest(authorization.as_bytes()).ct_eq(&cfg.token_digest);
    let origin_digest = digest(origin.as_bytes());
    let origin_ok = cfg
        .origin_digests
        .iter()
        .fold(Choice::from(0), |any, accepted| {
            any | origin_digest.ct_eq(accepted)
        });
    bool::from(token_ok & origin_ok).then(|| cfg.gen.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CREDENTIAL: &str = "right-credential";
    const BEARER: &str = "Bearer right-credential";
    const ORIGIN_A: &str = "origin-a";
    const ORIGIN_B: &str = "origin-b";

    fn config(origins: &[&str]) -> AuthConfig {
        let token_digest = digest(format!("Bearer {CREDENTIAL}").as_bytes());
        AuthConfig {
            token_digest,
            origin_digests: origins.iter().map(|o| digest(o.as_bytes())).collect(),
            gen: gen_of(&token_digest),
        }
    }

    fn check(pairs: &[(&str, &str)], cfg: &AuthConfig) -> Option<String> {
        authorize(pairs.iter().copied(), cfg)
    }

    fn hex_of(s: &str) -> String {
        hex::encode(digest(s.as_bytes()))
    }

    #[test]
    fn allows_right_token_and_origin() {
        let cfg = config(&[ORIGIN_A]);
        let allowed = check(
            &[("Authorization", BEARER), ("x-hmob-origin", ORIGIN_A)],
            &cfg,
        );
        let gen = allowed.expect("allowed");
        assert_eq!(gen.len(), 16);
        assert_eq!(gen, hex_of(BEARER)[..16]);
    }

    #[test]
    fn ignores_other_headers() {
        let cfg = config(&[ORIGIN_A]);
        let pairs = [
            ("Host", "example.com"),
            ("Authorization", BEARER),
            ("Sec-WebSocket-Key", "abc"),
            ("x-hmob-origin", ORIGIN_A),
        ];
        assert!(check(&pairs, &cfg).is_some());
    }

    #[test]
    fn header_names_case_insensitive() {
        let cfg = config(&[ORIGIN_A]);
        for (auth_name, origin_name) in [
            ("authorization", "X-HMOB-ORIGIN"),
            ("AUTHORIZATION", "x-hmob-origin"),
            ("Authorization", "X-Hmob-Origin"),
        ] {
            let pairs = [(auth_name, BEARER), (origin_name, ORIGIN_A)];
            assert!(check(&pairs, &cfg).is_some(), "{auth_name} {origin_name}");
        }
    }

    #[test]
    fn denies_missing_authorization() {
        let cfg = config(&[ORIGIN_A]);
        assert_eq!(check(&[("x-hmob-origin", ORIGIN_A)], &cfg), None);
    }

    #[test]
    fn denies_missing_origin() {
        let cfg = config(&[ORIGIN_A]);
        assert_eq!(check(&[("Authorization", BEARER)], &cfg), None);
    }

    #[test]
    fn denies_no_headers() {
        let cfg = config(&[ORIGIN_A]);
        assert_eq!(check(&[], &cfg), None);
    }

    #[test]
    fn denies_wrong_scheme() {
        let cfg = config(&[ORIGIN_A]);
        for value in [
            "Basic right-credential",
            "bearer right-credential",
            "right-credential",
            "Bearer  right-credential",
        ] {
            let pairs = [("Authorization", value), ("x-hmob-origin", ORIGIN_A)];
            assert_eq!(check(&pairs, &cfg), None, "{value}");
        }
    }

    #[test]
    fn denies_wrong_token() {
        let cfg = config(&[ORIGIN_A]);
        let pairs = [
            ("Authorization", "Bearer wrong-credential"),
            ("x-hmob-origin", ORIGIN_A),
        ];
        assert_eq!(check(&pairs, &cfg), None);
    }

    #[test]
    fn denies_token_sharing_a_prefix() {
        let cfg = config(&[ORIGIN_A]);
        for value in [
            "Bearer right-credential-and-more",
            "Bearer right-creden",
            "Bearer right-credential ",
        ] {
            let pairs = [("Authorization", value), ("x-hmob-origin", ORIGIN_A)];
            assert_eq!(check(&pairs, &cfg), None, "{value}");
        }
    }

    #[test]
    fn denies_wrong_origin() {
        let cfg = config(&[ORIGIN_A]);
        for origin in [ORIGIN_B, "origin-", "origin-a-and-more", ""] {
            let pairs = [("Authorization", BEARER), ("x-hmob-origin", origin)];
            assert_eq!(check(&pairs, &cfg), None, "{origin:?}");
        }
    }

    #[test]
    fn denies_a_header_given_twice() {
        let cfg = config(&[ORIGIN_A]);
        let twice_auth = [
            ("Authorization", BEARER),
            ("authorization", "Bearer other"),
            ("x-hmob-origin", ORIGIN_A),
        ];
        assert_eq!(check(&twice_auth, &cfg), None);
        let twice_origin = [
            ("Authorization", BEARER),
            ("x-hmob-origin", ORIGIN_A),
            ("X-Hmob-Origin", ORIGIN_A),
        ];
        assert_eq!(check(&twice_origin, &cfg), None);
    }

    #[test]
    fn accepts_previous_origin_digest() {
        let cfg = config(&[ORIGIN_A, ORIGIN_B]);
        for origin in [ORIGIN_A, ORIGIN_B] {
            let pairs = [("Authorization", BEARER), ("x-hmob-origin", origin)];
            assert!(check(&pairs, &cfg).is_some(), "{origin}");
        }
        let pairs = [("Authorization", BEARER), ("x-hmob-origin", "origin-c")];
        assert_eq!(check(&pairs, &cfg), None);
    }

    #[test]
    fn digest_and_gen_match_the_sha256_test_vector() {
        let d = digest(b"abc");
        assert_eq!(
            hex::encode(d),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(gen_of(&d), "ba7816bf8f01cfea");
    }

    #[test]
    fn parses_digests_with_gen_and_surrounding_space() {
        let token = hex_of(BEARER);
        let origins = format!("{} , {}\n", hex_of(ORIGIN_A), hex_of(ORIGIN_B));
        let cfg = AuthConfig::parse(Some(&token), Some(&origins)).expect("valid");
        assert_eq!(cfg, config(&[ORIGIN_A, ORIGIN_B]));
        assert_eq!(cfg.gen, token[..16]);
    }

    #[test]
    fn parse_rejects_missing_empty_and_malformed() {
        let good = hex_of(BEARER);
        let short = &good[..63];
        let not_hex = "z".repeat(64);
        let long = format!("{good}00");
        let one_bad = format!("{good},{not_hex}");
        let empty_entry = format!("{good},,{good}");
        let trailing_comma = format!("{good},");
        for (token, origins) in [
            (None, Some(good.as_str())),
            (Some(good.as_str()), None),
            (Some(""), Some(good.as_str())),
            (Some(good.as_str()), Some("")),
            (Some(" "), Some(good.as_str())),
            (Some(short), Some(good.as_str())),
            (Some(not_hex.as_str()), Some(good.as_str())),
            (Some(long.as_str()), Some(good.as_str())),
            (Some(good.as_str()), Some(short)),
            (Some(good.as_str()), Some(not_hex.as_str())),
            (Some(good.as_str()), Some(one_bad.as_str())),
            (Some(good.as_str()), Some(empty_entry.as_str())),
            (Some(good.as_str()), Some(trailing_comma.as_str())),
        ] {
            assert!(
                AuthConfig::parse(token, origins).is_err(),
                "{token:?} {origins:?}"
            );
        }
    }

    #[test]
    fn parse_errors_name_the_variable_not_the_value() {
        let good = hex_of(BEARER);
        let secret_looking = "not-a-digest-s3cr3t";
        let err = AuthConfig::parse(Some(secret_looking), Some(&good)).unwrap_err();
        assert!(err.contains("TOKEN_DIGEST"), "{err}");
        assert!(!err.contains(secret_looking), "{err}");
        let err = AuthConfig::parse(Some(&good), Some(secret_looking)).unwrap_err();
        assert!(err.contains("ORIGIN_DIGESTS"), "{err}");
        assert!(!err.contains(secret_looking), "{err}");
    }

    // The only test that touches the process environment, so it cannot race the
    // others: they never read these variables.
    #[test]
    fn from_env_fails_closed() {
        let good = hex_of(BEARER);
        let set = |token: Option<&str>, origins: Option<&str>| {
            for (name, value) in [("TOKEN_DIGEST", token), ("ORIGIN_DIGESTS", origins)] {
                match value {
                    Some(v) => std::env::set_var(name, v),
                    None => std::env::remove_var(name),
                }
            }
            AuthConfig::from_env()
        };

        assert!(set(None, None).is_err());
        assert!(set(Some(""), Some(&good)).is_err(), "empty TOKEN_DIGEST");
        assert!(set(Some(&good), Some("")).is_err(), "empty ORIGIN_DIGESTS");
        assert!(set(None, Some(&good)).is_err(), "unset TOKEN_DIGEST");
        assert!(set(Some(&good), None).is_err(), "unset ORIGIN_DIGESTS");
        assert_eq!(
            set(Some(&good), Some(&good)).expect("valid"),
            AuthConfig {
                token_digest: digest(BEARER.as_bytes()),
                origin_digests: vec![digest(BEARER.as_bytes())],
                gen: good[..16].to_string(),
            }
        );
        set(None, None).ok();
    }
}
