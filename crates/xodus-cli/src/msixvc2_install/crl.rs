//! Automatic download of the two DER revocation lists for the pinned MSIXVC2
//! package-signing chain.
//!
//! The endpoints are fixed constants equal to the HTTPS distribution points of
//! the pinned Microsoft Devices root and Third Party PCA certificates; nothing
//! here is derived from a descriptor, response or user input. A dedicated,
//! uncredentialed client uses HTTPS only, refuses redirects and proxies, has a
//! bounded connect/total timeout, keeps every automatic content decoder off and
//! accepts only an exact `200` with an identity or absent `Content-Encoding`,
//! an unambiguous `Content-Length` and no `Transfer-Encoding`. The body is
//! bounded before and while reading, and no response text reaches an error.
//!
//! DER signature and validity-window verification stays in the OPC verifier
//! (the caller); this module only transports bytes.

use std::io;
use std::time::Duration;

use msixvc::msixvc2::opc::{INTERMEDIATE_CRL_URL, ROOT_CRL_URL};

const MAX_CRL_BYTES: usize = 4 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(20);

fn bad(what: &'static str) -> io::Error {
    io::Error::other(what)
}

/// Uncredentialed, HTTPS-only, non-redirecting decoder-free transport.
pub(super) fn client() -> io::Result<reqwest::Client> {
    reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .no_gzip()
        .no_deflate()
        .no_brotli()
        .no_zstd()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(TOTAL_TIMEOUT)
        .build()
        .map_err(|_| bad("crl client unavailable"))
}

/// All values of one header joined, or `Err` if any value is not ASCII.
fn values<'h>(
    headers: &'h reqwest::header::HeaderMap,
    name: &reqwest::header::HeaderName,
) -> Result<Vec<&'h str>, io::Error> {
    headers
        .get_all(name)
        .iter()
        .map(|value| value.to_str().map_err(|_| bad("invalid crl header")))
        .collect()
}

/// Pure validation of one CRL response head: exact `200`, no
/// `Transfer-Encoding`, at most one `Content-Encoding` that must be
/// `identity`, and a `Content-Length` within `(0, MAX_CRL_BYTES]`.
fn checked_head(
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
) -> Result<usize, io::Error> {
    use reqwest::header::{CONTENT_ENCODING, CONTENT_LENGTH, TRANSFER_ENCODING};
    if status != reqwest::StatusCode::OK || headers.contains_key(TRANSFER_ENCODING) {
        return Err(bad("unexpected crl response"));
    }
    let encoding = values(headers, &CONTENT_ENCODING)?;
    if encoding
        .iter()
        .any(|value| !value.eq_ignore_ascii_case("identity"))
        || encoding.len() > 1
    {
        return Err(bad("unsupported crl encoding"));
    }
    let length = match values(headers, &CONTENT_LENGTH)?.as_slice() {
        [length] => length
            .parse::<usize>()
            .map_err(|_| bad("invalid crl length"))?,
        _ => return Err(bad("ambiguous crl length")),
    };
    if length == 0 || length > MAX_CRL_BYTES {
        return Err(bad("crl length exceeds bound"));
    }
    Ok(length)
}

/// Fetch one bounded CRL body after a checked head.
async fn get(client: &reqwest::Client, url: &str) -> io::Result<Vec<u8>> {
    use reqwest::header::{ACCEPT_ENCODING, CACHE_CONTROL, HeaderValue};
    let mut response = client
        .get(url)
        .header(ACCEPT_ENCODING, HeaderValue::from_static("identity"))
        .header(
            CACHE_CONTROL,
            HeaderValue::from_static("no-cache, no-store"),
        )
        .send()
        .await
        .map_err(|_| bad("crl request failed"))?;
    let want = checked_head(response.status(), response.headers())?;
    let mut body = Vec::with_capacity(want);
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| bad("crl body unavailable"))?
    {
        if chunk.len() > want - body.len() {
            return Err(bad("crl body exceeds bound"));
        }
        body.extend_from_slice(&chunk);
    }
    if body.len() != want {
        return Err(bad("crl body length mismatch"));
    }
    Ok(body)
}

/// Download the root and intermediate DER revocation lists from their fixed
/// pinned distribution points in parallel. Both must succeed.
pub(super) async fn fetch() -> io::Result<(Vec<u8>, Vec<u8>)> {
    let client = client()?;
    tokio::try_join!(
        get(&client, ROOT_CRL_URL),
        get(&client, INTERMEDIATE_CRL_URL)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::StatusCode;
    use reqwest::header::{
        CONTENT_ENCODING, CONTENT_LENGTH, HeaderMap, HeaderName, HeaderValue, TRANSFER_ENCODING,
    };

    fn check(status: StatusCode, pairs: &[(HeaderName, &str)]) -> Result<usize, io::Error> {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(name, HeaderValue::from_str(value).unwrap());
        }
        checked_head(status, &headers)
    }

    #[test]
    fn endpoints_are_the_pinned_https_distribution_points() {
        for url in [ROOT_CRL_URL, INTERMEDIATE_CRL_URL] {
            assert!(url.starts_with("https://www.microsoft.com/pkiops/crl/"));
            assert!(url.ends_with(".crl"));
            assert!(reqwest::Url::parse(url).is_ok());
        }
    }

    #[test]
    fn accepts_only_exact_identity_200_with_bounded_length() {
        let ok = [(CONTENT_LENGTH, "1024")];
        assert_eq!(check(StatusCode::OK, &ok).unwrap(), 1024);
        let identity = [(CONTENT_LENGTH, "1024"), (CONTENT_ENCODING, "Identity")];
        assert_eq!(check(StatusCode::OK, &identity).unwrap(), 1024);
        assert_eq!(
            check(
                StatusCode::OK,
                &[(CONTENT_LENGTH, "4194304"), (CONTENT_ENCODING, "identity")]
            )
            .unwrap(),
            4194304
        );
        for (status, pairs) in [
            (StatusCode::PARTIAL_CONTENT, vec![(CONTENT_LENGTH, "1024")]),
            (
                StatusCode::MOVED_PERMANENTLY,
                vec![(CONTENT_LENGTH, "1024")],
            ),
            (StatusCode::NOT_MODIFIED, vec![(CONTENT_LENGTH, "1024")]),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                vec![(CONTENT_LENGTH, "1024")],
            ),
            (StatusCode::OK, vec![]),
            (StatusCode::OK, vec![(CONTENT_LENGTH, "0")]),
            (StatusCode::OK, vec![(CONTENT_LENGTH, "4194305")]),
            (StatusCode::OK, vec![(CONTENT_LENGTH, "-1")]),
            (StatusCode::OK, vec![(CONTENT_LENGTH, "10 chunked")]),
            (
                StatusCode::OK,
                vec![(CONTENT_LENGTH, "1024"), (TRANSFER_ENCODING, "chunked")],
            ),
            (
                StatusCode::OK,
                vec![(CONTENT_LENGTH, "1024"), (CONTENT_ENCODING, "gzip")],
            ),
            (
                StatusCode::OK,
                vec![(CONTENT_LENGTH, "1024"), (CONTENT_ENCODING, "br")],
            ),
        ] {
            let names: Vec<_> = pairs
                .iter()
                .map(|(name, value)| (name.clone(), *value))
                .collect();
            assert!(check(status, &names).is_err(), "{status} {pairs:?}");
        }
    }

    #[test]
    fn rejects_repeated_or_ambiguous_framing() {
        let mut headers = HeaderMap::new();
        headers.append(CONTENT_LENGTH, HeaderValue::from_static("1024"));
        headers.append(CONTENT_LENGTH, HeaderValue::from_static("1024"));
        assert!(checked_head(StatusCode::OK, &headers).is_err());
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("1024"));
        headers.append(CONTENT_ENCODING, HeaderValue::from_static("identity"));
        headers.append(CONTENT_ENCODING, HeaderValue::from_static("identity"));
        assert!(checked_head(StatusCode::OK, &headers).is_err());
    }

    #[test]
    fn capacity_stays_within_bound() {
        assert_eq!(MAX_CRL_BYTES, 4 * 1024 * 1024);
        assert!(CONNECT_TIMEOUT < TOTAL_TIMEOUT);
    }
}
