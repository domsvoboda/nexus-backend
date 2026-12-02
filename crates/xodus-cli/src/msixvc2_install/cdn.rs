//! Bounded, uncredentialed BOX transport for signed MSIXVC2 payload ranges.
//!
//! The cache client sends only anonymous range requests for the exact signed
//! BOX paths this package declares (`/bucket/package/object.box`, every
//! component a canonical lowercase UUID or a short decimal bucket), checked
//! before use and again on the wire request. Every response must be an exact,
//! identity-coded `206` covering only the requested bytes; anything else is
//! refused without retry. Redirects and proxies are disabled and every
//! automatic content decoder is off, so a server-side transformation can never
//! pass the length check. Errors are static and never contain a URL, header or
//! metadata value.
//!
//! [`BoxDownload`] coalesces the exact contiguous signed ranges of a prepared
//! stage into independently fillable spans and serves individual signed ranges
//! back out of them by binary search. It holds no descriptor or key material.

use std::{collections::BTreeMap, fmt, fs::File, io, os::unix::fs::FileExt};

use futures_util::{StreamExt, TryStreamExt, stream};
use msixvc::msixvc2::{file_payload::BoxRange, stage::PreparedStage};

const ORIGIN: &str = "http://assets1.xboxlive.com";
const MAX_RANGE: u64 = 16 * 1024 * 1024;
const MAX_SPANS: usize = 65_536;
const MAX_STORED: u64 = 128 * 1024 * 1024 * 1024;
const PARALLEL: usize = 4;

fn bad(what: &'static str) -> io::Error {
    io::Error::other(what)
}

pub(super) fn client() -> io::Result<reqwest::Client> {
    reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(10))
        .timeout(std::time::Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .no_gzip()
        .no_deflate()
        .no_brotli()
        .no_zstd()
        .build()
        .map_err(|_| bad("cache client unavailable"))
}

fn canonical_uuid(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|id| !id.is_nil() && id.to_string() == value)
}

/// Accept only a strict absolute origin-relative BOX path: `/bucket/package/object.box`
/// with one to three ASCII digits, two canonical lowercase UUIDs and nothing
/// else. No traversal, doubled, empty or trailing component can pass.
pub(super) fn checked_path(path: &str) -> io::Result<()> {
    let [bucket, package, object] = path
        .strip_prefix('/')
        .unwrap_or(path)
        .split('/')
        .collect::<Vec<_>>()[..]
    else {
        return Err(bad("invalid box path"));
    };
    let stem = object.strip_suffix(".box");
    if path.starts_with('/')
        && (1..=3).contains(&bucket.len())
        && bucket.bytes().all(|b| b.is_ascii_digit())
        && canonical_uuid(package)
        && stem.is_some_and(canonical_uuid)
    {
        return Ok(());
    }
    Err(bad("invalid box path"))
}

fn transient(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 408 | 429 | 500..=599)
}

/// All values of one header, or `None` if it is absent, repeated or not ASCII.
fn single<'h>(
    headers: &'h reqwest::header::HeaderMap,
    name: &reqwest::header::HeaderName,
) -> Option<&'h str> {
    let mut values = headers.get_all(name).iter();
    values
        .next()
        .filter(|_| values.next().is_none())
        .and_then(|value| value.to_str().ok())
}

/// Pure validation of one range response; `Err(true)` means a transient
/// transport condition (a single retry may help), `Err(false)` is final, so
/// the caller never retries a wrong range, status or body bound.
fn checked_response(
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
    offset: u64,
    len: u32,
) -> Result<(), bool> {
    use reqwest::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, TRANSFER_ENCODING};
    let Some(last) = u64::from(len)
        .checked_sub(1)
        .and_then(|last| offset.checked_add(last))
    else {
        return Err(false);
    };
    let exact_range = single(headers, &CONTENT_RANGE).is_some_and(|value| {
        value
            .strip_prefix("bytes ")
            .and_then(|v| v.split_once('/'))
            .is_some_and(|(span, total)| {
                span == format!("{offset}-{last}")
                    && total.parse::<u64>().is_ok_and(|total| total > last)
            })
    });
    let exact_len = single(headers, &CONTENT_LENGTH)
        .is_some_and(|v| v.parse::<u64>().ok() == Some(u64::from(len)));
    let identity = headers
        .get_all(&CONTENT_ENCODING)
        .iter()
        .next()
        .is_none_or(|_| {
            single(headers, &CONTENT_ENCODING).is_some_and(|v| v.eq_ignore_ascii_case("identity"))
        });
    // A framed body would make the byte count ambiguous under an exact length.
    let unframed = !headers.contains_key(TRANSFER_ENCODING);
    if status == reqwest::StatusCode::PARTIAL_CONTENT
        && exact_range
        && exact_len
        && identity
        && unframed
    {
        Ok(())
    } else if transient(status) {
        Err(true)
    } else {
        Err(false)
    }
}

fn retryable(error: &reqwest::Error) -> bool {
    error.is_timeout() || error.is_connect() || error.is_body() || error.is_request()
}

/// One attempt; `Ok(Ok(..))` is the exact body, `Ok(Err(..))` a transient fault.
async fn attempt(
    client: &reqwest::Client,
    path: &str,
    offset: u64,
    len: u32,
) -> io::Result<Result<Vec<u8>, ()>> {
    use reqwest::header::{ACCEPT_ENCODING, HeaderValue, RANGE};
    checked_path(path)?;
    if !(1..=MAX_RANGE).contains(&u64::from(len)) {
        return Err(bad("range exceeds bound"));
    }
    let last = offset
        .checked_add(u64::from(len) - 1)
        .ok_or_else(|| bad("range overflow"))?;
    let stale = |_| bad("range request unavailable");
    let mut request = client
        .get(format!("{ORIGIN}{path}"))
        .header(ACCEPT_ENCODING, "identity");
    request = request.header(
        RANGE,
        HeaderValue::try_from(format!("bytes={offset}-{last}")).map_err(stale)?,
    );
    // Account for the range before the request so rate limiting cannot cause
    // a correctly bounded HTTP transfer to hit the response timeout.
    msixvc::bandwidth::acquire(len as usize).await;
    let mut response = match request.send().await {
        Ok(response) => response,
        Err(error) if retryable(&error) => return Ok(Err(())),
        Err(_) => return Err(bad("range request failed")),
    };
    match checked_response(response.status(), response.headers(), offset, len) {
        Ok(()) => {}
        Err(true) => return Ok(Err(())),
        Err(false) => return Err(bad("unexpected range response")),
    }
    let want = len as usize;
    let mut body = Vec::with_capacity(want);
    while let Some(chunk) = match response.chunk().await {
        Ok(chunk) => chunk,
        Err(error) if retryable(&error) => return Ok(Err(())),
        Err(_) => return Err(bad("range body unavailable")),
    } {
        if chunk.len() > want - body.len() {
            return Err(bad("range body exceeds bound"));
        }
        body.extend_from_slice(&chunk);
    }
    if body.len() == want {
        Ok(Ok(body))
    } else {
        Ok(Err(()))
    }
}

/// Fetch exactly `len` bytes at `offset` of one signed BOX path, requiring end
/// of body after those bytes. One bounded transport retry is allowed; an
/// invalid or wrong range is refused at once.
pub(super) async fn download(
    client: &reqwest::Client,
    path: &str,
    offset: u64,
    len: u32,
) -> io::Result<Vec<u8>> {
    let unavailable = |()| bad("range unavailable within bounded attempts");
    match attempt(client, path, offset, len).await? {
        Ok(bytes) => Ok(bytes),
        Err(()) => attempt(client, path, offset, len)
            .await?
            .map_err(unavailable),
    }
}

struct Span<'a> {
    path: &'a str,
    begin: u64,
    end: u64,
    packed: u64,
}

/// Coalesced anonymous ciphertext spans for one prepared stage.
pub(super) struct BoxDownload<'a> {
    spans: Vec<Span<'a>>,
    index: BTreeMap<(&'a str, u64), usize>,
    packed: u64,
}

impl fmt::Debug for BoxDownload<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoxDownload")
            .field("spans", &self.spans.len())
            .field("packed", &self.packed)
            .finish()
    }
}

impl<'a> BoxDownload<'a> {
    /// Coalesce the exact signed primary ranges of `prepared`. Only ranges that
    /// abut (`previous end == next offset`) on the same path merge, and no span
    /// may exceed the per-request bound, so every span is unambiguous.
    pub(super) fn plan(prepared: &'a PreparedStage) -> io::Result<Self> {
        let mut ranges = prepared.payload_ranges().collect::<Vec<_>>();
        ranges.sort_unstable_by_key(|range| (range.path(), range.offset()));
        let mut spans: Vec<Span<'a>> = Vec::new();
        let mut packed = 0u64;
        for range in ranges {
            checked_path(range.path())?;
            let len = u64::from(range.byte_len());
            if len == 0 {
                return Err(bad("empty signed range"));
            }
            let end = range
                .offset()
                .checked_add(len)
                .ok_or_else(|| bad("range overflow"))?;
            match spans.last_mut() {
                Some(span)
                    if span.path == range.path()
                        && span.end == range.offset()
                        && end - span.begin <= MAX_RANGE =>
                {
                    span.end = end
                }
                _ => spans.push(Span {
                    path: range.path(),
                    begin: range.offset(),
                    end,
                    packed,
                }),
            }
            packed = packed
                .checked_add(len)
                .ok_or_else(|| bad("stored size overflow"))?;
        }
        if spans.len() > MAX_SPANS || packed > MAX_STORED {
            return Err(bad("stored size exceeds bound"));
        }
        let index = spans
            .iter()
            .enumerate()
            .map(|(at, span)| ((span.path, span.begin), at))
            .collect::<BTreeMap<_, _>>();
        if index.len() != spans.len() {
            return Err(bad("ambiguous span offset"));
        }
        Ok(Self {
            spans,
            index,
            packed,
        })
    }

    pub(super) fn byte_len(&self) -> u64 {
        self.packed
    }

    /// Copy every span into the caller's anonymous cache file with bounded
    /// parallelism. All spans must succeed before `Ok` is returned.
    pub(super) async fn fill(
        &self,
        client: &reqwest::Client,
        file: &File,
        mut advanced: impl AsyncFnMut(u64),
    ) -> io::Result<()> {
        let fills = self.spans.iter().map(|span| async {
            let len = (span.end - span.begin) as u32;
            let bytes = download(client, span.path, span.begin, len).await?;
            file.write_all_at(&bytes, span.packed)?;
            Ok::<u64, io::Error>(u64::from(len))
        });
        let mut active = stream::iter(fills).buffer_unordered(PARALLEL);
        while let Some(bytes) = active.try_next().await? {
            advanced(bytes).await;
        }
        Ok(())
    }

    /// Serve one signed range from the populated cache.
    pub(super) fn read(&self, file: &File, range: &BoxRange, out: &mut [u8]) -> io::Result<()> {
        checked_path(range.path())?;
        let len = u64::from(range.byte_len());
        if len == 0 || out.len() as u64 != len {
            return Err(bad("range buffer size mismatch"));
        }
        let end = range
            .offset()
            .checked_add(len)
            .ok_or_else(|| bad("range overflow"))?;
        let span = self
            .index
            .range(..=(range.path(), range.offset()))
            .next_back()
            .map(|(_, at)| &self.spans[*at])
            .filter(|span| span.path == range.path() && end <= span.end)
            .ok_or_else(|| bad("range outside cached spans"))?;
        file.read_exact_at(
            out,
            span.packed
                .checked_add(range.offset() - span.begin)
                .ok_or_else(|| bad("stored offset overflow"))?,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::StatusCode;
    use reqwest::header::{
        CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, HeaderMap, HeaderName, HeaderValue,
        TRANSFER_ENCODING,
    };

    const BOX: &str =
        "/3/68945e01-8f25-494c-b7f2-4c6874d2ec02/d27c8cb5-47cd-4ce3-936e-f5251badf9b9.box";

    fn check(status: StatusCode, pairs: &[(HeaderName, &str)]) -> Result<(), bool> {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(name, HeaderValue::from_str(value).unwrap());
        }
        checked_response(status, &headers, 100, 16)
    }

    #[test]
    fn strict_paths_only() {
        assert!(checked_path(BOX).is_ok());
        assert!(
            checked_path(
                "/10/68945e01-8f25-494c-b7f2-4c6874d2ec02/d27c8cb5-47cd-4ce3-936e-f5251badf9b9.box"
            )
            .is_ok()
        );
        let package = "68945e01-8f25-494c-b7f2-4c6874d2ec02";
        let object = "d27c8cb5-47cd-4ce3-936e-f5251badf9b9.box";
        for bad_path in [
            "",
            "/",
            "/3/a/b.box",
            &format!("/3/{package}/{object}/"),
            &format!("/3/../{object}"),
            &format!("3/{package}/{object}"),
            &format!("/3/{package}/{object}?download=1"),
            &format!("/3/{package}/{object}.box"),
            &format!("/3/{package}/x.box"),
            &format!("/3/{package}/00000000-0000-0000-0000-000000000000.box"),
            &format!("/3/{}/{}", package.to_uppercase(), object),
            &format!("/3/{package}/{}", object.replace(".box", ".zip")),
            &format!("/3/{package}/{object} "),
            &format!("/3/{package}/../{object}"),
            &format!("/3/{package}//{object}"),
            &format!("/1234/{package}/{object}"),
        ] {
            assert!(checked_path(bad_path).is_err(), "{bad_path:?}");
        }
    }

    #[test]
    fn accepts_only_exact_identity_response() {
        let base = [(CONTENT_LENGTH, "16"), (CONTENT_RANGE, "bytes 100-115/200")];
        assert_eq!(check(StatusCode::PARTIAL_CONTENT, &base), Ok(()));
        let identity = [
            (CONTENT_LENGTH, "16"),
            (CONTENT_RANGE, "bytes 100-115/200"),
            (CONTENT_ENCODING, "Identity"),
        ];
        assert_eq!(check(StatusCode::PARTIAL_CONTENT, &identity), Ok(()));
    }

    #[test]
    fn refuses_wrong_ranges_permanently() {
        let cases: &[(StatusCode, &[(HeaderName, &str)])] = &[
            (
                StatusCode::OK,
                &[(CONTENT_LENGTH, "16"), (CONTENT_RANGE, "bytes 100-115/200")],
            ),
            (
                StatusCode::PARTIAL_CONTENT,
                &[(CONTENT_RANGE, "bytes 100-115/200")],
            ),
            (StatusCode::PARTIAL_CONTENT, &[(CONTENT_LENGTH, "16")]),
            (
                StatusCode::PARTIAL_CONTENT,
                &[(CONTENT_LENGTH, "16"), (CONTENT_RANGE, "bytes 99-114/200")],
            ),
            (
                StatusCode::PARTIAL_CONTENT,
                &[(CONTENT_LENGTH, "16"), (CONTENT_RANGE, "bytes 100-115/115")],
            ),
            (
                StatusCode::PARTIAL_CONTENT,
                &[(CONTENT_LENGTH, "16"), (CONTENT_RANGE, "bytes 100-114/200")],
            ),
            (
                StatusCode::PARTIAL_CONTENT,
                &[(CONTENT_LENGTH, "15"), (CONTENT_RANGE, "bytes 100-115/200")],
            ),
            (
                StatusCode::PARTIAL_CONTENT,
                &[(CONTENT_LENGTH, "16"), (CONTENT_RANGE, "bytes 100-115/")],
            ),
            (
                StatusCode::PARTIAL_CONTENT,
                &[(CONTENT_LENGTH, "16"), (CONTENT_RANGE, "Bytes 100-115/200")],
            ),
            (
                StatusCode::PARTIAL_CONTENT,
                &[
                    (CONTENT_LENGTH, "16"),
                    (CONTENT_LENGTH, "16"),
                    (CONTENT_RANGE, "bytes 100-115/200"),
                ],
            ),
            (
                StatusCode::PARTIAL_CONTENT,
                &[
                    (CONTENT_LENGTH, "16"),
                    (CONTENT_RANGE, "bytes 100-115/200"),
                    (TRANSFER_ENCODING, "chunked"),
                ],
            ),
            (
                StatusCode::NOT_FOUND,
                &[(CONTENT_LENGTH, "16"), (CONTENT_RANGE, "bytes 100-115/200")],
            ),
            (
                StatusCode::PARTIAL_CONTENT,
                &[
                    (CONTENT_LENGTH, "16"),
                    (CONTENT_RANGE, "bytes 100-115/200"),
                    (CONTENT_ENCODING, "gzip"),
                ],
            ),
            (
                StatusCode::PARTIAL_CONTENT,
                &[
                    (CONTENT_LENGTH, "16"),
                    (CONTENT_RANGE, "bytes 100-115/200"),
                    (CONTENT_ENCODING, "identity"),
                    (CONTENT_ENCODING, "identity"),
                ],
            ),
            (
                StatusCode::PARTIAL_CONTENT,
                &[
                    (CONTENT_LENGTH, "16"),
                    (CONTENT_RANGE, "bytes 100-115/200"),
                    (CONTENT_ENCODING, "identity"),
                    (CONTENT_ENCODING, "gzip"),
                ],
            ),
        ];
        for (status, pairs) in cases {
            assert_eq!(check(*status, pairs), Err(false), "{status} {pairs:?}");
        }
        // An upper offset that would overflow `offset + len - 1` is refused.
        let base = [
            (CONTENT_LENGTH, "16"),
            (
                CONTENT_RANGE,
                "bytes 18446744073709551604-3/18446744073709551615",
            ),
        ];
        assert_eq!(
            checked_response(
                StatusCode::PARTIAL_CONTENT,
                &{
                    let mut map = HeaderMap::new();
                    for (name, value) in base {
                        map.append(name, HeaderValue::from_str(value).unwrap());
                    }
                    map
                },
                u64::MAX - 10,
                16
            ),
            Err(false)
        );
    }

    #[test]
    fn retries_only_transient_statuses() {
        let base = [(CONTENT_LENGTH, "16"), (CONTENT_RANGE, "bytes 100-115/200")];
        for status in [
            StatusCode::REQUEST_TIMEOUT,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::BAD_GATEWAY,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::INTERNAL_SERVER_ERROR,
        ] {
            assert_eq!(check(status, &base), Err(true), "{status}");
        }
        assert_eq!(check(StatusCode::OK, &base), Err(false));
        assert_eq!(check(StatusCode::RANGE_NOT_SATISFIABLE, &base), Err(false));
    }
}
