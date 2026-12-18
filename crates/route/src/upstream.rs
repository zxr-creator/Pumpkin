//! Sending a closed model request to the model provider, and streaming its response back.

use std::collections::BTreeMap;
use std::io::{self, Cursor, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use std::{fmt, fs};

use gateway::IncomingModelRequest;
use schema::frame;
use schema::ir::{Api, ModelBudget, ModelName, Name};
use serde_json::{Map, Value};
use stdx::time::{self, Clock};
use ureq::http::header::{AUTHORIZATION, CONTENT_ENCODING};
use ureq::http::{HeaderMap, HeaderName, HeaderValue, Uri};

mod read;
mod response;
pub use read::{Cut, ReadIdle, ReadWait};
pub use response::{BodyEnd, BodyStep, ResponseBody};

use super::Keep;
use super::closure::{Closed, Headers, Refusal, Route, Status, parsed, refusal};
use super::usage::{Failure, Usage};

/// How long the upstream may take to resolve the provider's host name.
// Resolving the name and connecting to it (`CONNECT_TIMEOUT`) are the waits that the read limit
// does not bound, and the harness waits for a response's head without a bound of its own. A lookup
// or a connection this slow has failed: its client hears so, and may try again, rather than wait
// for whatever bound the host's resolver or kernel sets.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the upstream may take to take a connection once the name is resolved, its TLS
/// handshake included.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

const WRITE_TIMEOUT: Duration = Duration::from_secs(300);

/// How much of a 400's body the upstream reads before its client hears the head, of an API whose
/// 400 may refuse the key.
// A refusal of the key is one short JSON error. A body past this refuses none, and is relayed.
const MAX_KEY_REFUSAL_BYTES: u64 = 16 * 1024;

/// How much of an upstream's body a refusal in its place shows, as the provider's reason
/// ([`reason`]).
// A provider's JSON error, whose message is a sentence or two, fits. Envoy's tap keeps as much of
// a body by default, and HAProxy as much of a URI in its logs:
// https://github.com/envoyproxy/envoy/blob/96701cb24611b0f3aac1cc0dd8bf8589fbdf8e9e/api/envoy/config/tap/v3/common.proto#L162-L166
// https://github.com/haproxy/haproxy/blob/6cbbecf09734aeb5fa8bb88f36f06a6f6d35e813/include/haproxy/defaults.h#L82-L84
const MAX_REASON_BYTES: usize = 1024;

/// The model provider's endpoint: an `https` URL that names no user, or an `http` URL to a
/// loopback IP address. A port, if it names one, is a number up to 65535.
#[derive(Clone, Debug)]
pub struct UpstreamUrl(Uri);

/// The API key that the model provider takes, read from its file, with the file's path. It is never
/// shown: it has no `Debug` or `Display`, and goes nowhere but upstream.
#[derive(Clone)]
pub struct Key {
    value: HeaderValue,
    path: PathBuf,
}

/// How the model provider takes the key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Auth {
    /// As an API key, in the header that the upstream's API names for one.
    #[default]
    Key,
    /// As an OAuth access token, in `authorization` as a bearer token, with the beta
    /// [`OAUTH_BETA`] in `anthropic-beta` for the Messages API. A token expires, and whatever
    /// renews it writes the new one to the key's file: once the provider refuses the token with a
    /// 401, the upstream reads the file again, and if it holds another token, sends the request
    /// again with it, once, and every later one with it.
    OAuth,
}

/// The beta of the Messages API that takes an OAuth access token in place of an API key.
pub const OAUTH_BETA: &str = "oauth-2025-04-20";

const ANTHROPIC_BETA: HeaderName = HeaderName::from_static("anthropic-beta");

/// The model provider's endpoint, with its key, which forwards closed requests.
pub struct Upstream {
    url: Uri,
    authorization: Authorization,
    read_idle: ReadIdle,
    // One for the upstream's every exchange, so that `shutdown` ends them all at once.
    agent: ureq::Agent,
    // Set before `shutdown` ends the exchanges in flight, so that one it ends before the head is
    // refused for the route's end, not as unanswered, and a later one never goes upstream.
    shut_down: OnceLock<()>,
    // Set once the provider refuses the key, which no later request can mend: each carries the
    // same key, read once for the run, or, of an OAuth token, the token that its file held when the
    // provider refused it. Exchanges run on threads of their own, which share the upstream, so the
    // first to hear the refusal sets it for the others to see.
    refused: OnceLock<()>,
    // Whether a 400's body refuses the key, of an API that may refuse one so rather than with a
    // 401.
    refuses_key: Option<fn(&[u8]) -> bool>,
}

/// How the route answered a model request: never with what the request or the response held.
///
/// An upstream's response comes with the provider's id for the request, if it gave one, which an
/// operator names to ask the provider about the request, the usage that its body reported, if it
/// did ([`Usage`]), and the failure that it stated, if it did ([`Failure`]). A request that the
/// route closed comes with whether it asked for its answer as a `stream`.
#[derive(Debug)]
pub enum Answer {
    /// With the upstream's response, whole, which had `status`, from `model`, as the route
    /// allows it.
    Forwarded {
        model: ModelName,
        stream: bool,
        status: u16,
        request_id: Option<String>,
        usage: Option<Usage>,
        failed: Option<Failure>,
    },
    /// With the upstream's response, which had `status`, from `model`, as the route allows it,
    /// cut short: it broke off, was given up on, or the session stopped taking it.
    Cut {
        reason: Cut,
        model: ModelName,
        stream: bool,
        status: u16,
        request_id: Option<String>,
        usage: Option<Usage>,
        failed: Option<Failure>,
    },
    /// With a refusal of the route's own, with `status` and `message`, before the request
    /// reached the upstream, for the reason `bar`.
    Barred {
        bar: Bar,
        status: u16,
        message: String,
    },
    /// With a refusal of the route's own, with `status` and `message`, in place of the
    /// upstream's response for `model` with the status `upstream_status`, if one came.
    Refused {
        cut: Option<Cut>,
        model: ModelName,
        stream: bool,
        upstream_status: Option<u16>,
        request_id: Option<String>,
        status: u16,
        message: String,
    },
    /// With the route's end, after the request for `model` was handed to the upstream's
    /// connection, which may have sent it whole, and before the response's head came.
    Abandoned { model: ModelName, stream: bool },
}

/// Why the route barred a request before it reached the upstream.
#[derive(Debug)]
pub enum Bar {
    /// The route's rules refused it: its endpoint, its model or its body.
    Rules,
    /// The route had ended, or the model provider had refused its key, which ends it.
    Ended,
    /// The model budget of the entry that took it was spent ([`Admission::Spent`]).
    Budget,
}

/// How a run serves a model route's entry for one API: the upstream that its requests reach.
pub struct Serving {
    /// The name that the deployment gives the upstream.
    pub name: Name,
    pub api: Api,
    /// The upstream's endpoint for `api`.
    pub url: UpstreamUrl,
    pub key: Key,
    pub auth: Auth,
    pub read_idle: ReadIdle,
    /// The name that the upstream takes for each model it serves, by the name that a route
    /// allows.
    pub models: BTreeMap<ModelName, ModelName>,
    /// The headers that the entry passes besides its API's own.
    pub headers: Headers,
}

impl fmt::Debug for Serving {
    // The key shows nothing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            name,
            api,
            url,
            key: _,
            auth,
            read_idle,
            models,
            headers,
        } = self;
        (f.debug_struct("Serving")
            .field("name", name)
            .field("api", api))
        .field("url", url)
        .field("auth", auth)
        .field("read_idle", read_idle)
        .field("models", models)
        .field("headers", headers)
        .finish_non_exhaustive()
    }
}

impl TryFrom<String> for UpstreamUrl {
    type Error = String;

    // Plain HTTP beyond the host would show the key, and every request, to the network it
    // crosses; on the loopback it never leaves the host. A user in the URL is a credential,
    // which would go wherever the URL is shown, so it is never repeated here either.
    fn try_from(url: String) -> Result<Self, String> {
        let refused = |what: &str| {
            format!(
                "the upstream's URL {what}: name an https URL without a user, or an http URL to \
                 a loopback IP address such as 127.0.0.1"
            )
        };
        let url =
            Uri::try_from(url).map_err(|error| refused(&format!("is not a URL ({error})")))?;
        let (secure, authority) = match (url.scheme_str(), url.authority()) {
            (Some("https"), Some(authority)) => (true, authority),
            (Some("http"), Some(authority)) => (false, authority),
            _ => return Err(refused("is not an http URL")),
        };
        if authority.as_str().contains('@') {
            return Err(refused("names a user"));
        }
        let host = authority.host();
        // The HTTP client would take a port that doesn't parse as none, and reach the scheme's
        // default port instead.
        if authority.as_str() != host && authority.port_u16().is_none() {
            let message = "the upstream's URL names a port that is not a number up to 65535: \
                           name one, or none for the scheme's default";
            return Err(message.to_owned());
        }
        let ip = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        if !secure && !ip.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()) {
            return Err(refused("is plain http to a host beyond the loopback"));
        }
        Ok(Self(url))
    }
}

impl Key {
    /// Reads the key in the file at `path`: one line of printable ASCII, without spaces. A file
    /// that holds no such line fails, without showing what it holds.
    pub fn read(path: &Path) -> Result<Self, String> {
        let text = fs::read(path).map_err(|error| {
            format!(
                "the key file {} can't be read ({error}): name a file that holds the model \
                 provider's key",
                path.display()
            )
        })?;
        let key = String::from_utf8(text).ok();
        let key = key
            .as_deref()
            .map(str::trim)
            .filter(|key| !key.is_empty() && key.bytes().all(|byte| byte.is_ascii_graphic()));
        let Some(mut key) = key.and_then(|key| HeaderValue::try_from(key).ok()) else {
            return Err(format!(
                "the key file {} holds no API key: write the key alone, on one line",
                path.display()
            ));
        };
        // The HTTP client's types show a sensitive value as such, never the value.
        key.set_sensitive(true);
        Ok(Self {
            value: key,
            path: path.to_owned(),
        })
    }

    /// The value of `authorization` that carries the key as a bearer token.
    fn bearer(&self) -> HeaderValue {
        let key = self.value.to_str().unwrap_or_else(|_| {
            unreachable!("a key read is printable ASCII, which is a header's value")
        });
        let mut bearer = HeaderValue::try_from(format!("Bearer {key}")).unwrap_or_else(|_| {
            unreachable!("printable ASCII after `Bearer ` is a header's value")
        });
        bearer.set_sensitive(true);
        bearer
    }
}

/// The header that carries the key, as the upstream sends it.
enum Authorization {
    /// The same for every request.
    Fixed(HeaderName, HeaderValue),
    /// An OAuth token in `authorization`, which the file at `path` renews, and with `beta`, the
    /// Messages API's beta that takes one.
    OAuth {
        path: PathBuf,
        bearer: Mutex<HeaderValue>,
        beta: bool,
    },
}

impl Authorization {
    /// The header to send now.
    fn current(&self) -> (HeaderName, HeaderValue) {
        match self {
            Self::Fixed(name, value) => (name.clone(), value.clone()),
            Self::OAuth { bearer, .. } => (AUTHORIZATION, stdx::unpoisoned(bearer.lock()).clone()),
        }
    }

    /// The header to send a request again with, after the provider refused `sent`: an OAuth
    /// token's, if its file now holds another token than `sent`'s, which later requests then
    /// carry too.
    fn renewed(&self, sent: &HeaderValue) -> Option<HeaderValue> {
        let Self::OAuth { path, bearer, .. } = self else {
            return None;
        };
        // A file that can't be read now renews nothing: the refusal stands.
        let read = Key::read(path).ok()?.bearer();
        if read == *sent {
            return None;
        }
        *stdx::unpoisoned(bearer.lock()) = read.clone();
        Some(read)
    }
}

/// `headers`, a closed request's, with [`OAUTH_BETA`] among the betas of `anthropic-beta`: added
/// to the last such header's list unless one lists it, or in a header of its own if none is there.
fn with_oauth_beta(headers: &[(HeaderName, HeaderValue)]) -> Vec<(HeaderName, HeaderValue)> {
    let mut headers = headers.to_vec();
    let listed = |value: &HeaderValue| {
        (value.as_bytes().split(|&byte| byte == b','))
            .any(|beta| beta.trim_ascii() == OAUTH_BETA.as_bytes())
    };
    let betas = || headers.iter().filter(|(name, _)| *name == ANTHROPIC_BETA);
    if betas().any(|(_, value)| listed(value)) {
        return headers;
    }
    let last = headers
        .iter()
        .rposition(|(name, _)| *name == ANTHROPIC_BETA);
    let Some(last) = last else {
        headers.push((ANTHROPIC_BETA, HeaderValue::from_static(OAUTH_BETA)));
        return headers;
    };
    let value = &mut headers[last].1;
    let mut joined = value.as_bytes().trim_ascii().to_vec();
    if !joined.is_empty() {
        joined.push(b',');
    }
    joined.extend_from_slice(OAUTH_BETA.as_bytes());
    // Its bytes were a header value's, and a beta's name and `,` keep it one.
    if let Ok(added) = HeaderValue::from_bytes(&joined) {
        *value = added;
    }
    headers
}

impl Upstream {
    /// The endpoint of `api` at `url`, which takes `key` as `auth` says, with connections of its
    /// own: an API key in the header that `api` names, or an OAuth token as a bearer token.
    pub fn new(api: Api, url: &UpstreamUrl, key: &Key, auth: Auth, read_idle: ReadIdle) -> Self {
        let config = ureq::Agent::config_builder()
            // The provider's own errors reach the client as the provider gave them.
            .http_status_as_error(false)
            // The route reaches one endpoint: a redirect reaches the client as it is.
            .max_redirects(0)
            // Runs are hermetic, and the key goes to the endpoint alone: otherwise a proxy that
            // the environment names would carry every request, and would take an `http` loopback
            // endpoint's key off the host in plain text.
            .proxy(None)
            // The body reaches the client as it arrives, without the response's
            // `content-encoding`, so it must arrive uncoded.
            .accept_encoding("identity")
            .timeout_resolve(Some(RESOLVE_TIMEOUT))
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_per_read(Some(read_idle.duration()))
            .timeout_per_write(Some(WRITE_TIMEOUT))
            .build();
        let agent = read::agent(config);
        let UpstreamUrl(url) = url;
        let value = &key.value;
        let authorization = match (auth, api) {
            (Auth::Key, Api::Responses | Api::Chat) => {
                Authorization::Fixed(AUTHORIZATION, key.bearer())
            }
            (Auth::Key, Api::Messages) => {
                Authorization::Fixed(HeaderName::from_static("x-api-key"), value.clone())
            }
            (Auth::Key, Api::GenerateContent) => {
                Authorization::Fixed(HeaderName::from_static("x-goog-api-key"), value.clone())
            }
            (Auth::OAuth, api) => Authorization::OAuth {
                path: key.path.clone(),
                bearer: Mutex::new(key.bearer()),
                beta: api == Api::Messages,
            },
        };
        let refuses_key: Option<fn(&[u8]) -> bool> = match api {
            Api::Responses | Api::Chat | Api::Messages => None,
            Api::GenerateContent => Some(generate_content_refuses_key),
        };
        Self {
            url: url.clone(),
            authorization,
            read_idle,
            agent,
            shut_down: OnceLock::new(),
            refused: OnceLock::new(),
            refuses_key,
        }
    }

    /// Sends `closed` upstream and streams the response back to `client` by its deadline, with
    /// only the headers its entry passes back, keeping both bodies ([`Keep`]), giving up at it or
    /// once the upstream stalls. The client hears 504 if it gives up before the head, the route's
    /// end if shut down by then ([`Refusal::ended`]), 502 for no answer or a coded body, 400 if
    /// the key or the request is refused, and else the response, cut short if it breaks off.
    /// It calls `forwarding` just before it sends the request. Fails if the head is too long for
    /// a frame or the deadline passes.
    fn forward(
        &self,
        closed: &Closed<'_>,
        client: Client<'_, impl Clock>,
        forwarding: impl FnOnce(),
        answered: impl FnOnce(Answer),
    ) -> io::Result<()> {
        client.keep.dropped_headers(closed.dropped_headers());
        client.keep.request(closed.body(), Some(closed.apart()));
        let url = match self.url(closed) {
            Ok(url) => url,
            Err(refusal) => {
                let answer = refusal.answered(closed, None, None, None);
                return refuse(refusal, answer, closed, client, answered);
            }
        };
        let headers = match &self.authorization {
            Authorization::OAuth { beta: true, .. } => with_oauth_beta(closed.headers()),
            Authorization::Fixed(..) | Authorization::OAuth { beta: false, .. } => {
                closed.headers().to_vec()
            }
        };
        let exchange = |(name, key): &(HeaderName, HeaderValue)| {
            let call = self.agent.post(url.clone()).config();
            let call = call.timeout_global(bound(client.by)).build();
            let call = (headers.iter()).fold(call, |call, (name, value)| call.header(name, value));
            call.header(name, key).send(closed.body())
        };
        let used = self.authorization.current();
        forwarding();
        let mut sending = exchange(&used);
        // A refused OAuth token goes again, once, with the token that its file holds now, if
        // another; nothing of the refusal has reached the client yet.
        if let Ok(response) = &sending
            && response.status().as_u16() == 401
            && let Some(renewed) = self.authorization.renewed(&used.1)
        {
            sending = exchange(&(used.0, renewed));
        }
        let response = match sending {
            Ok(response) => response,
            Err(error) => {
                let (refusal, answer) = self.without_head(&error, closed);
                return refuse(refusal, answer, closed, client, answered);
            }
        };
        let status = response.status().as_u16();
        let request_id = request_id(response.headers());
        let (head, body) = response.into_parts();
        let (key_refused, mut body) = key_refusal(self.refuses_key, status, body.into_reader());
        if let Some(refusal) = self.refusal(status, key_refused, &head.headers) {
            let upstream = (status, request_id);
            return replaced(refusal, upstream, closed, &mut body, client, self, answered);
        }
        let headers = returned(&head.headers, closed);
        let stream = closed.response(status, request_id, self.read_idle, client.by.1);
        self.relay(client, headers, &mut body, stream, answered)
    }

    fn relay(
        &self,
        client: Client<'_, impl Clock>,
        headers: Vec<(String, String)>,
        body: &mut impl Read,
        mut stream: ResponseBody,
        answered: impl FnOnce(Answer),
    ) -> io::Result<()> {
        let Client { request, by, keep } = client;
        let lost = || {
            let cut = Cut::preempted(by.0.now(), by.1, self.was_shut_down());
            BodyEnd(Some(cut.unwrap_or(Cut::Downstream)))
        };
        let mut client = match request.respond(stream.status, headers, by) {
            Ok(client) => client,
            Err(error) => {
                answered(stream.finish(lost()));
                return Err(error);
            }
        };
        let mut buffer = vec![0; frame::MAX_BODY_BYTES];
        loop {
            let result = body.read(&mut buffer).map(|n| &buffer[..n]);
            match stream.received(|| by.0.now(), || self.was_shut_down(), result, keep) {
                BodyStep::Wait => {}
                BodyStep::Deliver(bytes) => {
                    if let Err(error) = client.send(bytes) {
                        answered(stream.finish(lost()));
                        return Err(error);
                    }
                }
                BodyStep::End(end) => {
                    let cut = end.0.is_some();
                    answered(stream.finish(end));
                    return if cut { client.cut() } else { client.end() };
                }
            }
        }
    }

    /// The refusal that answers `closed` once sending it failed with `error`, before the
    /// response's head, and the answer told for it: the route's end if the route has shut down,
    /// which abandoned the request, and else no answer from the provider.
    fn without_head(&self, error: &ureq::Error, closed: &Closed<'_>) -> (Refusal, Answer) {
        if self.was_shut_down() {
            let (model, stream) = (closed.model().clone(), closed.stream());
            (Refusal::ended(), Answer::Abandoned { model, stream })
        } else {
            let refusal = unanswered(error);
            let cause = Cut::read(error, self.read_idle);
            let answer = refusal.answered(closed, None, None, Some(cause));
            (refusal, answer)
        }
    }

    /// The refusal that answers in place of the upstream's response with `status` and
    /// `headers`, if one does: a 401 or a body that refuses the key (`key_refused`), which the
    /// upstream keeps, a 403, or a coded body. It is made from the provider's reason ([`reason`]).
    fn refusal(
        &self,
        status: u16,
        key_refused: bool,
        headers: &HeaderMap,
    ) -> Option<fn(&str) -> Refusal> {
        // Passed on, either would be a status that a harness tries again until its deadline. A
        // refusal of the key refuses the deployment's key, which every later request carries; a
        // 403 may turn on what the request asked for, which the agent chose, so it ends no route.
        if status == 401 || key_refused {
            let _ = self.refused.set(());
            // Its reason may repeat part of the key, which no sandbox may reach.
            Some(|_| Refusal::key_refused())
        } else if status == 403 {
            Some(Refusal::forbidden)
        } else if coded(headers) {
            // The request accepts no coding, and the harness decodes none: a coded body would
            // reach it as bytes it can't read, whether `content-encoding` stayed behind or not.
            Some(|_| {
                let message = "the model provider coded its answer, though the request asked for \
                               it uncoded: try again";
                refusal(Status::BadGateway, message.to_owned())
            })
        } else {
            None
        }
    }

    fn serve(
        &self,
        route: &Route,
        client: Client<'_, impl Clock>,
        body: Option<Result<Map<String, Value>, Refusal>>,
        admission: Admission<'_>,
        forwarding: impl FnOnce(),
        answered: impl FnOnce(Answer),
    ) {
        let request = &client.request.request;
        let taken = if self.was_shut_down() {
            Err((Bar::Ended, Refusal::ended()))
        } else if matches!(admission, Admission::Open) && self.key_was_refused() {
            Err((Bar::Ended, Refusal::key_refused()))
        } else {
            match body {
                Some(body) => admission.admit(route, || route.close(request, body)),
                None => route.prepare(request, admission),
            }
        };
        let _ = match taken {
            Ok(closed) => self.forward(&closed, client, forwarding, answered),
            Err((bar, refusal)) => barred((bar, refusal), route.api(), client, answered),
        };
    }

    /// Whether the model provider has refused the key, which ends the route.
    pub fn key_was_refused(&self) -> bool {
        self.refused.get().is_some()
    }

    /// Gives up on every exchange in flight and every later one, which ends the route: before
    /// the response's head, its client gets the refusal for the route's end (`Refusal::ended`),
    /// as does a later request; within the body, it gets the response cut short. One still
    /// resolving the provider's name, or connecting to it, is given up on once that ends
    /// (`RESOLVE_TIMEOUT`, `CONNECT_TIMEOUT`).
    pub fn shutdown(&self) {
        let _ = self.shut_down.set(());
        // The agent's clones share its pool, whose shutdown closes every connection that any of
        // them reads or writes.
        self.agent.clone().shutdown();
    }

    /// The URL that `closed` goes to: the endpoint's, with the path and the query that `closed`
    /// gives it.
    fn url(&self, closed: &Closed<'_>) -> Result<Uri, Refusal> {
        let (path, query) = (closed.path(), closed.query());
        if path.is_none() && query.is_none() {
            return Ok(self.url.clone());
        }
        let path = path.unwrap_or_default();
        let query = query.map(|query| format!("?{query}")).unwrap_or_default();
        // A `?` or a `#` in the path, which holds the model's name as the upstream takes it,
        // would end the path early.
        let url = (!path.contains(['?', '#']))
            .then(|| format!("{}{path}{query}", self.url))
            .ok_or_else(|| "the model's name holds `?` or `#`".to_owned())
            .and_then(|url| Uri::try_from(url).map_err(|error| error.to_string()));
        url.map_err(|error| {
            let message = format!(
                "the upstream's URL for the request is invalid ({error}): check the configured \
                 upstream URL and the model's name"
            );
            refusal(Status::BadGateway, message)
        })
    }

    pub fn was_shut_down(&self) -> bool {
        self.shut_down.get().is_some()
    }
}

/// Whether the caller still takes a role's model requests through an entry of its route.
#[derive(Clone, Copy, Debug)]
pub enum Admission<'b> {
    Open,
    /// The caller has stopped taking them: the route's end.
    Ended,
    /// The entry's `budget` is spent ([`ModelBudget`]).
    Spent {
        budget: &'b ModelBudget,
    },
}

impl Admission<'_> {
    pub(super) fn admit<T>(
        self,
        route: &Route,
        open: impl FnOnce() -> Result<T, Refusal>,
    ) -> Result<T, (Bar, Refusal)> {
        match self {
            Self::Ended => Err((Bar::Ended, Refusal::ended())),
            Self::Spent { budget } => Err((Bar::Budget, Refusal::spent(budget, route))),
            Self::Open => open().map_err(|refusal| (Bar::Rules, refusal)),
        }
    }
}

/// Answers `request` for its sandbox by `by`, a time on `clock`, through an entry of `entries`.
///
/// Each is a route's entry and its upstream. The one whose endpoint the request names takes it,
/// and of several, the one that allows the model it names; else it is refused with a 404 or a 400
/// that names what they serve. The entry's upstream refuses it unless `admission` of the entry's
/// index is open, or once it has shut down ([`Upstream::shutdown`]) or its key was refused, and
/// else forwards it closed, giving up at `by` too, calling `forwarding` just before it sends it.
/// It gives `keep` the exchange ([`Keep`]), and tells `answered` how it answered ([`Answer`]) and
/// through which entry's index, once `keep` has the whole answer and before its end is written.
// Whether the answer reached the sandbox isn't told: writing it fails only for a response's head
// too long for a frame, or as the sandbox's session ends.
pub fn serve<'b, C: Clock>(
    entries: &[(Route, Upstream)],
    request: IncomingModelRequest,
    admission: impl FnOnce(usize) -> Admission<'b>,
    (clock, by): (&C, Duration),
    keep: &dyn Keep,
    forwarding: impl FnOnce(),
    answered: impl FnOnce(Option<usize>, Answer),
) {
    let client = Client {
        request,
        by: (clock, by),
        keep,
    };
    let request = &client.request.request;
    let taking = || (entries.iter().enumerate()).filter(|(_, (route, _))| route.takes(request));
    let Some((first, _)) = taking().next() else {
        let routes = || entries.iter().map(|(route, _)| route);
        let refusal = Refusal::unserved(&request.path, routes());
        // In the form of the entries' API, if they are of one, so that a client of that API
        // alone, which may try its other endpoints, reads it.
        let api = match entries.split_first() {
            Some(((first, _), rest))
                if rest.iter().all(|(route, _)| route.api() == first.api()) =>
            {
                first.api()
            }
            Some(_) | None => Api::Responses,
        };
        let _ = barred((Bar::Rules, refusal), api, client, |answer| {
            answered(None, answer);
        });
        return;
    };
    let (index, body) = if taking().nth(1).is_none() {
        (first, None)
    } else {
        let body = parsed(&request.body);
        let named = entries[first].0.named(request, body.as_ref().ok());
        let allows = |route: &Route| named.is_some_and(|named| route.allows(named).is_some());
        let Some((index, _)) = taking().find(|(_, (route, _))| allows(route)) else {
            let allowed = taking().flat_map(|(_, (route, _))| route.models());
            // A target that names no method, or a body that is no JSON object, names no model:
            // say what is wrong with it instead.
            let refusal = match entries[first].0.addressed(&request.path) {
                Err(refusal) => refusal,
                Ok(_) => match body {
                    Err(refusal) => refusal,
                    Ok(_) => Refusal::unallowed(named, allowed),
                },
            };
            let api = entries[first].0.api();
            let _ = barred((Bar::Rules, refusal), api, client, |answer| {
                answered(None, answer);
            });
            return;
        };
        (index, Some(body))
    };
    let (route, upstream) = &entries[index];
    let answered = |answer| answered(Some(index), answer);
    upstream.serve(route, client, body, admission(index), forwarding, answered);
}

struct Client<'k, C> {
    request: IncomingModelRequest,
    // The deadline, as a time on the clock.
    by: (&'k C, Duration),
    keep: &'k dyn Keep,
}

/// Answers `client`'s request, of `api`, with `refusal`, which bars it for `bar` before it reached
/// the upstream, once the request as its client sent it and the refusal are kept, and `answered`
/// is told so.
fn barred(
    (bar, refusal): (Bar, Refusal),
    api: Api,
    client: Client<'_, impl Clock>,
    answered: impl FnOnce(Answer),
) -> io::Result<()> {
    let Client { request, by, keep } = client;
    keep.request(&request.request.body, None);
    keep.response(refusal.body(api).as_bytes());
    answered(refusal.barred(bar));
    refusal.answer(api, request, by)
}

/// The time that `until`, a time on its clock, leaves the exchange: none once it has passed, and
/// no bound if it is never reached.
fn bound((clock, until): (&impl Clock, Duration)) -> Option<Duration> {
    match time::left(clock, until) {
        None => Some(Duration::ZERO),
        Some(Duration::MAX) => None,
        left @ Some(_) => left,
    }
}

/// Answers `client`'s request with `refusal`, which came in place of any response of the
/// upstream's, once the refusal is kept and `answered` is told `answer`.
fn refuse(
    refusal: Refusal,
    answer: Answer,
    closed: &Closed<'_>,
    client: Client<'_, impl Clock>,
    answered: impl FnOnce(Answer),
) -> io::Result<()> {
    let Client { request, by, keep } = client;
    let api = closed.route().api();
    keep.response(refusal.body(api).as_bytes());
    answered(answer);
    refusal.answer(api, request, by)
}

/// Answers `client`'s request with the refusal in place of the upstream's response with the status
/// and request id `upstream`, once `body`, the upstream's, is kept as it came, so that the record
/// says what the provider answered, and `answered` is told. `refusal` makes the refusal from the
/// provider's reason in `body` ([`reason`]).
fn replaced(
    refusal: fn(&str) -> Refusal,
    (status, request_id): (u16, Option<String>),
    closed: &Closed<'_>,
    body: &mut impl Read,
    client: Client<'_, impl Clock>,
    upstream: &Upstream,
    answered: impl FnOnce(Answer),
) -> io::Result<()> {
    let Client { request, by, keep } = client;
    let mut buffer = vec![0; frame::MAX_BODY_BYTES];
    let mut opening = Vec::new();
    let mut truncated = false;
    let cut = loop {
        let read = body.read(&mut buffer);
        if let Ok(n @ 1..) = read {
            keep.response(&buffer[..n]);
            let room = MAX_REASON_BYTES - opening.len();
            opening.extend_from_slice(&buffer[..n.min(room)]);
            truncated |= n > room;
        }
        if let Some(cut) = Cut::preempted(by.0.now(), by.1, upstream.was_shut_down()) {
            break Some(cut);
        }
        match read {
            Ok(0) => break None,
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => break Some(Cut::read(&error.into(), upstream.read_idle)),
        }
    };
    let refusal = refusal(&reason(&opening, truncated || cut.is_some()));
    answered(refusal.answered(closed, Some(status), request_id, cut));
    refusal.answer(closed.route().api(), request, by)
}

/// `opening`, the opening of an upstream's body, as the text of a reason that a refusal shows.
/// Each run of whitespace becomes one space, with none at either end. Each other control
/// character, and each byte that is no UTF-8, is escaped as Rust escapes it. The text ends with
/// `…` if the body went on (`cut`).
// A provider's JSON error may be spread over lines. A body may hold bytes that are no text, such
// as a terminal's escape sequence. nginx's and HAProxy's logs escape such bytes too. They escape
// all but printable ASCII, though: here a message in another script stays as written.
// https://github.com/nginx/nginx/blob/656597b6e248868d56ed25559846ab5c58f8f3ac/src/http/modules/ngx_http_log_module.c#L991-L1048
// https://github.com/haproxy/haproxy/blob/6cbbecf09734aeb5fa8bb88f36f06a6f6d35e813/src/log.c#L2067-L2081
fn reason(opening: &[u8], cut: bool) -> String {
    let mut text = String::new();
    for chunk in opening.utf8_chunks() {
        for character in chunk.valid().chars() {
            if character.is_control() && !character.is_whitespace() {
                text.extend(character.escape_default());
            } else {
                text.push(character);
            }
        }
        text.extend(chunk.invalid().escape_ascii().map(char::from));
    }
    let mut reason = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if cut {
        reason.push('…');
    }
    reason
}

/// Whether `body`, a response's with `status`, refuses the key by `refuses_key`, which judges a
/// 400's, and `body` as it came. It reads what it judges before the client hears the head, which
/// a refusal of the key replaces.
fn key_refusal(
    refuses_key: Option<fn(&[u8]) -> bool>,
    status: u16,
    mut body: impl Read,
) -> (bool, impl Read) {
    let refuses_key = refuses_key.filter(|_| status == 400);
    let mut opening = Vec::new();
    let mut broke = None;
    if refuses_key.is_some() {
        let read = (&mut body)
            .take(MAX_KEY_REFUSAL_BYTES)
            .read_to_end(&mut opening);
        broke = read.err();
    }
    let refused = refuses_key.is_some_and(|refuses| broke.is_none() && refuses(&opening));
    (
        refused,
        Cursor::new(opening).chain(Broken(broke)).chain(body),
    )
}

/// Whether `body`, a response's with a 400 from the Gemini API, refuses the key.
// The Gemini API answers a key that it doesn't take with a 400, as
// https://ai.google.dev/gemini-api/docs/troubleshooting has it, rather than with a 401. It names
// why in an `ErrorInfo`, whose reason and domain identify the error: https://google.aip.dev/193
fn generate_content_refuses_key(body: &[u8]) -> bool {
    let Ok(body) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    let details = body.pointer("/error/details").and_then(Value::as_array);
    details.into_iter().flatten().any(|detail| {
        let field = |name: &str| detail.get(name).and_then(Value::as_str);
        field("@type") == Some("type.googleapis.com/google.rpc.ErrorInfo")
            && field("reason") == Some("API_KEY_INVALID")
            && field("domain") == Some("googleapis.com")
    })
}

/// A reader that fails once with the error, if any, that cut a body's read short, and then ends.
struct Broken(Option<io::Error>);

impl Read for Broken {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        self.0.take().map_or(Ok(0), Err)
    }
}

/// The provider's id for the request that `headers` answer, if it gave one: `x-request-id`, as
/// OpenAI's APIs give it, `request-id`, as the Messages API does, or else `x-oai-request-id`, as
/// Codex keeps them for an error and Inspect for a model call.
fn request_id(headers: &HeaderMap) -> Option<String> {
    ["x-request-id", "request-id", "x-oai-request-id"]
        .into_iter()
        .find_map(|name| headers.get(name)?.to_str().ok())
        .map(str::to_owned)
}

// The client hears that the provider gave no answer, but not why: the reason describes the
// host's network, which is not the agent's to know.
fn unanswered(error: &ureq::Error) -> Refusal {
    if matches!(error, ureq::Error::Timeout(_)) {
        let message = "the model provider gave no answer in time: try again";
        refusal(Status::GatewayTimeout, message.to_owned())
    } else {
        let message = "the model provider gave no answer: try again";
        refusal(Status::BadGateway, message.to_owned())
    }
}

/// Whether `headers` name a content coding of the body other than `identity`.
fn coded(headers: &HeaderMap) -> bool {
    headers.get_all(CONTENT_ENCODING).iter().any(|value| {
        value.as_bytes().split(|&byte| byte == b',').any(|coding| {
            let coding = coding.trim_ascii();
            !coding.is_empty() && !coding.eq_ignore_ascii_case(b"identity")
        })
    })
}

/// The response headers that reach the client, those that it reads whose values are text, with
/// the model that answered named as `closed`'s client named it ([`Closed::named`]).
fn returned(headers: &HeaderMap, closed: &Closed<'_>) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(name, _)| closed.route().returns(name.as_str()))
        .filter_map(|(name, value)| {
            let value = value.to_str().ok()?;
            let value = if name == "openai-model" {
                closed.named(value)
            } else {
                value
            };
            Some((name.as_str().to_owned(), value.to_owned()))
        })
        .collect()
}
