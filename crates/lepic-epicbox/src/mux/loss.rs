// SPDX-License-Identifier: Apache-2.0
//! A fixed code for why a socket was lost, for the `loss` field of the log lines.

use std::io;

use tokio_tungstenite::tungstenite;

use crate::client::ClientError;

use super::link::Lost;

/// A mailbox another socket took over.
pub(crate) const REPLACED: &str = "replaced";

impl Lost {
    /// The code for the `loss` field: `connect:*` when the socket never opened.
    pub(super) fn code(&self) -> &'static str {
        match self {
            Self::Connect(error) => connect_code(error),
            Self::Handshake(_) => "handshake",
            Self::Client(error) => client_code(error),
            Self::Stalled => "stalled",
            Self::Shutdown => "shutdown",
            Self::Rerouted => "rerouted",
            Self::RateLimited { .. } => "rate_limited",
            Self::Paused => "paused",
            Self::Reconnect => "reconnect",
        }
    }
}

fn connect_code(error: &ClientError) -> &'static str {
    match error {
        ClientError::Connect(error) => connect_io_code(error),
        ClientError::Websocket(error) => match error.as_ref() {
            tungstenite::Error::Io(error) => connect_io_code(error),
            _ => "handshake",
        },
        ClientError::Timeout { .. } => "connect:timeout",
        _ => "connect:other",
    }
}

fn connect_io_code(error: &io::Error) -> &'static str {
    match error.kind() {
        io::ErrorKind::ConnectionRefused => "connect:refused",
        io::ErrorKind::ConnectionReset => "connect:reset",
        io::ErrorKind::ConnectionAborted => "connect:aborted",
        io::ErrorKind::TimedOut => "connect:timeout",
        io::ErrorKind::NetworkUnreachable
        | io::ErrorKind::HostUnreachable
        | io::ErrorKind::NetworkDown
        | io::ErrorKind::AddrNotAvailable => "connect:unreachable",
        io::ErrorKind::NotFound => "connect:dns",
        _ if is_tls(error) => "tls",
        // The resolver's errors have no kind of their own; this is the standard library's text.
        _ if error.to_string().contains("failed to lookup address") => "connect:dns",
        _ => "connect:other",
    }
}

fn client_code(error: &ClientError) -> &'static str {
    match error {
        ClientError::Connect(error) => io_code(error),
        ClientError::Websocket(error) => match error.as_ref() {
            tungstenite::Error::Io(error) => io_code(error),
            tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed => {
                "closed_by_server"
            }
            tungstenite::Error::Protocol(
                tungstenite::error::ProtocolError::ResetWithoutClosingHandshake,
            ) => "reset",
            tungstenite::Error::Protocol(_)
            | tungstenite::Error::Capacity(_)
            | tungstenite::Error::Utf8(_)
            | tungstenite::Error::AttackAttempt => "protocol",
            _ => "other",
        },
        ClientError::Closed => "closed_by_server",
        ClientError::Timeout { .. } => "timeout",
        ClientError::Relay { .. }
        | ClientError::Frame(_)
        | ClientError::Message(_)
        | ClientError::UnsupportedRelayVersion { .. } => "protocol",
        _ => "other",
    }
}

fn io_code(error: &io::Error) -> &'static str {
    match error.kind() {
        io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe => "reset",
        io::ErrorKind::ConnectionAborted => "aborted",
        io::ErrorKind::TimedOut => "timeout",
        _ if is_tls(error) => "tls",
        _ => "io",
    }
}

/// tokio-rustls hands a TLS failure on as an [`io::Error`] that carries the rustls error.
fn is_tls(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<tokio_rustls::rustls::Error>)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::Awaiting;

    /// `ECONNABORTED` on Linux and Android, the error the sockets gave when the app went to the
    /// background.
    const ECONNABORTED: i32 = 103;

    fn aborted() -> io::Error {
        io::Error::from_raw_os_error(ECONNABORTED)
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn an_aborted_socket_is_a_connect_loss_before_it_opened_and_aborted_after() {
        assert_eq!(
            Lost::Connect(ClientError::Connect(aborted())).code(),
            "connect:aborted"
        );
        let read = ClientError::Websocket(Box::new(tungstenite::Error::Io(aborted())));
        assert_eq!(Lost::Client(read).code(), "aborted");
    }

    #[test]
    fn connect_failures_have_their_own_codes() {
        let code = |error: io::Error| Lost::Connect(ClientError::Connect(error)).code();
        assert_eq!(
            code(io::ErrorKind::ConnectionRefused.into()),
            "connect:refused"
        );
        assert_eq!(code(io::ErrorKind::ConnectionReset.into()), "connect:reset");
        assert_eq!(
            code(io::ErrorKind::NetworkUnreachable.into()),
            "connect:unreachable"
        );
        assert_eq!(code(io::ErrorKind::NotFound.into()), "connect:dns");
        assert_eq!(
            code(io::Error::other(
                "failed to lookup address information: Name or service not known"
            )),
            "connect:dns"
        );
        assert_eq!(
            code(io::Error::new(
                io::ErrorKind::InvalidData,
                tokio_rustls::rustls::Error::DecryptError
            )),
            "tls"
        );
        assert_eq!(code(io::ErrorKind::InvalidInput.into()), "connect:other");
        let timed_out = ClientError::Timeout {
            awaiting: Awaiting::Connection,
        };
        assert_eq!(Lost::Connect(timed_out).code(), "connect:timeout");
        let upgrade = ClientError::Websocket(Box::new(tungstenite::Error::ConnectionClosed));
        assert_eq!(Lost::Connect(upgrade).code(), "handshake");
    }

    #[test]
    fn losses_after_the_socket_opened_have_their_own_codes() {
        let code = |error: ClientError| Lost::Client(error).code();
        let ws = |error: tungstenite::Error| ClientError::Websocket(Box::new(error));
        assert_eq!(code(ClientError::Closed), "closed_by_server");
        assert_eq!(
            code(ws(tungstenite::Error::ConnectionClosed)),
            "closed_by_server"
        );
        assert_eq!(
            code(ws(tungstenite::Error::Protocol(
                tungstenite::error::ProtocolError::ResetWithoutClosingHandshake
            ))),
            "reset"
        );
        assert_eq!(
            code(ws(tungstenite::Error::Io(
                io::ErrorKind::ConnectionReset.into()
            ))),
            "reset"
        );
        assert_eq!(
            code(ws(tungstenite::Error::Io(
                io::ErrorKind::UnexpectedEof.into()
            ))),
            "io"
        );
        assert_eq!(
            code(ClientError::Timeout {
                awaiting: Awaiting::Answer
            }),
            "timeout"
        );
        assert_eq!(Lost::Stalled.code(), "stalled");
        assert_eq!(Lost::Shutdown.code(), "shutdown");
        assert_eq!(Lost::Rerouted.code(), "rerouted");
        assert_eq!(Lost::Paused.code(), "paused");
        assert_eq!(Lost::Reconnect.code(), "reconnect");
        assert_eq!(
            Lost::RateLimited {
                retry_after: std::time::Duration::ZERO
            }
            .code(),
            "rate_limited"
        );
    }
}
