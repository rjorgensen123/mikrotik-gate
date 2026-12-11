// SPDX-License-Identifier: MIT OR Apache-2.0
//! [`MockTransport`] — an in-memory [`Transport`] for tests that need no network and no
//! device.
//!
//! It answers each command with the next [`Output`] in its queue, and records every
//! command it was given. [`MockTransport::recording`] returns a shared handle on that
//! record, which can be read after the transport has moved into a
//! [`Session`](crate::Session): a test can show that a refused request sent nothing.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use crate::error::{GateError, TransportError};
use crate::transport::{Command, Output, Transport};

/// The commands a [`MockTransport`] was given, in order, as sent.
pub type SentLog = Arc<Mutex<Vec<String>>>;

/// An in-memory transport with a queue of outputs.
pub struct MockTransport {
    sent: SentLog,
    replies: VecDeque<Output>,
}

impl MockTransport {
    /// A mock that answers the commands it is given with `replies`, in order. A command
    /// beyond the last reply fails as a transport error.
    pub fn new(replies: Vec<Output>) -> Self {
        MockTransport {
            sent: Arc::default(),
            replies: replies.into(),
        }
    }

    /// A mock, and a shared handle on the commands it is given.
    pub fn recording(replies: Vec<Output>) -> (Self, SentLog) {
        let mock = MockTransport::new(replies);
        let log = Arc::clone(&mock.sent);
        (mock, log)
    }
}

#[async_trait]
impl Transport for MockTransport {
    async fn run(&mut self, command: &Command) -> Result<Output, GateError> {
        // Taken from a poisoned lock too: the record must not be lost.
        self.sent
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(command.as_str().to_string());
        self.replies.pop_front().ok_or_else(|| {
            GateError::Transport(TransportError::Io(
                "the mock transport has no reply left".to_string(),
            ))
        })
    }

    async fn close(self) -> Result<(), GateError> {
        Ok(())
    }
}
