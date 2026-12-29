//! A minimal Chrome DevTools Protocol client.
//!
//! The harness drives Chrome the way Lighthouse and WebPageTest do, over the
//! DevTools WebSocket: it opens a fresh browser context per load, navigates,
//! waits for the load event, and reads the page's own Navigation Timing and
//! Paint Timing entries. Calls are synchronous; events that arrive while a
//! call waits for its answer are kept for later.

use serde_json::{json, Value};
use std::collections::VecDeque;
use std::net::TcpStream;
use std::time::{Duration, Instant};
use tungstenite::{Message, WebSocket};

pub struct Cdp {
    ws: WebSocket<TcpStream>,
    next: u64,
    events: VecDeque<Value>,
}

impl std::fmt::Debug for Cdp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cdp")
            .field("next", &self.next)
            .finish_non_exhaustive()
    }
}

impl Cdp {
    /// Connects to the browser target at `ws://127.0.0.1:{port}{path}`.
    pub fn connect(port: u16, path: &str) -> Result<Cdp, String> {
        let stream =
            TcpStream::connect(("127.0.0.1", port)).map_err(|e| format!("DevTools: {e}"))?;
        let _ = stream.set_nodelay(true);
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .map_err(|e| e.to_string())?;
        let url = format!("ws://127.0.0.1:{port}{path}");
        let (ws, _) = tungstenite::client(url.as_str(), stream)
            .map_err(|e| format!("DevTools handshake: {e}"))?;
        ws.get_ref()
            .set_read_timeout(Some(Duration::from_millis(50)))
            .map_err(|e| e.to_string())?;
        Ok(Cdp {
            ws,
            next: 1,
            events: VecDeque::new(),
        })
    }

    /// One message, or `None` if nothing arrived within the read timeout.
    fn read_one(&mut self) -> Result<Option<Value>, String> {
        match self.ws.read() {
            Ok(Message::Text(t)) => serde_json::from_str(t.as_str())
                .map(Some)
                .map_err(|e| format!("DevTools sent bad JSON: {e}")),
            Ok(Message::Close(_)) => Err("Chrome closed the DevTools connection".into()),
            Ok(_) => Ok(None),
            Err(tungstenite::Error::Io(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(format!("DevTools: {e}")),
        }
    }

    /// Sends a command and waits for its result.
    pub fn call(
        &mut self,
        method: &str,
        params: Value,
        session: Option<&str>,
        timeout: Duration,
    ) -> Result<Value, String> {
        let id = self.next;
        self.next += 1;
        let mut msg = json!({ "id": id, "method": method, "params": params });
        if let Some(s) = session {
            msg["sessionId"] = json!(s);
        }
        self.ws
            .send(Message::text(msg.to_string()))
            .map_err(|e| format!("DevTools send: {e}"))?;
        let end = Instant::now() + timeout;
        while Instant::now() < end {
            let Some(v) = self.read_one()? else {
                continue;
            };
            if v.get("id").and_then(Value::as_u64) == Some(id) {
                if let Some(err) = v.get("error") {
                    return Err(format!(
                        "{method}: {}",
                        err.get("message")
                            .and_then(Value::as_str)
                            .unwrap_or("error")
                    ));
                }
                return Ok(v.get("result").cloned().unwrap_or(Value::Null));
            }
            if v.get("method").is_some() {
                self.events.push_back(v);
                if self.events.len() > 10_000 {
                    self.events.pop_front();
                }
            }
        }
        Err(format!(
            "{method}: no answer within {} s",
            timeout.as_secs()
        ))
    }

    /// Waits for the first event `pick` accepts, looking at kept events
    /// first. Events it passes over stay kept.
    pub fn wait_for(
        &mut self,
        timeout: Duration,
        mut pick: impl FnMut(&Value) -> bool,
    ) -> Result<Option<Value>, String> {
        if let Some(i) = self.events.iter().position(&mut pick) {
            return Ok(self.events.remove(i));
        }
        let end = Instant::now() + timeout;
        while Instant::now() < end {
            if let Some(v) = self.read_one()? {
                if v.get("method").is_some() {
                    if pick(&v) {
                        return Ok(Some(v));
                    }
                    self.events.push_back(v);
                    if self.events.len() > 10_000 {
                        self.events.pop_front();
                    }
                }
            }
        }
        Ok(None)
    }

    /// Takes every kept event `pick` accepts.
    pub fn take(&mut self, mut pick: impl FnMut(&Value) -> bool) -> Vec<Value> {
        let mut out = Vec::new();
        let mut keep = VecDeque::new();
        while let Some(e) = self.events.pop_front() {
            if pick(&e) {
                out.push(e);
            } else {
                keep.push_back(e);
            }
        }
        self.events = keep;
        out
    }

    /// Reads whatever is waiting without blocking for long.
    pub fn pump(&mut self) -> Result<(), String> {
        let end = Instant::now() + Duration::from_millis(5);
        while Instant::now() < end {
            match self.read_one()? {
                Some(v) if v.get("method").is_some() => {
                    self.events.push_back(v);
                    if self.events.len() > 10_000 {
                        self.events.pop_front();
                    }
                }
                Some(_) => {}
                None => break,
            }
        }
        Ok(())
    }

    /// Forgets every kept event.
    pub fn clear(&mut self) {
        self.events.clear();
    }
}
