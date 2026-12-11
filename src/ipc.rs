use std::io::{Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

const MAX_MSG: usize = 1024 * 1024;
const MAX_CONNS: usize = 16;

pub trait Handler {
    fn handle(&mut self, msg: serde_json::Value, out: &Outbox);
}

#[derive(Clone)]
pub struct Outbox(Arc<Mutex<Box<dyn Write + Send>>>);

impl Outbox {
    pub fn new<W: Write + Send + 'static>(w: W) -> Self {
        Self(Arc::new(Mutex::new(Box::new(w))))
    }

    pub fn send(&self, msg: &serde_json::Value) {
        let mut w = self.0.lock().unwrap_or_else(|e| e.into_inner());
        send_message(&mut *w, msg);
    }
}

#[cfg(unix)]
mod sys {
    use std::io;
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;

    pub type Conn = UnixStream;

    pub fn split(conn: Conn) -> io::Result<(Conn, super::Outbox)> {
        let writer = conn.try_clone()?;
        Ok((conn, super::Outbox::new(writer)))
    }

    pub fn endpoint() -> String {
        bw_proto::paths::socket_path().display().to_string()
    }

    pub struct Listener {
        inner: UnixListener,
        path: PathBuf,
        own_uid: u32,
    }

    impl Listener {
        pub fn bind() -> io::Result<Self> {
            let path = bw_proto::paths::socket_path();
            if path.exists() {
                std::fs::remove_file(&path).ok();
            }

            let prev_umask = unsafe { libc::umask(0o177) };
            let inner = UnixListener::bind(&path);
            unsafe { libc::umask(prev_umask) };
            let inner = inner?;

            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).ok();

            ctrlc_cleanup(path.clone());
            Ok(Self {
                inner,
                path,
                own_uid: unsafe { libc::geteuid() },
            })
        }

        pub fn accept(&mut self) -> io::Result<Option<Conn>> {
            let (conn, _) = self.inner.accept()?;
            match peer_uid(&conn) {
                Some(uid) if uid == self.own_uid => Ok(Some(conn)),
                Some(uid) => {
                    crate::log::warn(&format!("rejected connection from uid {uid}"));
                    Ok(None)
                }
                None => {
                    crate::log::warn("rejected connection: peer credentials unavailable");
                    Ok(None)
                }
            }
        }
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            std::fs::remove_file(&self.path).ok();
        }
    }

    #[cfg(target_os = "linux")]
    fn peer_uid(stream: &UnixStream) -> Option<u32> {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut cred as *mut libc::ucred as *mut libc::c_void,
                &mut len,
            )
        };
        if rc == 0 {
            Some(cred.uid)
        } else {
            None
        }
    }

    #[cfg(target_os = "macos")]
    fn peer_uid(stream: &UnixStream) -> Option<u32> {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
        if rc == 0 {
            Some(uid)
        } else {
            None
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn peer_uid(_stream: &UnixStream) -> Option<u32> {
        None
    }

    fn ctrlc_cleanup(path: PathBuf) {
        ctrlc::set_handler(move || {
            if path.exists() {
                std::fs::remove_file(&path).ok();
            }
            std::process::exit(0);
        })
        .ok();
    }
}

#[cfg(windows)]
mod sys {
    use std::io;
    use std::sync::Arc;

    use crate::winpipe;

    pub type Conn = winpipe::Pipe;

    pub struct Half(Arc<winpipe::Pipe>);

    impl io::Read for Half {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            (&*self.0).read(buf)
        }
    }

    impl io::Write for Half {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            (&*self.0).write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    pub fn split(conn: Conn) -> io::Result<(Half, super::Outbox)> {
        let pipe = Arc::new(conn);
        Ok((Half(pipe.clone()), super::Outbox::new(Half(pipe))))
    }

    pub fn endpoint() -> String {
        bw_proto::paths::pipe_name()
    }

    pub struct Listener(winpipe::Listener);

    impl Listener {
        pub fn bind() -> io::Result<Self> {
            winpipe::Listener::bind(&endpoint()).map(Self).map_err(|e| {
                if e.kind() == io::ErrorKind::PermissionDenied {
                    io::Error::new(e.kind(), format!("{e} — is another bw-agent already running?"))
                } else {
                    e
                }
            })
        }

        pub fn accept(&mut self) -> io::Result<Option<Conn>> {
            let (conn, same_user) = self.0.accept()?;
            if !same_user {
                crate::log::warn("rejected connection from a process running as another user");
                return Ok(None);
            }
            Ok(Some(conn))
        }
    }
}

pub use sys::endpoint;

pub fn read_message<R: Read>(stream: &mut R) -> Option<serde_json::Value> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).ok()?;
    let length = u32::from_ne_bytes(header) as usize;
    if length == 0 || length > MAX_MSG {
        return None;
    }
    let mut data = vec![0u8; length];
    stream.read_exact(&mut data).ok()?;
    serde_json::from_slice(&data).ok()
}

pub fn send_message<W: Write>(stream: &mut W, msg: &serde_json::Value) {
    let data = serde_json::to_vec(msg).unwrap();
    let len_bytes = (data.len() as u32).to_ne_bytes();
    let _ = stream.write_all(&len_bytes);
    let _ = stream.write_all(&data);
    let _ = stream.flush();
}

pub fn serve<F, H>(new_session: F)
where
    F: Fn() -> H + Send + Sync + 'static,
    H: Handler,
{
    let mut listener = sys::Listener::bind().unwrap_or_else(|e| {
        crate::log::fatal(&format!("bind failed: {e}"));
    });

    let live = Arc::new(AtomicUsize::new(0));
    let new_session = Arc::new(new_session);

    loop {
        let conn = match listener.accept() {
            Ok(Some(c)) => c,
            Ok(None) => continue,
            Err(e) => {
                crate::log::error(&format!("accept failed: {e}"));
                break;
            }
        };

        if live.fetch_add(1, Ordering::SeqCst) >= MAX_CONNS {
            live.fetch_sub(1, Ordering::SeqCst);
            crate::log::warn("connection limit reached, dropping client");
            continue;
        }

        let live = live.clone();
        let new_session = new_session.clone();
        thread::spawn(move || {
            match sys::split(conn) {
                Ok((mut reader, out)) => {
                    crate::log::info("client connected");
                    let mut session = new_session();
                    handle_conn(&mut reader, &out, &mut session);
                    crate::log::info("client disconnected");
                }
                Err(e) => crate::log::error(&format!("connection setup failed: {e}")),
            }
            live.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

fn handle_conn<R: Read, H: Handler>(reader: &mut R, out: &Outbox, session: &mut H) {
    loop {
        let msg = match read_message(reader) {
            Some(m) => m,
            None => break,
        };

        if msg.get("command").is_some() && msg.get("appId").is_none() && msg.get("type").is_none()
        {
            if let Some(cmd) = msg.get("command").and_then(|c| c.as_str()) {
                crate::log::info(&format!("proxy: {cmd}"));
            }
            continue;
        }

        session.handle(msg, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::StateDir;
    use serde_json::{json, Value};

    struct Echo;

    impl Handler for Echo {
        fn handle(&mut self, msg: Value, out: &Outbox) {
            out.send(&json!({ "echo": msg }));
        }
    }

    #[cfg(unix)]
    fn round_trip(messages: &[Value]) -> Option<Value> {
        let path = bw_proto::paths::socket_path();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut conn = loop {
            match std::os::unix::net::UnixStream::connect(&path) {
                Ok(c) => break c,
                Err(_) if std::time::Instant::now() < deadline => {
                    thread::sleep(std::time::Duration::from_millis(20))
                }
                Err(e) => panic!("connect {}: {e}", path.display()),
            }
        };
        for m in messages {
            send_message(&mut conn, m);
        }
        read_message(&mut conn)
    }

    #[cfg(windows)]
    fn round_trip(messages: &[Value]) -> Option<Value> {
        let pipe = crate::winpipe::Pipe::connect(&endpoint()).unwrap();
        for m in messages {
            send_message(&mut &pipe, m);
        }
        read_message(&mut &pipe)
    }

    struct Later;

    impl Handler for Later {
        fn handle(&mut self, msg: Value, out: &Outbox) {
            let out = out.clone();
            thread::spawn(move || {
                thread::sleep(std::time::Duration::from_millis(200));
                out.send(&json!({ "later": msg }));
            });
        }
    }

    #[test]
    fn a_reply_from_another_thread_is_not_held_up_by_the_blocked_reader() {
        let _state = StateDir::new("ipc-later");
        thread::spawn(|| serve(|| Later));

        let (tx, rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            tx.send(round_trip(&[json!({"appId": "app", "message": "hi"})])).ok();
        });
        let reply = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the reply arrived while the agent was waiting to read")
            .expect("no reply");
        assert_eq!(reply["later"]["message"], "hi");
    }

    #[test]
    fn a_message_round_trips_and_proxy_notices_get_no_reply() {
        let _state = StateDir::new("ipc");
        thread::spawn(|| serve(|| Echo));

        let reply = round_trip(&[
            json!({"command": "connected"}),
            json!({"appId": "app", "message": "hello"}),
        ])
        .expect("no reply");
        assert_eq!(reply["echo"]["appId"], "app");
        assert_eq!(reply["echo"]["message"], "hello");
    }
}
