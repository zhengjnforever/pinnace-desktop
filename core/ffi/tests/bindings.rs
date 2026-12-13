//! The bindings as an app sees them: futures polled on threads tokio knows nothing of, as Swift's and Kotlin's
//! executors poll them.

use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::Duration;

use pinnace_core::transport::Carrier;
use pinnace_core::wire::Channel;
use pinnace_ffi::{Connection, Frame, Identity, Listener, PathGroup, PinnaceError};

/// Polls `future` on this thread, parking it in between: an executor with no tokio runtime.
fn block_on<F: Future>(future: F) -> F::Output {
    struct Unpark(Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
        thread::park();
    }
}

/// A host and a client connected, by the host's key, over loopback. The listener and the client's group have to
/// outlive them.
struct Pair {
    _listener: Arc<Listener>,
    _group: Arc<PathGroup>,
    accepted: Arc<Connection>,
    connected: Arc<Connection>,
    host: Arc<Identity>,
    client: Arc<Identity>,
}

fn pair() -> Pair {
    let host = Identity::generate().unwrap();
    let client = Identity::generate().unwrap();
    let listener = block_on(Listener::bind(host.clone(), 0)).unwrap();
    let accepting = {
        let listener = listener.clone();
        thread::spawn(move || block_on(listener.accept()).unwrap())
    };
    let group = PathGroup::new(client.clone(), Some(vec![host.key()])).unwrap();
    block_on(group.add_address("localhost".into(), listener.port())).unwrap();
    let connected = block_on(group.connect()).unwrap();
    Pair { _listener: listener, _group: group, accepted: accepting.join().unwrap(), connected, host, client }
}

#[test]
fn frames_cross_both_ways() {
    let Pair { _listener, _group, accepted, connected, host, client } = pair();
    assert_eq!(connected.carrier(), Carrier::Quic);
    assert_eq!(accepted.peer_key(), client.key());
    assert_eq!(connected.peer_key(), host.key());

    // The client hears the host's bottle first.
    assert_eq!(block_on(connected.recv()).unwrap().channel, Channel::Bottle);
    let request = Frame { channel: Channel::Control, payload: b"hello from the phone".to_vec(), took_us: 0 };
    block_on(connected.send(request.clone())).unwrap();
    assert_eq!(block_on(accepted.recv()).unwrap(), request);

    accepted.admit();
    let reply = Frame { channel: Channel::Control, payload: vec![7; 300_000], took_us: 0 };
    block_on(accepted.send(reply.clone())).unwrap();
    assert_eq!(block_on(connected.recv()).unwrap(), reply);
}

#[test]
fn close_ends_a_waiting_recv() {
    let pair = pair();
    let accepted = pair.accepted.clone();
    let waiting = {
        let accepted = accepted.clone();
        thread::spawn(move || block_on(accepted.recv()))
    };
    thread::sleep(Duration::from_millis(100));
    accepted.close();
    assert!(matches!(waiting.join().unwrap(), Err(PinnaceError::Closed)));
    assert!(matches!(block_on(accepted.recv()), Err(PinnaceError::Closed)));
}

#[test]
fn closing_the_listener_ends_accept() {
    let listener = block_on(Listener::bind(Identity::generate().unwrap(), 0)).unwrap();
    let waiting = {
        let listener = listener.clone();
        thread::spawn(move || block_on(listener.accept()))
    };
    thread::sleep(Duration::from_millis(100));
    listener.close();
    assert!(matches!(waiting.join().unwrap(), Err(PinnaceError::Closed)));
}

#[test]
fn a_wrong_host_key_is_refused() {
    let listener = block_on(Listener::bind(Identity::generate().unwrap(), 0)).unwrap();
    let stranger = Identity::generate().unwrap().key();
    let group = PathGroup::new(Identity::generate().unwrap(), Some(vec![stranger])).unwrap();
    block_on(group.add_address("127.0.0.1".into(), listener.port())).unwrap();
    block_on(group.settled());
    assert!(group.best().is_none());
    assert!(group.refused_key());
}

#[test]
fn an_identity_comes_back_from_der() {
    let identity = Identity::generate().unwrap();
    let again = Identity::from_der(identity.certificate(), identity.private_key()).unwrap();
    assert_eq!(again.key(), identity.key());
    assert!(matches!(Identity::from_der(vec![1, 2, 3], vec![]), Err(PinnaceError::Identity { .. })));
}
