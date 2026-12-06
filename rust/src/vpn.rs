//! VPN dataplane: Android TUN <-> smoltcp <-> Arti (Tor).
//!
//! The TUN device is used with smoltcp's `Medium::Ip`. For every TCP flow
//! started by an Android app we create a smoltcp socket with **reversed**
//! endpoints: `local = destination (server)`, `remote = source (app)`. That
//! makes the app's SYN look like an inbound SYN to smoltcp, and smoltcp's
//! SYN-ACK travels back out through the TUN to the app. Payload is relayed
//! to/from an Arti `DataStream`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use arti_client::config::TorClientConfigBuilder;
use arti_client::{DangerouslyIntoTorAddr, TorAddr, TorClient};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::socket::{tcp, udp, Socket};
use smoltcp::time::Instant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint, IpProtocol, Ipv4Address,
    Ipv4Packet, TcpPacket,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};

use crate::config::{DNS_PORT, DNS_SERVER, TUN_ADDR, TUN_PREFIX};
use crate::dns::{build_response, parse_query};
use crate::tun::TunDevice;

type V4 = [u8; 4];

#[derive(Clone)]
enum Target {
    Host(String),
    Addr(TorAddr),
}

struct ConnState {
    target: Target,
    started: bool,
    to_tor: mpsc::UnboundedSender<Vec<u8>>,
    from_tor: Arc<Mutex<VecDeque<Vec<u8>>>>,
    tor_closed: Arc<AtomicBool>,
}

struct DnsAnswer {
    endpoint: IpEndpoint,
    packet: Vec<u8>,
}

fn v4(addr: IpAddress) -> Option<V4> {
    match addr {
        IpAddress::Ipv4(a) => Some(a.octets()),
    }
}

fn ipv4(addr: V4) -> Ipv4Address {
    Ipv4Address::new(addr[0], addr[1], addr[2], addr[3])
}

fn ip_endpoint(addr: V4, port: u16) -> IpEndpoint {
    IpEndpoint::new(IpAddress::Ipv4(ipv4(addr)), port)
}

fn listen_endpoint(addr: V4, port: u16) -> IpListenEndpoint {
    IpListenEndpoint::from(ip_endpoint(addr, port))
}

/// Run the VPN until `cancel` fires.
pub async fn run(
    fd: std::os::fd::RawFd,
    state_dir: PathBuf,
    cache_dir: PathBuf,
    mut cancel: watch::Receiver<bool>,
    connected: Arc<AtomicBool>,
    progress: Arc<AtomicI32>,
) -> Result<()> {
    let mut device = TunDevice::new(fd).context("opening TUN fd")?;
    let dup_fd = device.fd();
    // SAFETY: `dup_fd` is a freshly duplicated TUN fd owned by this task.
    let async_fd = unsafe {
        tokio::io::unix::AsyncFd::register_with_interest(
            dup_fd,
            tokio::io::Interest::READABLE,
        )
    }
    .map_err(|_| anyhow!("registering TUN fd with Tokio"))?;

    let mut iface = Interface::new(
        IfaceConfig::new(HardwareAddress::Ip),
        &mut device,
        Instant::now(),
    );
    iface.update_ip_addrs(|addrs| {
        addrs
            .push(IpCidr::new(
                IpAddress::Ipv4(ipv4(TUN_ADDR)),
                TUN_PREFIX,
            ))
            .map_err(|_| anyhow!("too many interface addresses"))
            .unwrap();
    });
    iface
        .routes_mut()
        // smoltcp only accepts packets whose destination is one of its own
        // addresses or routed through a router it owns. Using our own address
        // as the "router" lets app packets to arbitrary public IPs through.
        .add_default_ipv4_route(ipv4(TUN_ADDR))
        .map_err(|e| anyhow!("setting default route: {e:?}"))?;

    let mut sockets = SocketSet::new(vec![]);
    let mut dns_socket = udp::Socket::new(
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0u8; 4096]),
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0u8; 4096]),
    );
    dns_socket
        .bind(listen_endpoint(DNS_SERVER, DNS_PORT))
        .map_err(|e| anyhow!("binding fake DNS server: {e:?}"))?;
    let dns_handle = sockets.add(dns_socket);

    let config = TorClientConfigBuilder::from_directories(&state_dir, &cache_dir)
        .build()
        .context("building Tor config")?;
    let tor = TorClient::builder()
        .config(config)
        .create_unbootstrapped()
        .context("creating Tor client")?;
    let tor_for_bootstrap = Arc::clone(&tor);
    tokio::spawn(async move {
        if let Err(err) = tor_for_bootstrap.bootstrap().await {
            log::error!("Tor bootstrap failed: {err:#}");
        }
    });

    // Arti reports how far bootstrap has come (0.0 .. 1.0). Publish it as a
    // percentage for the UI and only claim "connected" once the network is
    // actually ready for traffic.
    let tor_status = Arc::clone(&tor);
    let status_connected = Arc::clone(&connected);
    let status_progress = Arc::clone(&progress);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(150));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let status = tor_status.bootstrap_status();
            let pct = (status.as_frac().clamp(0.0, 1.0) * 100.0).round() as i32;
            status_progress.store(pct, Ordering::SeqCst);
            if status.ready_for_traffic() {
                status_progress.store(100, Ordering::SeqCst);
                status_connected.store(true, Ordering::SeqCst);
                break;
            }
        }
    });

    let names: Arc<Mutex<HashMap<V4, String>>> = Arc::new(Mutex::new(HashMap::new()));
    let (dns_tx, mut dns_rx) = mpsc::unbounded_channel::<DnsAnswer>();

    let mut connections: HashMap<SocketHandle, ConnState> = HashMap::new();
    let mut flows: HashMap<(V4, u16, V4, u16), SocketHandle> = HashMap::new();
    let mut spawned: HashSet<SocketHandle> = HashSet::new();
    let mut buf = vec![0u8; 4096];

    let mut ticker = tokio::time::interval(Duration::from_millis(20));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = cancel.changed() => {
                log::info!("VPN stop requested");
                break;
            }
            result = async_fd.readable() => {
                let mut guard = result.context("TUN readiness")?;
                guard.clear_ready();
                device.read_ready()?;
            }
            Some(answer) = dns_rx.recv() => {
                {
                    let sock = sockets.get_mut::<udp::Socket>(dns_handle);
                    if let Err(err) = sock.send_slice(&answer.packet, answer.endpoint) {
                        log::warn!("sending DNS answer: {err:?}");
                    }
                }
            }
            _ = ticker.tick() => {}
        }

        register_new_tcp_flows(&mut device, &mut sockets, &mut flows, &mut connections, &names);

        let now = Instant::now();
        iface.poll(now, &mut device, &mut sockets);

        poll_dns(&mut sockets, dns_handle, &mut buf, Arc::clone(&tor), dns_tx.clone(), Arc::clone(&names));
        poll_tcp(&mut sockets, &mut connections, &mut spawned, Arc::clone(&tor));
    }

    for state in connections.values() {
        let _ = state.to_tor.send(Vec::new());
    }
    connected.store(false, Ordering::SeqCst);
    progress.store(0, Ordering::SeqCst);
    Ok(())
}

/// Inspect queued TUN packets for fresh TCP SYNs and create sockets for them.
fn register_new_tcp_flows(
    device: &mut TunDevice,
    sockets: &mut SocketSet<'_>,
    flows: &mut HashMap<(V4, u16, V4, u16), SocketHandle>,
    connections: &mut HashMap<SocketHandle, ConnState>,
    names: &Arc<Mutex<HashMap<V4, String>>>,
) {
    for packet in device.pending().iter() {
        let ipv4 = match Ipv4Packet::new_checked(packet) {
            Ok(p) => p,
            Err(_) => continue,
        };
        if ipv4.next_header() != IpProtocol::Tcp {
            continue;
        }
        let tcp = match TcpPacket::new_checked(ipv4.payload()) {
            Ok(t) => t,
            Err(_) => continue,
        };
        if !tcp.syn() || tcp.ack() {
            continue;
        }
        let src = match v4(IpAddress::Ipv4(ipv4.src_addr())) {
            Some(a) => a,
            None => continue,
        };
        let dst = match v4(IpAddress::Ipv4(ipv4.dst_addr())) {
            Some(a) => a,
            None => continue,
        };
        let key = (src, tcp.src_port(), dst, tcp.dst_port());
        if flows.contains_key(&key) {
            continue;
        }

        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 16384]),
            tcp::SocketBuffer::new(vec![0u8; 16384]),
        );
        // Reversed endpoints: smoltcp sees the app as the remote peer.
        if socket.listen(listen_endpoint(dst, tcp.dst_port())).is_err() {
            continue;
        }
        let handle = sockets.add(socket);

        let host = names.lock().unwrap().get(&dst).cloned();
        let target = match host {
            Some(h) => Target::Host(h),
            None => {
                let addr = (IpAddr::V4(std::net::Ipv4Addr::from(dst)), tcp.dst_port())
                    .into_tor_addr_dangerously();
                match addr {
                    Ok(a) => Target::Addr(a),
                    Err(err) => {
                        log::warn!("bad Tor target for {dst:?}:{}: {err}", tcp.dst_port());
                        sockets.remove(handle);
                        continue;
                    }
                }
            }
        };

        let (to_tor, to_tor_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let from_tor = Arc::new(Mutex::new(VecDeque::<Vec<u8>>::new()));
        let tor_closed = Arc::new(AtomicBool::new(false));

        connections.insert(
            handle,
            ConnState {
                target,
                started: false,
                to_tor,
                from_tor,
                tor_closed,
            },
        );
        flows.insert(key, handle);

        // Keep the receiver in a task; it is moved into the relay task later.
        startup_buffers().lock().unwrap().insert(handle, to_tor_rx);
    }
}

/// Receivers for connections whose Tor task has not been spawned yet.
static STARTUP_BUFFERS: OnceLock<Mutex<HashMap<SocketHandle, mpsc::UnboundedReceiver<Vec<u8>>>>> =
    OnceLock::new();

fn startup_buffers() -> &'static Mutex<HashMap<SocketHandle, mpsc::UnboundedReceiver<Vec<u8>>>> {
    STARTUP_BUFFERS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn take_startup_receiver(handle: SocketHandle) -> Option<mpsc::UnboundedReceiver<Vec<u8>>> {
    startup_buffers().lock().unwrap().remove(&handle)
}

fn poll_dns(
    sockets: &mut SocketSet<'_>,
    dns_handle: SocketHandle,
    buf: &mut [u8],
    tor: Arc<TorClient<tor_rtcompat::PreferredRuntime>>,
    dns_tx: mpsc::UnboundedSender<DnsAnswer>,
    names: Arc<Mutex<HashMap<V4, String>>>,
) {
    let sock = sockets.get_mut::<udp::Socket>(dns_handle);
    loop {
        let (len, meta) = match sock.recv_slice(buf) {
            Ok(v) => v,
            Err(_) => break,
        };
        let query = match parse_query(&buf[..len]) {
            Ok(q) => q,
            Err(err) => {
                log::debug!("bad DNS query: {err:#}");
                continue;
            }
        };
        let endpoint = meta.endpoint;
        let tor = Arc::clone(&tor);
        let dns_tx = dns_tx.clone();
        let names = Arc::clone(&names);
        tokio::spawn(async move {
            let result = async {
                tor.bootstrap().await.map_err(|e| anyhow!("bootstrap: {e:#}"))?;
                let addrs = tor.resolve(&query.name).await.map_err(|e| anyhow!("resolve: {e:#}"))?;
                let v4s: Vec<V4> = addrs
                    .iter()
                    .filter_map(|a| match a {
                        IpAddr::V4(v) => Some(v.octets()),
                        IpAddr::V6(_) => None,
                    })
                    .collect();
                {
                    let mut map = names.lock().unwrap();
                    for ip in &v4s {
                        map.insert(*ip, query.name.clone());
                    }
                }
                let packet = build_response(&query, &addrs);
                Ok::<DnsAnswer, anyhow::Error>(DnsAnswer { endpoint, packet })
            }
            .await;
            match result {
                Ok(answer) => {
                    let _ = dns_tx.send(answer);
                }
                Err(err) => log::debug!("DNS task failed: {err:#}"),
            }
        });
    }
}

fn poll_tcp(
    sockets: &mut SocketSet<'_>,
    connections: &mut HashMap<SocketHandle, ConnState>,
    spawned: &mut HashSet<SocketHandle>,
    tor: Arc<TorClient<tor_rtcompat::PreferredRuntime>>,
) {
    let mut to_remove = Vec::new();
    let mut buf = vec![0u8; 8192];

    for (handle, socket) in sockets.iter_mut() {
        let Some(state) = connections.get_mut(&handle) else {
            continue;
        };
        let tcp = match socket {
            Socket::Tcp(t) => t,
            _ => continue,
        };

        if !state.started && tcp.state() == tcp::State::Established {
            state.started = true;
            spawned.insert(handle);
            let receiver = take_startup_receiver(handle);
            let target = state.target.clone();
            let to_tor_rx_default = receiver;
            let from_tor = Arc::clone(&state.from_tor);
            let tor_closed = Arc::clone(&state.tor_closed);
            let tor = Arc::clone(&tor);
            if let Some(rx) = to_tor_rx_default {
                tokio::spawn(relay_tor(tor, target, rx, from_tor, tor_closed));
            }
        }

        while tcp.can_recv() {
            match tcp.recv_slice(&mut buf) {
                Ok(n) if n > 0 => {
                    if state.to_tor.send(buf[..n].to_vec()).is_err() {
                        to_remove.push(handle);
                        break;
                    }
                }
                _ => break,
            }
        }

        if state.tor_closed.load(Ordering::SeqCst) {
            tcp.abort();
            to_remove.push(handle);
            continue;
        }

        while tcp.can_send() {
            let chunk = {
                let mut queue = state.from_tor.lock().unwrap();
                queue.pop_front()
            };
            match chunk {
                Some(data) => {
                    if tcp.send_slice(&data).is_err() {
                        break;
                    }
                }
                None => break,
            }
        }

        if matches!(
            tcp.state(),
            tcp::State::Closed | tcp::State::TimeWait | tcp::State::CloseWait
        ) {
            to_remove.push(handle);
        }
    }

    for handle in to_remove {
        if let Some(state) = connections.remove(&handle) {
            let _ = take_startup_receiver(handle);
            let _ = state.to_tor.send(Vec::new());
        }
    }
}

async fn relay_tor(
    tor: Arc<TorClient<tor_rtcompat::PreferredRuntime>>,
    target: Target,
    mut from_app: mpsc::UnboundedReceiver<Vec<u8>>,
    to_app: Arc<Mutex<VecDeque<Vec<u8>>>>,
    closed: Arc<AtomicBool>,
) {
    let result = async {
        tor.bootstrap().await.map_err(|e| anyhow!("bootstrap: {e:#}"))?;
        let stream = match target {
            Target::Host(h) => tor.connect(h).await?,
            Target::Addr(a) => tor.connect(a).await?,
        };
        relay_stream(stream, &mut from_app, &to_app).await
    }
    .await;

    if let Err(err) = result {
        log::debug!("Tor stream failed: {err:#}");
    }
    closed.store(true, Ordering::SeqCst);
}

async fn relay_stream(
    mut stream: arti_client::DataStream,
    from_app: &mut mpsc::UnboundedReceiver<Vec<u8>>,
    to_app: &Arc<Mutex<VecDeque<Vec<u8>>>>,
) -> Result<()> {
    let mut buf = vec![0u8; 8192];
    loop {
        tokio::select! {
            maybe_data = from_app.recv() => {
                match maybe_data {
                    Some(data) if !data.is_empty() => {
                        stream.write_all(&data).await.context("writing to Tor stream")?;
                    }
                    Some(_) => continue,
                    None => break,
                }
            }
            read = stream.read(&mut buf) => {
                let n = read.context("reading from Tor stream")?;
                if n == 0 {
                    break;
                }
                to_app.lock().unwrap().push_back(buf[..n].to_vec());
            }
        }
    }
    Ok(())
}
