use std::{
    cell::RefCell,
    fmt,
    io,
    net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpStream, UdpSocket},
    thread,
    time::{Duration, Instant},
};

use crate::lan_protocol::{
    DISCOVERY_PORT, SecureChannel, TCP_PORT, create_discovery_request, decode_read_results,
    verify_discovery_offer,
};
use crate::memory::PhysicalReader;
use crate::session::SessionState;
use crate::windows::process::ProcessSelector;

pub use crate::lan_protocol::{MAX_SCATTER_READS, MAX_TOTAL_READ_SIZE, ReadSpan, ServerInfo};
pub use crate::session::ResolvedProcess;
pub use crate::windows::loader::ModuleInfo;
pub use crate::windows::process::ProcessInfo;

pub mod cli;
pub mod lan_protocol;
pub mod output;

mod memory;
mod offsets;
mod session;
mod windows;

const DISCOVERY_ROUND: Duration = Duration::from_secs(1);
const LOCAL_CONNECT_TIMEOUT: Duration = Duration::from_millis(150);
const LAN_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_PROCESS_NAME_SIZE: usize = 260;

pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

const RETRY_PAUSE: Duration = Duration::from_millis(400);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadTarget {
    Kernel,
    ProcessName(String),
    ProcessPid(u32),
}

impl ReadTarget {
    pub fn process_name(name: impl Into<String>) -> Result<Self, String> {
        let name = name.into();
        if name.is_empty() {
            return Err("process name cannot be empty".to_string());
        }
        if name.len() > MAX_PROCESS_NAME_SIZE {
            return Err(format!(
                "process name exceeds {MAX_PROCESS_NAME_SIZE} UTF-8 bytes"
            ));
        }
        Ok(Self::ProcessName(name))
    }

    pub fn process_pid(pid: u32) -> Result<Self, String> {
        if pid == 0 {
            return Err("process PID cannot be zero".to_string());
        }
        Ok(Self::ProcessPid(pid))
    }

    fn selector(&self) -> Option<ProcessSelector> {
        match self {
            Self::Kernel => None,
            Self::ProcessName(name) => Some(ProcessSelector::Name(name.clone())),
            Self::ProcessPid(pid) => Some(ProcessSelector::Pid(*pid)),
        }
    }
}

impl fmt::Display for ReadTarget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kernel => formatter.write_str("kernel"),
            Self::ProcessName(name) => write!(formatter, "process:{name}"),
            Self::ProcessPid(pid) => write!(formatter, "pid:{pid}"),
        }
    }
}

pub struct MemoryClient {
    transport: RefCell<Transport>,
    peer: SocketAddr,
    info: ServerInfo,
    state: SessionState,
}

struct Transport {
    channel: SecureChannel,
    socket: TcpStream,
    poisoned: Option<String>,
}

pub struct TimedRead {
    pub buffers: Vec<Vec<u8>>,
    pub rtt: Duration,
}

impl TimedRead {
    pub fn total_bytes(&self) -> usize {
        self.buffers.iter().map(Vec::len).sum()
    }
}

impl MemoryClient {
    pub fn connect(peer: SocketAddr) -> Result<Self, String> {
        let stream = TcpStream::connect_timeout(&peer, LAN_CONNECT_TIMEOUT)
            .map_err(|error| format!("connect {peer}: {error}"))?;
        Self::adopt(stream, peer)
    }

    fn adopt(stream: TcpStream, peer: SocketAddr) -> Result<Self, String> {
        let socket = stream
            .try_clone()
            .map_err(|error| format!("duplicate socket handle for {peer}: {error}"))?;
        let mut channel = SecureChannel::connect(stream)?;
        socket
            .set_read_timeout(Some(DEFAULT_REQUEST_TIMEOUT))
            .map_err(|error| format!("set read timeout: {error}"))?;
        socket
            .set_write_timeout(Some(DEFAULT_REQUEST_TIMEOUT))
            .map_err(|error| format!("set write timeout: {error}"))?;
        let info = channel.receive_info()?;
        let state = SessionState::new(info)?;
        let client = Self {
            transport: RefCell::new(Transport {
                channel,
                socket,
                poisoned: None,
            }),
            peer,
            info,
            state,
        };
        Ok(client)
    }

    const SERVER_ADDRESS: &'static str = "POOR_DMA_SERVER";

    fn address_from_environment() -> Option<SocketAddr> {
        let value = std::env::var(Self::SERVER_ADDRESS).ok()?;
        let value = value.trim();
        if value.is_empty() {
            return None;
        }

        value
            .parse::<SocketAddr>()
            .ok()
            .or_else(|| value.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, TCP_PORT)))
    }

    pub fn connect_discovered() -> Result<Self, String> {
        if let Some(address) = Self::address_from_environment() {
            return Self::connect(address);
        }
        let localhost = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), TCP_PORT);
        if let Ok(stream) = TcpStream::connect_timeout(&localhost, LOCAL_CONNECT_TIMEOUT)
            && let Ok(client) = Self::adopt(stream, localhost)
        {
            return Ok(client);
        }
        Self::connect(discover_server()?)
    }

    pub fn connect_discovered_within(budget: Duration) -> Result<Self, String> {
        let deadline = Instant::now() + budget;
        let mut last;
        loop {
            match Self::connect_discovered() {
                Ok(client) => return Ok(client),
                Err(error) => last = error,
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "no poor_dma server after {:.1}s: {last}",
                    budget.as_secs_f32()
                ));
            }
            thread::sleep(RETRY_PAUSE);
        }
    }

    pub fn peer(&self) -> SocketAddr {
        self.peer
    }

    pub fn info(&self) -> ServerInfo {
        self.info
    }

    pub fn set_request_timeout(&self, timeout: Option<Duration>) -> Result<(), String> {
        let transport = self.transport.borrow();
        transport
            .socket
            .set_read_timeout(timeout)
            .map_err(|error| format!("set read timeout: {error}"))?;
        transport
            .socket
            .set_write_timeout(timeout)
            .map_err(|error| format!("set write timeout: {error}"))
    }

    pub fn poison_reason(&self) -> Option<String> {
        self.transport.borrow().poisoned.clone()
    }

    pub fn is_usable(&self) -> bool {
        self.transport.borrow().poisoned.is_none()
    }

    pub fn read_physical(&mut self, address: u64, size: usize) -> Result<Vec<u8>, String> {
        let span = ReadSpan::new(address, size)?;
        let mut results = self.transport.borrow_mut().read_physical(&[span])?;
        results
            .pop()
            .ok_or_else(|| "server returned no result for physical read".to_string())
    }

    pub fn read_physical_scatter(
        &mut self,
        spans: &[(u64, usize)],
    ) -> Result<Vec<Vec<u8>>, String> {
        let read_spans = spans
            .iter()
            .map(|&(address, size)| ReadSpan::new(address, size))
            .collect::<Result<Vec<_>, _>>()?;
        self.transport.borrow_mut().read_physical(&read_spans)
    }

    pub fn read(
        &mut self,
        target: &ReadTarget,
        address: u64,
        size: usize,
    ) -> Result<Vec<u8>, String> {
        let span = ReadSpan::new(address, size)?;
        let mut results = self.read_scatter(target, &[span])?;
        results
            .pop()
            .ok_or_else(|| "server returned no result for typed read".to_string())
    }

    pub fn read_scatter(
        &mut self,
        target: &ReadTarget,
        spans: &[ReadSpan],
    ) -> Result<Vec<Vec<u8>>, String> {
        let selector = target.selector();
        self.state.read_scatter(
            &TransportReader {
                transport: &self.transport,
            },
            selector.as_ref(),
            spans,
        )
    }

    pub fn read_scatter_timed(
        &mut self,
        target: &ReadTarget,
        spans: &[ReadSpan],
    ) -> Result<TimedRead, String> {
        let started = Instant::now();
        let buffers = self.read_scatter(target, spans)?;
        Ok(TimedRead {
            buffers,
            rtt: started.elapsed(),
        })
    }

    pub fn read_u32(&mut self, target: &ReadTarget, address: u64) -> Result<u32, String> {
        let bytes = self.read(target, address, 4)?;
        Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
    }

    pub fn read_u64(&mut self, target: &ReadTarget, address: u64) -> Result<u64, String> {
        let bytes = self.read(target, address, 8)?;
        Ok(u64::from_le_bytes(bytes.try_into().unwrap()))
    }

    pub fn system_dtb(&mut self) -> Result<u64, String> {
        self.state.system_dtb(&TransportReader {
            transport: &self.transport,
        })
    }

    pub fn list_processes(&mut self) -> Result<Vec<ProcessInfo>, String> {
        self.state.discover_processes(&TransportReader {
            transport: &self.transport,
        })
    }

    pub fn inspect_system(&mut self) -> Result<ProcessInfo, String> {
        let processes = self.list_processes()?;
        processes
            .into_iter()
            .next()
            .ok_or_else(|| "validated process list is empty".to_string())
    }

    pub fn resolve_process(
        &mut self,
        selector: &ProcessSelector,
    ) -> Result<ResolvedProcess, String> {
        self.state.resolve_process(
            &TransportReader {
                transport: &self.transport,
            },
            selector,
        )
    }

    pub fn fix_cr3(&mut self, selector: &ProcessSelector) -> Result<ResolvedProcess, String> {
        self.state.fix_cr3(
            &TransportReader {
                transport: &self.transport,
            },
            selector,
        )
    }

    pub fn read_virtual_traced(
        &mut self,
        selector: Option<&ProcessSelector>,
        va: u64,
        size: usize,
    ) -> Result<(String, Vec<u8>), String> {
        self.state.read_virtual(
            &TransportReader {
                transport: &self.transport,
            },
            selector,
            va,
            size,
            false,
            false,
        )
    }

    pub fn read_kernel_traced(&mut self, va: u64, size: usize) -> Result<(String, Vec<u8>), String> {
        self.state.read_virtual(
            &TransportReader {
                transport: &self.transport,
            },
            None,
            va,
            size,
            true,
            false,
        )
    }
}

impl Drop for MemoryClient {
    fn drop(&mut self) {
        let _ = self.transport.borrow().socket.shutdown(Shutdown::Both);
    }
}

struct TransportReader<'a> {
    transport: &'a RefCell<Transport>,
}

impl PhysicalReader for TransportReader<'_> {
    fn phys_read(&self, address: u64, size: usize) -> Result<Vec<u8>, String> {
        let span = ReadSpan::new(address, size)?;
        let mut results = self.transport.borrow_mut().read_physical(&[span])?;
        results
            .pop()
            .ok_or_else(|| "server returned no result for physical read".to_string())
    }

    fn phys_read_scatter(&self, spans: &[(u64, usize)]) -> Result<Vec<Vec<u8>>, String> {
        if spans.is_empty() {
            return Ok(Vec::new());
        }
        let read_spans = spans
            .iter()
            .map(|&(address, size)| ReadSpan::new(address, size))
            .collect::<Result<Vec<_>, _>>()?;
        self.transport.borrow_mut().read_physical(&read_spans)
    }
}

impl Transport {
    fn guard<T>(&mut self, outcome: Result<T, String>) -> Result<T, String> {
        if let Err(error) = &outcome
            && self.poisoned.is_none()
        {
            self.poisoned = Some(error.clone());
        }
        outcome
    }

    fn check_usable(&self) -> Result<(), String> {
        match &self.poisoned {
            Some(reason) => Err(format!(
                "connection is no longer usable ({reason}); reconnect"
            )),
            None => Ok(()),
        }
    }

    fn read_physical(&mut self, spans: &[ReadSpan]) -> Result<Vec<Vec<u8>>, String> {
        self.check_usable()?;
        let mut results = Vec::with_capacity(spans.len());
        let mut start = 0usize;
        while start < spans.len() {
            let mut end = start;
            let mut total = 0usize;
            while end < spans.len() && end - start < MAX_SCATTER_READS {
                let size = spans[end].size as usize;
                if total + size > MAX_TOTAL_READ_SIZE {
                    break;
                }
                total += size;
                end += 1;
            }

            let batch = &spans[start..end];
            let sent = self.channel.send_physical_read(batch);
            self.guard(sent)?;
            let received = self.channel.receive_response();
            let response = self.guard(received)?;
            if !response.success {
                return Err(response.message);
            }
            let buffers = decode_read_results(&response.data)?;
            if buffers.len() != batch.len() {
                return Err(format!(
                    "server returned {} result(s) for {} span(s)",
                    buffers.len(),
                    batch.len()
                ));
            }
            for (index, (buffer, span)) in buffers.iter().zip(batch).enumerate() {
                if buffer.len() != span.size as usize {
                    return Err(format!(
                        "result {index} has {} byte(s), expected {}",
                        buffer.len(),
                        span.size
                    ));
                }
            }
            results.extend(buffers);
            start = end;
        }
        Ok(results)
    }
}

fn discovery_targets() -> Vec<SocketAddr> {
    let mut targets = vec![
        SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), DISCOVERY_PORT),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DISCOVERY_PORT),
    ];
    if let Ok(probe) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) {
        for probe_target in ["8.8.8.8:80", "192.168.1.1:80", "10.0.0.1:80"] {
            if probe.connect(probe_target).is_ok() {
                if let Ok(local) = probe.local_addr() {
                    if let IpAddr::V4(ipv4) = local.ip() {
                        if !ipv4.is_loopback() && !ipv4.is_unspecified() {
                            let octets = ipv4.octets();
                            let subnet_bcast = SocketAddr::new(
                                IpAddr::V4(Ipv4Addr::new(octets[0], octets[1], octets[2], 255)),
                                DISCOVERY_PORT,
                            );
                            if !targets.contains(&subnet_bcast) {
                                targets.push(subnet_bcast);
                            }
                        }
                    }
                }
            }
        }
    }
    targets
}

pub fn discover_server() -> Result<SocketAddr, String> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .map_err(|error| format!("bind discovery socket: {error}"))?;
    socket
        .set_broadcast(true)
        .map_err(|error| format!("enable UDP broadcast: {error}"))?;
    socket
        .set_read_timeout(Some(Duration::from_millis(50)))
        .map_err(|error| format!("set discovery timeout: {error}"))?;

    let request = create_discovery_request();
    let targets = discovery_targets();
    let deadline = Instant::now() + DISCOVERY_ROUND;
    let send_interval = Duration::from_millis(150);
    let mut last_send = Instant::now() - send_interval;
    let mut packet = [0u8; 256];

    loop {
        if last_send.elapsed() >= send_interval {
            for target in &targets {
                let _ = socket.send_to(&request, target);
            }
            last_send = Instant::now();
        }

        match socket.recv_from(&mut packet) {
            Ok((size, mut source)) => {
                if let Some(port) = verify_discovery_offer(&packet[..size], &request) {
                    source.set_port(port);
                    return Ok(source);
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::ConnectionReset
                ) => {}
            Err(error) => return Err(format!("receive LAN discovery: {error}")),
        }
        if Instant::now() >= deadline {
            return Err("no server offer".to_string());
        }
    }
}
