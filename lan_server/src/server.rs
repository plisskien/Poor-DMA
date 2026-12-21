use std::{
    net::{Ipv4Addr, TcpListener, UdpSocket},
    thread,
    time::{Duration, Instant},
};

use poor_dma_server::lan_protocol::{
    DISCOVERY_PORT, Response, SecureChannel, ServerInfo, TCP_PORT, create_discovery_offer,
    encode_read_results, verify_discovery_request,
};

use crate::driver::Ksld;

struct ServerState {
    driver: Ksld,
    info: ServerInfo,
}

struct TrafficStats {
    window_started: Instant,
    requests: u64,
    response_bytes: u64,
}

impl TrafficStats {
    fn new() -> Self {
        Self {
            window_started: Instant::now(),
            requests: 0,
            response_bytes: 0,
        }
    }

    fn record(&mut self, peer: &str, spans: usize, response: &Response) {
        self.requests += 1;
        self.response_bytes = self
            .response_bytes
            .saturating_add(response.message.len().saturating_add(response.data.len()) as u64);
        let elapsed = self.window_started.elapsed();
        if elapsed >= Duration::from_secs(1) {
            println!("[i] REMOTE IO");
            println!("    Peer          : {peer}");
            println!(
                "    Rate          : {:.1} request/s",
                self.requests as f64 / elapsed.as_secs_f64()
            );
            println!("    Response bytes: {}", self.response_bytes);
            println!("    Last spans    : {spans}");
            self.window_started = Instant::now();
            self.requests = 0;
            self.response_bytes = 0;
        }
    }
}

pub fn run(driver: Ksld, info: ServerInfo) -> Result<(), String> {
    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, TCP_PORT))
        .map_err(|error| format!("bind TCP 0.0.0.0:{TCP_PORT}: {error}"))?;
    let discovery = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, DISCOVERY_PORT))
        .map_err(|error| format!("bind UDP discovery 0.0.0.0:{DISCOVERY_PORT}: {error}"))?;
    let _ = discovery.set_broadcast(true);
    start_discovery(discovery);

    println!("[+] SERVER");
    println!("    UDP discovery : 0.0.0.0:{DISCOVERY_PORT}");
    println!("    TCP data      : 0.0.0.0:{TCP_PORT}");
    println!("    Protocol      : physical reads only, direct TCP");
    print_disconnected("waiting for client");

    let mut state = ServerState { driver, info };

    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(stream) => stream,
            Err(error) => {
                eprintln!("[-] SERVER ERROR");
                eprintln!("    Operation     : accept TCP client");
                eprintln!("    Message       : {error}");
                continue;
            }
        };
        let peer = stream
            .peer_addr()
            .map(|address| address.to_string())
            .unwrap_or_else(|_| "unknown peer".to_string());

        match SecureChannel::accept(stream) {
            Ok(mut channel) => {
                println!("[+] CONNECTION");
                println!("    Status        : CONNECTED");
                println!("    Peer          : {peer}");
                println!("    Transport     : persistent TCP");
                let session = channel
                    .send_info(&state.info)
                    .and_then(|()| handle_client(&mut state, &mut channel, &peer));
                match session {
                    Ok(()) => print_disconnected(&format!("{peer} closed connection")),
                    Err(error) => print_disconnected(&format!("{peer}: {error}")),
                }
            }
            Err(error) => {
                eprintln!("[-] CONNECTION");
                eprintln!("    Status        : REJECTED");
                eprintln!("    Peer          : {peer}");
                eprintln!("    Message       : {error}");
            }
        }
    }
    Ok(())
}

fn start_discovery(socket: UdpSocket) {
    thread::spawn(move || {
        let mut packet = [0u8; 256];
        loop {
            match socket.recv_from(&mut packet) {
                Ok((size, source)) => {
                    let Some(nonce) = verify_discovery_request(&packet[..size]) else {
                        continue;
                    };
                    let offer = create_discovery_offer(nonce);
                    if let Err(error) = socket.send_to(&offer, source) {
                        if error.kind() != std::io::ErrorKind::ConnectionReset {
                            eprintln!("[-] discovery reply to {source} failed: {error}");
                        }
                    }
                }
                Err(error) => {
                    if error.kind() == std::io::ErrorKind::ConnectionReset {
                        continue;
                    }
                    eprintln!("[-] discovery receive failed: {error}");
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
    });
}

fn handle_client(
    state: &mut ServerState,
    channel: &mut SecureChannel,
    peer: &str,
) -> Result<(), String> {
    println!("[+] REMOTE SESSION");
    println!("    Peer          : {peer}");
    println!("    Info          : build {}, RAM 0x{:X}", state.info.build, state.info.ram_size);
    let mut traffic = TrafficStats::new();
    loop {
        let spans = channel.receive_request()?;
        let response = state
            .execute_physical_read(&spans)
            .unwrap_or_else(Response::error);
        traffic.record(peer, spans.len(), &response);
        channel.send_response(&response)?;
    }
}

impl ServerState {
    fn execute_physical_read(
        &self,
        spans: &[poor_dma_server::lan_protocol::ReadSpan],
    ) -> Result<Response, String> {
        let mut results = Vec::with_capacity(spans.len());
        for span in spans {
            let data = self.driver.phys_read(span.address, span.size as usize)?;
            results.push(data);
        }
        Ok(Response::data(
            String::new(),
            encode_read_results(&results)?,
        ))
    }
}

fn print_disconnected(reason: &str) {
    println!("[-] CONNECTION");
    println!("    Status        : DISCONNECTED");
    println!("    Reason        : {reason}");
}
