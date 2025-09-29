use futures::{stream::FuturesUnordered, StreamExt};
use std::{
    env,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};
use tokio::{
    net::TcpStream,
    sync::Semaphore,
    task,
    time::{sleep, timeout, Duration},
};
use dns_lookup::getnameinfo;

// get the local IP
fn get_local_ipv4() -> Option<Ipv4Addr> {
    std::net::UdpSocket::bind("0.0.0.0:0").ok().and_then(|sock| {
        sock.connect("8.8.8.8:80").ok()?;
        match sock.local_addr().ok()?.ip() {
            std::net::IpAddr::V4(ipv4) => Some(ipv4),
            _ => None,
        }
    })
}
fn ipv4_to_u32(ip: Ipv4Addr) -> u32 { u32::from(ip) }
fn u32_to_ipv4(n: u32) -> Ipv4Addr { Ipv4Addr::from(n) }

fn parse_target(arg: Option<String>) -> Option<(u32, u32)> {
    if let Some(s) = arg {
        if s.contains('/') {
            let parts: Vec<&str> = s.split('/') .collect();
            if parts.len() != 2 { return None; }
            let base: Ipv4Addr = parts[0].parse().ok()?;
            let prefix: u8 = parts[1].parse().ok()?;
            if prefix > 32 { return None; }
            let ipnum = ipv4_to_u32(base);
            let mask = if prefix == 0 { 0 } else { (!0u32).checked_shl((32 - prefix) as u32).unwrap_or(0) };
            let network = ipnum & mask;
            let broadcast = network | (!mask);
            return Some((network, broadcast));
        } else {
            let ip: Ipv4Addr = s.parse().ok()?;
            let ipnum = ipv4_to_u32(ip);
            return Some((ipnum, ipnum));
        }
    }
    None
}

async fn try_connect(addr: SocketAddr, timeout_ms: u64) -> bool {//connect to the addresses
    match timeout(Duration::from_millis(timeout_ms), TcpStream::connect(addr)).await {
        Ok(Ok(_)) => true,
        _ => false,
    }
}

// reverse DNS inside blocking thread
async fn reverse_dns(ip: Ipv4Addr) -> Option<String> {
    let ip = std::net::IpAddr::V4(ip);
    let sock = SocketAddr::new(ip, 0);
    match task::spawn_blocking(move || getnameinfo(&sock, 0)).await {
        Ok(Ok((hostname, _))) => Some(hostname),
        _ => None,
    }
}

async fn scan_host(ip: Ipv4Addr, ports: &[u16], timeout_ms: u64) -> Vec<u16> {
    let mut open = Vec::new();
    for &port in ports {
        let addr = SocketAddr::new(std::net::IpAddr::V4(ip), port);
        if try_connect(addr, timeout_ms).await {
            open.push(port);//should grab the name of the device
        }
    }
    open
}

// -------- Main --------
#[tokio::main]
async fn main() {
    let ports_to_check: Vec<u16> = vec![22, 80, 443, 8080, 8000, 3306, 139, 445, 53, 5900, 3389];
    let connect_timeout_ms: u64 = 400;
    let concurrency_limit: usize = 100;           // simultaneous scans
    let batch_delay_ms: u64 = 100;                // delay between each *batch*

    let arg = env::args().nth(1);
    let (start, end) = match parse_target(arg) {
        Some(range) => range,
        None => {
            let local = get_local_ipv4().expect("No local IPv4 detected");
            let base = Ipv4Addr::new(local.octets()[0], local.octets()[1], local.octets()[2], 0);
            let net = ipv4_to_u32(base);
            let broadcast = net | 0xFF;
            (net + 1, broadcast - 1)
        }
    };

    let hosts: Vec<u32> = (start..=end).collect();
    println!("Scanning {} hosts ({} -> {}) ...",
             hosts.len(), u32_to_ipv4(start), u32_to_ipv4(end));

    let sem = Arc::new(Semaphore::new(concurrency_limit));
    let mut futs = FuturesUnordered::new();

    for (i, n) in hosts.into_iter().enumerate() {
        let permit = sem.clone().acquire_owned().await.unwrap();
        let ports = ports_to_check.clone();
        futs.push(tokio::spawn(async move {
            let _permit = permit;
            let ip = u32_to_ipv4(n);
            let open = scan_host(ip, &ports, connect_timeout_ms).await;
            (ip, open)
        }));

        // rate-limit creation of tasks
        if i % concurrency_limit == 0 {
            sleep(Duration::from_millis(batch_delay_ms)).await;
        }
    }

    while let Some(res) = futs.next().await {
        if let Ok((ip, open_ports)) = res {
            if !open_ports.is_empty() {
                let host = reverse_dns(ip).await.unwrap_or_else(|| "<no PTR>".to_string());
                println!("{} ({}) -> open: {:?}", ip, host, open_ports);
            }
        }
    }

    println!("Scan complete.");
    println!("Run again if you want to scan again.");
}
