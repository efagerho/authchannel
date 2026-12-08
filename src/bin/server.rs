use std::{error::Error, io, net::SocketAddr, num::NonZeroUsize, path::PathBuf};

use channelauth::identity::{Identity, PeerPin};
use clap::Parser;

#[derive(Parser)]
#[command(about = "Answer pings over mutually authenticated post-quantum QUIC")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:4433")]
    listen: SocketAddr,

    /// Fresh, trusted directory shared with the client for exchanging public keys.
    #[arg(long)]
    identity_dir: PathBuf,

    /// Tokio worker count. On Linux, also restrict the process to this many allowed CPUs.
    #[arg(long)]
    cores: Option<NonZeroUsize>,
}

fn main() -> Result<(), Box<dyn Error>> {
    let args = Args::parse();
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    if let Some(cores) = args.cores {
        restrict_cpus(cores.get())?;
        runtime.worker_threads(cores.get());
    }
    let runtime = runtime.enable_all().build()?;
    println!("runtime workers: {}", runtime.metrics().num_workers());
    runtime.block_on(serve(args))
}

async fn serve(args: Args) -> Result<(), Box<dyn Error>> {
    let identity = Identity::generate();
    eprintln!("waiting for the client public key");

    let client_pin = args.identity_dir.join("client.falcon.pub");
    let peer = tokio::select! {
        result = PeerPin::wait_for_file(&client_pin) => result?,
        result = tokio::signal::ctrl_c() => return Ok(result?),
    };
    let endpoint = quinn::Endpoint::server(identity.server_config(peer)?, args.listen)?;
    identity.publish(&args.identity_dir.join("server.falcon.pub"))?;
    println!("listening on {}", endpoint.local_addr()?);

    tokio::select! {
        () = channelauth::run_echo_server(endpoint.clone()) => {}
        result = tokio::signal::ctrl_c() => result?,
    }
    endpoint.close(0u32.into(), b"server shutting down");
    endpoint.wait_idle().await;
    Ok(())
}

#[cfg(target_os = "linux")]
fn restrict_cpus(count: usize) -> io::Result<()> {
    // Both sets are initialized and sized for the Linux CPU_* and sched_* APIs.
    let mut allowed: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    let mut selected: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::cpu_set_t>();
    // PID zero addresses the calling thread. Runtime workers inherit its mask.
    if unsafe { libc::sched_getaffinity(0, size, &mut allowed) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let cpus: Vec<_> = (0..libc::CPU_SETSIZE as usize)
        .filter(|&cpu| unsafe { libc::CPU_ISSET(cpu, &allowed) })
        .take(count)
        .collect();
    if cpus.len() != count {
        return Err(io::Error::other(format!(
            "requested {count} CPUs but only {} are available",
            cpus.len()
        )));
    }
    for &cpu in &cpus {
        unsafe { libc::CPU_SET(cpu, &mut selected) };
    }
    if unsafe { libc::sched_setaffinity(0, size, &selected) } != 0 {
        return Err(io::Error::last_os_error());
    }
    println!("server CPU affinity: {cpus:?}");
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn restrict_cpus(count: usize) -> io::Result<()> {
    let available = std::thread::available_parallelism()?.get();
    if count > available {
        return Err(io::Error::other(format!(
            "requested {count} workers but only {available} CPUs are available"
        )));
    }
    println!("CPU affinity is unavailable on this platform");
    Ok(())
}
