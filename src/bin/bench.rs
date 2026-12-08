use std::{
    error::Error,
    net::SocketAddr,
    num::{NonZeroU64, NonZeroUsize},
    path::PathBuf,
    time::Duration,
};

use channelauth::identity::{Identity, PeerPin};
use clap::Parser;
use quinn::Endpoint;
use tokio::{
    sync::watch,
    task::JoinSet,
    time::{Instant, sleep_until, timeout},
};

#[derive(Parser)]
#[command(about = "Benchmark fresh mutually authenticated QUIC connections")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:4433")]
    server: SocketAddr,

    #[arg(long, default_value = "127.0.0.1:0")]
    bind: SocketAddr,

    /// Fresh, trusted directory shared with the server for exchanging public keys.
    #[arg(long)]
    identity_dir: PathBuf,

    /// Number of connection attempts to keep in flight.
    #[arg(long, default_value = "64")]
    concurrency: NonZeroUsize,

    /// Number of UDP sockets across which to distribute attempts.
    #[arg(long, default_value = "1")]
    endpoints: NonZeroUsize,

    /// Duration of the measurement in seconds.
    #[arg(long, default_value = "10")]
    duration: NonZeroU64,

    /// Timeout for each connection and its pong, in milliseconds.
    #[arg(long, default_value = "3000")]
    timeout_ms: NonZeroU64,
}

#[derive(Default)]
struct Counts {
    attempted: u64,
    completed: u64,
    failed: u64,
    timed_out: u64,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args = Args::parse();
    let endpoint_count = args.endpoints.get();
    if endpoint_count > args.concurrency.get() {
        return Err("--endpoints cannot exceed --concurrency".into());
    }
    if endpoint_count > 1 && args.bind.port() != 0 {
        return Err("multiple endpoints require an ephemeral --bind port (0)".into());
    }

    let identity = Identity::generate();
    identity.publish(&args.identity_dir.join("client.falcon.pub"))?;
    eprintln!("waiting for the server to listen");

    let pin = args.identity_dir.join("server.falcon.pub");
    let peer = tokio::select! {
        result = PeerPin::wait_for_file(&pin) => result?,
        result = tokio::signal::ctrl_c() => return Ok(result?),
    };
    let config = identity.client_config(peer)?;
    let endpoints = (0..endpoint_count)
        .map(|_| {
            let mut endpoint = Endpoint::client(args.bind)?;
            endpoint.set_default_client_config(config.clone());
            Ok::<_, std::io::Error>(endpoint)
        })
        .collect::<Result<Vec<_>, _>>()?;

    let attempt_timeout = Duration::from_millis(args.timeout_ms.get());
    timeout(
        attempt_timeout,
        connect_and_confirm(&endpoints[0], args.server),
    )
    .await??;
    println!(
        "benchmarking {} with {} in-flight connections across {} UDP sockets",
        args.server, args.concurrency, args.endpoints,
    );

    let start = Instant::now();
    let deadline = start
        .checked_add(Duration::from_secs(args.duration.get()))
        .ok_or("benchmark duration is too long")?;
    let (stop, cancelled) = watch::channel(());
    let mut workers = JoinSet::new();
    for index in 0..args.concurrency.get() {
        workers.spawn(measure(
            endpoints[index % endpoint_count].clone(),
            args.server,
            attempt_timeout,
            deadline,
            cancelled.clone(),
        ));
    }
    tokio::select! {
        () = sleep_until(deadline) => {}
        result = tokio::signal::ctrl_c() => result?,
    }
    let elapsed = Instant::now().min(deadline) - start;
    let _ = stop.send(());

    let mut totals = Counts::default();
    while let Some(result) = workers.join_next().await {
        let counts = result?;
        totals.attempted += counts.attempted;
        totals.completed += counts.completed;
        totals.failed += counts.failed;
        totals.timed_out += counts.timed_out;
    }
    let unfinished = totals.attempted - totals.completed - totals.failed - totals.timed_out;
    let seconds = elapsed.as_secs_f64();
    println!(
        "{:.1} authenticated connections/s over {:.3}s",
        totals.completed as f64 / seconds,
        seconds,
    );
    println!(
        "{} attempted, {} completed, {} failed, {} timed out, {} unfinished",
        totals.attempted, totals.completed, totals.failed, totals.timed_out, unfinished,
    );

    for endpoint in &endpoints {
        endpoint.close(0u32.into(), b"benchmark complete");
    }
    for endpoint in &endpoints {
        endpoint.wait_idle().await;
    }
    Ok(())
}

async fn measure(
    endpoint: Endpoint,
    server: SocketAddr,
    attempt_timeout: Duration,
    deadline: Instant,
    mut cancelled: watch::Receiver<()>,
) -> Counts {
    let stop = async {
        tokio::select! {
            () = sleep_until(deadline) => {}
            _ = cancelled.changed() => {}
        }
    };
    tokio::pin!(stop);
    let mut counts = Counts::default();
    while Instant::now() < deadline {
        counts.attempted += 1;
        tokio::select! {
            biased;
            () = &mut stop => break,
            result = timeout(attempt_timeout, connect_and_confirm(&endpoint, server)) => {
                match result {
                    Ok(Ok(())) => counts.completed += 1,
                    Ok(Err(_)) => counts.failed += 1,
                    Err(_) => counts.timed_out += 1,
                }
            }
        }
    }
    counts
}

async fn connect_and_confirm(endpoint: &Endpoint, server: SocketAddr) -> channelauth::Result<()> {
    let connection = endpoint.connect(server, "channelauth.test")?.await?;
    // The pong proves the server accepted the client's authentication.
    let result = channelauth::ping(&connection, b"").await;
    connection.close(0u32.into(), b"done");
    result.map(|_| ())
}
