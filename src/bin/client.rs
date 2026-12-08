use std::{error::Error, net::SocketAddr, path::PathBuf, time::Duration};

use channelauth::{MAX_PING_BYTES, identity::Identity};
use clap::Parser;

#[derive(Parser)]
#[command(about = "Ping a mutually authenticated post-quantum QUIC server")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:4433")]
    server: SocketAddr,

    #[arg(long, default_value = "127.0.0.1:0")]
    bind: SocketAddr,

    /// Fresh, trusted directory shared with the server for exchanging public keys.
    #[arg(long)]
    identity_dir: PathBuf,

    /// Number of pings to send. Zero keeps pinging until interrupted.
    #[arg(long, default_value_t = 0)]
    count: u64,

    #[arg(long, default_value_t = 500)]
    interval_ms: u64,

    #[arg(long, default_value_t = 64)]
    size: usize,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args = Args::parse();
    if args.size > MAX_PING_BYTES {
        return Err(format!("--size exceeds the {MAX_PING_BYTES}-byte protocol limit").into());
    }

    let identity = Identity::generate();
    identity.publish(&args.identity_dir.join("client.falcon.pub"))?;
    eprintln!("waiting for the server to listen");

    let mut endpoint = quinn::Endpoint::client(args.bind)?;
    let result = tokio::select! {
        result = ping_server(&args, identity, &mut endpoint) => result,
        result = tokio::signal::ctrl_c() => result.map_err(Into::into),
    };

    endpoint.close(0u32.into(), b"client shutting down");
    endpoint.wait_idle().await;
    result
}

async fn ping_server(
    args: &Args,
    identity: Identity,
    endpoint: &mut quinn::Endpoint,
) -> Result<(), Box<dyn Error>> {
    let peer =
        channelauth::identity::PeerPin::wait_for_file(&args.identity_dir.join("server.falcon.pub"))
            .await?;
    endpoint.set_default_client_config(identity.client_config(peer)?);
    let connection = endpoint.connect(args.server, "channelauth.test")?.await?;
    println!("authenticated {}", connection.remote_address());

    let interval = Duration::from_millis(args.interval_ms);
    for seq in 0.. {
        if seq > 0 && args.count == seq {
            break;
        }
        if seq > 0 {
            tokio::time::sleep(interval).await;
        }
        let payload = channelauth::ping_payload(seq, args.size);
        let rtt = channelauth::ping(&connection, &payload).await?;
        println!(
            "pong seq={seq} bytes={} rtt={:.3}ms",
            payload.len(),
            rtt.as_secs_f64() * 1e3
        );
    }
    Ok(())
}
