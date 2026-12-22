//! The positive control of `scripts/egress.sh`: sends one UDP packet to this
//! machine. If the check does not notice it, the check is broken.

#[allow(clippy::disallowed_types)] // using the network is the purpose
fn main() -> std::io::Result<()> {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
    socket.send_to(b"control", "127.0.0.1:9")?;
    Ok(())
}
