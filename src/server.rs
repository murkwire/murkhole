//! Listens for DNS queries, and blocks them or passes them on

use crate::{
    dns::{self, Question},
    lists::Lists,
};
use std::{
    io::{self, IsTerminal, Write},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};

const ATTEMPTS: usize = 2;
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(2);
const IDLE_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Server {
    pub lists: Lists,
    pub upstream: SocketAddr,
}

#[derive(Clone, Copy)]
enum Transport {
    Udp,
    Tcp,
}

impl Server {
    pub async fn run(self, listen: SocketAddr) -> io::Result<()> {
        let udp = UdpSocket::bind(listen).await?;
        let tcp = TcpListener::bind(udp.local_addr()?).await?;
        self.serve(udp, tcp).await
    }

    async fn serve(self, udp: UdpSocket, tcp: TcpListener) -> io::Result<()> {
        let server = Arc::new(self);
        tokio::try_join!(server.clone().serve_udp(udp), server.serve_tcp(tcp))?;
        Ok(())
    }

    async fn serve_udp(self: Arc<Self>, socket: UdpSocket) -> io::Result<()> {
        let socket = Arc::new(socket);
        let mut buf = vec![0; 65535];
        loop {
            // An error here is about one earlier client
            let Ok((len, client)) = socket.recv_from(&mut buf).await else {
                continue;
            };
            let (server, socket, query) = (self.clone(), socket.clone(), buf[..len].to_vec());
            tokio::spawn(async move {
                if let Some(reply) = server.answer(&query, Transport::Udp).await {
                    let _ = socket.send_to(&reply, client).await;
                }
            });
        }
    }

    async fn serve_tcp(self: Arc<Self>, listener: TcpListener) -> io::Result<()> {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let server = self.clone();
            tokio::spawn(async move {
                while let Ok(Ok(query)) = timeout(IDLE_TIMEOUT, read_tcp(&mut client)).await {
                    let Some(reply) = server.answer(&query, Transport::Tcp).await else {
                        break;
                    };
                    if write_tcp(&mut client, &reply).await.is_err() {
                        break;
                    }
                }
            });
        }
    }

    async fn answer(&self, query: &[u8], transport: Transport) -> Option<Vec<u8>> {
        let Some(question) = Question::parse(query) else {
            return dns::reject(query);
        };
        if self.lists.blocked_by(&question.name).is_some() {
            log("blocked", "31", &question);
            return Some(question.block(query));
        }
        for _ in 0..ATTEMPTS {
            let reply = match transport {
                Transport::Udp => timeout(UPSTREAM_TIMEOUT, self.ask_udp(query, &question)).await,
                Transport::Tcp => timeout(UPSTREAM_TIMEOUT, self.ask_tcp(query, &question)).await,
            };
            if let Ok(Ok(reply)) = reply {
                log("allowed", "32", &question);
                return Some(reply);
            }
        }
        log("failed", "33", &question);
        Some(question.fail(query))
    }

    async fn ask_udp(&self, query: &[u8], question: &Question) -> io::Result<Vec<u8>> {
        let any: SocketAddr = match self.upstream {
            SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
            SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        let socket = UdpSocket::bind(any).await?;
        socket.connect(self.upstream).await?;
        socket.send(query).await?;
        let mut buf = vec![0; 65535];
        loop {
            let len = socket.recv(&mut buf).await?;
            if question.is_answered_by(query, &buf[..len]) {
                buf.truncate(len);
                return Ok(buf);
            }
        }
    }

    async fn ask_tcp(&self, query: &[u8], question: &Question) -> io::Result<Vec<u8>> {
        let mut upstream = TcpStream::connect(self.upstream).await?;
        write_tcp(&mut upstream, query).await?;
        let reply = read_tcp(&mut upstream).await?;
        if question.is_answered_by(query, &reply) {
            Ok(reply)
        } else {
            Err(io::ErrorKind::InvalidData.into())
        }
    }
}

async fn read_tcp(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let len = stream.read_u16().await?;
    let mut msg = vec![0; len.into()];
    stream.read_exact(&mut msg).await?;
    Ok(msg)
}

async fn write_tcp(stream: &mut TcpStream, msg: &[u8]) -> io::Result<()> {
    let len = u16::try_from(msg.len()).map_err(|_| io::ErrorKind::InvalidData)?;
    stream.write_all(&[&len.to_be_bytes(), msg].concat()).await
}

fn log(verdict: &str, colour: &str, question: &Question) {
    let mut out = io::stdout().lock();
    let (name, kind) = (&question.name, question.kind_name());
    // Losing a log line is fine; stopping DNS because of one isn't.
    let _ = if out.is_terminal() {
        writeln!(out, "\x1b[{colour}m{verdict}\x1b[0m  {name}  \x1b[2m{kind}\x1b[0m")
    } else {
        writeln!(out, "{verdict}  {name}  {kind}")
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{A, query};
    use std::sync::atomic::{AtomicUsize, Ordering};

    const REAL_ADDRESS: [u8; 4] = [192, 0, 2, 7];

    fn real_answer(query: &[u8]) -> Vec<u8> {
        let mut reply = Question::parse(query).unwrap().block(query);
        let at = reply.len() - 4;
        reply[at..].copy_from_slice(&REAL_ADDRESS);
        reply
    }

    async fn sockets() -> (UdpSocket, TcpListener, SocketAddr) {
        loop {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = udp.local_addr().unwrap();
            if let Ok(tcp) = TcpListener::bind(addr).await {
                return (udp, tcp, addr);
            }
        }
    }

    async fn start(ignore: usize) -> (SocketAddr, Arc<AtomicUsize>) {
        let (udp, tcp, upstream) = sockets().await;
        let seen = Arc::new(AtomicUsize::new(0));
        let count = seen.clone();
        tokio::spawn(async move {
            let mut buf = [0; 512];
            loop {
                let (len, from) = udp.recv_from(&mut buf).await.unwrap();
                if count.fetch_add(1, Ordering::SeqCst) < ignore {
                    continue;
                }
                let reply = real_answer(&buf[..len]);
                let mut forged = reply.clone();
                forged[0] ^= 0xFF;
                udp.send_to(&forged, from).await.unwrap();
                udp.send_to(&reply, from).await.unwrap();
            }
        });
        let count = seen.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = tcp.accept().await.unwrap();
                count.fetch_add(1, Ordering::SeqCst);
                let query = read_tcp(&mut stream).await.unwrap();
                write_tcp(&mut stream, &real_answer(&query)).await.unwrap();
            }
        });

        let (udp, tcp, addr) = sockets().await;
        let server = Server { lists: Lists::new("ads.test", ""), upstream };
        tokio::spawn(server.serve(udp, tcp));
        (addr, seen)
    }

    async fn ask(server: SocketAddr, query: &[u8]) -> Vec<u8> {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(server).await.unwrap();
        socket.send(query).await.unwrap();
        let mut buf = vec![0; 512];
        let len = timeout(Duration::from_secs(8), socket.recv(&mut buf)).await.unwrap().unwrap();
        buf.truncate(len);
        buf
    }

    #[tokio::test]
    async fn forwards_and_ignores_forged_replies() {
        let (server, seen) = start(0).await;
        let query = query("example.test", A);
        assert_eq!(ask(server, &query).await, real_answer(&query));
        assert_eq!(seen.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn blocks_without_asking_upstream() {
        let (server, seen) = start(0).await;
        assert!(ask(server, &query("x.ads.test", A)).await.ends_with(&[0, 4, 0, 0, 0, 0]));
        assert_eq!(seen.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn retries_a_lost_query() {
        let (server, seen) = start(1).await;
        assert!(ask(server, &query("example.test", A)).await.ends_with(&REAL_ADDRESS));
        assert_eq!(seen.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn reports_a_dead_upstream() {
        let (server, _) = start(usize::MAX).await;
        assert_eq!(ask(server, &query("example.test", A)).await[3] & 0xF, 2);
    }

    #[tokio::test]
    async fn answers_several_queries_over_tcp() {
        let (server, _) = start(0).await;
        let mut stream = TcpStream::connect(server).await.unwrap();
        for (name, address) in [("example.test", REAL_ADDRESS), ("ads.test", [0; 4])] {
            write_tcp(&mut stream, &query(name, A)).await.unwrap();
            assert!(read_tcp(&mut stream).await.unwrap().ends_with(&address));
        }
    }
}
