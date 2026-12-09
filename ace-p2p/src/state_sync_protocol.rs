//! Point-to-point state snapshot protocol.
//!
//! Snapshots are up to [`crate::state_sync::STATE_SYNC_MAX_BYTES`] plus a
//! block, so they travel to the one peer that asked instead of over gossip.

use bincode::Options;
use libp2p::request_response;
use libp2p::StreamProtocol;
use std::io;

use crate::messages::{StateSyncRequest, StateSyncResponse};

pub const STATE_SYNC_PROTOCOL: StreamProtocol = StreamProtocol::new("/ace/state-sync/2.0.0");

const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// Snapshot cap + a 32 MiB block + certificate/governance overhead.
const MAX_RESPONSE_BYTES: usize = crate::state_sync::STATE_SYNC_MAX_BYTES
    + ace_runtime::config::MAX_BLOCK_BYTES
    + 4 * 1024 * 1024;

#[derive(Debug, Clone, Default)]
pub struct StateSyncCodec;

async fn read_frame<T, M>(io: &mut T, max: usize) -> io::Result<M>
where
    T: futures::AsyncRead + Unpin + Send,
    M: serde::de::DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    futures::AsyncReadExt::read_exact(&mut *io, &mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "state sync frame too large",
        ));
    }
    // Grow with the bytes actually received instead of trusting `len`.
    let mut buf = Vec::new();
    futures::AsyncReadExt::read_to_end(
        &mut futures::AsyncReadExt::take(&mut *io, len as u64),
        &mut buf,
    )
    .await?;
    if buf.len() != len {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(max as u64)
        .reject_trailing_bytes()
        .deserialize(&buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
}

async fn write_frame<T, M>(io: &mut T, message: &M, max: usize) -> io::Result<()>
where
    T: futures::AsyncWrite + Unpin + Send,
    M: serde::Serialize,
{
    let data = bincode::serialize(message)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    if data.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "state sync frame too large",
        ));
    }
    futures::AsyncWriteExt::write_all(&mut *io, &(data.len() as u32).to_be_bytes()).await?;
    futures::AsyncWriteExt::write_all(&mut *io, &data).await
}

impl request_response::Codec for StateSyncCodec {
    type Protocol = StreamProtocol;
    type Request = StateSyncRequest;
    type Response = StateSyncResponse;

    async fn read_request<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Request>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        read_frame(io, MAX_REQUEST_BYTES).await
    }

    async fn read_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        read_frame(io, MAX_RESPONSE_BYTES).await
    }

    async fn write_request<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        req: Self::Request,
    ) -> io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        write_frame(io, &req, MAX_REQUEST_BYTES).await
    }

    async fn write_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        resp: Self::Response,
    ) -> io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        write_frame(io, &resp, MAX_RESPONSE_BYTES).await
    }
}
