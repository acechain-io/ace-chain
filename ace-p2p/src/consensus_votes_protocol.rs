//! Point-to-point consensus message delivery protocol.
//!
//! All consensus messages (proposals, prevotes, precommits, commit
//! certificates) are sent directly to all connected peers via libp2p
//! request-response, bypassing gossipsub entirely.  This eliminates
//! gossipsub mesh relay delays and yamux head-of-line blocking that
//! cause consensus stalls under high transaction load.

use bincode::Options;
use libp2p::request_response;
use libp2p::StreamProtocol;
use serde::{Deserialize, Serialize};
use std::io;

use crate::messages::{
    CommitCertificate, CompactNetworkProposal, NetworkPrecommit, NetworkPrevote, NetworkProposal,
    PolCertificate,
};

/// Protocol identifier for direct consensus message delivery.
pub const CONSENSUS_VOTES_PROTOCOL: StreamProtocol =
    StreamProtocol::new("/ace/consensus-votes/1.0.0");

/// Maximum consensus message size (512 KiB — compact proposals can be large).
///
/// Cross-link size ladder (do not raise without checking peers):
/// - block body / block-sync: [`ace_runtime::config::MAX_BLOCK_BYTES`] = 32 MiB
/// - TxFetch response: [`crate::tx_fetch_protocol::MAX_TX_FETCH_RESPONSE_BYTES`] = 8 MiB
/// - this consensus DirectVote cap: 512 KiB
pub const MAX_CONSENSUS_MSG_BYTES: usize = 512 * 1024;

/// A consensus message sent directly to a peer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DirectVote {
    Prevote(NetworkPrevote),
    Precommit(NetworkPrecommit),
    CommitCertificate(CommitCertificate),
    PolCertificate(PolCertificate),
    Proposal(NetworkProposal),
    CompactProposal(CompactNetworkProposal),
}

/// A [`DirectVote`] as its length-checked bincode frame. The codec reads only
/// the bytes, since it does not know the sending peer; the service decodes
/// them with [`DirectVoteFrame::decode`] once it has identified the sender as
/// a validator within its rate.
#[derive(Debug, Clone)]
pub struct DirectVoteFrame(Vec<u8>);

impl DirectVoteFrame {
    pub fn encode(vote: &DirectVote) -> io::Result<Self> {
        bincode::serialize(vote)
            .map(Self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }

    pub fn decode(&self) -> io::Result<DirectVote> {
        bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(MAX_CONSENSUS_MSG_BYTES as u64)
            .reject_trailing_bytes()
            .deserialize(&self.0)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }
}

/// Acknowledgment (empty — we only need delivery, not a real response).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoteAck;

#[derive(Debug, Clone, Default)]
pub struct ConsensusVotesCodec;

impl request_response::Codec for ConsensusVotesCodec {
    type Protocol = StreamProtocol;
    type Request = DirectVoteFrame;
    type Response = VoteAck;

    async fn read_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Request>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        let mut len_buf = [0u8; 4];
        futures::AsyncReadExt::read_exact(&mut *io, &mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len > MAX_CONSENSUS_MSG_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "consensus message too large",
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
        Ok(DirectVoteFrame(buf))
    }

    async fn read_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        let mut len_buf = [0u8; 4];
        futures::AsyncReadExt::read_exact(&mut *io, &mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len > 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "vote ack too large",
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
            .with_limit(64)
            .reject_trailing_bytes()
            .deserialize(&buf)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }

    async fn write_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        req: Self::Request,
    ) -> io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        let data = req.0;
        let len = (data.len() as u32).to_be_bytes();
        futures::AsyncWriteExt::write_all(&mut *io, &len).await?;
        futures::AsyncWriteExt::write_all(&mut *io, &data).await?;
        Ok(())
    }

    async fn write_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        resp: Self::Response,
    ) -> io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        let data = bincode::serialize(&resp)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let len = (data.len() as u32).to_be_bytes();
        futures::AsyncWriteExt::write_all(&mut *io, &len).await?;
        futures::AsyncWriteExt::write_all(&mut *io, &data).await?;
        Ok(())
    }
}
