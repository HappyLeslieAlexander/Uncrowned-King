//! UK frame header and frame encoding.

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::{ProtocolError, ProtocolResult, varint};

/// Wire protocol version implemented by this crate.
pub const VERSION: u8 = 1;

/// Required flags occupy bits `0x0100..=0xffff`.
pub const REQUIRED_FLAG_MASK: u16 = 0xff00;

/// Default maximum payload length accepted for a frame.
pub const DEFAULT_MAX_FRAME_SIZE: u64 = 65_536;

/// Largest configurable frame payload accepted by v0.1 implementations.
pub const MAX_FRAME_PAYLOAD_SIZE: u64 = 16 * 1024 * 1024;

/// Limits applied while reading frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameLimits {
    /// Maximum payload length in bytes.
    pub max_frame_size: u64,
}

impl Default for FrameLimits {
    fn default() -> Self {
        Self {
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
        }
    }
}

/// UK frame type.
///
/// # 1.0 frame type registry
///
/// Frame type values are frozen for 1.0. The allocation rules below are part
/// of the protocol contract; a second implementation must follow them.
///
/// - `0x00` is permanently illegal. It exists only so that an uninitialized
///   or zeroed type byte is rejected instead of misinterpreted.
/// - Assigned ranges: `0x01..=0x05` (connection control), `0x10..=0x12` (TCP
///   relay), `0x20..=0x22` (UDP relay), `0x30..=0x32` (errors).
/// - Reserved ranges — `0x06..=0x0F`, `0x13..=0x1F`, `0x23..=0x2F`,
///   `0x33..=0xEF` — are held for future standard frame types, which are
///   allocated nearest to the range they extend. Implementations must not
///   assign private meanings to reserved values.
/// - `0xF0..=0xFF` is the experimental range. Implementations may use it only
///   by prior bilateral agreement (negotiated out of band, e.g. via SETTINGS);
///   a receiver that has not agreed to a given experimental type must reject
///   it exactly like any other unknown type.
///
/// An unknown frame type is a protocol error: [`TryFrom<u8>`] returns
/// [`ProtocolError::UnknownFrameType`]
/// and the session is terminated (fail closed). There is no "skip and
/// continue" path — silently ignoring unknown types would let a peer smuggle
/// semantics past middleboxes and policy checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    /// Server authentication challenge.
    AuthChallenge = 0x01,
    /// Client authentication response.
    AuthResponse = 0x02,
    /// Connection settings.
    Settings = 0x03,
    /// Ping keepalive.
    Ping = 0x04,
    /// Pong keepalive response.
    Pong = 0x05,
    /// Server mutual authentication acknowledgement (v3.0).
    AuthAck = 0x06,
    /// Traffic-shaping padding frame silently discarded by the receiver (v3.0).
    Padding = 0x07,
    /// Open a TCP flow.
    TcpOpen = 0x10,
    /// TCP flow data.
    TcpData = 0x11,
    /// Close a TCP flow.
    TcpClose = 0x12,
    /// Open a UDP flow.
    UdpOpen = 0x20,
    /// UDP flow data.
    UdpData = 0x21,
    /// Close a UDP flow.
    UdpClose = 0x22,
    /// Generic error.
    Error = 0x30,
    /// Policy denied.
    PolicyDenied = 0x31,
    /// Resource limit exceeded.
    ResourceLimit = 0x32,
}

impl TryFrom<u8> for FrameType {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, ProtocolError> {
        match value {
            0x01 => Ok(Self::AuthChallenge),
            0x02 => Ok(Self::AuthResponse),
            0x03 => Ok(Self::Settings),
            0x04 => Ok(Self::Ping),
            0x05 => Ok(Self::Pong),
            0x06 => Ok(Self::AuthAck),
            0x07 => Ok(Self::Padding),
            0x10 => Ok(Self::TcpOpen),
            0x11 => Ok(Self::TcpData),
            0x12 => Ok(Self::TcpClose),
            0x20 => Ok(Self::UdpOpen),
            0x21 => Ok(Self::UdpData),
            0x22 => Ok(Self::UdpClose),
            0x30 => Ok(Self::Error),
            0x31 => Ok(Self::PolicyDenied),
            0x32 => Ok(Self::ResourceLimit),
            other => Err(ProtocolError::UnknownFrameType(other)),
        }
    }
}

/// Decoded UK frame header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameHeader {
    /// Protocol version. Must be `1`.
    pub version: u8,
    /// Frame type.
    pub frame_type: FrameType,
    /// Frame flags.
    pub flags: u16,
    /// Stream or flow id.
    pub id: u64,
    /// Payload length in bytes.
    pub length: u64,
}

impl FrameHeader {
    /// Maximum wire size of an encoded header: version (1 byte) + frame type
    /// (1 byte) + flags (2 bytes) + two varints (8 bytes each, worst case).
    pub const MAX_ENCODED_LEN: usize = 1 + 1 + 2 + 8 + 8;

    /// Creates a new validated header.
    pub fn new(frame_type: FrameType, flags: u16, id: u64, length: u64) -> ProtocolResult<Self> {
        validate_flags(flags)?;
        varint::encoded_len(id)?;
        varint::encoded_len(length)?;
        Ok(Self {
            version: VERSION,
            frame_type,
            flags,
            id,
            length,
        })
    }

    /// Encodes this header into `dst`.
    pub fn encode(&self, dst: &mut impl BufMut) -> ProtocolResult<()> {
        if self.version != VERSION {
            return Err(ProtocolError::UnsupportedVersion(self.version));
        }
        validate_flags(self.flags)?;
        dst.put_u8(self.version);
        dst.put_u8(self.frame_type as u8);
        dst.put_u16(self.flags);
        varint::encode(self.id, dst)?;
        varint::encode(self.length, dst)?;
        Ok(())
    }

    /// Decodes and validates a frame header.
    pub fn decode(src: &mut impl Buf, limits: FrameLimits) -> ProtocolResult<Self> {
        if src.remaining() < 6 {
            return Err(ProtocolError::Truncated);
        }

        let version = src.get_u8();
        if version != VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }

        let frame_type = FrameType::try_from(src.get_u8())?;
        let flags = src.get_u16();
        validate_flags(flags)?;
        let id = varint::decode(src)?;
        let length = varint::decode(src)?;
        if length > limits.max_frame_size {
            return Err(ProtocolError::OversizedFrame {
                length,
                limit: limits.max_frame_size,
            });
        }

        match frame_type {
            FrameType::AuthAck if length != 32 => {
                return Err(ProtocolError::InvalidFrame(
                    "invalid auth ack frame payload length",
                ));
            }
            FrameType::TcpClose | FrameType::UdpClose if length != 2 => {
                return Err(ProtocolError::InvalidFrame(
                    "invalid close frame payload length",
                ));
            }
            FrameType::TcpOpen if !(7..=262).contains(&length) => {
                return Err(ProtocolError::InvalidFrame(
                    "invalid tcp open frame payload length",
                ));
            }
            FrameType::UdpOpen if !(5..=260).contains(&length) => {
                return Err(ProtocolError::InvalidFrame(
                    "invalid udp open frame payload length",
                ));
            }
            FrameType::Error | FrameType::PolicyDenied | FrameType::ResourceLimit
                if length == 0 || length > 8 =>
            {
                return Err(ProtocolError::InvalidFrame(
                    "invalid status frame payload length",
                ));
            }
            _ => {}
        }

        Ok(Self {
            version,
            frame_type,
            flags,
            id,
            length,
        })
    }
}

/// A complete in-memory UK frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Frame header.
    pub header: FrameHeader,
    /// Frame payload.
    pub payload: Bytes,
}

impl Frame {
    /// Creates a frame and validates that the payload length can be represented.
    pub fn new(frame_type: FrameType, flags: u16, id: u64, payload: Bytes) -> ProtocolResult<Self> {
        let length = u64::try_from(payload.len()).map_err(|_| ProtocolError::InvalidVarint)?;
        let header = FrameHeader::new(frame_type, flags, id, length)?;
        Ok(Self { header, payload })
    }

    /// Encodes the complete frame into an existing buffer.
    pub fn encode_into(&self, dst: &mut impl BufMut) -> ProtocolResult<()> {
        let payload_len =
            u64::try_from(self.payload.len()).map_err(|_| ProtocolError::InvalidVarint)?;
        if self.header.length != payload_len {
            return Err(ProtocolError::InvalidFrame(
                "frame header length does not match payload length",
            ));
        }
        self.header.encode(dst)?;
        dst.put_slice(&self.payload);
        Ok(())
    }

    /// Encodes the complete frame into a new byte buffer.
    pub fn encode(&self) -> ProtocolResult<Bytes> {
        // Pre-size for header + payload so the buffer never reallocates.
        let mut out = BytesMut::with_capacity(FrameHeader::MAX_ENCODED_LEN + self.payload.len());
        self.encode_into(&mut out)?;
        Ok(out.freeze())
    }

    /// Decodes one complete frame from `src`.
    ///
    /// Handles both contiguous and multi-chunk [`Buf`] implementations without
    /// consuming bytes when the frame is truncated or malformed.
    pub fn decode(src: &mut impl Buf, limits: FrameLimits) -> ProtocolResult<Self> {
        let mut header_buf = [0_u8; FrameHeader::MAX_ENCODED_LEN];
        let peek_len = peek_header_bytes(src, &mut header_buf);
        let mut cursor = &header_buf[..peek_len];
        let header = FrameHeader::decode(&mut cursor, limits)?;
        let header_len = peek_len - cursor.len();
        let payload_len =
            usize::try_from(header.length).map_err(|_| ProtocolError::InvalidVarint)?;
        let total_len = header_len
            .checked_add(payload_len)
            .ok_or(ProtocolError::InvalidVarint)?;
        if src.remaining() < total_len {
            return Err(ProtocolError::Truncated);
        }
        src.advance(header_len);
        let payload = src.copy_to_bytes(payload_len);
        Ok(Self { header, payload })
    }
}

/// Peeks up to [`FrameHeader::MAX_ENCODED_LEN`] bytes from `src` across chunk
/// boundaries without advancing `src`.
fn peek_header_bytes(src: &impl Buf, dst: &mut [u8; FrameHeader::MAX_ENCODED_LEN]) -> usize {
    let mut slices = [std::io::IoSlice::new(&[]); FrameHeader::MAX_ENCODED_LEN];
    let count = src.chunks_vectored(&mut slices);
    let mut copied = 0;
    for slice in &slices[..count] {
        let remaining = dst.len() - copied;
        if remaining == 0 {
            break;
        }
        let take = slice.len().min(remaining);
        dst[copied..copied + take].copy_from_slice(&slice[..take]);
        copied += take;
    }
    copied
}

/// Validates a connection-scoped frame type and id.
pub fn validate_connection_frame(frame: &Frame, expected_type: FrameType) -> ProtocolResult<()> {
    if frame.header.frame_type != expected_type {
        return Err(ProtocolError::InvalidFrame(
            "unexpected connection frame type",
        ));
    }
    if frame.header.id != 0 {
        return Err(ProtocolError::InvalidFrame(
            "connection frame id must be zero",
        ));
    }
    Ok(())
}

pub(crate) fn validate_flags(flags: u16) -> ProtocolResult<()> {
    let required = flags & REQUIRED_FLAG_MASK;
    if required == 0 {
        Ok(())
    } else {
        Err(ProtocolError::UnsupportedFlag(required))
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::*;

    #[test]
    fn encodes_known_tcp_data_frame() {
        let frame = Frame::new(FrameType::TcpData, 0, 1, Bytes::from_static(b"abc")).unwrap();
        assert_eq!(
            frame.encode().unwrap().as_ref(),
            &[0x01, 0x11, 0x00, 0x00, 0x01, 0x03, b'a', b'b', b'c']
        );
    }

    #[test]
    fn decodes_known_tcp_data_header() {
        let mut bytes = Bytes::from_static(&[0x01, 0x11, 0x00, 0x00, 0x01, 0x03]);
        let header = FrameHeader::decode(&mut bytes, FrameLimits::default()).unwrap();
        assert_eq!(header.frame_type, FrameType::TcpData);
        assert_eq!(header.id, 1);
        assert_eq!(header.length, 3);
    }

    #[test]
    fn rejects_unknown_required_flag() {
        let mut bytes = Bytes::from_static(&[0x01, 0x11, 0x01, 0x00, 0x01, 0x00]);
        assert_eq!(
            FrameHeader::decode(&mut bytes, FrameLimits::default()),
            Err(ProtocolError::UnsupportedFlag(0x0100))
        );
    }

    #[test]
    fn rejects_encoding_mismatched_payload_length() {
        let mut frame = Frame::new(FrameType::TcpData, 0, 1, Bytes::from_static(b"abc")).unwrap();
        frame.header.length = 2;

        assert_eq!(
            frame.encode(),
            Err(ProtocolError::InvalidFrame(
                "frame header length does not match payload length"
            ))
        );
    }

    #[test]
    fn rejects_oversized_frame() {
        let mut bytes = Bytes::from_static(&[0x01, 0x11, 0x00, 0x00, 0x01, 0x40, 0x41]);
        assert_eq!(
            FrameHeader::decode(&mut bytes, FrameLimits { max_frame_size: 64 }),
            Err(ProtocolError::OversizedFrame {
                length: 65,
                limit: 64
            })
        );
    }

    #[test]
    fn rejects_truncated_frame_payload() {
        let mut bytes = Bytes::from_static(&[0x01, 0x11, 0x00, 0x00, 0x01, 0x03, b'a']);
        assert_eq!(
            Frame::decode(&mut bytes, FrameLimits::default()),
            Err(ProtocolError::Truncated)
        );
        // Non-destructive on truncation (FINDING-04)
        assert_eq!(bytes.len(), 7);
    }

    #[test]
    fn rejects_control_frame_with_invalid_payload_length() {
        // TcpClose with length != 2
        let mut bytes = Bytes::from_static(&[0x01, 0x12, 0x00, 0x00, 0x01, 0x03]);
        assert_eq!(
            FrameHeader::decode(&mut bytes, FrameLimits::default()),
            Err(ProtocolError::InvalidFrame(
                "invalid close frame payload length"
            ))
        );

        // TcpOpen with length < 7 (minimum domain form: type + len + "a" + port + flags = 7)
        for bad_len in [5_u8, 6] {
            let mut bytes = Bytes::from(vec![0x01, 0x10, 0x00, 0x00, 0x01, bad_len]);
            assert_eq!(
                FrameHeader::decode(&mut bytes, FrameLimits::default()),
                Err(ProtocolError::InvalidFrame(
                    "invalid tcp open frame payload length"
                ))
            );
        }
        let mut tcp_open_min = Bytes::from_static(&[0x01, 0x10, 0x00, 0x00, 0x01, 0x07]);
        assert_eq!(
            FrameHeader::decode(&mut tcp_open_min, FrameLimits::default())
                .unwrap()
                .length,
            7
        );

        // UdpOpen with length < 5 (minimum domain form: type + len + "a" + port = 5)
        for bad_len in [3_u8, 4] {
            let mut bytes = Bytes::from(vec![0x01, 0x20, 0x00, 0x00, 0x01, bad_len]);
            assert_eq!(
                FrameHeader::decode(&mut bytes, FrameLimits::default()),
                Err(ProtocolError::InvalidFrame(
                    "invalid udp open frame payload length"
                ))
            );
        }
        let mut udp_open_min = Bytes::from_static(&[0x01, 0x20, 0x00, 0x00, 0x01, 0x05]);
        assert_eq!(
            FrameHeader::decode(&mut udp_open_min, FrameLimits::default())
                .unwrap()
                .length,
            5
        );

        // Error with length == 0
        let mut bytes = Bytes::from_static(&[0x01, 0x30, 0x00, 0x00, 0x00, 0x00]);
        assert_eq!(
            FrameHeader::decode(&mut bytes, FrameLimits::default()),
            Err(ProtocolError::InvalidFrame(
                "invalid status frame payload length"
            ))
        );
    }

    #[test]
    fn frame_header_decode_preserves_buffer_on_truncated_header() {
        // Less than 6 bytes must return Truncated without consuming bytes (FINDING-17).
        let mut bytes4 = Bytes::from_static(&[0x01, 0x11, 0x00, 0x00]);
        assert_eq!(
            FrameHeader::decode(&mut bytes4, FrameLimits::default()),
            Err(ProtocolError::Truncated)
        );
        assert_eq!(bytes4.len(), 4);

        let mut bytes5 = Bytes::from_static(&[0x01, 0x11, 0x00, 0x00, 0x01]);
        assert_eq!(
            FrameHeader::decode(&mut bytes5, FrameLimits::default()),
            Err(ProtocolError::Truncated)
        );
        assert_eq!(bytes5.len(), 5);
    }

    #[test]
    fn accepts_connection_frame_with_zero_id() {
        let frame = Frame::new(FrameType::Settings, 0, 0, Bytes::new()).unwrap();

        assert_eq!(
            validate_connection_frame(&frame, FrameType::Settings),
            Ok(())
        );
    }

    #[test]
    fn rejects_connection_frame_with_nonzero_id() {
        let frame = Frame::new(FrameType::Settings, 0, 7, Bytes::new()).unwrap();

        assert_eq!(
            validate_connection_frame(&frame, FrameType::Settings),
            Err(ProtocolError::InvalidFrame(
                "connection frame id must be zero"
            ))
        );
    }

    #[test]
    fn rejects_unexpected_connection_frame_type() {
        let frame = Frame::new(FrameType::Ping, 0, 0, Bytes::new()).unwrap();

        assert_eq!(
            validate_connection_frame(&frame, FrameType::Settings),
            Err(ProtocolError::InvalidFrame(
                "unexpected connection frame type"
            ))
        );
    }

    #[test]
    fn rejects_non_minimal_varint_in_frame_header() {
        // Non-minimal encoding of id = 1 as 2 bytes (0x40, 0x01)
        let mut bytes = Bytes::from_static(&[0x01, 0x11, 0x00, 0x00, 0x40, 0x01, 0x00]);
        assert_eq!(
            FrameHeader::decode(&mut bytes, FrameLimits::default()),
            Err(ProtocolError::InvalidVarint)
        );

        // Non-minimal encoding of length = 1 as 2 bytes (0x40, 0x01)
        let mut bytes = Bytes::from_static(&[0x01, 0x11, 0x00, 0x00, 0x01, 0x40, 0x01]);
        assert_eq!(
            FrameHeader::decode(&mut bytes, FrameLimits::default()),
            Err(ProtocolError::InvalidVarint)
        );
    }

    #[test]
    fn validates_v3_auth_ack_and_padding_frames() {
        // AuthAck (0x06) accepts exact 32-byte payload and rejects 0, 31, 33.
        let mut ack_ok = Bytes::from_static(&[0x01, 0x06, 0x00, 0x00, 0x00, 32]);
        let hdr = FrameHeader::decode(&mut ack_ok, FrameLimits::default()).unwrap();
        assert_eq!(hdr.frame_type, FrameType::AuthAck);
        assert_eq!(hdr.length, 32);

        for bad_len in [0_u8, 31, 33] {
            let mut bad = Bytes::from(vec![0x01, 0x06, 0x00, 0x00, 0x00, bad_len]);
            assert_eq!(
                FrameHeader::decode(&mut bad, FrameLimits::default()),
                Err(ProtocolError::InvalidFrame(
                    "invalid auth ack frame payload length"
                ))
            );
        }

        let ack_frame =
            Frame::new(FrameType::AuthAck, 0, 0, Bytes::from(vec![0xaa_u8; 32])).unwrap();
        assert_eq!(
            validate_connection_frame(&ack_frame, FrameType::AuthAck),
            Ok(())
        );
        let ack_nonzero =
            Frame::new(FrameType::AuthAck, 0, 1, Bytes::from(vec![0xaa_u8; 32])).unwrap();
        assert_eq!(
            validate_connection_frame(&ack_nonzero, FrameType::AuthAck),
            Err(ProtocolError::InvalidFrame(
                "connection frame id must be zero"
            ))
        );

        // Padding (0x07) decodes and requires connection id == 0.
        let pad_frame =
            Frame::new(FrameType::Padding, 0, 0, Bytes::from(vec![0x55_u8; 64])).unwrap();
        let mut encoded = pad_frame.encode().unwrap();
        let decoded = Frame::decode(&mut encoded, FrameLimits::default()).unwrap();
        assert_eq!(decoded, pad_frame);
        assert_eq!(
            validate_connection_frame(&decoded, FrameType::Padding),
            Ok(())
        );

        let pad_nonzero = Frame::new(FrameType::Padding, 0, 3, Bytes::from_static(b"pad")).unwrap();
        assert_eq!(
            validate_connection_frame(&pad_nonzero, FrameType::Padding),
            Err(ProtocolError::InvalidFrame(
                "connection frame id must be zero"
            ))
        );
    }

    #[test]
    fn frame_decode_handles_non_contiguous_chained_buf() {
        // Use a multi-byte varint flow_id (1000 -> 2 bytes) and payload length (70 -> 2 bytes)
        // so the frame header is 8 bytes long and split across multiple chunks.
        let payload = Bytes::from(vec![0x5a_u8; 70]);
        let frame = Frame::new(FrameType::TcpData, 0, 1000, payload).unwrap();
        let wire = frame.encode().unwrap();

        // Split the 8-byte header across 4 chunks (including mid-varint splits)
        // and the payload across 2 more chunks.
        let mut chained = wire
            .slice(0..2)
            .chain(wire.slice(2..5))
            .chain(wire.slice(5..7))
            .chain(wire.slice(7..15))
            .chain(wire.slice(15..));

        let decoded = Frame::decode(&mut chained, FrameLimits::default()).unwrap();
        assert_eq!(decoded, frame);
        assert!(!chained.has_remaining());
    }

    #[test]
    fn frame_decode_non_contiguous_truncation_leaves_buf_intact() {
        let frame =
            Frame::new(FrameType::TcpData, 0, 1000, Bytes::from(vec![0x33_u8; 32])).unwrap();
        let wire = frame.encode().unwrap();
        // Provide complete 7-byte header across 3 chunks, but truncate payload.
        let truncated = wire.slice(..20);
        let mut chained = truncated
            .slice(0..2)
            .chain(truncated.slice(2..5))
            .chain(truncated.slice(5..));
        let initial_remaining = chained.remaining();

        assert_eq!(
            Frame::decode(&mut chained, FrameLimits::default()),
            Err(ProtocolError::Truncated)
        );
        assert_eq!(
            chained.remaining(),
            initial_remaining,
            "truncated non-contiguous decode must not consume any bytes"
        );
    }
}
