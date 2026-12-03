//! Zigbee APS, ZDO, and ZCL Layers:
//! - APS Header, Delivery Modes (`Unicast`, `Broadcast`, `Group`), and APS ACK builder/parser
//! - Zigbee 3.0 Trust Center Link Key (`ZigBeeAlliance09`), AES-MMO Key-Transport Key derivation,
//!   and APS-encrypted `Transport-Key` command builder/parser
//! - ZDO `Device_annce` (`0x0013`), `Active_EP_req` (`0x0005`), `Simple_Desc_req` (`0x0004`)
//! - ZCL Header (defaulting to `disable_default_response = true` to cut airtime ~40%)
//! - ZCL `OnOff` (`0x0006`), `LevelControl` (`0x0008`), `Groups` (`0x0004`),
//!   `ConfigureReporting` (`0x06`, with `0xFFFF` disable support), and `ReportAttributes` (`0x0A`)

use std::sync::OnceLock;

use ieee802154_core::aes_ccm::{
    ccm_star_decrypt, ccm_star_encrypt, Aes128, CcmError, SecurityLevel,
};

use crate::nwk::{build_zigbee_nonce, NwkAuxSecHeader, NwkError, ZigbeeKeyType};

/// Zigbee 3.0 Well-Known Global Trust Center Link Key (`"ZigBeeAlliance09"`).
pub const ZIGBEE_ALLIANCE_09_KEY: [u8; 16] = *b"ZigBeeAlliance09";

/// Zigbee Device Profile (ZDO) Profile ID (`0x0000`).
pub const PROFILE_ZDO: u16 = 0x0000;
/// Zigbee Home Automation (HA) Profile ID (`0x0104`).
pub const PROFILE_HA: u16 = 0x0104;

/// APS Command ID: Transport-Key (`0x05`).
pub const APS_CMD_TRANSPORT_KEY: u8 = 0x05;
/// APS Transport-Key Key Type: Standard Network Key (`0x01`).
pub const TRANSPORT_KEY_TYPE_STANDARD_NWK: u8 = 0x01;

/// ZDO Cluster ID: Simple_Desc_req (`0x0004`).
pub const ZDO_SIMPLE_DESC_REQ: u16 = 0x0004;
/// ZDO Cluster ID: Active_EP_req (`0x0005`).
pub const ZDO_ACTIVE_EP_REQ: u16 = 0x0005;
/// ZDO Cluster ID: Device_annce (`0x0013`).
pub const ZDO_DEVICE_ANNCE: u16 = 0x0013;

/// ZCL Cluster ID: Groups (`0x0004`).
pub const CLUSTER_GROUPS: u16 = 0x0004;
/// ZCL Cluster ID: On/Off (`0x0006`).
pub const CLUSTER_ON_OFF: u16 = 0x0006;
/// ZCL Cluster ID: Level Control (`0x0008`).
pub const CLUSTER_LEVEL_CONTROL: u16 = 0x0008;

/// ZCL Global Command: Configure Reporting (`0x06`).
pub const ZCL_CMD_CONFIGURE_REPORTING: u8 = 0x06;
/// ZCL Global Command: Report Attributes (`0x0A`).
pub const ZCL_CMD_REPORT_ATTRIBUTES: u8 = 0x0A;

/// ZCL ConfigureReporting `max_interval` sentinel (`0xFFFF`) to disable periodic reporting
/// and silence chatty plugs/sensors.
pub const REPORTING_DISABLED_INTERVAL: u16 = 0xFFFF;

/// ZCL Data Type IDs commonly used in reporting.
pub const ZCL_TYPE_BOOL: u8 = 0x10;
pub const ZCL_TYPE_UINT8: u8 = 0x20;
pub const ZCL_TYPE_UINT16: u8 = 0x21;
pub const ZCL_TYPE_UINT32: u8 = 0x23;
pub const ZCL_TYPE_INT8: u8 = 0x28;
pub const ZCL_TYPE_INT16: u8 = 0x29;
pub const ZCL_TYPE_INT32: u8 = 0x2B;

/// Errors returned by APS, ZDO, or ZCL encoding/decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApsZclError {
    TooShort,
    InvalidFrameType(u8),
    InvalidFrameControl,
    InvalidDeliveryMode(u8),
    InvalidCommand(u8),
    UnsupportedDataType(u8),
    UnsupportedExtendedHeader,
    SecurityNotEnabled,
    MissingSourceIeee,
    Nwk(NwkError),
    Crypto(CcmError),
}

impl From<NwkError> for ApsZclError {
    fn from(e: NwkError) -> Self {
        Self::Nwk(e)
    }
}

impl From<CcmError> for ApsZclError {
    fn from(e: CcmError) -> Self {
        Self::Crypto(e)
    }
}

/// APS Frame Type (FCF bits 0..2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ApsFrameType {
    Data = 0,
    Command = 1,
    Ack = 2,
    InterPan = 3,
}

impl ApsFrameType {
    pub const fn from_u8(v: u8) -> Result<Self, ApsZclError> {
        match v & 0x03 {
            0 => Ok(Self::Data),
            1 => Ok(Self::Command),
            2 => Ok(Self::Ack),
            3 => Ok(Self::InterPan),
            other => Err(ApsZclError::InvalidFrameType(other)),
        }
    }
}

/// APS Delivery Mode (FCF bits 2..4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ApsDeliveryMode {
    Unicast = 0,
    Broadcast = 2,
    Group = 3,
}

impl ApsDeliveryMode {
    pub const fn from_u8(v: u8) -> Result<Self, ApsZclError> {
        match v & 0x03 {
            0 => Ok(Self::Unicast),
            2 => Ok(Self::Broadcast),
            3 => Ok(Self::Group),
            other => Err(ApsZclError::InvalidDeliveryMode(other)),
        }
    }
}

/// Zigbee APS Frame Header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApsHeader {
    pub frame_type: ApsFrameType,
    pub delivery_mode: ApsDeliveryMode,
    pub ack_format: bool,
    pub security: bool,
    pub ack_request: bool,
    pub extended_header: bool,
    pub dst_endpoint: Option<u8>,
    pub group_id: Option<u16>,
    pub cluster_id: Option<u16>,
    pub profile_id: Option<u16>,
    pub src_endpoint: Option<u8>,
    pub aps_counter: u8,
}

impl ApsHeader {
    /// Create a Unicast APS Data header for Zigbee Home Automation (`0x0104`).
    pub const fn unicast_ha(
        dst_endpoint: u8,
        src_endpoint: u8,
        cluster_id: u16,
        aps_counter: u8,
        ack_request: bool,
    ) -> Self {
        Self {
            frame_type: ApsFrameType::Data,
            delivery_mode: ApsDeliveryMode::Unicast,
            ack_format: false,
            security: false,
            ack_request,
            extended_header: false,
            dst_endpoint: Some(dst_endpoint),
            group_id: None,
            cluster_id: Some(cluster_id),
            profile_id: Some(PROFILE_HA),
            src_endpoint: Some(src_endpoint),
            aps_counter,
        }
    }

    /// Create an APS Groupcast Data header for Zigbee Home Automation (`0x0104`).
    ///
    /// Groupcasts never request APS ACKs (`ack_request = false`) and omit `dst_endpoint`.
    pub const fn groupcast_ha(
        group_id: u16,
        src_endpoint: u8,
        cluster_id: u16,
        aps_counter: u8,
    ) -> Self {
        Self {
            frame_type: ApsFrameType::Data,
            delivery_mode: ApsDeliveryMode::Group,
            ack_format: false,
            security: false,
            ack_request: false,
            extended_header: false,
            dst_endpoint: None,
            group_id: Some(group_id),
            cluster_id: Some(cluster_id),
            profile_id: Some(PROFILE_HA),
            src_endpoint: Some(src_endpoint),
            aps_counter,
        }
    }

    /// Create a ZDO (`profile_id = 0x0000`, `src_ep = 0`, `dst_ep = 0`) APS Data header.
    pub const fn zdo(
        delivery_mode: ApsDeliveryMode,
        cluster_id: u16,
        aps_counter: u8,
        ack_request: bool,
    ) -> Self {
        Self {
            frame_type: ApsFrameType::Data,
            delivery_mode,
            ack_format: false,
            security: false,
            ack_request,
            extended_header: false,
            dst_endpoint: Some(0),
            group_id: None,
            cluster_id: Some(cluster_id),
            profile_id: Some(PROFILE_ZDO),
            src_endpoint: Some(0),
            aps_counter,
        }
    }

    /// Create an APS Command header (e.g., for `Transport-Key`).
    pub const fn command(aps_counter: u8, security: bool, ack_request: bool) -> Self {
        Self {
            frame_type: ApsFrameType::Command,
            delivery_mode: ApsDeliveryMode::Unicast,
            ack_format: false,
            security,
            ack_request,
            extended_header: false,
            dst_endpoint: None,
            group_id: None,
            cluster_id: None,
            profile_id: None,
            src_endpoint: None,
            aps_counter,
        }
    }

    /// Encode the 1-byte APS Frame Control Field.
    pub const fn frame_control_byte(&self) -> u8 {
        (self.frame_type as u8)
            | ((self.delivery_mode as u8) << 2)
            | ((self.ack_format as u8) << 4)
            | ((self.security as u8) << 5)
            | ((self.ack_request as u8) << 6)
            | ((self.extended_header as u8) << 7)
    }

    /// Encode the APS header into `buf` (needs at most 9 bytes for Groupcast, 8 for Unicast),
    /// returning the number of bytes written.
    pub fn encode_into(&self, buf: &mut [u8]) -> usize {
        buf[0] = self.frame_control_byte();
        let mut pos = 1;

        match self.frame_type {
            ApsFrameType::Data => {
                if self.delivery_mode == ApsDeliveryMode::Group {
                    buf[pos..pos + 2].copy_from_slice(&self.group_id.unwrap_or(0).to_le_bytes());
                    pos += 2;
                } else {
                    buf[pos] = self.dst_endpoint.unwrap_or(0);
                    pos += 1;
                }
                buf[pos..pos + 2].copy_from_slice(&self.cluster_id.unwrap_or(0).to_le_bytes());
                pos += 2;
                buf[pos..pos + 2]
                    .copy_from_slice(&self.profile_id.unwrap_or(PROFILE_HA).to_le_bytes());
                pos += 2;
                buf[pos] = self.src_endpoint.unwrap_or(0);
                pos += 1;
            }
            ApsFrameType::Ack => {
                if !self.ack_format {
                    buf[pos] = self.dst_endpoint.unwrap_or(0);
                    pos += 1;
                    buf[pos..pos + 2].copy_from_slice(&self.cluster_id.unwrap_or(0).to_le_bytes());
                    pos += 2;
                    buf[pos..pos + 2]
                        .copy_from_slice(&self.profile_id.unwrap_or(PROFILE_HA).to_le_bytes());
                    pos += 2;
                    buf[pos] = self.src_endpoint.unwrap_or(0);
                    pos += 1;
                }
            }
            ApsFrameType::Command | ApsFrameType::InterPan => {}
        }

        buf[pos] = self.aps_counter;
        pos += 1;
        pos
    }

    /// Encode the APS header into bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = [0u8; 9];
        let len = self.encode_into(&mut buf);
        buf[..len].to_vec()
    }

    /// Parse an APS header from `bytes`, returning `(header, bytes_consumed)`.
    pub fn parse(bytes: &[u8]) -> Result<(Self, usize), ApsZclError> {
        if bytes.len() < 2 {
            return Err(ApsZclError::TooShort);
        }
        let fc = bytes[0];
        let frame_type = ApsFrameType::from_u8(fc & 0x03)?;
        let delivery_mode = ApsDeliveryMode::from_u8((fc >> 2) & 0x03)?;
        let ack_format = (fc & (1 << 4)) != 0;
        let security = (fc & (1 << 5)) != 0;
        let ack_request = (fc & (1 << 6)) != 0;
        let extended_header = (fc & (1 << 7)) != 0;
        if extended_header {
            return Err(ApsZclError::UnsupportedExtendedHeader);
        }
        let mut pos = 1;

        let mut dst_endpoint = None;
        let mut group_id = None;
        let mut cluster_id = None;
        let mut profile_id = None;
        let mut src_endpoint = None;

        match frame_type {
            ApsFrameType::Data => {
                if delivery_mode == ApsDeliveryMode::Group {
                    if bytes.len() < pos + 7 {
                        return Err(ApsZclError::TooShort);
                    }
                    group_id = Some(u16::from_le_bytes([bytes[pos], bytes[pos + 1]]));
                    pos += 2;
                } else {
                    if bytes.len() < pos + 6 {
                        return Err(ApsZclError::TooShort);
                    }
                    dst_endpoint = Some(bytes[pos]);
                    pos += 1;
                }
                cluster_id = Some(u16::from_le_bytes([bytes[pos], bytes[pos + 1]]));
                pos += 2;
                profile_id = Some(u16::from_le_bytes([bytes[pos], bytes[pos + 1]]));
                pos += 2;
                src_endpoint = Some(bytes[pos]);
                pos += 1;
            }
            ApsFrameType::Ack => {
                if !ack_format {
                    if bytes.len() < pos + 6 {
                        return Err(ApsZclError::TooShort);
                    }
                    dst_endpoint = Some(bytes[pos]);
                    pos += 1;
                    cluster_id = Some(u16::from_le_bytes([bytes[pos], bytes[pos + 1]]));
                    pos += 2;
                    profile_id = Some(u16::from_le_bytes([bytes[pos], bytes[pos + 1]]));
                    pos += 2;
                    src_endpoint = Some(bytes[pos]);
                    pos += 1;
                }
            }
            ApsFrameType::Command | ApsFrameType::InterPan => {}
        }

        if bytes.len() < pos + 1 {
            return Err(ApsZclError::TooShort);
        }
        let aps_counter = bytes[pos];
        pos += 1;

        Ok((
            Self {
                frame_type,
                delivery_mode,
                ack_format,
                security,
                ack_request,
                extended_header,
                dst_endpoint,
                group_id,
                cluster_id,
                profile_id,
                src_endpoint,
                aps_counter,
            },
            pos,
        ))
    }
}

/// Build an APS Acknowledgment frame into `buf` (max 8 bytes) without heap allocation,
/// returning the number of bytes written.
pub fn build_aps_ack_into(received: &ApsHeader, buf: &mut [u8]) -> usize {
    let ack = match received.frame_type {
        ApsFrameType::Data => ApsHeader {
            frame_type: ApsFrameType::Ack,
            delivery_mode: ApsDeliveryMode::Unicast,
            ack_format: false,
            security: false,
            ack_request: false,
            extended_header: false,
            dst_endpoint: received.src_endpoint,
            group_id: None,
            cluster_id: received.cluster_id,
            profile_id: received.profile_id,
            src_endpoint: received.dst_endpoint,
            aps_counter: received.aps_counter,
        },
        _ => ApsHeader {
            frame_type: ApsFrameType::Ack,
            delivery_mode: ApsDeliveryMode::Unicast,
            ack_format: true,
            security: false,
            ack_request: false,
            extended_header: false,
            dst_endpoint: None,
            group_id: None,
            cluster_id: None,
            profile_id: None,
            src_endpoint: None,
            aps_counter: received.aps_counter,
        },
    };
    ack.encode_into(buf)
}

/// Build an APS Acknowledgment frame in response to a received APS Data or Command header.
pub fn build_aps_ack(received: &ApsHeader) -> Vec<u8> {
    let mut buf = [0u8; 8];
    let len = build_aps_ack_into(received, &mut buf);
    buf[..len].to_vec()
}

/// Parse an APS ACK frame and return its [`ApsHeader`] (verifying `frame_type == ApsFrameType::Ack`).
pub fn parse_aps_ack(bytes: &[u8]) -> Result<ApsHeader, ApsZclError> {
    let (hdr, _) = ApsHeader::parse(bytes)?;
    if hdr.frame_type != ApsFrameType::Ack {
        return Err(ApsZclError::InvalidFrameType(hdr.frame_type as u8));
    }
    Ok(hdr)
}

#[inline]
fn aes_mmo_compress(hash: &mut [u8; 16], block: &[u8; 16]) {
    let aes = Aes128::new(hash);
    let mut encrypted = *block;
    aes.encrypt_block(&mut encrypted);
    for i in 0..16 {
        hash[i] = encrypted[i] ^ block[i];
    }
}

/// Zigbee Matyas-Meyer-Oseas (AES-MMO) 128-bit cryptographic hash (Zigbee PRO Annex B.6).
///
/// Streams 16-byte stack blocks with zero heap allocations, supporting both `< 8192`-byte
/// (16-bit length trailer) and `>= 8192`-byte (32-bit length + 2-byte zero trailer) inputs.
pub fn aes_mmo_hash(data: &[u8]) -> [u8; 16] {
    let mut hash = [0u8; 16];
    let mut chunks = data.chunks_exact(16);
    for chunk in &mut chunks {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        aes_mmo_compress(&mut hash, &block);
    }

    let rem = chunks.remainder();
    let mut block = [0u8; 16];
    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] = 0x80;
    let used = rem.len() + 1;

    let bit_len = (data.len() as u64) * 8;
    if bit_len < 0x1_0000 {
        if used > 14 {
            aes_mmo_compress(&mut hash, &block);
            block = [0u8; 16];
        }
        block[14..16].copy_from_slice(&(bit_len as u16).to_be_bytes());
        aes_mmo_compress(&mut hash, &block);
    } else {
        if used > 10 {
            aes_mmo_compress(&mut hash, &block);
            block = [0u8; 16];
        }
        block[10..14].copy_from_slice(&(bit_len as u32).to_be_bytes());
        aes_mmo_compress(&mut hash, &block);
    }
    hash
}

static ZIGBEE_ALLIANCE_09_KTK: OnceLock<[u8; 16]> = OnceLock::new();

/// Return the cached Key-Transport Key derived from [`ZIGBEE_ALLIANCE_09_KEY`].
pub fn zigbee_alliance_09_key_transport_key() -> &'static [u8; 16] {
    ZIGBEE_ALLIANCE_09_KTK.get_or_init(|| derive_key_transport_key(&ZIGBEE_ALLIANCE_09_KEY))
}

/// Derive the Zigbee Key-Transport Key from a Trust Center Link Key via
/// `HMAC-AES-MMO(tc_link_key, 0x00)` (Zigbee PRO §4.5.1.1.2).
pub fn derive_key_transport_key(tc_link_key: &[u8; 16]) -> [u8; 16] {
    let mut inner_input = [0u8; 17];
    let mut outer_input = [0u8; 32];
    for i in 0..16 {
        inner_input[i] = tc_link_key[i] ^ 0x36;
        outer_input[i] = tc_link_key[i] ^ 0x5C;
    }
    inner_input[16] = 0x00;
    let inner_hash = aes_mmo_hash(&inner_input);
    outer_input[16..32].copy_from_slice(&inner_hash);
    aes_mmo_hash(&outer_input)
}

#[inline]
fn resolve_key_transport_key(tc_link_key: &[u8; 16]) -> [u8; 16] {
    if tc_link_key == &ZIGBEE_ALLIANCE_09_KEY {
        *zigbee_alliance_09_key_transport_key()
    } else {
        derive_key_transport_key(tc_link_key)
    }
}

/// Payload of a Zigbee APS `Transport-Key` (`0x05`) Standard Network Key command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportKeyCommand {
    pub network_key: [u8; 16],
    pub key_seq_num: u8,
    pub dst_ieee: u64,
    pub src_ieee: u64,
}

impl TransportKeyCommand {
    /// Encode the 35-byte plaintext `Transport-Key` command payload.
    pub fn encode(&self) -> [u8; 35] {
        let mut out = [0u8; 35];
        out[0] = APS_CMD_TRANSPORT_KEY;
        out[1] = TRANSPORT_KEY_TYPE_STANDARD_NWK;
        out[2..18].copy_from_slice(&self.network_key);
        out[18] = self.key_seq_num;
        out[19..27].copy_from_slice(&self.dst_ieee.to_le_bytes());
        out[27..35].copy_from_slice(&self.src_ieee.to_le_bytes());
        out
    }

    /// Parse a 35-byte plaintext `Transport-Key` command payload.
    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 35 {
            return Err(ApsZclError::TooShort);
        }
        if bytes[0] != APS_CMD_TRANSPORT_KEY {
            return Err(ApsZclError::InvalidCommand(bytes[0]));
        }
        if bytes[1] != TRANSPORT_KEY_TYPE_STANDARD_NWK {
            return Err(ApsZclError::InvalidCommand(bytes[1]));
        }
        let mut network_key = [0u8; 16];
        network_key.copy_from_slice(&bytes[2..18]);
        let key_seq_num = bytes[18];
        let mut dst = [0u8; 8];
        dst.copy_from_slice(&bytes[19..27]);
        let mut src = [0u8; 8];
        src.copy_from_slice(&bytes[27..35]);
        Ok(Self {
            network_key,
            key_seq_num,
            dst_ieee: u64::from_le_bytes(dst),
            src_ieee: u64::from_le_bytes(src),
        })
    }
}

/// Build an APS-encrypted `Transport-Key` command frame using CCM* and the Trust Center Link Key
/// (e.g., [`ZIGBEE_ALLIANCE_09_KEY`]).
pub fn build_transport_key_aps(
    cmd: &TransportKeyCommand,
    aps_counter: u8,
    aps_frame_counter: u32,
    tc_link_key: &[u8; 16],
) -> Result<Vec<u8>, ApsZclError> {
    let aps_hdr = ApsHeader::command(aps_counter, true, true);
    let mut aps_hdr_buf = [0u8; 9];
    let aps_hdr_len = aps_hdr.encode_into(&mut aps_hdr_buf);

    let aux = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::KeyTransportKey,
        extended_nonce: true,
        frame_counter: aps_frame_counter,
        source_ieee: Some(cmd.src_ieee),
        key_seq_num: None,
    };
    let mut aux_crypto_buf = [0u8; 14];
    let aux_len = aux.encode_into(aux.sec_ctrl_crypto(), &mut aux_crypto_buf);

    let aad_len = aps_hdr_len + aux_len;
    let mut aad = [0u8; 23];
    aad[..aps_hdr_len].copy_from_slice(&aps_hdr_buf[..aps_hdr_len]);
    aad[aps_hdr_len..aad_len].copy_from_slice(&aux_crypto_buf[..aux_len]);

    let key_transport_key = resolve_key_transport_key(tc_link_key);
    let nonce = build_zigbee_nonce(cmd.src_ieee, aps_frame_counter, aux.sec_ctrl_crypto());

    let mut payload = cmd.encode();
    let mut mic = [0u8; 4];
    ccm_star_encrypt(
        &key_transport_key,
        &nonce,
        &aad[..aad_len],
        &mut payload,
        SecurityLevel::EncMic32,
        &mut mic,
    )?;

    let mut out = Vec::with_capacity(aad_len + payload.len() + 4);
    out.extend_from_slice(&aps_hdr_buf[..aps_hdr_len]);
    out.push(aux.sec_ctrl_wire());
    out.extend_from_slice(&aux_crypto_buf[1..aux_len]);
    out.extend_from_slice(&payload);
    out.extend_from_slice(&mic);
    Ok(out)
}

/// Decrypt and parse an APS-encrypted `Transport-Key` command frame using the Trust Center Link Key.
pub fn parse_transport_key_aps(
    bytes: &[u8],
    tc_link_key: &[u8; 16],
    fallback_tc_ieee: Option<u64>,
) -> Result<(ApsHeader, u32, TransportKeyCommand), ApsZclError> {
    let (aps_hdr, hdr_len) = ApsHeader::parse(bytes)?;
    if aps_hdr.frame_type != ApsFrameType::Command {
        return Err(ApsZclError::InvalidFrameType(aps_hdr.frame_type as u8));
    }
    if !aps_hdr.security {
        return Err(ApsZclError::SecurityNotEnabled);
    }
    let (aux, aux_len) = NwkAuxSecHeader::parse(&bytes[hdr_len..])?;
    let body_start = hdr_len + aux_len;
    if bytes.len() < body_start + 4 {
        return Err(ApsZclError::TooShort);
    }
    let mic_start = bytes.len() - 4;
    let mut plaintext = bytes[body_start..mic_start].to_vec();
    let mic = &bytes[mic_start..];

    let src_ieee = aux
        .source_ieee
        .or(fallback_tc_ieee)
        .ok_or(ApsZclError::MissingSourceIeee)?;

    let mut aux_crypto_buf = [0u8; 14];
    let aux_crypto_len = aux.encode_into(aux.sec_ctrl_crypto(), &mut aux_crypto_buf);
    let aad_len = hdr_len + aux_crypto_len;
    let mut aad = [0u8; 23];
    aad[..hdr_len].copy_from_slice(&bytes[..hdr_len]);
    aad[hdr_len..aad_len].copy_from_slice(&aux_crypto_buf[..aux_crypto_len]);

    let key_transport_key = resolve_key_transport_key(tc_link_key);
    let nonce = build_zigbee_nonce(src_ieee, aux.frame_counter, aux.sec_ctrl_crypto());

    ccm_star_decrypt(
        &key_transport_key,
        &nonce,
        &aad[..aad_len],
        &mut plaintext,
        mic,
        SecurityLevel::EncMic32,
    )?;

    let cmd = TransportKeyCommand::parse(&plaintext)?;
    Ok((aps_hdr, aux.frame_counter, cmd))
}

/// ZDO `Device_annce` (`0x0013`) payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceAnnce {
    pub tsn: u8,
    pub nwk_addr: u16,
    pub ieee_addr: u64,
    pub capability: u8,
}

impl DeviceAnnce {
    /// True if the device is a Full-Function Device (router-capable).
    pub const fn is_ffd(&self) -> bool {
        (self.capability & (1 << 1)) != 0
    }

    /// True if the device is mains-powered.
    pub const fn is_mains_powered(&self) -> bool {
        (self.capability & (1 << 2)) != 0
    }

    /// True if the device keeps its receiver on when idle (non-sleepy).
    pub const fn rx_on_when_idle(&self) -> bool {
        (self.capability & (1 << 3)) != 0
    }

    pub fn encode(&self) -> [u8; 12] {
        let mut out = [0u8; 12];
        out[0] = self.tsn;
        out[1..3].copy_from_slice(&self.nwk_addr.to_le_bytes());
        out[3..11].copy_from_slice(&self.ieee_addr.to_le_bytes());
        out[11] = self.capability;
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 12 {
            return Err(ApsZclError::TooShort);
        }
        let tsn = bytes[0];
        let nwk_addr = u16::from_le_bytes([bytes[1], bytes[2]]);
        let mut ieee = [0u8; 8];
        ieee.copy_from_slice(&bytes[3..11]);
        let capability = bytes[11];
        Ok(Self {
            tsn,
            nwk_addr,
            ieee_addr: u64::from_le_bytes(ieee),
            capability,
        })
    }
}

/// Build a ZDO `Active_EP_req` (`0x0005`) payload.
pub fn build_active_ep_req(tsn: u8, nwk_addr_of_interest: u16) -> [u8; 3] {
    let addr = nwk_addr_of_interest.to_le_bytes();
    [tsn, addr[0], addr[1]]
}

/// Parse a ZDO `Active_EP_req` (`0x0005`) payload -> `(tsn, nwk_addr_of_interest)`.
pub fn parse_active_ep_req(bytes: &[u8]) -> Result<(u8, u16), ApsZclError> {
    if bytes.len() < 3 {
        return Err(ApsZclError::TooShort);
    }
    Ok((bytes[0], u16::from_le_bytes([bytes[1], bytes[2]])))
}

/// Build a ZDO `Simple_Desc_req` (`0x0004`) payload.
pub fn build_simple_desc_req(tsn: u8, nwk_addr_of_interest: u16, endpoint: u8) -> [u8; 4] {
    let addr = nwk_addr_of_interest.to_le_bytes();
    [tsn, addr[0], addr[1], endpoint]
}

/// Parse a ZDO `Simple_Desc_req` (`0x0004`) payload -> `(tsn, nwk_addr_of_interest, endpoint)`.
pub fn parse_simple_desc_req(bytes: &[u8]) -> Result<(u8, u16, u8), ApsZclError> {
    if bytes.len() < 4 {
        return Err(ApsZclError::TooShort);
    }
    Ok((bytes[0], u16::from_le_bytes([bytes[1], bytes[2]]), bytes[3]))
}

/// ZCL Frame Type (bits 0..2 of ZCL Frame Control).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ZclFrameType {
    Global = 0,
    ClusterSpecific = 1,
}

/// ZCL Direction (bit 3 of ZCL Frame Control).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ZclDirection {
    ClientToServer = 0,
    ServerToClient = 1,
}

/// Zigbee Cluster Library (ZCL) Frame Header.
///
/// Constructors set `disable_default_response: true` by default to eliminate unnecessary
/// Default Response frames and cut Zigbee airtime by ~40%.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZclHeader {
    pub frame_type: ZclFrameType,
    pub manufacturer_code: Option<u16>,
    pub direction: ZclDirection,
    pub disable_default_response: bool,
    pub tsn: u8,
    pub cmd_id: u8,
}

impl ZclHeader {
    /// Create a Cluster-Specific Client-to-Server ZCL header with `disable_default_response = true`.
    pub const fn cluster_cmd(tsn: u8, cmd_id: u8) -> Self {
        Self {
            frame_type: ZclFrameType::ClusterSpecific,
            manufacturer_code: None,
            direction: ZclDirection::ClientToServer,
            disable_default_response: true,
            tsn,
            cmd_id,
        }
    }

    /// Create a Global Client-to-Server ZCL header with `disable_default_response = true`.
    pub const fn global_cmd(tsn: u8, cmd_id: u8) -> Self {
        Self {
            frame_type: ZclFrameType::Global,
            manufacturer_code: None,
            direction: ZclDirection::ClientToServer,
            disable_default_response: true,
            tsn,
            cmd_id,
        }
    }

    /// Encode the 1-byte ZCL Frame Control field.
    pub const fn frame_control_byte(&self) -> u8 {
        (self.frame_type as u8)
            | ((self.manufacturer_code.is_some() as u8) << 2)
            | ((self.direction as u8) << 3)
            | ((self.disable_default_response as u8) << 4)
    }

    /// Encode the ZCL header into a 5-byte stack buffer, returning bytes written (`3` or `5`).
    pub fn encode_into(&self, buf: &mut [u8; 5]) -> usize {
        buf[0] = self.frame_control_byte();
        let mut pos = 1;
        if let Some(mfr) = self.manufacturer_code {
            buf[pos..pos + 2].copy_from_slice(&mfr.to_le_bytes());
            pos += 2;
        }
        buf[pos] = self.tsn;
        buf[pos + 1] = self.cmd_id;
        pos + 2
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut buf = [0u8; 5];
        let len = self.encode_into(&mut buf);
        buf[..len].to_vec()
    }

    pub fn parse(bytes: &[u8]) -> Result<(Self, usize), ApsZclError> {
        if bytes.len() < 3 {
            return Err(ApsZclError::TooShort);
        }
        let fc = bytes[0];
        let frame_type = match fc & 0x03 {
            0 => ZclFrameType::Global,
            1 => ZclFrameType::ClusterSpecific,
            other => return Err(ApsZclError::InvalidFrameType(other)),
        };
        let mfr_specific = (fc & (1 << 2)) != 0;
        let direction = if (fc & (1 << 3)) != 0 {
            ZclDirection::ServerToClient
        } else {
            ZclDirection::ClientToServer
        };
        let disable_default_response = (fc & (1 << 4)) != 0;
        let mut pos = 1;

        let manufacturer_code = if mfr_specific {
            if bytes.len() < pos + 4 {
                return Err(ApsZclError::TooShort);
            }
            let code = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
            pos += 2;
            Some(code)
        } else {
            None
        };

        if bytes.len() < pos + 2 {
            return Err(ApsZclError::TooShort);
        }
        let tsn = bytes[pos];
        let cmd_id = bytes[pos + 1];
        pos += 2;

        Ok((
            Self {
                frame_type,
                manufacturer_code,
                direction,
                disable_default_response,
                tsn,
                cmd_id,
            },
            pos,
        ))
    }
}

/// ZCL On/Off (`0x0006`) cluster commands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum OnOffCmd {
    Off = 0x00,
    On = 0x01,
    Toggle = 0x02,
}

impl OnOffCmd {
    pub const fn from_u8(v: u8) -> Result<Self, ApsZclError> {
        match v {
            0x00 => Ok(Self::Off),
            0x01 => Ok(Self::On),
            0x02 => Ok(Self::Toggle),
            other => Err(ApsZclError::InvalidCommand(other)),
        }
    }
}

/// Build a ZCL `OnOff` (`0x0006`) command frame (`disable_default_response = true`).
pub fn build_zcl_on_off(tsn: u8, cmd: OnOffCmd) -> Vec<u8> {
    let mut hdr = [0u8; 5];
    let len = ZclHeader::cluster_cmd(tsn, cmd as u8).encode_into(&mut hdr);
    hdr[..len].to_vec()
}

/// Parse a ZCL `OnOff` (`0x0006`) command frame.
pub fn parse_zcl_on_off(bytes: &[u8]) -> Result<(ZclHeader, OnOffCmd), ApsZclError> {
    let (hdr, _) = ZclHeader::parse(bytes)?;
    if hdr.frame_type != ZclFrameType::ClusterSpecific {
        return Err(ApsZclError::InvalidFrameControl);
    }
    let cmd = OnOffCmd::from_u8(hdr.cmd_id)?;
    Ok((hdr, cmd))
}

/// ZCL `LevelControl` (`0x0008`) `MoveToLevelWithOnOff` (`0x04`) command payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MoveToLevelWithOnOff {
    pub level: u8,
    /// Transition time in tenths of a second (deciseconds).
    pub transition_time_ds: u16,
}

/// Build a ZCL `LevelControl::MoveToLevelWithOnOff` (`0x04`) frame (`disable_default_response = true`).
pub fn build_zcl_move_to_level_with_on_off(tsn: u8, level: u8, transition_time_ds: u16) -> Vec<u8> {
    let mut hdr = [0u8; 5];
    let hdr_len = ZclHeader::cluster_cmd(tsn, 0x04).encode_into(&mut hdr);
    let mut out = Vec::with_capacity(hdr_len + 3);
    out.extend_from_slice(&hdr[..hdr_len]);
    out.push(level);
    out.extend_from_slice(&transition_time_ds.to_le_bytes());
    out
}

/// Parse a ZCL `LevelControl::MoveToLevelWithOnOff` (`0x04`) frame.
pub fn parse_zcl_move_to_level_with_on_off(
    bytes: &[u8],
) -> Result<(ZclHeader, MoveToLevelWithOnOff), ApsZclError> {
    let (hdr, pos) = ZclHeader::parse(bytes)?;
    if hdr.frame_type != ZclFrameType::ClusterSpecific {
        return Err(ApsZclError::InvalidFrameControl);
    }
    if hdr.cmd_id != 0x04 {
        return Err(ApsZclError::InvalidCommand(hdr.cmd_id));
    }
    if bytes.len() < pos + 3 {
        return Err(ApsZclError::TooShort);
    }
    Ok((
        hdr,
        MoveToLevelWithOnOff {
            level: bytes[pos],
            transition_time_ds: u16::from_le_bytes([bytes[pos + 1], bytes[pos + 2]]),
        },
    ))
}

/// ZCL `Groups` (`0x0004`) `AddGroup` (`0x00`) command payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddGroupCmd {
    pub group_id: u16,
    pub group_name: String,
}

/// Build a ZCL `Groups::AddGroup` (`0x00`) frame (`disable_default_response = true`).
pub fn build_zcl_add_group(tsn: u8, group_id: u16, group_name: &str) -> Vec<u8> {
    let name_bytes = group_name.as_bytes();
    let name_len = name_bytes.len().min(16);
    let mut hdr = [0u8; 5];
    let hdr_len = ZclHeader::cluster_cmd(tsn, 0x00).encode_into(&mut hdr);
    let mut out = Vec::with_capacity(hdr_len + 3 + name_len);
    out.extend_from_slice(&hdr[..hdr_len]);
    out.extend_from_slice(&group_id.to_le_bytes());
    out.push(name_len as u8);
    out.extend_from_slice(&name_bytes[..name_len]);
    out
}

/// Parse a ZCL `Groups::AddGroup` (`0x00`) frame.
pub fn parse_zcl_add_group(bytes: &[u8]) -> Result<(ZclHeader, AddGroupCmd), ApsZclError> {
    let (hdr, pos) = ZclHeader::parse(bytes)?;
    if hdr.frame_type != ZclFrameType::ClusterSpecific {
        return Err(ApsZclError::InvalidFrameControl);
    }
    if hdr.cmd_id != 0x00 {
        return Err(ApsZclError::InvalidCommand(hdr.cmd_id));
    }
    if bytes.len() < pos + 3 {
        return Err(ApsZclError::TooShort);
    }
    let group_id = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
    let name_len = bytes[pos + 2] as usize;
    if bytes.len() < pos + 3 + name_len {
        return Err(ApsZclError::TooShort);
    }
    let group_name = String::from_utf8_lossy(&bytes[pos + 3..pos + 3 + name_len]).into_owned();
    Ok((
        hdr,
        AddGroupCmd {
            group_id,
            group_name,
        },
    ))
}

/// Single attribute reporting record for ZCL `ConfigureReporting` (`0x06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportingConfig {
    pub attr_id: u16,
    pub data_type: u8,
    pub min_interval: u16,
    /// Set to [`REPORTING_DISABLED_INTERVAL`] (`0xFFFF`) to silence periodic reports.
    pub max_interval: u16,
    /// Raw little-endian reportable change bytes (only for analog types; empty for discrete types).
    pub reportable_change: Vec<u8>,
}

impl ReportingConfig {
    /// Helper to disable reporting for a chatty attribute (`max_interval = 0xFFFF`).
    pub fn disable(attr_id: u16, data_type: u8) -> Self {
        let reportable_change = if zcl_type_is_analog(data_type) {
            let width = zcl_type_width(data_type).unwrap_or(0);
            vec![0u8; width]
        } else {
            Vec::new()
        };
        Self {
            attr_id,
            data_type,
            min_interval: 0,
            max_interval: REPORTING_DISABLED_INTERVAL,
            reportable_change,
        }
    }
}

/// Build a ZCL Global `ConfigureReporting` (`0x06`) frame (`disable_default_response = true`).
pub fn build_zcl_configure_reporting(tsn: u8, configs: &[ReportingConfig]) -> Vec<u8> {
    let mut hdr = [0u8; 5];
    let hdr_len = ZclHeader::global_cmd(tsn, ZCL_CMD_CONFIGURE_REPORTING).encode_into(&mut hdr);
    let payload_len: usize = configs.iter().map(|c| 8 + c.reportable_change.len()).sum();
    let mut out = Vec::with_capacity(hdr_len + payload_len);
    out.extend_from_slice(&hdr[..hdr_len]);
    for cfg in configs {
        out.push(0x00); // direction = 0 (reported attribute)
        out.extend_from_slice(&cfg.attr_id.to_le_bytes());
        out.push(cfg.data_type);
        out.extend_from_slice(&cfg.min_interval.to_le_bytes());
        out.extend_from_slice(&cfg.max_interval.to_le_bytes());
        out.extend_from_slice(&cfg.reportable_change);
    }
    out
}

/// Returns the fixed byte width of common ZCL data types, if fixed-width.
pub const fn zcl_type_width(data_type: u8) -> Option<usize> {
    match data_type {
        ZCL_TYPE_BOOL | ZCL_TYPE_UINT8 | ZCL_TYPE_INT8 => Some(1),
        ZCL_TYPE_UINT16 | ZCL_TYPE_INT16 => Some(2),
        ZCL_TYPE_UINT32 | ZCL_TYPE_INT32 => Some(4),
        _ => None,
    }
}

/// Returns `true` if a ZCL data type is analog (carries a reportable change field in `ConfigureReporting`).
pub const fn zcl_type_is_analog(data_type: u8) -> bool {
    matches!(
        data_type,
        ZCL_TYPE_UINT8
            | ZCL_TYPE_UINT16
            | ZCL_TYPE_UINT32
            | ZCL_TYPE_INT8
            | ZCL_TYPE_INT16
            | ZCL_TYPE_INT32
    )
}

/// Parse a ZCL Global `ConfigureReporting` (`0x06`) frame.
pub fn parse_zcl_configure_reporting(
    bytes: &[u8],
) -> Result<(ZclHeader, Vec<ReportingConfig>), ApsZclError> {
    let (hdr, mut pos) = ZclHeader::parse(bytes)?;
    if hdr.frame_type != ZclFrameType::Global {
        return Err(ApsZclError::InvalidFrameControl);
    }
    if hdr.cmd_id != ZCL_CMD_CONFIGURE_REPORTING {
        return Err(ApsZclError::InvalidCommand(hdr.cmd_id));
    }
    let mut configs = Vec::new();
    while pos < bytes.len() {
        if bytes.len() < pos + 8 {
            return Err(ApsZclError::TooShort);
        }
        let _dir = bytes[pos];
        let attr_id = u16::from_le_bytes([bytes[pos + 1], bytes[pos + 2]]);
        let data_type = bytes[pos + 3];
        let min_interval = u16::from_le_bytes([bytes[pos + 4], bytes[pos + 5]]);
        let max_interval = u16::from_le_bytes([bytes[pos + 6], bytes[pos + 7]]);
        pos += 8;

        let reportable_change = if zcl_type_is_analog(data_type) {
            let w = zcl_type_width(data_type).ok_or(ApsZclError::UnsupportedDataType(data_type))?;
            if bytes.len() < pos + w {
                return Err(ApsZclError::TooShort);
            }
            let rc = bytes[pos..pos + w].to_vec();
            pos += w;
            rc
        } else {
            Vec::new()
        };

        configs.push(ReportingConfig {
            attr_id,
            data_type,
            min_interval,
            max_interval,
            reportable_change,
        });
    }
    Ok((hdr, configs))
}

/// Decoded ZCL Attribute Value from `ReportAttributes` (`0x0A`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ZclValue {
    Bool(bool),
    Uint8(u8),
    Uint16(u16),
    Uint32(u32),
    Int8(i8),
    Int16(i16),
    Int32(i32),
}

impl ZclValue {
    pub const fn data_type(&self) -> u8 {
        match self {
            Self::Bool(_) => ZCL_TYPE_BOOL,
            Self::Uint8(_) => ZCL_TYPE_UINT8,
            Self::Uint16(_) => ZCL_TYPE_UINT16,
            Self::Uint32(_) => ZCL_TYPE_UINT32,
            Self::Int8(_) => ZCL_TYPE_INT8,
            Self::Int16(_) => ZCL_TYPE_INT16,
            Self::Int32(_) => ZCL_TYPE_INT32,
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        match *self {
            Self::Bool(b) => out.push(u8::from(b)),
            Self::Uint8(v) => out.push(v),
            Self::Uint16(v) => out.extend_from_slice(&v.to_le_bytes()),
            Self::Uint32(v) => out.extend_from_slice(&v.to_le_bytes()),
            Self::Int8(v) => out.push(v as u8),
            Self::Int16(v) => out.extend_from_slice(&v.to_le_bytes()),
            Self::Int32(v) => out.extend_from_slice(&v.to_le_bytes()),
        }
    }
}

/// Single attribute record in a ZCL `ReportAttributes` (`0x0A`) frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttributeReport {
    pub attr_id: u16,
    pub value: ZclValue,
}

/// Build a ZCL `ReportAttributes` (`0x0A`) frame (Server-to-Client, `disable_default_response = true`).
pub fn build_zcl_report_attributes(tsn: u8, reports: &[AttributeReport]) -> Vec<u8> {
    let hdr = ZclHeader {
        frame_type: ZclFrameType::Global,
        manufacturer_code: None,
        direction: ZclDirection::ServerToClient,
        disable_default_response: true,
        tsn,
        cmd_id: ZCL_CMD_REPORT_ATTRIBUTES,
    };
    let mut hdr_buf = [0u8; 5];
    let hdr_len = hdr.encode_into(&mut hdr_buf);
    let payload_len: usize = reports
        .iter()
        .map(|r| 3 + zcl_type_width(r.value.data_type()).unwrap_or(0))
        .sum();
    let mut out = Vec::with_capacity(hdr_len + payload_len);
    out.extend_from_slice(&hdr_buf[..hdr_len]);
    for r in reports {
        out.extend_from_slice(&r.attr_id.to_le_bytes());
        out.push(r.value.data_type());
        r.value.encode(&mut out);
    }
    out
}

/// Parse a ZCL `ReportAttributes` (`0x0A`) frame into `(ZclHeader, Vec<AttributeReport>)`.
pub fn parse_zcl_report_attributes(
    bytes: &[u8],
) -> Result<(ZclHeader, Vec<AttributeReport>), ApsZclError> {
    let (hdr, mut pos) = ZclHeader::parse(bytes)?;
    if hdr.frame_type != ZclFrameType::Global {
        return Err(ApsZclError::InvalidFrameControl);
    }
    if hdr.cmd_id != ZCL_CMD_REPORT_ATTRIBUTES {
        return Err(ApsZclError::InvalidCommand(hdr.cmd_id));
    }
    let mut reports = Vec::new();
    while pos < bytes.len() {
        if bytes.len() < pos + 3 {
            return Err(ApsZclError::TooShort);
        }
        let attr_id = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
        let data_type = bytes[pos + 2];
        pos += 3;
        let value = match data_type {
            ZCL_TYPE_BOOL => {
                if bytes.len() < pos + 1 {
                    return Err(ApsZclError::TooShort);
                }
                let v = bytes[pos] != 0;
                pos += 1;
                ZclValue::Bool(v)
            }
            ZCL_TYPE_UINT8 => {
                if bytes.len() < pos + 1 {
                    return Err(ApsZclError::TooShort);
                }
                let v = bytes[pos];
                pos += 1;
                ZclValue::Uint8(v)
            }
            ZCL_TYPE_UINT16 => {
                if bytes.len() < pos + 2 {
                    return Err(ApsZclError::TooShort);
                }
                let v = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
                pos += 2;
                ZclValue::Uint16(v)
            }
            ZCL_TYPE_UINT32 => {
                if bytes.len() < pos + 4 {
                    return Err(ApsZclError::TooShort);
                }
                let v = u32::from_le_bytes([
                    bytes[pos],
                    bytes[pos + 1],
                    bytes[pos + 2],
                    bytes[pos + 3],
                ]);
                pos += 4;
                ZclValue::Uint32(v)
            }
            ZCL_TYPE_INT8 => {
                if bytes.len() < pos + 1 {
                    return Err(ApsZclError::TooShort);
                }
                let v = bytes[pos] as i8;
                pos += 1;
                ZclValue::Int8(v)
            }
            ZCL_TYPE_INT16 => {
                if bytes.len() < pos + 2 {
                    return Err(ApsZclError::TooShort);
                }
                let v = i16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
                pos += 2;
                ZclValue::Int16(v)
            }
            ZCL_TYPE_INT32 => {
                if bytes.len() < pos + 4 {
                    return Err(ApsZclError::TooShort);
                }
                let v = i32::from_le_bytes([
                    bytes[pos],
                    bytes[pos + 1],
                    bytes[pos + 2],
                    bytes[pos + 3],
                ]);
                pos += 4;
                ZclValue::Int32(v)
            }
            other => return Err(ApsZclError::UnsupportedDataType(other)),
        };
        reports.push(AttributeReport { attr_id, value });
    }
    Ok((hdr, reports))
}
