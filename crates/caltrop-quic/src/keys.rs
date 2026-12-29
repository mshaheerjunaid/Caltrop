//! Packet and header protection for Caltrop inside QUIC.
//!
//! Initial packets use exactly the keys RFC 9001 defines for QUIC version 1
//! (HKDF-SHA256 from the client's first Destination Connection ID, then
//! AES-128-GCM with AES-128 header protection), so a Caltrop connection is
//! ordinary QUIC on the wire until the handshake bytes inside it. Every later
//! level uses ChaCha20-Poly1305 with ChaCha20 header protection, keyed from
//! Caltrop's own SHA3-512 schedule under labels that cannot collide with
//! TLS's. ChaCha20 runs in constant time without hardware support, which is
//! why it was chosen over AES-GCM for the protected levels.
//!
//! The tests at the bottom check the RFC 9001 Appendix A vectors byte for
//! byte, including the ChaCha20-Poly1305 short-header packet.

use aes::cipher::BlockCipherEncrypt;
use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::Aes128Gcm;
use bytes::BytesMut;
use caltrop_core::hash::Hash;
use caltrop_core::schedule;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use quinn_proto::crypto::{CryptoError, HeaderKey, KeyPair, Keys, PacketKey};
use quinn_proto::{ConnectionId, Side};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// QUIC version 1, the only version Caltrop speaks.
pub const QUIC_V1: u32 = 0x0000_0001;

/// RFC 9001, Section 5.2.
const V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// RFC 9001, Section 5.8.
const V1_RETRY_KEY: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
const V1_RETRY_NONCE: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

const TAG_LEN: usize = 16;
const SAMPLE_LEN: usize = 16;

/// HKDF-Expand-Label over SHA-256 with the TLS 1.3 prefix, which RFC 9001
/// requires for the Initial keys only.
fn tls13_expand_label(prk: &[u8], label: &[u8], len: usize) -> Zeroizing<Vec<u8>> {
    let mut full = b"tls13 ".to_vec();
    full.extend_from_slice(label);
    let mut info = Vec::with_capacity(4 + full.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(&full);
    info.push(0);
    let hk = Hkdf::<Sha256>::from_prk(prk).expect("PRK has the hash length");
    let mut out = Zeroizing::new(vec![0u8; len]);
    hk.expand(&info, &mut out)
        .expect("length within HKDF limits");
    out
}

/// The client and server Initial secrets for a Destination Connection ID.
pub fn initial_secrets(dcid: &[u8]) -> (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>) {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(&V1_INITIAL_SALT), dcid);
    (
        tls13_expand_label(&prk, b"client in", 32),
        tls13_expand_label(&prk, b"server in", 32),
    )
}

fn nonce_for(iv: &[u8; 12], packet: u64) -> [u8; 12] {
    let mut n = *iv;
    for (i, b) in packet.to_be_bytes().iter().enumerate() {
        n[4 + i] ^= b;
    }
    n
}

/// AES-128-GCM packet protection, used for Initial packets only.
pub struct AesGcmPacketKey {
    aead: Aes128Gcm,
    iv: Zeroizing<[u8; 12]>,
}

impl AesGcmPacketKey {
    pub fn new(key: &[u8], iv: &[u8]) -> AesGcmPacketKey {
        let mut v = Zeroizing::new([0u8; 12]);
        v.copy_from_slice(iv);
        AesGcmPacketKey {
            aead: Aes128Gcm::new_from_slice(key).expect("16-byte key"),
            iv: v,
        }
    }
}

/// ChaCha20-Poly1305 packet protection for the Handshake and 1-RTT levels.
pub struct ChaChaPacketKey {
    aead: ChaCha20Poly1305,
    iv: Zeroizing<[u8; 12]>,
}

impl ChaChaPacketKey {
    pub fn new(key: &[u8], iv: &[u8]) -> ChaChaPacketKey {
        let mut v = Zeroizing::new([0u8; 12]);
        v.copy_from_slice(iv);
        ChaChaPacketKey {
            aead: ChaCha20Poly1305::new_from_slice(key).expect("32-byte key"),
            iv: v,
        }
    }
}

macro_rules! packet_key_impl {
    ($t:ty, $aead:ty, $conf:expr, $integ:expr) => {
        impl PacketKey for $t {
            fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
                let nonce = nonce_for(&self.iv, packet);
                let (header, rest) = buf.split_at_mut(header_len);
                let split = rest.len() - TAG_LEN;
                let (payload, tag_out) = rest.split_at_mut(split);
                let tag = self
                    .aead
                    .encrypt_inout_detached(&nonce.into(), header, payload.into())
                    .expect("QUIC payloads are far below the AEAD length limit");
                tag_out.copy_from_slice(&tag);
            }

            fn decrypt(
                &self,
                packet: u64,
                header: &[u8],
                payload: &mut BytesMut,
            ) -> Result<(), CryptoError> {
                if payload.len() < TAG_LEN {
                    return Err(CryptoError);
                }
                let nonce = nonce_for(&self.iv, packet);
                let plain_len = payload.len() - TAG_LEN;
                let (body, tag) = payload.split_at_mut(plain_len);
                let tag =
                    aes_gcm::aead::Tag::<$aead>::try_from(&tag[..]).map_err(|_| CryptoError)?;
                self.aead
                    .decrypt_inout_detached(&nonce.into(), header, body.into(), &tag)
                    .map_err(|_| CryptoError)?;
                payload.truncate(plain_len);
                Ok(())
            }

            fn tag_len(&self) -> usize {
                TAG_LEN
            }

            fn confidentiality_limit(&self) -> u64 {
                $conf
            }

            fn integrity_limit(&self) -> u64 {
                $integ
            }
        }
    };
}

// RFC 9001, Section 6.6: AES-GCM 2^23 packets for confidentiality and 2^52
// forgery attempts; ChaCha20-Poly1305 has no practical confidentiality limit
// and 2^36 forgery attempts.
packet_key_impl!(AesGcmPacketKey, Aes128Gcm, 1 << 23, 1 << 52);
packet_key_impl!(ChaChaPacketKey, ChaCha20Poly1305, u64::MAX, 1 << 36);

fn apply_mask(pn_offset: usize, packet: &mut [u8], mask: [u8; 5], protecting: bool) {
    let long = packet[0] & 0x80 != 0;
    let bits = if long { 0x0f } else { 0x1f };
    let pn_len = if protecting {
        usize::from(packet[0] & 0x03) + 1
    } else {
        0
    };
    packet[0] ^= mask[0] & bits;
    let pn_len = if protecting {
        pn_len
    } else {
        usize::from(packet[0] & 0x03) + 1
    };
    for i in 0..pn_len {
        packet[pn_offset + i] ^= mask[1 + i];
    }
}

fn sample(pn_offset: usize, packet: &[u8]) -> &[u8] {
    &packet[pn_offset + 4..pn_offset + 4 + SAMPLE_LEN]
}

/// AES-128 header protection (RFC 9001, Section 5.4.3).
pub struct AesHeaderKey {
    cipher: aes::Aes128,
}

impl AesHeaderKey {
    pub fn new(key: &[u8]) -> AesHeaderKey {
        AesHeaderKey {
            cipher: aes::Aes128::new_from_slice(key).expect("16-byte key"),
        }
    }

    fn mask(&self, sample: &[u8]) -> [u8; 5] {
        let mut block = aes::Block::try_from(sample).expect("16-byte sample");
        self.cipher.encrypt_block(&mut block);
        let mut m = [0u8; 5];
        m.copy_from_slice(&block[..5]);
        m
    }
}

/// ChaCha20 header protection (RFC 9001, Section 5.4.4).
pub struct ChaChaHeaderKey {
    key: Zeroizing<[u8; 32]>,
}

impl ChaChaHeaderKey {
    pub fn new(key: &[u8]) -> ChaChaHeaderKey {
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(key);
        ChaChaHeaderKey { key: k }
    }

    fn mask(&self, sample: &[u8]) -> [u8; 5] {
        let counter = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
        let nonce: [u8; 12] = sample[4..16].try_into().expect("12-byte nonce");
        let key: &[u8; 32] = &self.key;
        let mut c = chacha20::ChaCha20::new(key.into(), &nonce.into());
        c.seek(u64::from(counter) * 64);
        let mut m = [0u8; 5];
        c.apply_keystream(&mut m);
        m
    }
}

macro_rules! header_key_impl {
    ($t:ty) => {
        impl HeaderKey for $t {
            fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
                let mask = self.mask(sample(pn_offset, packet));
                apply_mask(pn_offset, packet, mask, false);
            }

            fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
                let mask = self.mask(sample(pn_offset, packet));
                apply_mask(pn_offset, packet, mask, true);
            }

            fn sample_size(&self) -> usize {
                SAMPLE_LEN
            }
        }
    };
}

header_key_impl!(AesHeaderKey);
header_key_impl!(ChaChaHeaderKey);

fn initial_direction(secret: &[u8]) -> (AesHeaderKey, AesGcmPacketKey) {
    let key = tls13_expand_label(secret, b"quic key", 16);
    let iv = tls13_expand_label(secret, b"quic iv", 12);
    let hp = tls13_expand_label(secret, b"quic hp", 16);
    (AesHeaderKey::new(&hp), AesGcmPacketKey::new(&key, &iv))
}

/// RFC 9001 Initial keys for the side that calls.
pub fn initial_keys(dcid: &ConnectionId, side: Side) -> Keys {
    let (client, server) = initial_secrets(dcid);
    let (c_hp, c_pk) = initial_direction(&client);
    let (s_hp, s_pk) = initial_direction(&server);
    let (local_hp, local_pk, remote_hp, remote_pk) = match side {
        Side::Client => (c_hp, c_pk, s_hp, s_pk),
        Side::Server => (s_hp, s_pk, c_hp, c_pk),
    };
    Keys {
        header: KeyPair {
            local: Box::new(local_hp),
            remote: Box::new(remote_hp),
        },
        packet: KeyPair {
            local: Box::new(local_pk),
            remote: Box::new(remote_pk),
        },
    }
}

/// Packet key for one direction from a Caltrop traffic secret.
pub fn caltrop_packet_key(secret: &Hash) -> ChaChaPacketKey {
    let key = schedule::expand_label(secret, b"quic key", &[], 32);
    let iv = schedule::expand_label(secret, b"quic iv", &[], 12);
    ChaChaPacketKey::new(&key, &iv)
}

/// Header key for one direction from a Caltrop traffic secret.
pub fn caltrop_header_key(secret: &Hash) -> ChaChaHeaderKey {
    ChaChaHeaderKey::new(&schedule::expand_label(secret, b"quic hp", &[], 32))
}

/// Keys for a level from the two directions' traffic secrets.
pub fn caltrop_keys(local: &Hash, remote: &Hash) -> Keys {
    Keys {
        header: KeyPair {
            local: Box::new(caltrop_header_key(local)),
            remote: Box::new(caltrop_header_key(remote)),
        },
        packet: KeyPair {
            local: Box::new(caltrop_packet_key(local)),
            remote: Box::new(caltrop_packet_key(remote)),
        },
    }
}

fn retry_pseudo_packet(orig_dst_cid: &[u8], packet: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(1 + orig_dst_cid.len() + packet.len());
    p.push(orig_dst_cid.len() as u8);
    p.extend_from_slice(orig_dst_cid);
    p.extend_from_slice(packet);
    p
}

/// The Retry integrity tag (RFC 9001, Section 5.8) over a Retry packet
/// without its tag.
pub fn retry_tag(orig_dst_cid: &[u8], packet: &[u8]) -> [u8; 16] {
    let aead = Aes128Gcm::new_from_slice(&V1_RETRY_KEY).expect("16-byte key");
    let pseudo = retry_pseudo_packet(orig_dst_cid, packet);
    let mut empty: [u8; 0] = [];
    let tag = aead
        .encrypt_inout_detached(&V1_RETRY_NONCE.into(), &pseudo, empty.as_mut_slice().into())
        .expect("empty plaintext");
    let mut out = [0u8; 16];
    out.copy_from_slice(&tag);
    out
}

/// Checks a received Retry packet, split by quinn into the header and a
/// payload that ends with the tag. The comparison runs in constant time.
pub fn is_valid_retry(orig_dst_cid: &[u8], header: &[u8], payload: &[u8]) -> bool {
    if payload.len() < TAG_LEN {
        return false;
    }
    let (token, tag) = payload.split_at(payload.len() - TAG_LEN);
    let mut packet = header.to_vec();
    packet.extend_from_slice(token);
    retry_tag(orig_dst_cid, &packet).ct_eq(tag).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The CRYPTO frame of Appendix A.2, before its padding.
    const A2_FRAMES: &str = "\
        060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e86804fe3a47\
        f06a2b69484c00000413011302010000c000000010000e00000b6578616d706c652e636f\
        6dff01000100000a00080006001d0017001800100007000504616c706e00050005010000\
        0000003300260024001d00209370b2c9caa47fbabaf4559fedba753de171fa71f50f1ce1\
        5d43e994ec74d748002b0003020304000d0010000e040305030603020308040805080600\
        2d00020101001c00024001003900320408ffffffffffffffff05048000ffff07048000ff\
        ff0801100104800075300901100f088394c8f03e51570806048000ffff";

    /// The protected client Initial packet of Appendix A.2.
    const A2_PACKET: &str = "\
        c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11d242b123\
        dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f3991c260ec4c60d17b3\
        1f8429157bb35a1282a643a8d2262cad67500cadb8e7378c8eb7539ec4d4905fed1bee1f\
        c8aafba17c750e2c7ace01e6005f80fcb7df621230c83711b39343fa028cea7f7fb5ff89\
        eac2308249a02252155e2347b63d58c5457afd84d05dfffdb20392844ae812154682e9cf\
        012f9021a6f0be17ddd0c2084dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5\
        a6cf3948838a3aec4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7ba\
        d1db4ba3485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db\
        059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c7b4378e8\
        46d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f89937f5a67258bf63\
        ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556be52afe3f565636ad1b17d50\
        8b73d8743eeb524be22b3dcbc2c7468d54119c7468449a13d8e3b95811a198f3491de3e7\
        fe942b330407abf82a4ed7c1b311663ac69890f4157015853d91e923037c227a33cdd5ec\
        281ca3f79c44546b9d90ca00f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c481\
        9e8b9c5927726632291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699d\
        bfe5896425c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd\
        14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ffef132eef\
        2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198e3fc433f9f254101\
        0ae17c1bf202580f6047472fb36857fe843b19f5984009ddc324044e847a4f4a0ab34f71\
        9595de37252d6235365e9b84392b061085349d73203a4a13e96f5432ec0fd4a1ee65accd\
        d5e3904df54c1da510b0ff20dcc0c77fcb2c0e0eb605cb0504db87632cf3d8b4dae6e705\
        769d1de354270123cb11450efc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d06\
        9fc33bd801b03adea2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb\
        5e72404790a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2\
        162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f440591f35\
        5e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca06948109f23f350db\
        82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e8f2e6ff5800175f113253d8f\
        a9ca8885c2f552e657dc603f252e1a8e308f76f0be79e2fb8f5d5fbbe2e30ecadd220723\
        c8c0aea8078cdfcb3868263ff8f0940054da48781893a7e49ad5aff4af300cd804a6b627\
        9ab3ff3afb64491c85194aab760d58a606654f9f4400e8b38591356fbf6425aca26dc852\
        44259ff2b19c41b9f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f\
        5aa731b4056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd4684064\
        7e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241e221af44\
        860018ab0856972e194cd934";

    /// The ACK and CRYPTO frames of Appendix A.3.
    const A3_FRAMES: &str = "\
        02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf73988cfc798\
        25df566dc5430b9a045a1200130100002e00330024001d00209d3c940d89690b84d08a60\
        993c144eca684d1081287c834d5311bcf32bb9da1a002b00020304";

    /// The protected server Initial packet of Appendix A.3.
    const A3_PACKET: &str = "\
        cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b639\
        4100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7\
        684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d06ed\
        bb7aaf2f58891850abbdca3d20398c276456cbc42158407dd074ee";

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 9001, Appendix A.1.
    #[test]
    fn initial_secrets_match_rfc_9001() {
        let (c, s) = initial_secrets(&hex("8394c8f03e515708"));
        assert_eq!(
            *c,
            hex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")
        );
        assert_eq!(
            *s,
            hex("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b")
        );
        assert_eq!(
            *tls13_expand_label(&c, b"quic key", 16),
            hex("1f369613dd76d5467730efcbe3b1a22d")
        );
        assert_eq!(
            *tls13_expand_label(&c, b"quic iv", 12),
            hex("fa044b2f42a3fd3b46fb255c")
        );
        assert_eq!(
            *tls13_expand_label(&c, b"quic hp", 16),
            hex("9f50449e04a0e810283a1e9933adedd2")
        );
        assert_eq!(
            *tls13_expand_label(&s, b"quic key", 16),
            hex("cf3a5331653c364c88f0f379b6067e37")
        );
        assert_eq!(
            *tls13_expand_label(&s, b"quic iv", 12),
            hex("0ac1493ca1905853b0bba03e")
        );
        assert_eq!(
            *tls13_expand_label(&s, b"quic hp", 16),
            hex("c206b8d9b9f0f37644430b490eeaa314")
        );
    }

    /// RFC 9001, Appendices A.2 and A.3: a whole Initial packet in each
    /// direction, sealed by the side that sends it and opened by the side
    /// that receives it.
    #[test]
    fn initial_packets_match_rfc_9001() {
        let dcid = ConnectionId::new(&hex("8394c8f03e515708"));
        let mut hello = hex(A2_FRAMES);
        // PADDING frames are single zero bytes.
        hello.resize(1162, 0);
        for (from, number, header, frames, packet) in [
            (
                Side::Client,
                2,
                "c300000001088394c8f03e5157080000449e00000002",
                hello,
                A2_PACKET,
            ),
            (
                Side::Server,
                1,
                "c1000000010008f067a5502a4262b50040750001",
                hex(A3_FRAMES),
                A3_PACKET,
            ),
        ] {
            let header = hex(header);
            let number_at = header.len() - usize::from(header[0] & 0x03) - 1;
            let sender = initial_keys(&dcid, from);
            let mut buf = [header.as_slice(), &frames, &[0u8; TAG_LEN]].concat();
            sender.packet.local.encrypt(number, &mut buf, header.len());
            sender.header.local.encrypt(number_at, &mut buf);
            assert_eq!(buf, hex(packet), "{from:?}");

            let receiver = initial_keys(&dcid, !from);
            receiver.header.remote.decrypt(number_at, &mut buf);
            assert_eq!(&buf[..header.len()], header.as_slice(), "{from:?}");
            let mut payload = BytesMut::from(&buf[header.len()..]);
            receiver
                .packet
                .remote
                .decrypt(number, &header, &mut payload)
                .unwrap();
            assert_eq!(&payload[..], frames.as_slice(), "{from:?}");
        }
    }

    /// RFC 9001, Appendix A.4: the Retry packet and its integrity tag.
    #[test]
    fn retry_tag_matches_rfc_9001() {
        let packet =
            hex("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba");
        let odcid = hex("8394c8f03e515708");
        let (body, tag) = packet.split_at(packet.len() - 16);
        assert_eq!(retry_tag(&odcid, body).as_slice(), tag);
        // quinn hands over the header and the rest separately.
        let (header, payload) = packet.split_at(packet.len() - 16 - 5);
        assert!(is_valid_retry(&odcid, header, payload));
        let mut bad = payload.to_vec();
        bad[0] ^= 1;
        assert!(!is_valid_retry(&odcid, header, &bad));
    }

    /// RFC 9001, Appendix A.5: a short-header packet under
    /// ChaCha20-Poly1305 with ChaCha20 header protection.
    #[test]
    fn chacha20_packet_matches_rfc_9001() {
        let key = hex("c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8");
        let iv = hex("e0459b3474bdd0e44a41c144");
        let hp = hex("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4");
        let pk = ChaChaPacketKey::new(&key, &iv);
        let hk = ChaChaHeaderKey::new(&hp);
        let header = hex("4200bff4");
        let mut buf = header.clone();
        buf.push(0x01);
        buf.extend_from_slice(&[0u8; 16]);
        pk.encrypt(654_360_564, &mut buf, header.len());
        hk.encrypt(1, &mut buf);
        assert_eq!(buf, hex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb"));

        hk.decrypt(1, &mut buf);
        assert_eq!(&buf[..4], header.as_slice());
        let mut payload = BytesMut::from(&buf[4..]);
        pk.decrypt(654_360_564, &header, &mut payload).unwrap();
        assert_eq!(&payload[..], &[0x01]);
    }

    #[test]
    fn caltrop_keys_round_trip_and_reject_tampering() {
        let secret = [7u8; caltrop_core::hash::HASH_LEN];
        let pk = caltrop_packet_key(&secret);
        let header = [0x40u8, 1, 2, 3, 4, 5];
        let mut buf = header.to_vec();
        buf.extend_from_slice(b"caltrop payload");
        buf.extend_from_slice(&[0u8; 16]);
        pk.encrypt(9, &mut buf, header.len());
        let mut ok = BytesMut::from(&buf[header.len()..]);
        pk.decrypt(9, &header, &mut ok).unwrap();
        assert_eq!(&ok[..], b"caltrop payload");
        let mut wrong_pn = BytesMut::from(&buf[header.len()..]);
        assert!(pk.decrypt(10, &header, &mut wrong_pn).is_err());
        let mut flipped = BytesMut::from(&buf[header.len()..]);
        flipped[3] ^= 1;
        assert!(pk.decrypt(9, &header, &mut flipped).is_err());
    }
}
