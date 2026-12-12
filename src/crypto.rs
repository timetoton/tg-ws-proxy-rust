use aes::cipher::{KeyIvInit, StreamCipher};
use aes::Aes256;
use ctr::Ctr128BE;
use rand::Rng;
use sha2::{Digest, Sha256};

use crate::config::*;

pub type AesCtr = Ctr128BE<Aes256>;

pub fn new_aes_ctr(key: &[u8], iv: &[u8]) -> AesCtr {
    let mut k = [0u8; 32];
    let mut i = [0u8; 16];
    k.copy_from_slice(&key[..32]);
    i.copy_from_slice(&iv[..16]);
    Ctr128BE::<Aes256>::new(&k.into(), &i.into())
}

#[cfg(test)]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// SHA-256 of two concatenated slices without building a temporary buffer.
pub fn sha256_pair(first: &[u8], second: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(first);
    hasher.update(second);
    hasher.finalize().into()
}

#[derive(Debug, Clone)]
pub struct Handshake {
    pub dc: i32,
    pub is_media: bool,
    pub proto_tag: [u8; 4],
    pub client_prekey_iv: [u8; 48],
}

pub fn try_handshake(handshake: &[u8; HANDSHAKE_LEN], secret: &[u8]) -> Option<Handshake> {
    let client_prekey_iv: [u8; 48] = handshake[SKIP_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN]
        .try_into()
        .ok()?;

    let key = sha256_pair(&client_prekey_iv[..PREKEY_LEN], secret);

    let mut decryptor = new_aes_ctr(&key, &client_prekey_iv[PREKEY_LEN..]);
    let mut decrypted = *handshake;
    decryptor.apply_keystream(&mut decrypted);

    let tag: [u8; 4] = decrypted[PROTO_TAG_POS..PROTO_TAG_POS + 4]
        .try_into()
        .ok()?;
    if tag != PROTO_TAG_ABRIDGED && tag != PROTO_TAG_INTERMEDIATE && tag != PROTO_TAG_SECURE {
        return None;
    }

    let dc_idx = i16::from_le_bytes(decrypted[DC_IDX_POS..DC_IDX_POS + 2].try_into().ok()?) as i32;
    let dc = dc_idx.abs();
    let is_media = dc_idx < 0;

    Some(Handshake {
        dc,
        is_media,
        proto_tag: tag,
        client_prekey_iv,
    })
}

pub fn generate_relay_init(proto_tag: [u8; 4], dc_idx: i32) -> [u8; HANDSHAKE_LEN] {
    let mut rnd = [0u8; HANDSHAKE_LEN];
    rand::thread_rng().fill(&mut rnd);
    loop {
        let first = rnd[0];
        let start: [u8; 4] = rnd[..4].try_into().unwrap();
        if first != 0xef && !RESERVED_STARTS.contains(&start) && rnd[4..8] != [0, 0, 0, 0] {
            break;
        }
        rand::thread_rng().fill(&mut rnd);
    }

    let enc_key: [u8; 32] = rnd[SKIP_LEN..SKIP_LEN + PREKEY_LEN].try_into().unwrap();
    let enc_iv: [u8; 16] = rnd[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN]
        .try_into()
        .unwrap();
    let mut encryptor = new_aes_ctr(&enc_key, &enc_iv);

    let mut encrypted_full = rnd;
    encryptor.apply_keystream(&mut encrypted_full);

    let mut tail_plain = [0u8; 8];
    tail_plain[..4].copy_from_slice(&proto_tag);
    tail_plain[4..6].copy_from_slice(&(dc_idx as i16).to_le_bytes());
    tail_plain[6..8].copy_from_slice(&rand::thread_rng().gen::<[u8; 2]>());

    let mut result = rnd;
    for i in 0..8 {
        result[PROTO_TAG_POS + i] =
            tail_plain[i] ^ (encrypted_full[PROTO_TAG_POS + i] ^ rnd[PROTO_TAG_POS + i]);
    }
    result
}

pub struct CryptoHalf {
    pub dec: AesCtr,
    pub enc: AesCtr,
}

pub struct Crypto {
    pub client_to_tg: CryptoHalf,
    pub tg_to_client: CryptoHalf,
}

pub fn build_crypto(
    client_prekey_iv: &[u8; 48],
    secret: &[u8],
    relay_init: &[u8; HANDSHAKE_LEN],
) -> Crypto {
    let prekey = &client_prekey_iv[..PREKEY_LEN];
    let iv = &client_prekey_iv[PREKEY_LEN..];
    let clt_dec_key = sha256_pair(prekey, secret);
    let mut clt_dec = new_aes_ctr(&clt_dec_key, iv);
    clt_dec.apply_keystream(&mut [0u8; 64]);

    let mut reversed = *client_prekey_iv;
    reversed.reverse();
    let clt_enc_key = sha256_pair(&reversed[..PREKEY_LEN], secret);
    let clt_enc = new_aes_ctr(&clt_enc_key, &reversed[PREKEY_LEN..]);

    let relay_enc_key: [u8; 32] = relay_init[SKIP_LEN..SKIP_LEN + PREKEY_LEN]
        .try_into()
        .unwrap();
    let relay_enc_iv: [u8; 16] = relay_init[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN]
        .try_into()
        .unwrap();
    let mut tg_enc = new_aes_ctr(&relay_enc_key, &relay_enc_iv);
    tg_enc.apply_keystream(&mut [0u8; 64]);

    let mut relay_reversed: [u8; 48] = relay_init[SKIP_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN]
        .try_into()
        .unwrap();
    relay_reversed.reverse();
    let tg_dec = new_aes_ctr(&relay_reversed[..KEY_LEN], &relay_reversed[KEY_LEN..]);

    Crypto {
        client_to_tg: CryptoHalf {
            dec: clt_dec,
            enc: tg_enc,
        },
        tg_to_client: CryptoHalf {
            dec: tg_dec,
            enc: clt_enc,
        },
    }
}

pub fn proto_int_for_tag(tag: [u8; 4]) -> u32 {
    if tag == PROTO_TAG_ABRIDGED {
        PROTO_ABRIDGED_INT
    } else if tag == PROTO_TAG_INTERMEDIATE {
        PROTO_INTERMEDIATE_INT
    } else {
        PROTO_PADDED_INTERMEDIATE_INT
    }
}

pub struct MsgSplitter {
    proto: u32,
    cipher_buf: Vec<u8>,
    plain_buf: Vec<u8>,
    disabled: bool,
}

impl MsgSplitter {
    pub fn new(proto: u32) -> Self {
        Self {
            proto,
            cipher_buf: Vec::new(),
            plain_buf: Vec::new(),
            disabled: false,
        }
    }

    pub fn split(&mut self, chunk: &[u8], plain: &[u8]) -> Vec<Vec<u8>> {
        if chunk.is_empty() {
            return Vec::new();
        }
        if self.disabled {
            return vec![chunk.to_vec()];
        }

        self.cipher_buf.extend_from_slice(chunk);
        self.plain_buf.extend_from_slice(plain);

        let buf_len = self.cipher_buf.len();

        // The common case is exactly one complete packet per read. Hand the
        // buffer over instead of cloning it, and keep both buffers empty.
        if self.next_packet_len(0, buf_len) == Some(buf_len) {
            let packet = std::mem::take(&mut self.cipher_buf);
            self.plain_buf.clear();
            return vec![packet];
        }

        let mut parts = Vec::new();
        let mut offset = 0usize;
        while offset < buf_len {
            match self.next_packet_len(offset, buf_len - offset) {
                None => break,
                Some(0) => {
                    parts.push(self.cipher_buf[offset..].to_vec());
                    offset = buf_len;
                    self.disabled = true;
                    break;
                }
                Some(packet_len) => {
                    parts.push(self.cipher_buf[offset..offset + packet_len].to_vec());
                    offset += packet_len;
                }
            }
        }

        if offset > 0 {
            self.cipher_buf.drain(..offset);
            self.plain_buf.drain(..offset);
        }
        parts
    }

    pub fn flush(&mut self) -> Vec<u8> {
        if self.cipher_buf.is_empty() {
            return Vec::new();
        }
        let tail = std::mem::take(&mut self.cipher_buf);
        self.plain_buf.clear();
        tail
    }

    fn next_packet_len(&self, offset: usize, avail: usize) -> Option<usize> {
        if avail == 0 {
            return None;
        }
        if self.proto == PROTO_ABRIDGED_INT {
            self.next_abridged_len(offset, avail)
        } else if self.proto == PROTO_INTERMEDIATE_INT
            || self.proto == PROTO_PADDED_INTERMEDIATE_INT
        {
            self.next_intermediate_len(offset, avail)
        } else {
            Some(0)
        }
    }

    fn next_abridged_len(&self, offset: usize, avail: usize) -> Option<usize> {
        let first = self.plain_buf[offset];
        let (payload_len, header_len) = if first == 0x7f || first == 0xff {
            if avail < 4 {
                return None;
            }
            let words = u32::from_le_bytes([
                self.plain_buf[offset + 1],
                self.plain_buf[offset + 2],
                self.plain_buf[offset + 3],
                0,
            ]) as usize;
            (words * 4, 4)
        } else {
            (((first & 0x7f) as usize) * 4, 1)
        };
        if payload_len == 0 {
            return Some(0);
        }
        let packet_len = header_len + payload_len;
        if avail < packet_len {
            None
        } else {
            Some(packet_len)
        }
    }

    fn next_intermediate_len(&self, offset: usize, avail: usize) -> Option<usize> {
        if avail < 4 {
            return None;
        }
        let value = u32::from_le_bytes(self.plain_buf[offset..offset + 4].try_into().unwrap());
        let payload_len = (value & 0x7fff_ffff) as usize;
        if payload_len == 0 {
            return Some(0);
        }
        let packet_len = 4 + payload_len;
        if avail < packet_len {
            None
        } else {
            Some(packet_len)
        }
    }
}

pub fn encode_reply(body: &[u8], tag: [u8; 4]) -> Vec<u8> {
    if body.is_empty() || !body.len().is_multiple_of(4) {
        return Vec::new();
    }
    if tag == PROTO_TAG_ABRIDGED {
        let words = body.len() / 4;
        let mut out = Vec::with_capacity(body.len() + 4);
        if words < 0x7f {
            out.push(words as u8);
        } else {
            out.push(0x7f);
            out.extend_from_slice(&(words as u32).to_le_bytes()[..3]);
        }
        out.extend_from_slice(body);
        out
    } else if tag == PROTO_TAG_SECURE {
        let pad_len = (rand::thread_rng().gen::<u8>() % 4) as usize;
        let mut out = Vec::with_capacity(body.len() + 4 + pad_len);
        out.extend_from_slice(&((body.len() + pad_len) as u32).to_le_bytes());
        out.extend_from_slice(body);
        out.extend(rand::thread_rng().gen::<[u8; 3]>()[..pad_len].iter());
        out
    } else {
        let mut out = Vec::with_capacity(body.len() + 4);
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(body);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_client_handshake(secret: &[u8], dc_idx: i16, tag: [u8; 4]) -> [u8; 64] {
        let mut handshake = [0u8; 64];
        rand::thread_rng().fill(&mut handshake);
        if handshake[0] == 0xef {
            handshake[0] = 0;
        }
        handshake[8..16].copy_from_slice(&rand::thread_rng().gen::<[u8; 8]>());
        let prekey: [u8; 32] = rand::thread_rng().gen();
        let iv: [u8; 16] = rand::thread_rng().gen();
        handshake[8..40].copy_from_slice(&prekey);
        handshake[40..56].copy_from_slice(&iv);
        handshake[56..60].copy_from_slice(&tag);
        handshake[60..62].copy_from_slice(&dc_idx.to_le_bytes());
        handshake[62..64].copy_from_slice(&rand::thread_rng().gen::<[u8; 2]>());

        let mut input = Vec::new();
        input.extend_from_slice(&prekey);
        input.extend_from_slice(secret);
        let key = sha256(&input);
        let mut cipher = new_aes_ctr(&key, &iv);
        // The first 56 bytes are random and stay in the clear. Only the
        // 8-byte tail is encrypted with the keystream at offset 56.
        let mut skip = [0u8; 56];
        cipher.apply_keystream(&mut skip);
        let mut tail = [0u8; 8];
        cipher.apply_keystream(&mut tail);
        for index in 0..8 {
            handshake[56 + index] ^= tail[index];
        }
        handshake
    }

    #[test]
    fn handshake_roundtrip() {
        let secret = b"0123456789abcdef";
        for (dc, media) in [(2, false), (4, true)] {
            let idx = if media { -dc as i16 } else { dc as i16 };
            let handshake = make_client_handshake(secret, idx, PROTO_TAG_SECURE);
            let parsed = try_handshake(&handshake, secret).unwrap();
            assert_eq!(parsed.dc, dc);
            assert_eq!(parsed.is_media, media);
            assert_eq!(parsed.proto_tag, PROTO_TAG_SECURE);
        }
    }

    #[test]
    fn wrong_secret_is_rejected() {
        let handshake = make_client_handshake(b"secret-one", 2, PROTO_TAG_ABRIDGED);
        assert!(try_handshake(&handshake, b"secret-two").is_none());
    }

    #[test]
    fn relay_init_has_requested_dc() {
        for tag in [PROTO_TAG_ABRIDGED, PROTO_TAG_INTERMEDIATE, PROTO_TAG_SECURE] {
            let init = generate_relay_init(tag, -4);
            let key: [u8; 32] = init[8..40].try_into().unwrap();
            let iv: [u8; 16] = init[40..56].try_into().unwrap();
            let mut cipher = new_aes_ctr(&key, &iv);
            let mut decrypted = init;
            cipher.apply_keystream(&mut decrypted);
            assert_eq!(&decrypted[56..60], &tag);
            assert_eq!(
                i16::from_le_bytes(decrypted[60..62].try_into().unwrap()),
                -4
            );
        }
    }

    #[test]
    fn sha256_pair_matches_concatenation() {
        let first = b"0123456789abcdef";
        let second = b"prekey";
        let mut joined = Vec::new();
        joined.extend_from_slice(first);
        joined.extend_from_slice(second);
        assert_eq!(sha256_pair(first, second), sha256(&joined));
    }

    #[test]
    fn splitter_handles_multiple_packets_in_one_chunk() {
        let mut splitter = MsgSplitter::new(PROTO_ABRIDGED_INT);
        let mut chunk = vec![1u8];
        chunk.extend_from_slice(&[7u8; 4]);
        chunk.push(2);
        chunk.extend_from_slice(&[9u8; 8]);

        let parts = splitter.split(&chunk, &chunk);
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0], chunk[..5].to_vec());
        assert_eq!(parts[1], chunk[5..].to_vec());
        assert!(splitter.flush().is_empty());

        // The buffers must be empty, so the next chunk is still parsed correctly.
        let next = [1u8, 1, 2, 3, 4];
        assert_eq!(splitter.split(&next, &next), vec![next.to_vec()]);
    }

    #[test]
    fn splitter_abridged() {
        let mut splitter = MsgSplitter::new(PROTO_ABRIDGED_INT);
        let payload = vec![7u8; 12];
        let mut packet = vec![3u8];
        packet.extend_from_slice(&payload);
        let parts = splitter.split(&packet, &packet);
        assert_eq!(parts, vec![packet]);
    }

    #[test]
    fn splitter_abridged_extended_length() {
        let mut splitter = MsgSplitter::new(PROTO_ABRIDGED_INT);
        let words = 0x7f_usize;
        let payload = vec![7u8; words * 4];
        let mut packet = vec![0x7f];
        packet.extend_from_slice(&(words as u32).to_le_bytes()[..3]);
        packet.extend_from_slice(&payload);
        let parts = splitter.split(&packet, &packet);
        assert_eq!(parts, vec![packet]);
    }

    #[test]
    fn splitter_abridged_extended_quick_ack() {
        let mut splitter = MsgSplitter::new(PROTO_ABRIDGED_INT);
        let words = 0x80_usize;
        let payload = vec![7u8; words * 4];
        let mut packet = vec![0xff];
        packet.extend_from_slice(&(words as u32).to_le_bytes()[..3]);
        packet.extend_from_slice(&payload);
        let parts = splitter.split(&packet, &packet);
        assert_eq!(parts, vec![packet]);
    }

    #[test]
    fn splitter_intermediate_waits_for_whole_packet() {
        let mut splitter = MsgSplitter::new(PROTO_INTERMEDIATE_INT);
        let payload = vec![7u8; 8];
        let mut packet = (payload.len() as u32).to_le_bytes().to_vec();
        packet.extend_from_slice(&payload);
        assert!(splitter.split(&packet[..5], &packet[..5]).is_empty());
        let parts = splitter.split(&packet[5..], &packet[5..]);
        assert_eq!(parts, vec![packet]);
    }
}

#[cfg(test)]
mod vector_tests {
    use super::*;

    #[test]
    fn python_generated_handshake() {
        let bytes = hex::decode(
            "0000000000000000000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f000102030405060708090a0b0c0d0e0f9942eac2b4c81b71",
        )
        .unwrap();
        let handshake: [u8; 64] = bytes.try_into().unwrap();
        let parsed = try_handshake(&handshake, b"0123456789abcdef").unwrap();
        assert_eq!(parsed.dc, 5);
        assert!(parsed.is_media);
        assert_eq!(parsed.proto_tag, PROTO_TAG_SECURE);
    }
}
