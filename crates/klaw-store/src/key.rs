//! 13-축 정규 주소 키, 내용주소 Unit IR 키, 12B 프로비넌스 레코드 (`#388` 6절 계약).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 13-축 정규 주소 키:
/// `(kind, law_id, mst, part, jo, jo_br, ord, para, item, mok, unit, sent, clause)`
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CanonKey {
    pub kind: String,
    pub law_id: String,
    pub mst: String,
    pub part: u8,
    pub jo: u32,
    pub jo_br: u16,
    pub ord: u16,
    pub para: u16,
    pub item: u16,
    pub mok: u16,
    pub unit: u8,
    pub sent: u16,
    pub clause: u16,
}

/// 128-bit 결정적 정규 키 (SHA-256 상위 16바이트, 도메인 분리).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NormKey(pub [u8; 16]);

impl NormKey {
    pub fn hex(&self) -> String {
        let mut s = String::with_capacity(32);
        for b in self.0 {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }
}

impl CanonKey {
    /// 13-축 전체를 길이 접두어 인코딩해 충돌 없는 128-bit `NormKey`를 계산한다.
    pub fn norm_key(&self) -> NormKey {
        let mut h = Sha256::new();
        h.update(b"klaw.canon.v1\0");
        for s in [&self.kind, &self.law_id, &self.mst] {
            h.update((s.len() as u32).to_le_bytes());
            h.update(s.as_bytes());
        }
        h.update([self.part]);
        h.update(self.jo.to_le_bytes());
        h.update(self.jo_br.to_le_bytes());
        h.update(self.ord.to_le_bytes());
        h.update(self.para.to_le_bytes());
        h.update(self.item.to_le_bytes());
        h.update(self.mok.to_le_bytes());
        h.update([self.unit]);
        h.update(self.sent.to_le_bytes());
        h.update(self.clause.to_le_bytes());
        let d = h.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&d[..16]);
        NormKey(out)
    }
}

/// 2-모드(`Text`/`Item`) 내용주소 Unit IR 키: `hash(mode_bit || clean_text) + ksem_ver`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UnitIrKey {
    pub mode_bit: u8,
    pub digest: [u8; 16],
    pub ksem_ver: String,
}

impl UnitIrKey {
    pub const MODE_TEXT: u8 = 0;
    pub const MODE_ITEM: u8 = 1;

    pub fn compute(mode_bit: u8, clean_text: &str, ksem_ver: &str) -> Self {
        let mut h = Sha256::new();
        h.update(b"klaw.unit_ir.v1\0");
        h.update([mode_bit]);
        h.update(clean_text.as_bytes());
        let d = h.finalize();
        let mut digest = [0u8; 16];
        digest.copy_from_slice(&d[..16]);
        Self {
            mode_bit,
            digest,
            ksem_ver: ksem_ver.to_string(),
        }
    }

    pub fn hex(&self) -> String {
        let mut s = String::with_capacity(32);
        for b in self.digest {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }
}

/// 12B 프로비넌스 레코드 (`#388` 6절 계약 5):
/// - `lattice_term_mask`: 17개 단말 비트마스크
/// - `flags`: `ok(0) | is_item(1) | used_norm(2) | used_kb_term(3) | fail_reason(4..8) | pred_rule_id(8..20) | mod_id(20..28)`
/// - `tail_id`: 미인식 어미·술어 꼬리 사전 ID
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Provenance12 {
    pub lattice_term_mask: u32,
    pub flags: u32,
    pub tail_id: u32,
}

impl Provenance12 {
    pub const FLAG_OK: u32 = 1 << 0;
    pub const FLAG_IS_ITEM: u32 = 1 << 1;
    pub const FLAG_USED_NORM: u32 = 1 << 2;
    pub const FLAG_USED_KB_TERM: u32 = 1 << 3;

    pub fn is_ok(&self) -> bool {
        (self.flags & Self::FLAG_OK) != 0
    }
    pub fn used_norm(&self) -> bool {
        (self.flags & Self::FLAG_USED_NORM) != 0
    }
    pub fn used_kb_term(&self) -> bool {
        (self.flags & Self::FLAG_USED_KB_TERM) != 0
    }
    pub fn fail_reason(&self) -> u8 {
        ((self.flags >> 4) & 0x0f) as u8
    }
    pub fn pred_rule_id(&self) -> u16 {
        ((self.flags >> 8) & 0x0fff) as u16
    }
    pub fn mod_id(&self) -> u8 {
        ((self.flags >> 20) & 0xff) as u8
    }

    pub fn pack(
        lattice_term_mask: u32,
        ok: bool,
        is_item: bool,
        used_norm: bool,
        used_kb_term: bool,
        fail_reason: u8,
        pred_rule_id: u16,
        mod_id: u8,
        tail_id: u32,
    ) -> Self {
        let mut flags = 0u32;
        if ok { flags |= Self::FLAG_OK; }
        if is_item { flags |= Self::FLAG_IS_ITEM; }
        if used_norm { flags |= Self::FLAG_USED_NORM; }
        if used_kb_term { flags |= Self::FLAG_USED_KB_TERM; }
        flags |= ((fail_reason & 0x0f) as u32) << 4;
        flags |= ((pred_rule_id & 0x0fff) as u32) << 8;
        flags |= (mod_id as u32) << 20;
        Self { lattice_term_mask, flags, tail_id }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provenance_is_exactly_12_bytes() {
        assert_eq!(std::mem::size_of::<Provenance12>(), 12);
        let p = Provenance12::pack(0x1_ffff, true, false, true, false, 3, 42, 7, 999);
        assert!(p.is_ok());
        assert!(p.used_norm());
        assert!(!p.used_kb_term());
        assert_eq!(p.fail_reason(), 3);
        assert_eq!(p.pred_rule_id(), 42);
        assert_eq!(p.mod_id(), 7);
        assert_eq!(p.tail_id, 999);
    }

    #[test]
    fn canon_key_distinguishes_dup_articles_and_mok_and_clause() {
        let base = CanonKey {
            kind: "법률".into(),
            law_id: "001872".into(),
            mst: "260001".into(),
            part: 0,
            jo: 53,
            jo_br: 0,
            ord: 0,
            para: 1,
            item: 1,
            mok: 1,
            unit: 0,
            sent: 0,
            clause: 0,
        };
        let mut dup_ord = base.clone();
        dup_ord.ord = 1;
        let mut diff_mok = base.clone();
        diff_mok.mok = 2;
        let mut diff_clause = base.clone();
        diff_clause.clause = 1;

        assert_ne!(base.norm_key(), dup_ord.norm_key());
        assert_ne!(base.norm_key(), diff_mok.norm_key());
        assert_ne!(base.norm_key(), diff_clause.norm_key());
        assert_eq!(base.norm_key(), base.clone().norm_key());
    }

    #[test]
    fn unit_ir_key_separates_text_and_item_modes() {
        let k0 = UnitIrKey::compute(UnitIrKey::MODE_TEXT, "사용자는 기록하여야 한다.", "v1");
        let k1 = UnitIrKey::compute(UnitIrKey::MODE_ITEM, "사용자는 기록하여야 한다.", "v1");
        assert_ne!(k0.digest, k1.digest);
    }
}
