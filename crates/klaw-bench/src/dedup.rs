//! `#388` Part 1 (M0) 1번 스파이크: 2-모드(`Text` vs `Item`) 교차 법령 Unit IR 중복률 측정기.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::BufRead;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum UnitMode {
    Text = 0,
    Item = 1,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DedupReport {
    pub laws_scanned: usize,
    pub total_units: usize,
    pub text_units: usize,
    pub item_units: usize,
    pub unique_units: usize,
    pub unique_text_units: usize,
    pub unique_item_units: usize,
    pub cross_mode_same_surface: usize,
    pub unique_ratio: f64,
    pub dedup_saving_ratio: f64,
    pub estimated_cold_sem_speedup: f64,
}

/// 조문 머리(`(목적)` 등 제목 괄호) 및 앞뒤 공백을 정리한 결정적 표면 문자열을 만든다.
pub fn clean_unit_text(raw: &str, is_article_head: bool) -> String {
    let mut s = raw.trim();
    if is_article_head && s.starts_with('(') {
        if let Some(end) = s.find(')') {
            s = s[end + 1..].trim();
        }
    }
    let mut out = String::with_capacity(s.len());
    let mut prev_ws = false;
    for ch in s.chars() {
        if ch.is_whitespace() {
            if !prev_ws && !out.is_empty() {
                out.push(' ');
            }
            prev_ws = true;
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// `hash("klaw.unit_ir.v1\0" || mode_bit || clean_text)` 상위 128비트 키.
pub fn compute_unit_digest(mode: UnitMode, clean_text: &str) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(b"klaw.unit_ir.v1\0");
    h.update([mode as u8]);
    h.update(clean_text.as_bytes());
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

fn surface_digest(clean_text: &str) -> [u8; 16] {
    let d = Sha256::digest(clean_text.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

#[derive(Default)]
struct DedupAcc {
    laws_scanned: usize,
    text_units: usize,
    item_units: usize,
    uniq_text: HashSet<[u8; 16]>,
    uniq_item: HashSet<[u8; 16]>,
    surf_text: HashSet<[u8; 16]>,
    surf_item: HashSet<[u8; 16]>,
}

impl DedupAcc {
    fn observe_law(&mut self, law: &Value) {
        if law.get("context").and_then(|v| v.as_bool()).unwrap_or(false) {
            return;
        }
        let Some(arts) = law.get("articles").and_then(|v| v.as_array()) else {
            return;
        };
        self.laws_scanned += 1;
        for art in arts {
            if art.get("deleted").and_then(|v| v.as_bool()).unwrap_or(false)
                || art.get("future").and_then(|v| v.as_bool()).unwrap_or(false)
            {
                continue;
            }
            if !art.get("no_sem").and_then(|v| v.as_bool()).unwrap_or(false) {
                if let Some(at) = art.get("text").and_then(|v| v.as_str()) {
                    let c = clean_unit_text(at, true);
                    if !c.is_empty() && c != "삭제" {
                        self.text_units += 1;
                        self.uniq_text.insert(compute_unit_digest(UnitMode::Text, &c));
                        self.surf_text.insert(surface_digest(&c));
                    }
                }
            }
            let Some(paras) = art.get("paras").and_then(|v| v.as_array()) else {
                continue;
            };
            for para in paras {
                if para.get("deleted").and_then(|v| v.as_bool()).unwrap_or(false) {
                    continue;
                }
                if let Some(pt) = para.get("text").and_then(|v| v.as_str()) {
                    let c = clean_unit_text(pt, false);
                    if !c.is_empty() && c != "삭제" {
                        self.text_units += 1;
                        self.uniq_text.insert(compute_unit_digest(UnitMode::Text, &c));
                        self.surf_text.insert(surface_digest(&c));
                    }
                }
                let Some(items) = para.get("items").and_then(|v| v.as_array()) else {
                    continue;
                };
                for it in items {
                    if let Some(it_t) = it.get("text").and_then(|v| v.as_str()) {
                        let c = clean_unit_text(it_t, false);
                        if !c.is_empty() && c != "삭제" {
                            self.item_units += 1;
                            self.uniq_item.insert(compute_unit_digest(UnitMode::Item, &c));
                            self.surf_item.insert(surface_digest(&c));
                        }
                    }
                    if let Some(subs) = it.get("subs").and_then(|v| v.as_array()) {
                        for sub in subs {
                            if let Some(st) = sub.get("text").and_then(|v| v.as_str()) {
                                let c = clean_unit_text(st, false);
                                if !c.is_empty() && c != "삭제" {
                                    self.item_units += 1;
                                    self.uniq_item.insert(compute_unit_digest(UnitMode::Item, &c));
                                    self.surf_item.insert(surface_digest(&c));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn finish(self) -> DedupReport {
        let total_units = self.text_units + self.item_units;
        let unique_text_units = self.uniq_text.len();
        let unique_item_units = self.uniq_item.len();
        // mode_bit 가 도메인 분리되므로 Text 키와 Item 키는 겹치지 않는다.
        let unique_units = unique_text_units + unique_item_units;
        let cross_mode_same_surface = self.surf_text.intersection(&self.surf_item).count();
        let unique_ratio = if total_units > 0 {
            unique_units as f64 / total_units as f64
        } else {
            1.0
        };
        let dedup_saving_ratio = (1.0 - unique_ratio).max(0.0);
        let estimated_cold_sem_speedup = if unique_units > 0 {
            total_units as f64 / unique_units as f64
        } else {
            1.0
        };
        DedupReport {
            laws_scanned: self.laws_scanned,
            total_units,
            text_units: self.text_units,
            item_units: self.item_units,
            unique_units,
            unique_text_units,
            unique_item_units,
            cross_mode_same_surface,
            unique_ratio,
            dedup_saving_ratio,
            estimated_cold_sem_speedup,
        }
    }
}

pub fn profile_laws_slice(laws: &[Value]) -> DedupReport {
    let mut acc = DedupAcc::default();
    for l in laws {
        acc.observe_law(l);
    }
    acc.finish()
}

pub fn profile_laws_jsonl(rd: impl BufRead) -> Result<DedupReport, String> {
    let mut acc = DedupAcc::default();
    for line in rd.lines() {
        let line = line.map_err(|e| e.to_string())?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(trimmed).map_err(|e| format!("JSON 파싱 실패: {e}"))?;
        let law = if v.get("articles").is_none() && v.get("law").is_some() {
            &v["law"]
        } else {
            &v
        };
        if !law.is_null() {
            acc.observe_law(law);
        }
    }
    Ok(acc.finish())
}

/// 로컬 스모크·단위 검증용 합성 법령 말뭉치 생성기 (자치법규·법령 공통 상투구 반복 반영).
pub fn generate_synthetic_laws(n_laws: usize) -> Vec<Value> {
    let mut out = Vec::with_capacity(n_laws);
    for idx in 0..n_laws {
        let region = idx % 17;
        let unique_clause = format!("제{region}권역 시장은 매년 {idx}회 실태조사를 실시하여야 한다.");
        out.push(json!({
            "id": format!("{:06}", idx + 1),
            "kind": if idx % 5 == 0 { "법률" } else { "조례" },
            "name": format!("시험조례 제{}호", idx + 1),
            "articles": [
                {
                    "code": 1000,
                    "text": "(목적) 이 조례는 주민의 복리 증진과 안전 관리에 필요한 사항을 규정함을 목적으로 한다.",
                    "paras": []
                },
                {
                    "code": 2000,
                    "text": "",
                    "paras": [
                        {
                            "no": 1,
                            "text": "이 조례에서 사용하는 용어의 뜻은 다음과 같다.",
                            "items": [
                                {"no": 1, "text": "관리자란 시설을 운영하는 자를 말한다.", "subs": []},
                                {"no": 2, "text": "이용자란 시설을 이용하는 주민을 말한다.", "subs": []}
                            ]
                        },
                        {
                            "no": 2,
                            "text": unique_clause,
                            "items": [
                                {"no": 1, "text": "이 조례에서 사용하는 용어의 뜻은 다음과 같다.", "subs": []}
                            ]
                        }
                    ]
                }
            ]
        }));
    }
    out
}
