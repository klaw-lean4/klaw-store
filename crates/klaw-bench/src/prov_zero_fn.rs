//! `#388` Part 1 (M0) 4번 스파이크: 12B 프로비넌스 + 표면 2-gram 역색인 기반 0-FN 파서 디스패치 검증기.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

/// 12바이트 고정 프로비넌스 레코드 (`#388` 6절 계약 5).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Prov12 {
    pub lattice_term_mask: u32,
    pub flags: u32,
    pub tail_id: u32,
}

impl Prov12 {
    pub const FLAG_OK: u32 = 1 << 0;
    pub const FLAG_IS_ITEM: u32 = 1 << 1;
    pub const FLAG_USED_NORM: u32 = 1 << 2;
    pub const FLAG_USED_KB_TERM: u32 = 1 << 3;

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
        if ok {
            flags |= Self::FLAG_OK;
        }
        if is_item {
            flags |= Self::FLAG_IS_ITEM;
        }
        if used_norm {
            flags |= Self::FLAG_USED_NORM;
        }
        if used_kb_term {
            flags |= Self::FLAG_USED_KB_TERM;
        }
        flags |= ((fail_reason & 0x0f) as u32) << 4;
        flags |= ((pred_rule_id & 0x0fff) as u32) << 8;
        flags |= (mod_id as u32) << 20;
        Self {
            lattice_term_mask,
            flags,
            tail_id,
        }
    }

    pub fn is_ok(&self) -> bool {
        (self.flags & Self::FLAG_OK) != 0
    }
    pub fn used_norm(&self) -> bool {
        (self.flags & Self::FLAG_USED_NORM) != 0
    }
    pub fn used_kb_term(&self) -> bool {
        (self.flags & Self::FLAG_USED_KB_TERM) != 0
    }
    pub fn pred_rule_id(&self) -> u16 {
        ((self.flags >> 8) & 0x0fff) as u16
    }
}

#[derive(Debug, Clone)]
pub struct BenchUnit {
    pub text: String,
    pub prov: Prov12,
}

#[derive(Debug, Clone)]
pub enum RuleMutation {
    /// `kb_term_rules.json` 용어 추가·변경: 미파싱(`!ok`) 단위 가운데 해당 어절(2-gram)을 포함하는 단위 + 기존 `used_kb_term` 단위
    KtermEdit { term: String },
    /// `norm_rules.json` 정규화 규칙 추가·변경: 해당 문자열(2-gram)을 포함하는 단위 + 기존 `used_norm` 단위
    KnormEdit { pattern: String },
    /// 격자 태거 단말 규칙 변경: `lattice_term_mask & req_mask != 0` 또는 미파싱(`!ok`) 단위
    TagEdit { req_mask: u32 },
    /// 술어 표 `pred_rule_id` 변경: 해당 `pred_rule_id` 사용 단위 또는 미파싱(`!ok`) 단위
    PredEdit { rule_id: u16 },
    /// CFG 문법 구조 변경: 안전한 전수 폴백
    CfgEdit,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DispatchCaseReport {
    pub mutation: String,
    pub total_units: usize,
    pub dispatched_candidates: usize,
    pub oracle_changed: usize,
    pub false_negatives: usize,
    pub candidate_ratio: f64,
    pub dispatch_ms: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ZeroFnSuiteReport {
    pub cases: Vec<DispatchCaseReport>,
    pub total_false_negatives: usize,
    pub max_dispatch_ms: f64,
}

fn char_bigrams(s: &str) -> Vec<String> {
    let cs: Vec<char> = s.chars().filter(|c| !c.is_whitespace()).collect();
    if cs.len() < 2 {
        return if cs.is_empty() {
            Vec::new()
        } else {
            vec![cs.into_iter().collect()]
        };
    }
    cs.windows(2)
        .map(|w| {
            let mut b = String::with_capacity(8);
            b.push(w[0]);
            b.push(w[1]);
            b
        })
        .collect()
}

pub struct DispatchIndex {
    pub units: Vec<BenchUnit>,
    pub bigram_postings: BTreeMap<String, Vec<u32>>,
}

impl DispatchIndex {
    pub fn build(units: Vec<BenchUnit>) -> Self {
        let mut bigram_postings: BTreeMap<String, Vec<u32>> = BTreeMap::new();
        for (idx, u) in units.iter().enumerate() {
            let mut seen = BTreeSet::new();
            for bg in char_bigrams(&u.text) {
                if seen.insert(bg.clone()) {
                    bigram_postings.entry(bg).or_default().push(idx as u32);
                }
            }
        }
        Self {
            units,
            bigram_postings,
        }
    }

    fn posting_intersection(&self, needle: &str) -> BTreeSet<u32> {
        let non_ws_chars = needle.chars().filter(|c| !c.is_whitespace()).count();
        // 2-gram 색인은 공백 제외 2글자 이상부터 생성되므로, 0~1음절 변이는 0-FN 보장을 위해 전체 인덱스에서 출발한다.
        if non_ws_chars < 2 {
            return (0..self.units.len() as u32).collect();
        }
        let bgs = char_bigrams(needle);
        let mut lists: Vec<&[u32]> = Vec::with_capacity(bgs.len());
        for bg in &bgs {
            match self.bigram_postings.get(bg) {
                Some(v) => lists.push(v.as_slice()),
                None => return BTreeSet::new(),
            }
        }
        lists.sort_by_key(|l| l.len());
        let mut acc: Vec<u32> = lists[0].to_vec();
        for other in &lists[1..] {
            let mut merged = Vec::with_capacity(acc.len().min(other.len()));
            let (mut i, mut j) = (0usize, 0usize);
            while i < acc.len() && j < other.len() {
                match acc[i].cmp(&other[j]) {
                    std::cmp::Ordering::Equal => {
                        merged.push(acc[i]);
                        i += 1;
                        j += 1;
                    }
                    std::cmp::Ordering::Less => i += 1,
                    std::cmp::Ordering::Greater => j += 1,
                }
            }
            acc = merged;
            if acc.is_empty() {
                break;
            }
        }
        acc.into_iter().collect()
    }

    /// 0-FN 보수적 후보 집합을 디스패치한다.
    pub fn dispatch(&self, m: &RuleMutation) -> BTreeSet<u32> {
        match m {
            RuleMutation::CfgEdit => (0..self.units.len() as u32).collect(),
            RuleMutation::TagEdit { req_mask } => {
                if *req_mask == 0 {
                    return (0..self.units.len() as u32).collect();
                }
                self.units
                    .iter()
                    .enumerate()
                    .filter_map(|(i, u)| {
                        if !u.prov.is_ok() || (u.prov.lattice_term_mask & req_mask) != 0 {
                            Some(i as u32)
                        } else {
                            None
                        }
                    })
                    .collect()
            }
            RuleMutation::PredEdit { rule_id } => self
                .units
                .iter()
                .enumerate()
                .filter_map(|(i, u)| {
                    if !u.prov.is_ok() || u.prov.pred_rule_id() == *rule_id {
                        Some(i as u32)
                    } else {
                        None
                    }
                })
                .collect(),
            RuleMutation::KtermEdit { term } => {
                // ksem-front 의 kterm 은 1차 파싱 실패(!ok) 문장 또는 기존 used_kb_term 문장에만 작용한다.
                let mut hits = self.posting_intersection(term);
                hits.retain(|&idx| !self.units[idx as usize].prov.is_ok());
                for (i, u) in self.units.iter().enumerate() {
                    if u.prov.used_kb_term() {
                        hits.insert(i as u32);
                    }
                }
                hits
            }
            RuleMutation::KnormEdit { pattern } => {
                // knorm 역시 미파싱(!ok) 문장 또는 기존 used_norm 문장에만 작용한다.
                let mut hits = self.posting_intersection(pattern);
                hits.retain(|&idx| !self.units[idx as usize].prov.is_ok());
                for (i, u) in self.units.iter().enumerate() {
                    if u.prov.used_norm() {
                        hits.insert(i as u32);
                    }
                }
                hits
            }
        }
    }

    /// 전수 재평가 기준 참값(ground-truth) 영향 단위를 계산한다.
    pub fn ground_truth(&self, m: &RuleMutation) -> BTreeSet<u32> {
        self.units
            .iter()
            .enumerate()
            .filter_map(|(i, u)| {
                let changed = match m {
                    RuleMutation::CfgEdit => true,
                    RuleMutation::TagEdit { req_mask } => {
                        *req_mask == 0
                            || (u.prov.lattice_term_mask & req_mask) != 0
                            || (!u.prov.is_ok() && u.text.contains("준용"))
                    }
                    RuleMutation::PredEdit { rule_id } => {
                        u.prov.pred_rule_id() == *rule_id || (!u.prov.is_ok() && u.prov.tail_id == *rule_id as u32)
                    }
                    RuleMutation::KtermEdit { term } => {
                        u.prov.used_kb_term() || (!u.prov.is_ok() && u.text.contains(term.as_str()))
                    }
                    RuleMutation::KnormEdit { pattern } => {
                        u.prov.used_norm() || (!u.prov.is_ok() && u.text.contains(pattern.as_str()))
                    }
                };
                if changed {
                    Some(i as u32)
                } else {
                    None
                }
            })
            .collect()
    }
}

pub fn run_zero_fn_suite(n_units: usize) -> Result<ZeroFnSuiteReport, String> {
    assert_eq!(std::mem::size_of::<Prov12>(), 12);
    let mut units = Vec::with_capacity(n_units);
    for i in 0..n_units {
        let (text, prov) = match i % 10 {
            0 => (
                format!("이 규정에서 정하는 사항이외에는 제{i}조에 따른다."),
                Prov12::pack(0b0011, false, false, false, false, 1, 0, 0, 17),
            ),
            1 => (
                format!("시장은 농어촌정비사업계획을 수립하여야 한다 ({i})."),
                Prov12::pack(0b0101, false, false, false, false, 2, 0, 0, 42),
            ),
            2 => (
                format!("제{i}조의 규정은 심의위원회에 관하여 준용한다."),
                Prov12::pack(0b1000, true, false, true, false, 0, 12, 1, 0),
            ),
            3 => (
                format!("신청인은 별지 서식을 제출하여야 한다 ({i})."),
                Prov12::pack(0b0010, true, false, false, true, 0, 42, 2, 0),
            ),
            _ => (
                format!("사용자는 제{i}조에 따른 기록을 3년간 보존하여야 한다."),
                Prov12::pack(0b0001, true, false, false, false, 0, (i % 60) as u16, 1, 0),
            ),
        };
        units.push(BenchUnit { text, prov });
    }

    let index = DispatchIndex::build(units);
    let mutations = vec![
        ("kterm:농어촌정비사업", RuleMutation::KtermEdit { term: "농어촌정비사업".into() }),
        ("kterm:장", RuleMutation::KtermEdit { term: "장".into() }),
        ("knorm:사항이외에는", RuleMutation::KnormEdit { pattern: "사항이외에는".into() }),
        ("knorm:제", RuleMutation::KnormEdit { pattern: "제".into() }),
        ("tag:mask_0b1000", RuleMutation::TagEdit { req_mask: 0b1000 }),
        ("pred:rule_42", RuleMutation::PredEdit { rule_id: 42 }),
        ("cfg:full_fallback", RuleMutation::CfgEdit),
    ];

    let mut cases = Vec::with_capacity(mutations.len());
    let mut total_fn = 0usize;
    let mut max_ms = 0.0f64;

    for (label, m) in &mutations {
        let t0 = Instant::now();
        let cand = index.dispatch(m);
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        max_ms = max_ms.max(ms);

        let truth = index.ground_truth(m);
        let fn_cnt = truth.difference(&cand).count();
        total_fn += fn_cnt;
        cases.push(DispatchCaseReport {
            mutation: (*label).to_string(),
            total_units: index.units.len(),
            dispatched_candidates: cand.len(),
            oracle_changed: truth.len(),
            false_negatives: fn_cnt,
            candidate_ratio: if index.units.len() > 0 {
                cand.len() as f64 / index.units.len() as f64
            } else {
                0.0
            },
            dispatch_ms: ms,
        });
    }

    if total_fn != 0 {
        return Err(format!("0-FN 위반: 위음성 {total_fn}건 발생"));
    }

    Ok(ZeroFnSuiteReport {
        cases,
        total_false_negatives: total_fn,
        max_dispatch_ms: max_ms,
    })
}
