//! Elasticsearch 색인 생성·문서 변환·별칭 무중단 갈아타기 (`db/es_index.py` Rust 포팅, #147, #366).

use anyhow::{anyhow, bail, Result};
use regex::Regex;
use reqwest::{Client, Method};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

use crate::ES_KEYWORD_MAX_BYTES;

/// 목 번호를 한글 순서(가·나·다… 허·고·노… 히)로 바꿀 때 쓰는 초성·중성 순서다.
/// 가나다…허 28자 뒤에도 숫자가 아니라 한글 순서(고·노·도…)를 이어 간다 (#879).
fn hangul_mok_label(sno: i64) -> Option<char> {
    if sno < 1 {
        return None;
    }
    let idx = usize::try_from(sno - 1).ok()?;
    // 초성 14자(ㄱㄴㄷㄹㅁㅂㅅㅇㅈㅊㅋㅌㅍㅎ) × 중성 6자(ㅏㅓㅗㅜㅡㅣ) = 84자.
    const INITIALS: [u32; 14] = [0, 2, 3, 5, 6, 7, 9, 11, 12, 14, 15, 16, 17, 18];
    const VOWELS: [u32; 6] = [0, 4, 8, 13, 18, 20];
    let vowel = idx / INITIALS.len();
    let initial = idx % INITIALS.len();
    let v = *VOWELS.get(vowel)?;
    let l = INITIALS[initial];
    char::from_u32(0xAC00 + (l * 21 + v) * 28)
}
const DEFAULT_TEMPLATE: &str = include_str!("../../../db/es_index_template.json");

pub fn load_index_template(
    user_dictionary: Option<&str>,
    refresh_interval: &str,
    template_path: Option<&Path>,
) -> Result<Value> {
    let raw = match template_path {
        Some(p) => fs::read_to_string(p)?,
        None => DEFAULT_TEMPLATE.to_string(),
    };
    let mut body: Value =
        serde_json::from_str(&raw).map_err(|e| anyhow!("색인 템플릿 JSON 파싱 실패: {e}"))?;
    apply_index_template_options(&mut body, user_dictionary, refresh_interval)?;
    Ok(body)
}

/// 템플릿에 `refresh_interval` 과 사용자 사전 지정을 적용한다.
///
/// 적용할 자리가 없으면 조용히 건너뛰지 않고 오류로 알린다. 자리가 없는 템플릿을
/// 그대로 보내면 요청한 설정이 적용되지 않은 색인이 성공한 것처럼 남는다 (#740).
fn apply_index_template_options(
    body: &mut Value,
    user_dictionary: Option<&str>,
    refresh_interval: &str,
) -> Result<()> {
    if refresh_interval.trim().is_empty() {
        bail!("refresh_interval 이 비어 있습니다");
    }
    let settings = body
        .get_mut("settings")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| {
            anyhow!("색인 템플릿에 settings 객체가 없어 refresh_interval 을 적용할 수 없습니다")
        })?;
    let index_settings = settings
        .get_mut("index")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| {
            anyhow!(
                "색인 템플릿에 settings.index 객체가 없어 refresh_interval 을 적용할 수 없습니다"
            )
        })?;
    index_settings.insert("refresh_interval".into(), json!(refresh_interval));
    // 사용자 사전을 지정한 경우에만 ko_tok 토크나이저가 있어야 한다.
    // 빈 문자열 지정(사용자 사전 제거)도 지정이므로 같은 검사를 받는다.
    if let Some(user_dictionary) = user_dictionary {
        let tokenizer = settings
            .get_mut("analysis")
            .and_then(|a| a.get_mut("tokenizer"))
            .and_then(|t| t.get_mut("ko_tok"))
            .and_then(Value::as_object_mut)
            .ok_or_else(|| {
                anyhow!(
                    "색인 템플릿에 settings.analysis.tokenizer.ko_tok 객체가 없어 사용자 사전 지정을 적용할 수 없습니다"
                )
            })?;
        if user_dictionary.is_empty() {
            tokenizer.remove("user_dictionary");
        } else {
            tokenizer.insert("user_dictionary".into(), json!(user_dictionary));
        }
    }
    Ok(())
}

/// 색인 문서의 keyword 필드가 상한 안에 있는지 본다.
fn check_keyword_field(field: &str, value: &str) -> Result<()> {
    let bytes = value.len();
    if bytes == 0 || bytes > ES_KEYWORD_MAX_BYTES {
        let mut shown: String = value.chars().take(40).collect();
        if shown.len() < value.len() {
            shown.push('…');
        }
        bail!(
            "ES keyword 필드 {field} 값이 1..{ES_KEYWORD_MAX_BYTES}바이트를 벗어남({bytes}바이트): {shown:?} (상한 초과 값은 색인되지 않아 문서 식별이 깨진다)"
        );
    }
    Ok(())
}

/// 경계 날짜가 실존하는 `YYYY-MM-DD` 인지 검사하고 (연, 월, 일) 로 돌려준다.
fn parse_pg_date(bound: &str, pg_range: &str) -> Result<(i64, u32, u32)> {
    let parts: Vec<&str> = bound.split('-').collect();
    let valid_shape = parts.len() == 3
        && parts[0].len() >= 4
        && parts[0].bytes().all(|b| b.is_ascii_digit())
        && parts[1].len() == 2
        && parts[1].bytes().all(|b| b.is_ascii_digit())
        && parts[2].len() == 2
        && parts[2].bytes().all(|b| b.is_ascii_digit());
    if !valid_shape {
        bail!("daterange 경계 날짜 형식이 YYYY-MM-DD 가 아닙니다: {bound:?} (구간 {pg_range:?})");
    }
    let year: i64 = parts[0].parse().map_err(|_| {
        anyhow!("daterange 경계 연도를 읽을 수 없습니다: {bound:?} (구간 {pg_range:?})")
    })?;
    let month: u32 = parts[1].parse().unwrap();
    let day: u32 = parts[2].parse().unwrap();
    // PostgreSQL date 에는 0년이 없고, ES 의 0000년은 기원전 1년이라 뜻이 어긋난다.
    if year < 1 {
        bail!("daterange 경계 연도가 1 이상이 아닙니다: {bound:?} (구간 {pg_range:?})");
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => bail!("daterange 경계 월이 1..12 를 벗어났습니다: {bound:?} (구간 {pg_range:?})"),
    };
    if day < 1 || day > days_in_month {
        bail!("daterange 경계 날짜가 실존하지 않습니다: {bound:?} (구간 {pg_range:?})");
    }
    Ok((year, month, day))
}

/// 날짜를 일련번호로 바꾼다. 구간이 비었는지·역전됐는지 비교하는 데만 쓴다.
fn date_ordinal(year: i64, month: u32, day: u32) -> i64 {
    // Howard Hinnant 의 days_from_civil. 연도가 1 이상이라 음수 나눗셈 보정이 필요 없다.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe
}

fn format_pg_date((year, month, day): (i64, u32, u32)) -> String {
    format!("{year:04}-{month:02}-{day:02}")
}

pub fn pg_daterange_to_es(pg_range: &str) -> Result<Value> {
    static RX: OnceLock<Regex> = OnceLock::new();
    let trimmed = pg_range.trim();
    // 빈 구간과 하한 없는 구간은 스키마가 막지만, 동기화기에서도 조용한 다른 뜻으로 바꾸지 않고 거부한다 (#695).
    if trimmed == "empty" {
        bail!("빈 유효 구간(empty)은 ES date_range 로 바꿀 수 없습니다: {pg_range:?}");
    }
    let rx = RX.get_or_init(|| Regex::new(r"^([\[\(])([^,]*),([^\]\)]*)([\]\)])$").unwrap());
    let Some(c) = rx.captures(trimmed) else {
        bail!("유효하지 않은 daterange 형식: {pg_range:?}");
    };
    let (lo_inc, lo, hi, hi_inc) = (&c[1], c[2].trim(), c[3].trim(), &c[4]);
    // 무한 경계는 빈 경계와 같은 뜻으로 정규화한다 (#740).
    // 하한의 빈 경계·-infinity 는 기존 계약대로 거부하고, 상한의 빈 경계·infinity 는
    // ES date_range 에서 상한 칸을 빼는 형태로 바꾼다. 반대쪽 무한은 뜻이 성립하지 않는다.
    if lo.is_empty() || lo.eq_ignore_ascii_case("-infinity") {
        bail!("하한이 없는 유효 구간은 ES date_range 로 바꿀 수 없습니다: {pg_range:?}");
    }
    if lo.eq_ignore_ascii_case("infinity") {
        bail!("하한이 infinity 인 유효 구간은 ES date_range 로 바꿀 수 없습니다: {pg_range:?}");
    }
    if hi.eq_ignore_ascii_case("-infinity") {
        bail!("상한이 -infinity 인 유효 구간은 ES date_range 로 바꿀 수 없습니다: {pg_range:?}");
    }
    let lo_date = parse_pg_date(lo, pg_range)?;
    let mut map = serde_json::Map::new();
    map.insert(
        if lo_inc == "[" { "gte" } else { "gt" }.into(),
        json!(format_pg_date(lo_date)),
    );
    if !hi.is_empty() && !hi.eq_ignore_ascii_case("infinity") {
        let hi_date = parse_pg_date(hi, pg_range)?;
        // 날짜 단위 구간이라 포함되는 첫날이 마지막 날보다 뒤면 빈 구간·역전 구간이다.
        let first = date_ordinal(lo_date.0, lo_date.1, lo_date.2) + i64::from(lo_inc == "(");
        let last = date_ordinal(hi_date.0, hi_date.1, hi_date.2) - i64::from(hi_inc == ")");
        if first > last {
            bail!("유효 구간이 비었거나 역전됐습니다: {pg_range:?}");
        }
        map.insert(
            if hi_inc == "]" { "lte" } else { "lt" }.into(),
            json!(format_pg_date(hi_date)),
        );
    }
    Ok(Value::Object(map))
}

/// 문서 id 에 들어가는 `part` 를 이스케이프한다. `%` 와 `:` 를 각각 `%25`,
/// `%3A` 로 바꿔 두어, `mst="a:b", part="c"` 와 `mst="a", part="b:c"` 처럼
/// 경계가 다른 두 조문이 같은 id 로 합쳐지지 않게 한다 (#879).
/// `mst` 는 콜론을 포함할 수 있지만 `part` 쪽에 원래 콜론이 없고 뒤의 정수
/// 세 칸도 콜론을 갖지 않으므로, 오른쪽부터 읽으면 경계가 유일하게 정해진다.
fn escape_doc_id_part(part: &str) -> String {
    let mut out = String::with_capacity(part.len());
    for c in part.chars() {
        match c {
            '%' => out.push_str("%25"),
            ':' => out.push_str("%3A"),
            _ => out.push(c),
        }
    }
    out
}

pub fn make_doc_id(mst: &str, part: &str, jo: i64, jo_br: i64, ord_idx: i64) -> String {
    let raw = format!("{mst}:{}:{jo}:{jo_br}:{ord_idx}", escape_doc_id_part(part));
    if raw.len() <= ES_KEYWORD_MAX_BYTES {
        raw
    } else {
        // Elasticsearch _id 상한(512바이트)을 넘는 경우에는 콜론이 없는 해시 식별자로
        // 접어 짧은 정상 id(항상 콜론 4개 이상 포함)와 절대 충돌하지 않게 한다 (#879).
        format!("sha256#{}", hex::encode(Sha256::digest(raw.as_bytes())))
    }
}

/// 항·호·목 본문이 삭제 표시만 남긴 것인지 판별한다 (#637).
/// klaw-xml 의 deleted 판정에 호·목 번호 접두어(`2.`, `가.`, `제2호`)를 허용한다.
fn is_deleted_component_text(text: &str) -> bool {
    static RX: OnceLock<Regex> = OnceLock::new();
    let rx = RX.get_or_init(|| {
        Regex::new(
            r"^\s*(?:제\s*\d+\s*(?:조|항|호|목)(?:\s*의\s*\d+)?\s*)?(?:[①-⑳]\s*)?(?:\d+(?:\s*의\s*\d+)?\s*\.\s*|[가-힣]\s*\.\s*|제\s*\d+\s*호\s*)?삭제\s*(?:<|〈|\[|$)",
        )
        .unwrap()
    });
    rx.is_match(text.trim())
}

fn value_is_deleted(v: &Value) -> bool {
    v.get("deleted").and_then(Value::as_bool).unwrap_or(false)
        || is_deleted_component_text(v.get("text").and_then(Value::as_str).unwrap_or(""))
}

/// 구성 요소가 삭제 표시인지 보되, 모양이 깨진 항목은 살아 있는 것으로 접지 않고 오류로 알린다.
fn component_is_deleted(v: &Value, what: &str) -> Result<bool> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("본문 {what} 항목이 객체가 아닙니다: {v}"))?;
    if let Some(deleted) = obj.get("deleted") {
        if !deleted.is_boolean() {
            bail!("본문 {what} 항목의 deleted 가 불리언이 아닙니다: {deleted}");
        }
    }
    if let Some(text) = obj.get("text") {
        if !text.is_string() {
            bail!("본문 {what} 항목의 text 가 문자열이 아닙니다: {text}");
        }
    }
    Ok(value_is_deleted(v))
}

/// 있으면 배열이어야 하는 본문 칸을 읽는다. 없는 칸은 빈 목록과 같은 뜻이다.
fn optional_array<'a>(v: &'a Value, field: &str, what: &str) -> Result<Option<&'a Vec<Value>>> {
    match v.get(field) {
        None => Ok(None),
        Some(Value::Array(arr)) => Ok(Some(arr)),
        Some(other) => bail!("본문 {what} 의 {field} 가 배열이 아닙니다: {other}"),
    }
}

pub fn extract_paras_and_items(body: &Value) -> Result<(Vec<i64>, Vec<String>)> {
    if !body.is_object() {
        bail!("본문이 객체가 아닙니다: {body}");
    }
    let mut paras = Vec::new();
    let mut items = Vec::new();
    // 삭제된 조문은 속한 항·호·목도 살아 있는 것으로 색인하지 않는다.
    if component_is_deleted(body, "조문")? {
        return Ok((paras, items));
    }
    if let Some(arr) = optional_array(body, "paras", "조문")? {
        for p in arr {
            if component_is_deleted(p, "항")? {
                continue;
            }
            // 항 번호 0은 항 없이 호가 조문 바로 아래 있는 경우의 표시다.
            // 번호가 없거나 비정수인 항을 0으로 접으면 그 경우와 구분이 사라지므로 오류로 알린다.
            let pno = p.get("no").and_then(Value::as_i64).ok_or_else(|| {
                anyhow!(
                    "본문 항 번호(no)가 없거나 정수가 아닙니다: {}",
                    p.get("no")
                        .map_or_else(|| "없음".to_string(), Value::to_string)
                )
            })?;
            if !(0..=i64::from(i32::MAX)).contains(&pno) {
                bail!(
                    "본문 항 번호(no)가 0..{} 범위를 벗어났습니다: {pno}",
                    i32::MAX
                );
            }
            if pno > 0 {
                paras.push(pno);
            }
            if let Some(its) = optional_array(p, "items", "항")? {
                for it in its {
                    if component_is_deleted(it, "호")? {
                        continue;
                    }
                    // 호 코드는 호번호*1000+가지번호다. 0은 호번호를 읽지 못한 경우의 표시이고,
                    // 음수·1000 미만·비정수는 호 경로를 만들 수 없어 items 에서 명시적으로 제외한다.
                    // 문서 본문 text 는 그대로 색인되므로 호 내용 자체가 사라지지는 않는다 (#740).
                    let Some(code) = it.get("no").and_then(Value::as_i64).filter(|c| *c >= 1000)
                    else {
                        continue;
                    };
                    let (in_n, in_b) = (code / 1000, code % 1000);
                    let i_str = if in_b != 0 {
                        format!("{in_n}의{in_b}")
                    } else {
                        in_n.to_string()
                    };
                    // 항 0인 호도 접두어를 붙여 항.호 경로 깊이를 일정하게 유지한다.
                    // 접두어를 빼면 목 경로가 항.호처럼 보여 구분이 깨진다.
                    let path = format!("{pno}.{i_str}");
                    items.push(path.clone());
                    if let Some(subs) = optional_array(it, "subs", "호")? {
                        for sub in subs {
                            if component_is_deleted(sub, "목")? {
                                continue;
                            }
                            // 목 번호 0 이하·비정수는 목 경로를 만들 수 없어 제외한다.
                            let Some(sno) =
                                sub.get("no").and_then(Value::as_i64).filter(|n| *n > 0)
                            else {
                                continue;
                            };
                            if let Some(ch) = hangul_mok_label(sno) {
                                items.push(format!("{path}.{ch}"));
                            } else {
                                items.push(format!("{path}.{sno}"));
                            }
                        }
                    }
                }
            }
        }
    }
    Ok((paras, items))
}

/// 문서 식별에 쓰는 정수 칸을 읽는다. 없거나 비정수인 값을 0으로 접으면
/// 서로 다른 조문이 같은 문서 id 로 겹칠 수 있어 오류로 알린다 (#740).
fn required_doc_int_field(row: &Value, field: &str) -> Result<i64> {
    let value = row.get(field).and_then(Value::as_i64).ok_or_else(|| {
        anyhow!(
            "문서 {field} 가 없거나 정수가 아닙니다: {}",
            row.get(field)
                .map_or_else(|| "없음".to_string(), Value::to_string)
        )
    })?;
    // 색인 매핑의 integer 범위를 벗어나거나 음수인 값은 식별자로 쓸 수 없다.
    if !(0..=i64::from(i32::MAX)).contains(&value) {
        bail!(
            "문서 {field} 가 0..{} 범위를 벗어났습니다: {value}",
            i32::MAX
        );
    }
    Ok(value)
}

/// 문자열이어야 하는 문서 칸을 읽는다. 비문자열을 빈 문자열로 접지 않는다 (#740).
fn required_doc_str_field<'a>(row: &'a Value, field: &str) -> Result<&'a str> {
    row.get(field).and_then(Value::as_str).ok_or_else(|| {
        anyhow!(
            "문서 {field} 가 없거나 문자열이 아닙니다: {}",
            row.get(field)
                .map_or_else(|| "없음".to_string(), Value::to_string)
        )
    })
}

pub fn article_row_to_es_doc(row: &Value, sync_seq: i64) -> Result<(String, Value)> {
    let jo = required_doc_int_field(row, "jo")?;
    let jo_br = required_doc_int_field(row, "jo_br")?;
    let ord_idx = required_doc_int_field(row, "ord")?;
    let title = required_doc_str_field(row, "title")?;
    let text = required_doc_str_field(row, "text")?;
    let jo_label = if jo_br != 0 {
        format!("제{jo}조의{jo_br}")
    } else {
        format!("제{jo}조")
    };
    // 본문 파싱에 실패하면 항·호·목이 빈 문서가 조용히 색인되므로 오류로 알린다 (#740).
    let body = match row.get("body") {
        Some(Value::String(s)) => serde_json::from_str::<Value>(s)
            .map_err(|e| anyhow!("문서 본문(body) JSON 파싱 실패: {e}"))?,
        Some(v) => v.clone(),
        None => bail!("문서 본문(body)이 없습니다"),
    };
    if !body.is_object() {
        bail!("문서 본문(body)이 객체가 아닙니다: {body}");
    }
    let (paras, items) = extract_paras_and_items(&body)?;
    let mst = required_doc_str_field(row, "mst")?;
    let law_id = required_doc_str_field(row, "law_id")?;
    let kind = required_doc_str_field(row, "kind")?;
    let level = required_doc_str_field(row, "level")?;
    let law_name = required_doc_str_field(row, "law_name")?;
    let effective = required_doc_str_field(row, "effective")?;
    let part = required_doc_str_field(row, "part")?;
    // keyword 필드 상한을 색인 전에 강제한다 (#695).
    check_keyword_field("mst", mst)?;
    check_keyword_field("law_id", law_id)?;
    check_keyword_field("kind", kind)?;
    check_keyword_field("level", level)?;
    check_keyword_field("part", part)?;
    check_keyword_field("jo_label", &jo_label)?;
    for item in &items {
        check_keyword_field("items", item)?;
    }
    let doc_id = make_doc_id(mst, part, jo, jo_br, ord_idx);
    let valid_str = required_doc_str_field(row, "valid")?;
    let mut doc = serde_json::Map::new();
    doc.insert("mst".into(), json!(mst));
    doc.insert("law_id".into(), json!(law_id));
    doc.insert("kind".into(), json!(kind));
    doc.insert("level".into(), json!(level));
    doc.insert("law_name".into(), json!(law_name));
    doc.insert("part".into(), json!(part));
    doc.insert("jo".into(), json!(jo));
    doc.insert("jo_br".into(), json!(jo_br));
    doc.insert("ord".into(), json!(ord_idx));
    doc.insert("jo_label".into(), json!(jo_label));
    doc.insert("paras".into(), json!(paras));
    doc.insert("items".into(), json!(items));
    doc.insert("effective".into(), json!(effective));
    doc.insert("valid".into(), pg_daterange_to_es(valid_str)?);
    doc.insert("title".into(), json!(title));
    doc.insert("text".into(), json!(text));
    doc.insert("sync_seq".into(), json!(sync_seq));
    if let Some(prom) = row.get("promulgated").filter(|v| !v.is_null()) {
        doc.insert("promulgated".into(), prom.clone());
    }
    Ok((doc_id, Value::Object(doc)))
}

/// 응답이 `acknowledged: true` 인지 확인한다. 없거나 false 면 완료로 보지 않는다 (#740).
fn require_acknowledged(res: &Value, what: &str) -> Result<()> {
    match res.get("acknowledged").and_then(Value::as_bool) {
        Some(true) => Ok(()),
        Some(false) => bail!("{what}: acknowledged=false 라 완료로 볼 수 없습니다: {res}"),
        None => bail!("{what}: 응답에 acknowledged 불리언 칸이 없습니다: {res}"),
    }
}

fn parse_index_exists(code: u16, res: &Value, index: &str) -> Result<bool> {
    // 404 만 없음으로 보고, 그 밖의 비200 은 권한·서버 오류를 없음으로 접지 않는다 (#740).
    match code {
        200 => Ok(true),
        404 => Ok(false),
        _ => bail!("색인 존재 확인 실패 ({index}, HTTP {code}): {res}"),
    }
}

fn check_create_index_response(code: u16, res: &Value, index: &str) -> Result<()> {
    if code != 200 && code != 201 {
        bail!("색인 생성 실패 ({index}, HTTP {code}): {res}");
    }
    require_acknowledged(res, &format!("색인 생성 ({index})"))?;
    if let Some(shards_acknowledged) = res.get("shards_acknowledged") {
        match shards_acknowledged.as_bool() {
            Some(true) => {}
            Some(false) => {
                bail!("색인 생성 ({index}): shards_acknowledged=false 라 완료로 볼 수 없습니다: {res}")
            }
            None => {
                bail!("색인 생성 ({index}): shards_acknowledged 가 불리언이 아닙니다: {res}")
            }
        }
    }
    Ok(())
}

fn check_refresh_response(code: u16, res: &Value, index: &str) -> Result<()> {
    if code != 200 {
        bail!("refresh 실패 ({index}, HTTP {code}): {res}");
    }
    let failed = res
        .get("_shards")
        .and_then(Value::as_object)
        .and_then(|shards| shards.get("failed"))
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            anyhow!("refresh 응답에 _shards.failed 정수 칸이 없습니다 ({index}): {res}")
        })?;
    if failed > 0 {
        bail!("refresh 샤드 실패 ({index}, failed {failed}): {res}");
    }
    if let Some(failures) = res.get("failures") {
        match failures.as_array() {
            Some(arr) if arr.is_empty() => {}
            Some(_) => bail!("refresh 샤드 실패 ({index}): {res}"),
            None => bail!("refresh 응답의 failures 가 배열이 아닙니다 ({index}): {res}"),
        }
    }
    Ok(())
}

fn parse_count_response(code: u16, res: &Value, index: &str) -> Result<i64> {
    if code != 200 {
        bail!("count 조회 실패 ({index}, HTTP {code}): {res}");
    }
    // count 칸이 없으면 0건으로 접지 않는다. 재색인 검증이 빈 색인을 통과시킬 수 있다 (#740).
    let count = res
        .get("count")
        .and_then(Value::as_u64)
        .ok_or_else(|| anyhow!("count 응답에 count 정수 칸이 없습니다 ({index}): {res}"))?;
    if let Some(failed) = res
        .get("_shards")
        .and_then(Value::as_object)
        .and_then(|shards| shards.get("failed"))
    {
        match failed.as_u64() {
            Some(0) => {}
            Some(n) => bail!("count 조회 샤드 실패 ({index}, failed {n}): {res}"),
            None => bail!("count 응답의 _shards.failed 가 정수가 아닙니다 ({index}): {res}"),
        }
    }
    i64::try_from(count)
        .map_err(|_| anyhow!("count 값이 i64 범위를 벗어났습니다 ({index}): {count}"))
}

fn check_bulk_response(code: u16, res: &Value) -> Result<()> {
    // 비JSON 응답은 문자열로 오고 errors 칸이 없어 여기서 걸린다 (#740).
    let errors = res.get("errors").and_then(Value::as_bool);
    if code != 200 || errors != Some(false) {
        let s = res.to_string();
        let snippet = truncate_chars(&s, 500);
        match errors {
            Some(_) => bail!("bulk 색인 실패 (HTTP {code}): {snippet}"),
            None => bail!("bulk 색인 응답에 errors 불리언 칸이 없습니다 (HTTP {code}): {snippet}"),
        }
    }
    Ok(())
}

fn parse_delete_by_query_response(code: u16, res: &Value, mst: &str) -> Result<usize> {
    if code != 200 {
        bail!("delete_by_query 실패 ({mst}, HTTP {code}): {res}");
    }
    // 빈 객체 같은 모양 깨진 응답을 삭제 0건 성공으로 접지 않는다 (#740).
    let deleted = res.get("deleted").and_then(Value::as_u64).ok_or_else(|| {
        anyhow!("delete_by_query 응답에 deleted 정수 칸이 없습니다 ({mst}): {res}")
    })?;
    let failures = res
        .get("failures")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            anyhow!("delete_by_query 응답에 failures 배열 칸이 없습니다 ({mst}): {res}")
        })?;
    // conflicts=proceed 로 보냈으므로 버전 충돌 문서는 실패 목록이 아니라 version_conflicts 로 온다.
    // 이를 보지 않으면 문서가 남은 채로 last_seq 만 전진해 유령 문서가 된다 (#620).
    let version_conflicts = res
        .get("version_conflicts")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            anyhow!("delete_by_query 응답에 version_conflicts 정수 칸이 없습니다 ({mst}): {res}")
        })?;
    let timed_out = res
        .get("timed_out")
        .and_then(Value::as_bool)
        .ok_or_else(|| {
            anyhow!("delete_by_query 응답에 timed_out 불리언 칸이 없습니다 ({mst}): {res}")
        })?;
    if !failures.is_empty() || version_conflicts > 0 || timed_out {
        bail!(
            "delete_by_query 실패 ({mst}, HTTP {code}, version_conflicts {version_conflicts}, timed_out {timed_out}): {res}"
        );
    }
    usize::try_from(deleted).map_err(|_| {
        anyhow!("delete_by_query deleted 값이 usize 범위를 벗어났습니다 ({mst}): {deleted}")
    })
}

fn parse_alias_targets(code: u16, res: &Value, alias: &str) -> Result<Vec<String>> {
    if code == 404 {
        return Ok(Vec::new());
    }
    if code != 200 {
        bail!("별칭 조회 실패 ({alias}, HTTP {code}): {res}");
    }
    // 비객체 응답을 옛 대상 없음으로 접으면 별칭이 옛 색인에도 남은 채 전환될 수 있다 (#740).
    let obj = res
        .as_object()
        .ok_or_else(|| anyhow!("별칭 조회 응답이 객체가 아닙니다 ({alias}): {res}"))?;
    for (index, value) in obj {
        let has_aliases = value
            .as_object()
            .and_then(|o| o.get("aliases"))
            .is_some_and(Value::is_object);
        if !has_aliases {
            bail!("별칭 조회 응답의 {index} 항목에 aliases 객체가 없습니다 ({alias}): {res}");
        }
    }
    let mut keys: Vec<String> = obj.keys().cloned().collect();
    keys.sort();
    Ok(keys)
}

/// 별칭 전환 뒤 옛 색인 삭제가 실패했을 때의 오류 문구.
///
/// 전환 자체는 끝났으므로, 전환 실패로 읽혀 재실행 판단이 어긋나지 않게 구분해 적는다.
/// 재실행하면 옛 색인은 더 이상 별칭 대상이 아니라 자동 삭제 대상에서 빠진다 (#740).
fn alias_switch_drop_error(
    alias: &str,
    new_index: &str,
    deleted: &[String],
    failed: &[(String, String)],
) -> String {
    let failed_desc: Vec<String> = failed
        .iter()
        .map(|(index, err)| format!("{index} ({err})"))
        .collect();
    format!(
        "별칭 전환은 완료됐으나 옛 색인 삭제에 실패했습니다 ({alias} -> {new_index}, 삭제 완료: [{}], 삭제 실패: [{}]). 재실행해도 삭제 실패 색인은 별칭 대상이 아니어서 자동 삭제되지 않으니 수동으로 삭제해야 합니다",
        deleted.join(", "),
        failed_desc.join(", ")
    )
}

pub struct EsClient {
    base_url: String,
    client: Client,
    rt: tokio::runtime::Runtime,
}

impl EsClient {
    pub fn new(base_url: &str, timeout_secs: u64) -> Result<Self> {
        let client = Client::builder()
            .timeout(Duration::from_secs(timeout_secs))
            .build()?;
        let rt = tokio::runtime::Runtime::new()?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client,
            rt,
        })
    }

    pub fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<String>,
        content_type: &str,
    ) -> Result<(u16, Value)> {
        let url = format!("{}/{}", self.base_url, path.trim_start_matches('/'));
        let client = self.client.clone();
        let ct = content_type.to_string();
        self.rt.block_on(async move {
            let mut req = client.request(method, &url);
            if let Some(b) = body {
                req = req.header("Content-Type", ct).body(b);
            }
            let resp = req.send().await?;
            let status = resp.status().as_u16();
            let text = resp.text().await?;
            // 빈 응답은 null, 비JSON 응답은 문자열로 돌려준다. 객체로 감싸면
            // 응답 모양 검사가 비JSON 을 정상 객체로 오인할 수 있다 (#740).
            let val = if text.trim().is_empty() {
                Value::Null
            } else {
                serde_json::from_str(&text).unwrap_or_else(|_| Value::String(text))
            };
            Ok((status, val))
        })
    }

    pub fn index_exists(&self, index: &str) -> Result<bool> {
        let (code, res) =
            self.request(Method::HEAD, &format!("/{index}"), None, "application/json")?;
        parse_index_exists(code, &res, index)
    }

    pub fn delete_index(&self, index: &str) -> Result<()> {
        let (code, res) = self.request(
            Method::DELETE,
            &format!("/{index}"),
            None,
            "application/json",
        )?;
        if code == 404 {
            return Ok(());
        }
        if code != 200 {
            bail!("색인 삭제 실패 ({index}, HTTP {code}): {res}");
        }
        require_acknowledged(&res, &format!("색인 삭제 ({index})"))
    }

    pub fn create_index(
        &self,
        index: &str,
        user_dictionary: Option<&str>,
        refresh_interval: &str,
    ) -> Result<Value> {
        // 색인 이름 하나만 받는다. 목록·와일드카드가 들어오면 엉뚱한 색인을 만들 수 있다 (#740).
        crate::es_sync::check_index_name("--index", index)?;
        let tpl = load_index_template(user_dictionary, refresh_interval, None)?;
        let (code, res) = self.request(
            Method::PUT,
            &format!("/{index}"),
            Some(tpl.to_string()),
            "application/json",
        )?;
        check_create_index_response(code, &res, index)?;
        Ok(res)
    }

    pub fn set_refresh_interval(&self, index: &str, interval: &str) -> Result<Value> {
        let (code, res) = self.request(
            Method::PUT,
            &format!("/{index}/_settings"),
            Some(json!({"index": {"refresh_interval": interval}}).to_string()),
            "application/json",
        )?;
        if code != 200 {
            bail!("refresh_interval 변경 실패 ({index}, HTTP {code}): {res}");
        }
        require_acknowledged(&res, &format!("refresh_interval 변경 ({index})"))?;
        Ok(res)
    }

    pub fn refresh(&self, index: &str) -> Result<Value> {
        let (code, res) = self.request(
            Method::POST,
            &format!("/{index}/_refresh"),
            None,
            "application/json",
        )?;
        check_refresh_response(code, &res, index)?;
        Ok(res)
    }

    pub fn count(&self, index: &str) -> Result<i64> {
        let (code, res) = self.request(
            Method::GET,
            &format!("/{index}/_count"),
            None,
            "application/json",
        )?;
        parse_count_response(code, &res, index)
    }

    pub fn bulk_upsert(&self, index: &str, docs: &[(String, Value)]) -> Result<usize> {
        if docs.is_empty() {
            return Ok(0);
        }
        let mut payload = String::new();
        for (doc_id, doc) in docs {
            payload.push_str(&json!({"index": {"_index": index, "_id": doc_id}}).to_string());
            payload.push('\n');
            payload.push_str(&doc.to_string());
            payload.push('\n');
        }
        let (code, res) = self.request(
            Method::POST,
            "/_bulk",
            Some(payload),
            "application/x-ndjson",
        )?;
        check_bulk_response(code, &res)?;
        Ok(docs.len())
    }

    pub fn delete_by_mst(&self, index: &str, mst: &str) -> Result<usize> {
        let (code, res) = self.request(
            Method::POST,
            &format!("/{index}/_delete_by_query?conflicts=proceed"),
            Some(json!({"query": {"term": {"mst": mst}}}).to_string()),
            "application/json",
        )?;
        parse_delete_by_query_response(code, &res, mst)
    }

    pub fn get_alias_targets(&self, alias: &str) -> Result<Vec<String>> {
        let (code, res) = self.request(
            Method::GET,
            &format!("/_alias/{alias}"),
            None,
            "application/json",
        )?;
        parse_alias_targets(code, &res, alias)
    }

    pub fn switch_alias(&self, alias: &str, new_index: &str, drop_old: bool) -> Result<Value> {
        // 색인·별칭 이름 하나만 받는다. 목록·와일드카드가 들어오면 엉뚱한 색인을 지울 수 있다 (#620).
        crate::es_sync::check_index_name("--alias", alias)?;
        crate::es_sync::check_index_name("--index", new_index)?;
        let old_targets: Vec<String> = self
            .get_alias_targets(alias)?
            .into_iter()
            .filter(|idx| idx != new_index)
            .collect();
        let mut actions: Vec<Value> = old_targets
            .iter()
            .map(|old| json!({"remove": {"index": old, "alias": alias}}))
            .collect();
        actions.push(json!({"add": {"index": new_index, "alias": alias}}));
        let (code, res) = self.request(
            Method::POST,
            "/_aliases",
            Some(json!({"actions": actions}).to_string()),
            "application/json",
        )?;
        if code != 200 {
            bail!("별칭 전환 실패 ({alias} -> {new_index}, HTTP {code}): {res}");
        }
        require_acknowledged(&res, &format!("별칭 전환 ({alias} -> {new_index})"))?;
        // 여기부터는 별칭 전환이 완료된 상태다. 옛 색인 삭제 실패를 전환 실패와
        // 구분해야 재실행 판단이 어긋나지 않으므로, 전부 시도한 뒤 모아 알린다 (#740).
        let mut dropped_old: Vec<String> = Vec::new();
        if drop_old {
            let mut failed: Vec<(String, String)> = Vec::new();
            for old in &old_targets {
                match self.delete_index(old) {
                    Ok(()) => dropped_old.push(old.clone()),
                    Err(e) => failed.push((old.clone(), format!("{e:#}"))),
                }
            }
            if !failed.is_empty() {
                bail!(
                    "{}",
                    alias_switch_drop_error(alias, new_index, &dropped_old, &failed)
                );
            }
        }
        Ok(json!({
            "alias": alias,
            "alias_switched": true,
            "removed": old_targets,
            "added": new_index,
            "dropped_old": dropped_old,
            "response": res,
        }))
    }
}

pub fn run(args: &[String]) -> i32 {
    let mut es_url = "http://127.0.0.1:9200".to_string();
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--es-url" && i + 1 < args.len() {
            es_url = args[i + 1].clone();
            i += 2;
        } else {
            rest.push(args[i].clone());
            i += 1;
        }
    }
    let Some(cmd) = rest.first().map(String::as_str) else {
        eprintln!("usage: klaw-db es-index [--es-url URL] <create|switch-alias> [options]");
        return 2;
    };
    let es = match EsClient::new(&es_url, 60) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    match cmd {
        "create" => {
            let mut index = String::new();
            let mut userdict: Option<String> = None;
            let mut refresh_interval = "30s".to_string();
            let mut j = 1;
            while j < rest.len() {
                match rest[j].as_str() {
                    "--index" if j + 1 < rest.len() => {
                        index = rest[j + 1].clone();
                        j += 2;
                    }
                    "--userdict" if j + 1 < rest.len() => {
                        userdict = Some(rest[j + 1].clone());
                        j += 2;
                    }
                    "--refresh-interval" if j + 1 < rest.len() => {
                        refresh_interval = rest[j + 1].clone();
                        j += 2;
                    }
                    other => {
                        eprintln!("es-index create: 알 수 없는 인자: {other}");
                        return 2;
                    }
                }
            }
            if index.is_empty() {
                eprintln!("--index 필요");
                return 2;
            }
            match es.create_index(&index, userdict.as_deref(), &refresh_interval) {
                Ok(res) => {
                    println!("{res}");
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        "switch-alias" => {
            let mut alias = "articles".to_string();
            let mut index = String::new();
            let mut drop_old = false;
            let mut j = 1;
            while j < rest.len() {
                match rest[j].as_str() {
                    "--alias" if j + 1 < rest.len() => {
                        alias = rest[j + 1].clone();
                        j += 2;
                    }
                    "--index" if j + 1 < rest.len() => {
                        index = rest[j + 1].clone();
                        j += 2;
                    }
                    "--drop-old" => {
                        drop_old = true;
                        j += 1;
                    }
                    other => {
                        eprintln!("es-index switch-alias: 알 수 없는 인자: {other}");
                        return 2;
                    }
                }
            }
            if index.is_empty() {
                eprintln!("--index 필요");
                return 2;
            }
            match es.switch_alias(&alias, &index, drop_old) {
                Ok(res) => {
                    println!("{res}");
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        other => {
            eprintln!("es-index: 알 수 없는 명령: {other}");
            2
        }
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyword_fields_over_the_template_limit_are_rejected_before_indexing() {
        let long = "가".repeat(ES_KEYWORD_MAX_BYTES / 3 + 1);
        assert!(long.len() > ES_KEYWORD_MAX_BYTES);
        let base = json!({
            "mst": "law:1", "law_id": "law:001", "kind": "law", "level": "법률",
            "law_name": "민법", "part": "본칙", "jo": 1, "jo_br": 0, "ord": 0,
            "effective": "2025-01-01", "valid": "[2025-01-01,)",
            "title": "제목", "text": "본문", "body": {"paras": []}
        });
        article_row_to_es_doc(&base, 1).expect("정상 문서를 거부함");
        for field in ["mst", "law_id", "kind", "level", "part"] {
            let mut row = base.clone();
            row[field] = json!(long);
            let err = article_row_to_es_doc(&row, 1)
                .expect_err(&format!("keyword 상한 초과 {field} 를 통과시킴"));
            assert!(
                format!("{err:#}").contains(field),
                "어느 필드가 상한을 넘었는지 보고하지 않음: {err:#}"
            );
        }
    }

    #[test]
    fn truncate_chars_is_utf8_safe_for_korean_bulk_errors() {
        let s = "한글오류".repeat(200);
        let t = truncate_chars(&s, 500);
        assert_eq!(t.chars().count(), 500);
        assert!(t.is_char_boundary(t.len()));
    }

    #[test]
    fn daterange_and_doc_transform() {
        assert_eq!(
            pg_daterange_to_es("[2025-01-01,2026-01-01)").unwrap(),
            json!({"gte": "2025-01-01", "lt": "2026-01-01"})
        );
        assert_eq!(
            pg_daterange_to_es("[2025-01-01,)").unwrap(),
            json!({"gte": "2025-01-01"})
        );
        let row = json!({
            "mst": "law:1", "law_id": "law:001", "kind": "law", "level": "법률",
            "law_name": "민법", "part": "본칙", "jo": 1, "jo_br": 2, "ord": 0,
            "effective": "2025-01-01", "valid": "[2025-01-01,)",
            "title": "제목", "text": "본문",
            "body": {"paras": [{"no": 1, "items": [{"no": 2001, "subs": [{"no": 1}, {"no": 15}, {"no": 28}]}]}]}
        });
        let (id, doc) = article_row_to_es_doc(&row, 42).unwrap();
        assert_eq!(id, "law:1:본칙:1:2:0");
        assert_eq!(doc["jo_label"], "제1조의2");
        assert_eq!(
            doc["items"],
            json!(["1.2의1", "1.2의1.가", "1.2의1.거", "1.2의1.허"])
        );
    }

    #[test]
    fn deleted_paras_items_and_subs_are_not_indexed() {
        let body = json!({
            "code": 1000,
            "title": "목적",
            "text": "제1조(목적) 본문",
            "deleted": false,
            "paras": [
                {
                    "no": 1, "text": "① 살아있는 항", "deleted": false,
                    "items": [
                        {
                            "no": 1000, "text": "1. 살아있는 호",
                            "subs": [
                                {"no": 1, "text": "가. 살아있는 목"},
                                {"no": 2, "text": "나. 삭제 <2020. 1. 1.>"}
                            ]
                        },
                        {
                            "no": 2000, "text": "2. 삭제 <2020. 1. 1.>",
                            "subs": [{"no": 1, "text": "가. 삭제된 호에 딸린 목"}]
                        }
                    ]
                },
                {
                    "no": 2, "text": "② 삭제 <2020. 1. 1.>", "deleted": true,
                    "items": [
                        {
                            "no": 1000, "text": "1. 삭제된 항의 호",
                            "subs": [{"no": 1, "text": "가. 삭제된 항의 목"}]
                        }
                    ]
                },
                {"no": 3, "text": "③ 살아있는 항", "deleted": false, "items": []}
            ]
        });
        let row = json!({
            "mst": "law:1", "law_id": "law:001", "kind": "law", "level": "법률",
            "law_name": "민법", "part": "본칙", "jo": 1, "jo_br": 0, "ord": 0,
            "effective": "2025-01-01", "valid": "[2025-01-01,)",
            "title": "목적", "text": "본문", "body": body
        });
        let (_id, doc) = article_row_to_es_doc(&row, 1).unwrap();
        assert_eq!(
            doc["paras"],
            json!([1, 3]),
            "삭제된 항은 paras에 들어가면 안 됨"
        );
        assert_eq!(
            doc["items"],
            json!(["1.1", "1.1.가"]),
            "삭제된 호·목은 items에 들어가면 안 됨"
        );
    }

    #[test]
    fn deleted_article_does_not_index_paras_or_items() {
        let body = json!({
            "code": 1000, "title": "", "text": "제5조 삭제", "deleted": true,
            "paras": [
                {"no": 1, "text": "① 남아 있는 것처럼 보이는 항", "deleted": false,
                 "items": [{"no": 1000, "text": "1. 호", "subs": []}]}
            ]
        });
        let row = json!({
            "mst": "law:1", "law_id": "law:001", "kind": "law", "level": "법률",
            "law_name": "민법", "part": "본칙", "jo": 5, "jo_br": 0, "ord": 0,
            "effective": "2025-01-01", "valid": "[2025-01-01,)",
            "title": "", "text": "제5조 삭제", "body": body
        });
        let (_id, doc) = article_row_to_es_doc(&row, 1).unwrap();
        assert_eq!(doc["paras"], json!([]));
        assert_eq!(doc["items"], json!([]));
    }

    fn base_row() -> Value {
        json!({
            "mst": "law:1", "law_id": "law:001", "kind": "law", "level": "법률",
            "law_name": "민법", "part": "본칙", "jo": 1, "jo_br": 0, "ord": 0,
            "effective": "2025-01-01", "valid": "[2025-01-01,)",
            "title": "제목", "text": "본문", "body": {"paras": []}
        })
    }

    #[test]
    fn template_options_require_index_settings_and_ko_tok() {
        // 정상 템플릿에는 두 설정이 모두 적용된다.
        let mut body = json!({
            "settings": {
                "index": {},
                "analysis": {"tokenizer": {"ko_tok": {"user_dictionary": "old.txt"}}}
            }
        });
        apply_index_template_options(&mut body, Some("dict.txt"), "5s").unwrap();
        assert_eq!(body["settings"]["index"]["refresh_interval"], "5s");
        assert_eq!(
            body["settings"]["analysis"]["tokenizer"]["ko_tok"]["user_dictionary"],
            "dict.txt"
        );
        apply_index_template_options(&mut body, Some(""), "5s").unwrap();
        assert!(body["settings"]["analysis"]["tokenizer"]["ko_tok"]
            .get("user_dictionary")
            .is_none());

        // settings.index 가 없거나 객체가 아니면 refresh_interval 침묵 미적용을 막는다.
        for bad in [
            json!({"settings": {}}),
            json!({"settings": {"index": "30s"}}),
            json!({}),
            json!([]),
        ] {
            let mut bad = bad;
            assert!(
                apply_index_template_options(&mut bad, None, "5s").is_err(),
                "settings.index 없는 템플릿을 통과시킴: {bad}"
            );
        }

        // 사용자 사전을 지정했는데 ko_tok 이 없으면 침묵 무시하지 않는다.
        let mut no_tok = json!({"settings": {"index": {}}});
        assert!(apply_index_template_options(&mut no_tok, Some("dict.txt"), "5s").is_err());
        assert!(apply_index_template_options(&mut no_tok, Some(""), "5s").is_err());
        // 지정이 없으면 ko_tok 이 없어도 된다.
        apply_index_template_options(&mut no_tok, None, "5s").unwrap();

        // 기본 템플릿은 두 검사를 모두 통과한다.
        let loaded = load_index_template(Some("dict.txt"), "7s", None).unwrap();
        assert_eq!(loaded["settings"]["index"]["refresh_interval"], "7s");
        assert_eq!(
            loaded["settings"]["analysis"]["tokenizer"]["ko_tok"]["user_dictionary"],
            "dict.txt"
        );
    }

    #[test]
    fn create_index_rejects_invalid_index_names_before_any_request() {
        // 이름 검사가 요청보다 먼저라 서버 없이도 오류여야 한다.
        let es = EsClient::new("http://127.0.0.1:9", 1).unwrap();
        for bad in ["", "Articles_V1", "a,b", "a*", "_all", "-a", "a b"] {
            assert!(
                es.create_index(bad, None, "30s").is_err(),
                "색인 이름 {bad:?} 를 받아들임"
            );
        }
    }

    #[test]
    fn daterange_rejects_invalid_and_reversed_bounds() {
        // 상한 infinity 는 빈 경계와 같은 뜻으로 상한 칸을 뺀다.
        assert_eq!(
            pg_daterange_to_es("[2025-01-01,infinity]").unwrap(),
            json!({"gte": "2025-01-01"})
        );
        assert_eq!(
            pg_daterange_to_es("[2025-01-01,infinity)").unwrap(),
            json!({"gte": "2025-01-01"})
        );
        // 공백이 있어도 경계 날짜만 정규화해 내보낸다.
        assert_eq!(
            pg_daterange_to_es("[ 2025-01-01 , 2026-01-01 )").unwrap(),
            json!({"gte": "2025-01-01", "lt": "2026-01-01"})
        );
        // 하루짜리 닫힌 구간과 윤년 2월 29일은 정상이다.
        assert_eq!(
            pg_daterange_to_es("[2024-02-29,2024-02-29]").unwrap(),
            json!({"gte": "2024-02-29", "lte": "2024-02-29"})
        );
        for bad in [
            "[-infinity,2026-01-01)",
            "[,2026-01-01)",
            "[infinity,2026-01-01)",
            "[2025-01-01,-infinity)",
            "[2025-02-29,)",
            "[2025-13-01,)",
            "[2025-00-10,)",
            "[2025-01-32,)",
            "[2025/01/01,)",
            "[0000-01-01,)",
            "[2026-01-01,2025-01-01]",
            "[2025-01-01,2025-01-01)",
            "(2025-01-01,2025-01-02)",
            "(2025-01-01,2025-01-01]",
        ] {
            assert!(pg_daterange_to_es(bad).is_err(), "구간 {bad} 를 받아들임");
        }
    }

    #[test]
    fn article_doc_rejects_missing_or_non_integer_identity_fields() {
        article_row_to_es_doc(&base_row(), 1).expect("정상 문서를 거부함");
        for (field, value) in [
            ("jo", json!("1")),
            ("jo", Value::Null),
            ("jo_br", json!(1.5)),
            ("ord", json!(-1)),
            ("title", json!(3)),
            ("title", Value::Null),
            ("text", json!(["본문"])),
            ("law_name", json!(123)),
            ("law_name", Value::Null),
            ("effective", json!(20250101)),
            ("effective", Value::Null),
            ("valid", json!(20250101)),
            ("body", json!("{깨진 JSON")),
            ("body", json!([1, 2])),
            ("body", Value::Null),
        ] {
            let mut row = base_row();
            row[field] = value;
            assert!(
                article_row_to_es_doc(&row, 1).is_err(),
                "{field} 이상값을 통과시킴"
            );
        }
        for field in [
            "jo",
            "jo_br",
            "ord",
            "title",
            "text",
            "law_name",
            "effective",
            "body",
            "valid",
        ] {
            let mut row = base_row();
            row.as_object_mut().unwrap().remove(field);
            assert!(
                article_row_to_es_doc(&row, 1).is_err(),
                "{field} 없는 문서를 통과시킴"
            );
        }
        // 본문이 문자열 JSON 이면 파싱해 쓴다.
        let mut row = base_row();
        row["body"] = json!("{\"paras\": [{\"no\": 1, \"items\": []}]}");
        let (_id, doc) = article_row_to_es_doc(&row, 1).unwrap();
        assert_eq!(doc["paras"], json!([1]));
    }

    #[test]
    fn extract_excludes_invalid_item_codes_and_prefixes_para_zero() {
        let body = json!({
            "paras": [
                {"no": 0, "items": [
                    {"no": 1000, "subs": [{"no": 1}, {"no": 0}, {"no": "2"}, {"no": 4_294_967_297i64}]},
                    {"no": 0},
                    {"no": -1000},
                    {"no": 500},
                    {"no": "2000"},
                    {"subs": []}
                ]},
                {"no": 2, "items": [{"no": 2001, "subs": []}]}
            ]
        });
        let (paras, items) = extract_paras_and_items(&body).unwrap();
        assert_eq!(paras, vec![2]);
        assert_eq!(items, vec!["0.1", "0.1.가", "0.1.4294967297", "2.2의1"]);

        // 항 번호가 없거나 비정수·음수면 항 0으로 접지 않고 오류다.
        for bad_para in [json!({"items": []}), json!({"no": "1"}), json!({"no": -1})] {
            let body = json!({"paras": [bad_para]});
            assert!(extract_paras_and_items(&body).is_err());
        }
        // paras 가 배열이 아니면 빈 목록으로 접지 않는다.
        assert!(extract_paras_and_items(&json!({"paras": {}})).is_err());
        assert!(extract_paras_and_items(&json!([])).is_err());
    }

    #[test]
    fn es_response_shape_checks_reject_silent_defaults() {
        // 벌크: errors 칸이 없거나 비JSON 이면 성공으로 보지 않는다.
        check_bulk_response(200, &json!({"errors": false})).unwrap();
        assert!(check_bulk_response(200, &json!({})).is_err());
        assert!(check_bulk_response(200, &Value::String("not json".into())).is_err());
        assert!(check_bulk_response(200, &Value::Null).is_err());
        assert!(check_bulk_response(200, &json!({"errors": true})).is_err());
        assert!(check_bulk_response(500, &json!({"errors": false})).is_err());

        // _delete_by_query: 빈 객체와 필수 칸 누락은 오류다.
        let ok = json!({"deleted": 3, "failures": [], "version_conflicts": 0, "timed_out": false});
        assert_eq!(parse_delete_by_query_response(200, &ok, "M1").unwrap(), 3);
        assert!(parse_delete_by_query_response(200, &json!({}), "M1").is_err());
        for field in ["deleted", "failures", "version_conflicts", "timed_out"] {
            let mut bad = ok.clone();
            bad.as_object_mut().unwrap().remove(field);
            assert!(
                parse_delete_by_query_response(200, &bad, "M1").is_err(),
                "{field} 없는 delete_by_query 응답을 통과시킴"
            );
        }
        let conflict =
            json!({"deleted": 0, "failures": [], "version_conflicts": 1, "timed_out": false});
        assert!(parse_delete_by_query_response(200, &conflict, "M1").is_err());

        // count: 칸이 없거나 비정수·음수면 0으로 접지 않는다.
        assert_eq!(
            parse_count_response(200, &json!({"count": 3}), "idx").unwrap(),
            3
        );
        assert!(parse_count_response(200, &json!({}), "idx").is_err());
        assert!(parse_count_response(200, &json!({"count": "3"}), "idx").is_err());
        assert!(parse_count_response(200, &json!({"count": -1}), "idx").is_err());
        assert!(parse_count_response(404, &json!({"count": 0}), "idx").is_err());

        // 별칭 조회: 비객체는 옛 대상 없음으로 접지 않고, 404 만 빈 목록이다.
        let targets = json!({
            "articles_v2": {"aliases": {"articles": {}}},
            "articles_v1": {"aliases": {"articles": {}}}
        });
        assert_eq!(
            parse_alias_targets(200, &targets, "articles").unwrap(),
            vec!["articles_v1", "articles_v2"]
        );
        assert!(parse_alias_targets(200, &json!([]), "articles").is_err());
        assert!(parse_alias_targets(200, &Value::String("oops".into()), "articles").is_err());
        assert!(parse_alias_targets(200, &json!({"error": "x"}), "articles").is_err());
        assert_eq!(
            parse_alias_targets(404, &Value::Null, "articles").unwrap(),
            Vec::<String>::new()
        );
        assert!(parse_alias_targets(500, &json!({}), "articles").is_err());

        // index_exists: 404 만 없음이다.
        assert!(parse_index_exists(200, &Value::Null, "idx").unwrap());
        assert!(!parse_index_exists(404, &Value::Null, "idx").unwrap());
        assert!(parse_index_exists(401, &json!({"error": "no"}), "idx").is_err());
        assert!(parse_index_exists(500, &Value::Null, "idx").is_err());

        // 색인 생성: acknowledged 가 없거나 false 면 완료가 아니다.
        check_create_index_response(200, &json!({"acknowledged": true}), "idx").unwrap();
        check_create_index_response(201, &json!({"acknowledged": true}), "idx").unwrap();
        assert!(check_create_index_response(200, &json!({"acknowledged": false}), "idx").is_err());
        assert!(check_create_index_response(200, &json!({}), "idx").is_err());
        assert!(check_create_index_response(
            200,
            &json!({"acknowledged": true, "shards_acknowledged": false}),
            "idx"
        )
        .is_err());

        // refresh: 샤드 실패와 _shards 누락을 확인한다.
        check_refresh_response(200, &json!({"_shards": {"failed": 0}}), "idx").unwrap();
        assert!(check_refresh_response(200, &json!({"_shards": {"failed": 1}}), "idx").is_err());
        assert!(check_refresh_response(200, &json!({}), "idx").is_err());
        assert!(check_refresh_response(200, &Value::Null, "idx").is_err());
    }

    #[test]
    fn alias_switch_drop_error_distinguishes_completed_switch() {
        let msg = alias_switch_drop_error(
            "articles",
            "articles_v2",
            &["articles_v0".to_string()],
            &[("articles_v1".to_string(), "HTTP 500".to_string())],
        );
        assert!(msg.contains("별칭 전환은 완료"), "{msg}");
        assert!(msg.contains("articles_v1"), "{msg}");
        assert!(msg.contains("articles_v0"), "{msg}");
        assert!(msg.contains("수동으로 삭제"), "{msg}");
    }

    #[test]
    fn doc_id_escapes_part_and_mok_extends_to_hangul_order_879() {
        // 콜론 경계가 다른 두 조문이 같은 id 로 합쳐지지 않는다.
        let a = make_doc_id("a:b", "c", 1, 0, 0);
        let b = make_doc_id("a", "b:c", 1, 0, 0);
        assert_ne!(a, b, "문서 id 콜론 결합 충돌: {a}");
        // 이스케이프 문자 자체가 섞여도 충돌하지 않는다.
        assert_ne!(
            make_doc_id("m", "a:b", 1, 0, 0),
            make_doc_id("m", "a%3Ab", 1, 0, 0)
        );
        // 기존 모양(mst 의 콜론은 그대로)은 유지된다.
        assert_eq!(make_doc_id("law:1", "본칙", 1, 2, 0), "law:1:본칙:1:2:0");
        // mst·part 각각이 512바이트 이하라도 결합 id 가 512바이트를 넘으면 해시로 접히고 서로 충돌하지 않는다.
        let long_mst = "m".repeat(300);
        let long_part_a = format!("{}:a", "p".repeat(298));
        let long_part_b = format!("{}:b", "p".repeat(298));
        let id_a = make_doc_id(&long_mst, &long_part_a, 1, 0, 0);
        let id_b = make_doc_id(&long_mst, &long_part_b, 1, 0, 0);
        assert!(id_a.len() <= ES_KEYWORD_MAX_BYTES, "{id_a}");
        assert!(id_a.starts_with("sha256#"), "{id_a}");
        assert_ne!(id_a, id_b);

        // 목 번호 29번은 가나다…허 뒤의 "고" 로 이어지고, 84번은 "히",
        // 85번부터만 숫자 표기로 돌아간다.
        let body = json!({
            "paras": [{
                "no": 1,
                "items": [{"no": 1000, "subs": [
                    {"no": 1}, {"no": 28}, {"no": 29}, {"no": 84}, {"no": 85}
                ]}]
            }]
        });
        let (_, items) = extract_paras_and_items(&body).unwrap();
        assert_eq!(
            items,
            vec!["1.1", "1.1.가", "1.1.허", "1.1.고", "1.1.히", "1.1.85"]
        );
        assert_eq!(hangul_mok_label(29), Some('고'));
        assert_eq!(hangul_mok_label(84), Some('히'));
        assert_eq!(hangul_mok_label(85), None);
    }
}
