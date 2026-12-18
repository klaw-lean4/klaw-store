//! PostgreSQL `COPY ... FROM STDIN WITH (FORMAT binary)` 순수 Rust 스트리밍 인코더 (`#388` Part 5).
//!
//! 프로토콜 규격 (PostgreSQL 17 Binary COPY):
//! - 헤더: `"PGCOPY\n\xff\r\n\0"` (11B) + `flags: i32 = 0` (4B BE) + `ext_len: i32 = 0` (4B BE)
//! - 각 행: `field_count: i16` (BE) + 각 필드(`NULL` 이면 `-1i32`, 아니면 `byte_len: i32` + payload)
//! - 트레일러: `-1i16` (`0xffff`)
//! - `date`: `2000-01-01` 기준 경과 일수 (`i32` BE)
//! - `jsonb`: 버전 바이트 `0x01` + UTF-8 JSON 바이트
//! - `daterange`: 플래그 1바이트 (`RANGE_LB_INC = 0x02`, `RANGE_UB_INF = 0x10`) + 하한(`4i32` + `date i32`) [+ 상한(`4i32` + `date i32`)]

use std::io::{self, Write};

pub const PGCOPY_SIGNATURE: &[u8; 11] = b"PGCOPY\n\xff\r\n\0";
pub const RANGE_LB_INC: u8 = 0x02;
pub const RANGE_UB_INF: u8 = 0x10;

/// 그레고리력 날짜 (`YYYY-MM-DD`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PgDate {
    pub year: i32,
    pub month: u8,
    pub day: u8,
}

impl PgDate {
    pub fn new(year: i32, month: u8, day: u8) -> Option<Self> {
        if !(1900..=2200).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
            return None;
        }
        let max_d = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 => {
                let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
                if leap { 29 } else { 28 }
            }
            _ => return None,
        };
        if day > max_d {
            return None;
        }
        Some(Self { year, month, day })
    }

    /// `YYYYMMDD` 또는 `YYYY-MM-DD` 등 문자열에서 날짜를 파싱한다.
    pub fn parse_flexible(raw: &str) -> Option<Self> {
        let digits: String = raw.trim().chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() < 8 {
            return None;
        }
        let y: i32 = digits[0..4].parse().ok()?;
        let m: u8 = digits[4..6].parse().ok()?;
        let d: u8 = digits[6..8].parse().ok()?;
        Self::new(y, m, d)
    }

    pub fn iso(&self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }

    /// Howard Hinnant civil-from-days 역공식 기반 유닉스 일수 계산 후 PostgreSQL epoch(`2000-01-01` = 10957) 차감.
    pub fn days_since_pg_epoch(&self) -> i32 {
        let y = self.year as i64 - if self.month <= 2 { 1 } else { 0 };
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = y - era * 400; // [0, 399]
        let m = self.month as i64;
        let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + self.day as i64 - 1; // [0, 365]
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
        let days_since_1970 = era * 146097 + doe - 719468;
        (days_since_1970 - 10957) as i32
    }
}

pub struct PgCopyBinaryWriter<W: Write> {
    w: W,
    finished: bool,
}

impl<W: Write> PgCopyBinaryWriter<W> {
    pub fn new(mut w: W) -> io::Result<Self> {
        w.write_all(PGCOPY_SIGNATURE)?;
        w.write_all(&0i32.to_be_bytes())?; // flags
        w.write_all(&0i32.to_be_bytes())?; // header extension length
        Ok(Self { w, finished: false })
    }

    pub fn begin_row(&mut self, ncols: u16) -> io::Result<()> {
        self.w.write_all(&(ncols as i16).to_be_bytes())
    }

    pub fn write_null(&mut self) -> io::Result<()> {
        self.w.write_all(&(-1i32).to_be_bytes())
    }

    pub fn write_bytes(&mut self, b: &[u8]) -> io::Result<()> {
        let len = i32::try_from(b.len()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "field > 2GiB"))?;
        self.w.write_all(&len.to_be_bytes())?;
        self.w.write_all(b)
    }

    pub fn write_text(&mut self, s: &str) -> io::Result<()> {
        self.write_bytes(s.as_bytes())
    }

    pub fn write_opt_text(&mut self, s: Option<&str>) -> io::Result<()> {
        match s {
            Some(v) => self.write_text(v),
            None => self.write_null(),
        }
    }

    pub fn write_i32(&mut self, v: i32) -> io::Result<()> {
        self.w.write_all(&4i32.to_be_bytes())?;
        self.w.write_all(&v.to_be_bytes())
    }

    pub fn write_date(&mut self, d: PgDate) -> io::Result<()> {
        self.write_i32(d.days_since_pg_epoch())
    }

    pub fn write_opt_date(&mut self, d: Option<PgDate>) -> io::Result<()> {
        match d {
            Some(v) => self.write_date(v),
            None => self.write_null(),
        }
    }

    /// PostgreSQL `daterange` `[start, end)` (end 가 `None` 이면 `[start,)` 무한 상한).
    pub fn write_daterange(&mut self, start: PgDate, end: Option<PgDate>) -> io::Result<()> {
        match end {
            None => {
                // flags(1) + lower_len(4) + lower_date(4) = 9 bytes
                self.w.write_all(&9i32.to_be_bytes())?;
                self.w.write_all(&[RANGE_LB_INC | RANGE_UB_INF])?;
                self.w.write_all(&4i32.to_be_bytes())?;
                self.w.write_all(&start.days_since_pg_epoch().to_be_bytes())
            }
            Some(ub) => {
                // flags(1) + lower_len(4) + lower_date(4) + upper_len(4) + upper_date(4) = 17 bytes
                self.w.write_all(&17i32.to_be_bytes())?;
                self.w.write_all(&[RANGE_LB_INC])?;
                self.w.write_all(&4i32.to_be_bytes())?;
                self.w.write_all(&start.days_since_pg_epoch().to_be_bytes())?;
                self.w.write_all(&4i32.to_be_bytes())?;
                self.w.write_all(&ub.days_since_pg_epoch().to_be_bytes())
            }
        }
    }

    /// PostgreSQL `jsonb` 바이너리 포맷: 버전 `1u8` + UTF-8 JSON.
    pub fn write_jsonb_str(&mut self, json_utf8: &str) -> io::Result<()> {
        let len = i32::try_from(1 + json_utf8.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "jsonb > 2GiB"))?;
        self.w.write_all(&len.to_be_bytes())?;
        self.w.write_all(&[1u8])?;
        self.w.write_all(json_utf8.as_bytes())
    }

    pub fn finish(mut self) -> io::Result<W> {
        self.w.write_all(&(-1i16).to_be_bytes())?;
        self.w.flush()?;
        self.finished = true;
        Ok(self.w)
    }
}
