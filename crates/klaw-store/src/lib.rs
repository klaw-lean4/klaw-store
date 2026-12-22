//! Klaw Plane 1 정규 저장소 코어 (`#388` Part 2).
//!
//! - 13-축 정규 주소 키 및 128-bit `NormKey` (`key`)
//! - 12B 프로비넌스 레코드 (`key::Provenance12`)
//! - 2-모드 내용주소 Unit IR 압축 Packfile 및 12B 프로비넌스 바이너리 (`pack`)
//! - 2-해상도 `klaw.graph` CSR/CSC 바이너리 + Tarjan SCC + Dominators (`graph`)
//! - 불변 세대 `manifest.v{N}.json` → `fsync` → `CURRENT` 원자 교체 및 `verify` (`manifest`)
//! - `klaw-build` 산출물 → Plane 1 세대 적재기 (`ingest`)
//! - 규범 세대 파일 지연 적재기와 LRU 캐시 (`norms`), `law_id -> offset` 색인 아티팩트 (`norms_idx`)

pub mod export;
pub mod graph;
pub mod ingest;
pub mod key;
pub mod law_slices;
pub mod manifest;
pub mod norms;
pub mod norms_idx;
pub mod pack;
pub mod seal;
pub mod search_idx;

/// `sha2` `0.11` (`digest` `0.11`) 에서 제거된 `Sha256: std::io::Write` 를 대체하는 결정적 64KiB 스트리밍 해시 헬퍼.
///
/// `EINTR`(`ErrorKind::Interrupted`) 재시도와 부분 읽기(`1..=65536` 바이트) 누적을 표준 `std::io::copy` 와
/// 동일하게 보존하며, 총 읽은 바이트 수와 32바이트 SHA-256 다이제스트를 함께 반환한다.
pub(crate) fn sha256_reader_streaming<R: std::io::Read + ?Sized>(
    reader: &mut R,
) -> std::io::Result<(u64, [u8; 32])> {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                total = total.checked_add(n as u64).ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "sha256 stream byte length overflowed u64",
                    )
                })?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok((total, hasher.finalize().into()))
}

pub(crate) fn sha256_digest_to_hex(digest: &[u8; 32]) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod sha256_streaming_tests {
    use super::{sha256_digest_to_hex, sha256_reader_streaming};
    use sha2::{Digest, Sha256};
    use std::io::{self, Read};

    struct FragmentedInterruptingReader<'a> {
        data: &'a [u8],
        pos: usize,
        step: usize,
        calls: usize,
    }

    impl<'a> Read for FragmentedInterruptingReader<'a> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            // 매 3번째 호출마다 EINTR 을 주입해 재시도 루프가 바이트를 빠뜨리거나 중단하지 않음을 검증한다.
            if self.calls.is_multiple_of(3) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "simulated EINTR",
                ));
            }
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            // 홀수 조각(예: 1, 7, 4099, 65537 경계 가로지르기) 부분 읽기를 강제한다.
            let chunk = ((self.calls * self.step) % 4111).max(1);
            let take = chunk.min(buf.len()).min(self.data.len() - self.pos);
            buf[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
            self.pos += take;
            Ok(take)
        }
    }

    #[test]
    fn inv10_sha2_011_streaming_matches_nist_vectors_and_multi_chunk_invariance() {
        // 1) NIST FIPS 180-4 표준 벡터 불변 대조 (빈 입력 및 "abc")
        let (empty_len, empty_arr) = sha256_reader_streaming(&mut &[][..]).unwrap();
        assert_eq!(empty_len, 0);
        assert_eq!(
            sha256_digest_to_hex(&empty_arr),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        let (abc_len, abc_arr) = sha256_reader_streaming(&mut &b"abc"[..]).unwrap();
        assert_eq!(abc_len, 3);
        assert_eq!(
            sha256_digest_to_hex(&abc_arr),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        // 2) 64KiB 버퍼 경계 전후(65535, 65536, 65537, 200_003 바이트) 다중 청크 + EINTR 주입 불변성
        for &size in &[1usize, 63, 64, 65, 65_535, 65_536, 65_537, 200_003] {
            let payload: Vec<u8> = (0..size)
                .map(|i| ((i.wrapping_mul(131).wrapping_add(17)) & 0xff) as u8)
                .collect();
            let expected: [u8; 32] = Sha256::digest(&payload).into();

            let (n_direct, got_direct) = sha256_reader_streaming(&mut payload.as_slice()).unwrap();
            assert_eq!(n_direct, size as u64);
            assert_eq!(
                got_direct, expected,
                "direct streaming mismatch at size={size}"
            );

            let mut frag = FragmentedInterruptingReader {
                data: &payload,
                pos: 0,
                step: 797,
                calls: 0,
            };
            let (n_frag, got_frag) = sha256_reader_streaming(&mut frag).unwrap();
            assert_eq!(n_frag, size as u64);
            assert_eq!(
                got_frag, expected,
                "fragmented+EINTR streaming mismatch at size={size}"
            );
        }
    }

    #[test]
    fn inv10_sha2_011_streaming_propagates_non_interrupted_io_error_and_detects_tamper() {
        // Negative 대조 1: 비-EINTR I/O 오류는 즉시 전파되어 침묵 부분 다이제스트를 만들지 않는다.
        struct FailingMidStreamReader {
            emitted: bool,
        }
        impl Read for FailingMidStreamReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if !self.emitted {
                    self.emitted = true;
                    buf[..4].copy_from_slice(b"klaw");
                    Ok(4)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "simulated disk read failure",
                    ))
                }
            }
        }

        let err = sha256_reader_streaming(&mut FailingMidStreamReader { emitted: false })
            .expect_err("mid-stream I/O error must not be swallowed");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

        // Negative 대조 2: 64KiB 두 번째 청크 내부 1비트 변조가 스트리밍 헬퍼 출력 다이제스트를 즉시 변경한다.
        let mut payload: Vec<u8> = (0..140_000usize).map(|i| (i % 251) as u8).collect();
        let (_, orig_digest) = sha256_reader_streaming(&mut payload.as_slice()).unwrap();
        payload[98_765] ^= 0x01;
        let (_, tampered_digest) = sha256_reader_streaming(&mut payload.as_slice()).unwrap();
        assert_ne!(
            orig_digest, tampered_digest,
            "1-bit flip in chunk 2 must alter SHA-256"
        );
    }
}

#[cfg(test)]
mod bench;
