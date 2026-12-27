//! Vector escape passes for wide contexts.
//!
//! In a masked context the escape pass sums `freq & char_mask[sym]` over
//! every state. With 32 or more states, NEON gathers 16 states per step:
//! `vld3q_u16` splits the 6-byte records so lane 0 of each triple is
//! `Symbol | Freq << 8`, and four 64-entry `tbl` lookups read the 256-byte
//! mask for 16 symbols at once. Narrower contexts, where building the
//! lookup costs more than it saves, keep the scalar loops. The sums are
//! integers, so the result is the same on every path.

#[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
pub(super) mod neon {
    use core::arch::aarch64::*;

    /// Contexts narrower than this take the scalar path: below 32 states,
    /// building the lookup costs order-2 text more than the batches save.
    pub(crate) const MIN_STATES: u32 = 32;

    /// Bytes of 16 states.
    pub(crate) const BATCH_BYTES: usize = 16 * 6;

    /// The 256-byte mask in registers.
    pub(crate) struct Lookup {
        table: [uint8x16x4_t; 4],
    }

    impl Lookup {
        #[inline(always)]
        pub(crate) fn new(char_mask: &[u8; 256]) -> Self {
            let p = char_mask.as_ptr();
            // SAFETY: `char_mask` is 256 bytes, exactly the four 64-byte
            // loads; NEON is in every AArch64 target's baseline.
            unsafe {
                Self {
                    table: [
                        vld1q_u8_x4(p),
                        vld1q_u8_x4(p.add(64)),
                        vld1q_u8_x4(p.add(128)),
                        vld1q_u8_x4(p.add(192)),
                    ],
                }
            }
        }

        /// `char_mask[sym]` per lane. An index past a 64-entry table reads
        /// 0 from `tbl`, so exactly one of the four lookups is live per
        /// lane and their OR is the mask byte.
        #[inline(always)]
        fn mask(&self, syms: uint8x16_t) -> uint8x16_t {
            let [t0, t1, t2, t3] = self.table;
            // SAFETY: register-only NEON intrinsics (baseline feature).
            unsafe {
                vorrq_u8(
                    vorrq_u8(
                        vqtbl4q_u8(t0, syms),
                        vqtbl4q_u8(t1, vsubq_u8(syms, vdupq_n_u8(64))),
                    ),
                    vorrq_u8(
                        vqtbl4q_u8(t2, vsubq_u8(syms, vdupq_n_u8(128))),
                        vqtbl4q_u8(t3, vsubq_u8(syms, vdupq_n_u8(192))),
                    ),
                )
            }
        }

        /// The unmasked frequencies of the 16 states at `p` (masked lanes
        /// zero).
        ///
        /// # Safety
        ///
        /// `p` must be valid for reading [`BATCH_BYTES`] bytes.
        #[inline(always)]
        pub(crate) unsafe fn batch(&self, p: *const u8) -> uint8x16_t {
            // SAFETY: the caller guarantees the 96 bytes the two
            // `vld3q_u16` read; AArch64 permits unaligned vector loads.
            // Little-endian (cfg above): lane 0 of a triple is
            // `Symbol | Freq << 8`.
            unsafe {
                let h0 = vld3q_u16(p.cast::<u16>()).0;
                let h1 = vld3q_u16(p.add(48).cast::<u16>()).0;
                let syms = vmovn_high_u16(vmovn_u16(h0), h1);
                let freqs = vshrn_high_n_u16::<8>(vshrn_n_u16::<8>(h0), h1);
                vandq_u8(freqs, self.mask(syms))
            }
        }

        /// The unmasked frequency total of `batches` runs of 16 states
        /// from `p`.
        ///
        /// # Safety
        ///
        /// `p` must be valid for reading `batches * BATCH_BYTES` bytes.
        #[inline(always)]
        pub(crate) unsafe fn sum(&self, p: *const u8, batches: usize) -> u32 {
            // SAFETY: register-only intrinsics, and each `batch` reads
            // inside the range the caller guarantees. A u16 lane takes two
            // u8 lanes per batch, at most 16 batches of 255 each: no
            // overflow.
            unsafe {
                let mut acc = vdupq_n_u16(0);
                for k in 0..batches {
                    acc = vpadalq_u8(acc, self.batch(p.add(k * BATCH_BYTES)));
                }
                vaddlvq_u16(acc)
            }
        }

        /// The unmasked frequency total of one batch.
        ///
        /// # Safety
        ///
        /// As [`batch`](Self::batch).
        #[inline(always)]
        pub(crate) unsafe fn batch_sum(&self, p: *const u8) -> u32 {
            // SAFETY: as `batch`.
            unsafe { u32::from(vaddlvq_u8(self.batch(p))) }
        }
    }
}

/// The x86 passes: SSSE3 takes 16 states per batch, AVX2 32 (two
/// 16-state halves, one per 128-bit lane). `pshufb` looks up only 16
/// entries, so the mask goes in as a 256-bit set (bit `s` set when symbol
/// `s` is unmasked) built with `movemask`; each symbol's byte of the set is
/// one of two 16-byte tables and its bit a third lookup.
#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), not(miri)))]
pub(super) mod x86 {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    /// Without `std` there is no run-time detection: a tier runs only when
    /// the build enables its target features.
    #[cfg(not(feature = "std"))]
    macro_rules! is_x86_feature_detected {
        ($feature:tt) => {
            cfg!(target_feature = $feature)
        };
    }

    /// Contexts narrower than this take the scalar path.
    pub(crate) const MIN_STATES: u32 = 32;

    /// Bytes of 16 states.
    const BATCH_BYTES: usize = 16 * 6;

    /// The widest pass the CPU runs.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Tier {
        Scalar,
        Ssse3,
        Avx2,
        #[cfg(target_arch = "x86_64")]
        Avx512,
    }

    impl Tier {
        /// The best tier this CPU supports.
        pub(crate) fn detect() -> Self {
            #[cfg(target_arch = "x86_64")]
            if is_x86_feature_detected!("avx512vbmi") && is_x86_feature_detected!("avx512bw") {
                return Tier::Avx512;
            }
            if is_x86_feature_detected!("avx2") {
                Tier::Avx2
            } else if is_x86_feature_detected!("ssse3") {
                Tier::Ssse3
            } else {
                Tier::Scalar
            }
        }
    }

    /// The `pshufb` control that moves byte `off` of every state in the
    /// 16-byte load `load` of a batch to its state's lane.
    const fn gather(load: usize, off: usize) -> [u8; 16] {
        let mut m = [0x80u8; 16];
        let mut k = 0;
        while k < 16 {
            let p = 6 * k + off;
            if p >= 16 * load && p < 16 * load + 16 {
                m[k] = (p - 16 * load) as u8;
            }
            k += 1;
        }
        m
    }

    const fn gathers(off: usize) -> [[u8; 16]; 6] {
        [
            gather(0, off),
            gather(1, off),
            gather(2, off),
            gather(3, off),
            gather(4, off),
            gather(5, off),
        ]
    }

    static SYM: [[u8; 16]; 6] = gathers(0);
    static FREQ: [[u8; 16]; 6] = gathers(1);
    static BITS: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128];

    /// The unmasked-symbol set as two 16-byte tables.
    #[inline(always)]
    unsafe fn set(char_mask: &[u8; 256]) -> (__m128i, __m128i) {
        let mut bits = [0u16; 16];
        // SAFETY: each load reads 16 of the mask's 256 bytes; SSE2 is in
        // the x86-64 baseline.
        unsafe {
            for (k, b) in bits.iter_mut().enumerate() {
                let v = _mm_loadu_si128(char_mask.as_ptr().add(16 * k).cast());
                *b = _mm_movemask_epi8(v) as u16;
            }
            (
                _mm_loadu_si128(bits.as_ptr().cast()),
                _mm_loadu_si128(bits.as_ptr().add(8).cast()),
            )
        }
    }

    /// The scalar walk over `p[from..to]`.
    #[inline(always)]
    unsafe fn tail(p: *const u8, mut from: usize, to: usize, char_mask: &[u8; 256]) -> u32 {
        let mut sum = 0;
        while from < to {
            // SAFETY: the caller's range covers these state bytes.
            unsafe {
                sum += u32::from(*p.add(from + 1) & char_mask[usize::from(*p.add(from))]);
            }
            from += 6;
        }
        sum
    }

    /// SSSE3: the unmasked frequencies of the 16 states at `p`.
    #[target_feature(enable = "ssse3")]
    #[inline]
    unsafe fn batch_ssse3(p: *const u8, t0: __m128i, t1: __m128i) -> __m128i {
        // SAFETY: the caller guarantees 96 readable bytes at `p`; every
        // intrinsic is SSE2 or SSSE3, enabled here.
        unsafe {
            let mut syms = _mm_setzero_si128();
            let mut freqs = _mm_setzero_si128();
            for j in 0..6 {
                let v = _mm_loadu_si128(p.add(16 * j).cast());
                syms = _mm_or_si128(
                    syms,
                    _mm_shuffle_epi8(v, _mm_loadu_si128(SYM[j].as_ptr().cast())),
                );
                freqs = _mm_or_si128(
                    freqs,
                    _mm_shuffle_epi8(v, _mm_loadu_si128(FREQ[j].as_ptr().cast())),
                );
            }
            let idx = _mm_and_si128(_mm_srli_epi16::<3>(syms), _mm_set1_epi8(0x1F));
            let hi = _mm_cmpeq_epi8(_mm_and_si128(idx, _mm_set1_epi8(16)), _mm_set1_epi8(16));
            let byte = _mm_or_si128(
                _mm_and_si128(hi, _mm_shuffle_epi8(t1, idx)),
                _mm_andnot_si128(hi, _mm_shuffle_epi8(t0, idx)),
            );
            let bit = _mm_shuffle_epi8(
                _mm_loadu_si128(BITS.as_ptr().cast()),
                _mm_and_si128(syms, _mm_set1_epi8(7)),
            );
            let unmasked = _mm_cmpeq_epi8(_mm_and_si128(byte, bit), bit);
            _mm_and_si128(freqs, unmasked)
        }
    }

    #[target_feature(enable = "ssse3")]
    #[inline]
    fn hsum_ssse3(v: __m128i) -> u32 {
        let s = _mm_sad_epu8(v, _mm_setzero_si128());
        (_mm_cvtsi128_si32(s) + _mm_extract_epi16::<4>(s)) as u32
    }

    /// The sum of the two 64-bit lanes of `s`, truncated to 32 bits.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "ssse3")]
    #[inline]
    fn sum_lanes(s: __m128i) -> u32 {
        (_mm_cvtsi128_si64(s) + _mm_cvtsi128_si64(_mm_unpackhi_epi64(s, s))) as u32
    }

    /// The sum of the two 64-bit lanes of `s`, truncated to 32 bits: the
    /// low halves alone decide it, and 32-bit x86 extracts 32 bits at a
    /// time.
    #[cfg(target_arch = "x86")]
    #[target_feature(enable = "ssse3")]
    #[inline]
    fn sum_lanes(s: __m128i) -> u32 {
        (_mm_cvtsi128_si32(s) as u32)
            .wrapping_add(_mm_cvtsi128_si32(_mm_unpackhi_epi64(s, s)) as u32)
    }

    /// SSSE3: the unmasked frequency total of the states in `p[0..len]`.
    ///
    /// # Safety
    ///
    /// SSSE3 must be present and `p` valid for reading `len` bytes, a
    /// whole number of 6-byte states.
    #[target_feature(enable = "ssse3")]
    pub(crate) unsafe fn sum_ssse3(p: *const u8, len: usize, char_mask: &[u8; 256]) -> u32 {
        // SAFETY: every batch lies inside `p[0..len]`; SSSE3 is enabled.
        unsafe {
            let (t0, t1) = set(char_mask);
            let mut acc = _mm_setzero_si128();
            let mut s = 0;
            while s + BATCH_BYTES <= len {
                acc = _mm_add_epi64(
                    acc,
                    _mm_sad_epu8(batch_ssse3(p.add(s), t0, t1), _mm_setzero_si128()),
                );
                s += BATCH_BYTES;
            }
            sum_lanes(acc) + tail(p, s, len, char_mask)
        }
    }

    /// SSSE3: skips the whole batches of 16 states whose unmasked total
    /// `count` reaches, taking it off `count`; returns the bytes skipped.
    ///
    /// # Safety
    ///
    /// As [`sum_ssse3`].
    #[target_feature(enable = "ssse3")]
    pub(crate) unsafe fn skip_ssse3(
        p: *const u8,
        len: usize,
        char_mask: &[u8; 256],
        count: &mut u32,
    ) -> usize {
        // SAFETY: every batch lies inside `p[0..len]`; SSSE3 is enabled.
        unsafe {
            let (t0, t1) = set(char_mask);
            let mut s = 0;
            while s + BATCH_BYTES <= len {
                let b = hsum_ssse3(batch_ssse3(p.add(s), t0, t1));
                if *count < b {
                    break;
                }
                *count -= b;
                s += BATCH_BYTES;
            }
            s
        }
    }

    /// AVX2: the unmasked frequencies of the 32 states at `p`, states
    /// 0..16 in the low lane and 16..32 in the high.
    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn batch_avx2(p: *const u8, t0: __m256i, t1: __m256i) -> __m256i {
        // SAFETY: the caller guarantees 192 readable bytes at `p`; every
        // intrinsic is AVX2 or below, enabled here.
        unsafe {
            let mut syms = _mm256_setzero_si256();
            let mut freqs = _mm256_setzero_si256();
            for j in 0..6 {
                let lo = _mm_loadu_si128(p.add(16 * j).cast());
                let hi = _mm_loadu_si128(p.add(BATCH_BYTES + 16 * j).cast());
                let v = _mm256_inserti128_si256::<1>(_mm256_castsi128_si256(lo), hi);
                let sc = _mm256_broadcastsi128_si256(_mm_loadu_si128(SYM[j].as_ptr().cast()));
                let fc = _mm256_broadcastsi128_si256(_mm_loadu_si128(FREQ[j].as_ptr().cast()));
                syms = _mm256_or_si256(syms, _mm256_shuffle_epi8(v, sc));
                freqs = _mm256_or_si256(freqs, _mm256_shuffle_epi8(v, fc));
            }
            let idx = _mm256_and_si256(_mm256_srli_epi16::<3>(syms), _mm256_set1_epi8(0x1F));
            let hi = _mm256_cmpeq_epi8(
                _mm256_and_si256(idx, _mm256_set1_epi8(16)),
                _mm256_set1_epi8(16),
            );
            let byte = _mm256_blendv_epi8(
                _mm256_shuffle_epi8(t0, idx),
                _mm256_shuffle_epi8(t1, idx),
                hi,
            );
            let bits = _mm256_broadcastsi128_si256(_mm_loadu_si128(BITS.as_ptr().cast()));
            let bit = _mm256_shuffle_epi8(bits, _mm256_and_si256(syms, _mm256_set1_epi8(7)));
            let unmasked = _mm256_cmpeq_epi8(_mm256_and_si256(byte, bit), bit);
            _mm256_and_si256(freqs, unmasked)
        }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    fn fold_avx2(acc: __m256i) -> u32 {
        let s = _mm_add_epi64(
            _mm256_castsi256_si128(acc),
            _mm256_extracti128_si256::<1>(acc),
        );
        sum_lanes(s)
    }

    /// AVX2: as [`sum_ssse3`], 32 states per batch.
    ///
    /// # Safety
    ///
    /// AVX2 must be present; otherwise as [`sum_ssse3`].
    #[target_feature(enable = "avx2")]
    pub(crate) unsafe fn sum_avx2(p: *const u8, len: usize, char_mask: &[u8; 256]) -> u32 {
        // SAFETY: every batch lies inside `p[0..len]`; AVX2 is enabled.
        unsafe {
            let (t0, t1) = set(char_mask);
            let (t0, t1) = (
                _mm256_broadcastsi128_si256(t0),
                _mm256_broadcastsi128_si256(t1),
            );
            let mut acc = _mm256_setzero_si256();
            let mut s = 0;
            while s + 2 * BATCH_BYTES <= len {
                let b = batch_avx2(p.add(s), t0, t1);
                acc = _mm256_add_epi64(acc, _mm256_sad_epu8(b, _mm256_setzero_si256()));
                s += 2 * BATCH_BYTES;
            }
            fold_avx2(acc) + tail(p, s, len, char_mask)
        }
    }

    /// AVX2: as [`skip_ssse3`], 32 states per batch.
    ///
    /// # Safety
    ///
    /// As [`sum_avx2`].
    #[target_feature(enable = "avx2")]
    pub(crate) unsafe fn skip_avx2(
        p: *const u8,
        len: usize,
        char_mask: &[u8; 256],
        count: &mut u32,
    ) -> usize {
        // SAFETY: every batch lies inside `p[0..len]`; AVX2 is enabled.
        unsafe {
            let (t0, t1) = set(char_mask);
            let (t0, t1) = (
                _mm256_broadcastsi128_si256(t0),
                _mm256_broadcastsi128_si256(t1),
            );
            let mut s = 0;
            while s + 2 * BATCH_BYTES <= len {
                let b = batch_avx2(p.add(s), t0, t1);
                let b = fold_avx2(_mm256_sad_epu8(b, _mm256_setzero_si256()));
                if *count < b {
                    break;
                }
                *count -= b;
                s += 2 * BATCH_BYTES;
            }
            s
        }
    }

    /// `vpermb` controls for 32 states: byte `off` of states 0..22 from
    /// the first two 64-byte loads, of states 22..32 from the third.
    #[cfg(target_arch = "x86_64")]
    const fn perm(off: usize, third: bool) -> [u8; 64] {
        let mut m = [0u8; 64];
        let mut k = 0;
        while k < 32 {
            let p = 6 * k + off;
            m[k] = if third {
                if p >= 128 { (p - 128) as u8 } else { 0 }
            } else if p < 128 {
                p as u8
            } else {
                0
            };
            k += 1;
        }
        m
    }

    #[cfg(target_arch = "x86_64")]
    static P_SYM01: [u8; 64] = perm(0, false);
    #[cfg(target_arch = "x86_64")]
    static P_SYM2: [u8; 64] = perm(0, true);
    #[cfg(target_arch = "x86_64")]
    static P_FREQ01: [u8; 64] = perm(1, false);
    #[cfg(target_arch = "x86_64")]
    static P_FREQ2: [u8; 64] = perm(1, true);

    /// Lanes of the third load in a 32-state batch: states 22..32.
    #[cfg(target_arch = "x86_64")]
    const THIRD: u64 = ((1u64 << 32) - 1) & !((1u64 << 22) - 1);
    /// The 32 live lanes.
    #[cfg(target_arch = "x86_64")]
    const LIVE: u64 = (1u64 << 32) - 1;

    /// AVX-512 VBMI: the mask's four 64-byte quarters.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx512f,avx512bw,avx512vbmi")]
    #[inline]
    unsafe fn quarters(char_mask: &[u8; 256]) -> [__m512i; 4] {
        // SAFETY: four 64-byte loads of the 256-byte mask.
        unsafe {
            let p = char_mask.as_ptr();
            [
                _mm512_loadu_si512(p.cast()),
                _mm512_loadu_si512(p.add(64).cast()),
                _mm512_loadu_si512(p.add(128).cast()),
                _mm512_loadu_si512(p.add(192).cast()),
            ]
        }
    }

    /// AVX-512 VBMI: the unmasked frequencies of the 32 states at `p` in
    /// lanes 0..32, zero above.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx512f,avx512bw,avx512vbmi")]
    #[inline]
    unsafe fn batch_avx512(p: *const u8, q: &[__m512i; 4]) -> __m512i {
        // SAFETY: the caller guarantees 192 readable bytes at `p`; every
        // intrinsic is enabled here.
        unsafe {
            let l0 = _mm512_loadu_si512(p.cast());
            let l1 = _mm512_loadu_si512(p.add(64).cast());
            let l2 = _mm512_loadu_si512(p.add(128).cast());
            let ld = |c: &[u8; 64]| _mm512_loadu_si512(c.as_ptr().cast());
            let syms = _mm512_mask_permutexvar_epi8(
                _mm512_maskz_permutex2var_epi8(LIVE & !THIRD, l0, ld(&P_SYM01), l1),
                THIRD,
                ld(&P_SYM2),
                l2,
            );
            let freqs = _mm512_mask_permutexvar_epi8(
                _mm512_maskz_permutex2var_epi8(LIVE & !THIRD, l0, ld(&P_FREQ01), l1),
                THIRD,
                ld(&P_FREQ2),
                l2,
            );
            let lo = _mm512_permutex2var_epi8(q[0], syms, q[1]);
            let hi = _mm512_permutex2var_epi8(q[2], syms, q[3]);
            let mask = _mm512_mask_blend_epi8(_mm512_movepi8_mask(syms), lo, hi);
            _mm512_and_si512(freqs, mask)
        }
    }

    /// AVX-512 VBMI: as [`sum_ssse3`], 32 states per batch.
    ///
    /// # Safety
    ///
    /// AVX-512 F, BW and VBMI must be present; otherwise as [`sum_ssse3`].
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx512f,avx512bw,avx512vbmi")]
    pub(crate) unsafe fn sum_avx512(p: *const u8, len: usize, char_mask: &[u8; 256]) -> u32 {
        // SAFETY: every batch lies inside `p[0..len]`; the features are
        // enabled.
        unsafe {
            let q = quarters(char_mask);
            let mut acc = _mm512_setzero_si512();
            let mut s = 0;
            while s + 2 * BATCH_BYTES <= len {
                let b = batch_avx512(p.add(s), &q);
                acc = _mm512_add_epi64(acc, _mm512_sad_epu8(b, _mm512_setzero_si512()));
                s += 2 * BATCH_BYTES;
            }
            _mm512_reduce_add_epi64(acc) as u32 + tail(p, s, len, char_mask)
        }
    }

    /// AVX-512 VBMI: as [`skip_ssse3`], 32 states per batch.
    ///
    /// # Safety
    ///
    /// As [`sum_avx512`].
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx512f,avx512bw,avx512vbmi")]
    pub(crate) unsafe fn skip_avx512(
        p: *const u8,
        len: usize,
        char_mask: &[u8; 256],
        count: &mut u32,
    ) -> usize {
        // SAFETY: every batch lies inside `p[0..len]`; the features are
        // enabled.
        unsafe {
            let q = quarters(char_mask);
            let mut s = 0;
            while s + 2 * BATCH_BYTES <= len {
                let b = batch_avx512(p.add(s), &q);
                let b = _mm512_reduce_add_epi64(_mm512_sad_epu8(b, _mm512_setzero_si512())) as u32;
                if *count < b {
                    break;
                }
                *count -= b;
                s += 2 * BATCH_BYTES;
            }
            s
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn scalar(p: &[u8], mask: &[u8; 256]) -> u32 {
            p.chunks_exact(6)
                .map(|s| u32::from(s[1] & mask[usize::from(s[0])]))
                .sum()
        }

        fn scalar_skip(p: &[u8], mask: &[u8; 256], count: &mut u32, batch: usize) -> usize {
            let mut s = 0;
            while s + batch <= p.len() {
                let b = scalar(&p[s..s + batch], mask);
                if *count < b {
                    break;
                }
                *count -= b;
                s += batch;
            }
            s
        }

        /// Every tier this CPU has gives the scalar sums and skips on
        /// random states, masks and thresholds.
        #[test]
        fn tiers_match_the_scalar_walk() {
            let tier = Tier::detect();
            let mut seed = 0x2545_f491u32;
            let mut next = || {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                seed
            };
            for round in 0..4000 {
                let ns = 1 + (next() % 256) as usize;
                let states: Vec<u8> = (0..ns * 6).map(|_| next() as u8).collect();
                let mut mask = [0u8; 256];
                for m in mask.iter_mut() {
                    *m = if next() % 3 == 0 { 0 } else { 0xFF };
                }
                let want = scalar(&states, &mask);
                let total = want + 1;
                let count = next() % total;
                let p = states.as_ptr();
                #[cfg(target_arch = "x86_64")]
                if tier == Tier::Avx512 {
                    // SAFETY: AVX-512 F/BW/VBMI are present; `states` holds
                    // `ns` states.
                    let got = unsafe { sum_avx512(p, states.len(), &mask) };
                    assert_eq!(got, want, "avx512 sum, round {round}");
                    let (mut c0, mut c1) = (count, count);
                    let w = scalar_skip(&states, &mask, &mut c0, 192);
                    // SAFETY: as above.
                    let g = unsafe { skip_avx512(p, states.len(), &mask, &mut c1) };
                    assert_eq!((g, c1), (w, c0), "avx512 skip, round {round}");
                }
                if tier != Tier::Scalar {
                    // SAFETY: SSSE3 is present; `states` holds `ns` states.
                    let got = unsafe { sum_ssse3(p, states.len(), &mask) };
                    assert_eq!(got, want, "ssse3 sum, round {round}");
                    let (mut c0, mut c1) = (count, count);
                    let w = scalar_skip(&states, &mask, &mut c0, 96);
                    // SAFETY: as above.
                    let g = unsafe { skip_ssse3(p, states.len(), &mask, &mut c1) };
                    assert_eq!((g, c1), (w, c0), "ssse3 skip, round {round}");
                }
                if tier != Tier::Scalar && tier != Tier::Ssse3 {
                    // SAFETY: AVX2 is present; `states` holds `ns` states.
                    let got = unsafe { sum_avx2(p, states.len(), &mask) };
                    assert_eq!(got, want, "avx2 sum, round {round}");
                    let (mut c0, mut c1) = (count, count);
                    let w = scalar_skip(&states, &mask, &mut c0, 192);
                    // SAFETY: as above.
                    let g = unsafe { skip_avx2(p, states.len(), &mask, &mut c1) };
                    assert_eq!((g, c1), (w, c0), "avx2 skip, round {round}");
                }
            }
        }
    }
}

#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
pub(super) mod wasm {
    use core::arch::wasm32::*;

    pub(crate) const MIN_STATES: u32 = 64;
    pub(crate) const GROUP: usize = 16;
    const GROUP_BYTES: usize = GROUP * super::super::SS;

    // Extract symbol/frequency pairs from eight packed six-byte states.
    #[inline(always)]
    unsafe fn unpack(p: *const u8) -> v128 {
        // SAFETY: the caller guarantees eight initialized records (48 bytes).
        unsafe {
            let a = v128_load(p.cast());
            let b = v128_load(p.add(16).cast());
            let c = v128_load(p.add(32).cast());
            let ab = i16x8_shuffle::<0, 3, 6, 9, 12, 15, 0, 0>(a, b);
            i16x8_shuffle::<0, 1, 2, 3, 4, 5, 10, 13>(ab, c)
        }
    }

    // The scalar mask uses 0xff for present and zero for excluded symbols.
    // Bit k of lane j records symbol 16*k + j in this half of the alphabet.
    // Merge pairs of rows, then quartets, then both quartets.
    #[inline(always)]
    unsafe fn pack(p: *const u8) -> v128 {
        // SAFETY: the caller provides one complete half of a 256-byte mask.
        unsafe {
            let rows: [v128; 8] = core::array::from_fn(|i| v128_load(p.add(16 * i).cast()));
            let pairs: [v128; 4] = core::array::from_fn(|i| {
                v128_bitselect(rows[2 * i], rows[2 * i + 1], u8x16_splat(0x55))
            });
            let a = v128_bitselect(pairs[0], pairs[1], u8x16_splat(0x33));
            let b = v128_bitselect(pairs[2], pairs[3], u8x16_splat(0x33));
            v128_bitselect(a, b, u8x16_splat(0x0f))
        }
    }

    #[inline(always)]
    unsafe fn masked_group(p: *const u8, lo: v128, hi: v128) -> (v128, v128) {
        let bits = u8x16(1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128);
        // SAFETY: each complete group contains two runs of eight states.
        let (a, b) = unsafe { (unpack(p), unpack(p.add(48))) };
        let symbols =
            i8x16_shuffle::<0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30>(a, b);
        let freq = i8x16_shuffle::<1, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23, 25, 27, 29, 31>(a, b);
        // The low nibble selects a column in both halves. The top
        // bit chooses the half, and bits 4..6 choose a bit in its row.
        let idx = v128_and(symbols, u8x16_splat(15));
        let which = i8x16_swizzle(bits, u8x16_shr(symbols, 4));
        let mask = v128_bitselect(
            i8x16_swizzle(hi, idx),
            i8x16_swizzle(lo, idx),
            i8x16_shr(symbols, 7),
        );
        let keep = u8x16_ne(v128_and(mask, which), u8x16_splat(0));
        (symbols, v128_and(freq, keep))
    }

    #[inline(always)]
    fn horizontal(pairs: v128) -> u32 {
        let q = u32x4_extadd_pairwise_u16x8(pairs);
        u32x4_extract_lane::<0>(q)
            + u32x4_extract_lane::<1>(q)
            + u32x4_extract_lane::<2>(q)
            + u32x4_extract_lane::<3>(q)
    }

    /// Return the total, the target's byte offset (the end if absent), and
    /// the unmasked total before the target. Context symbols are unique.
    ///
    /// # Safety
    /// `p` must point to at least `groups` complete groups of initialized states.
    #[inline(never)]
    pub(crate) unsafe fn encode_groups(
        p: *const u8,
        groups: usize,
        char_mask: &[u8; 256],
        target: u8,
    ) -> (u32, usize, u32) {
        // SAFETY: the two halves of the mask contain 128 initialized bytes each.
        let (lo, hi) = unsafe { (pack(char_mask.as_ptr()), pack(char_mask.as_ptr().add(128))) };
        let mut total = u16x8_splat(0);
        debug_assert!(groups <= 256 / GROUP);
        let mut found = groups * GROUP_BYTES;
        let mut low = 0;
        let needle = u8x16_splat(target);
        for i in 0..groups {
            // SAFETY: each group consists of 16 initialized states.
            let (symbols, freq) = unsafe { masked_group(p.add(i * GROUP_BYTES), lo, hi) };
            let eq = u8x16_eq(symbols, needle);
            if v128_any_true(eq) {
                let lane = u8x16_bitmask(eq).trailing_zeros();
                let before = u8x16_lt(
                    u8x16(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
                    u8x16_splat(lane as u8),
                );
                let prefix = u16x8_extadd_pairwise_u8x16(v128_and(freq, before));
                low = horizontal(u16x8_add(total, prefix));
                found = i * GROUP_BYTES + lane as usize * super::super::SS;
            }
            // Each u16 lane holds at most 16 pairs of byte frequencies.
            total = u16x8_add(total, u16x8_extadd_pairwise_u8x16(freq));
        }
        (horizontal(total), found, low)
    }

    /// Sum complete groups, retaining their subtotals for symbol selection.
    ///
    /// # Safety
    /// `p` must point to at least `sums.len()` groups of 16 initialized states.
    #[inline(never)]
    pub(crate) unsafe fn sum(p: *const u8, char_mask: &[u8; 256], sums: &mut [u16]) -> u32 {
        // SAFETY: the two halves of the mask contain 128 initialized bytes each.
        let (lo, hi) = unsafe { (pack(char_mask.as_ptr()), pack(char_mask.as_ptr().add(128))) };
        let mut total = 0;
        for (i, slot) in sums.iter_mut().enumerate() {
            // SAFETY: the caller guarantees a complete initialized group.
            let (_, freq) = unsafe { masked_group(p.add(i * GROUP_BYTES), lo, hi) };
            let group = horizontal(u16x8_extadd_pairwise_u8x16(freq));
            // A subtotal is bounded by 16 * 255.
            *slot = group as u16;
            total += group;
        }
        total
    }

    /// Skip exactly the groups whose entire cumulative frequency has
    /// been passed. A partial group at the end stays with the scalar walk.
    #[inline(always)]
    pub(crate) fn skip(sums: &[u16], count: &mut u32) -> usize {
        let mut offset = 0;
        for &sum in sums {
            if *count < u32::from(sum) {
                break;
            }
            *count -= u32::from(sum);
            offset += GROUP_BYTES;
        }
        offset
    }

    #[test]
    fn encoder_finds_exact_prefix_and_total_in_masked_groups() {
        let mut storage = [0x93; 1 + GROUP_BYTES * 16];
        let data = &mut storage[1..];
        let mask = core::array::from_fn(|sym| if sym % 3 == 0 { 0 } else { 0xff });
        for (i, state) in data.chunks_exact_mut(6).enumerate() {
            state[0] = (i * 73 + 13) as u8;
            state[1] = (i % 124 + 1) as u8;
        }
        for groups in [4, 5, 15, 16] {
            let len = groups * GROUP_BYTES;
            let states = &data[..len];
            let mut prefix = 0;
            let total: u32 = states
                .chunks_exact(6)
                .map(|s| u32::from(s[1] & mask[s[0] as usize]))
                .sum();
            for (i, state) in states.chunks_exact(6).enumerate() {
                if mask[state[0] as usize] != 0 {
                    // SAFETY: the slice contains exactly this many groups.
                    let got = unsafe { encode_groups(states.as_ptr(), groups, &mask, state[0]) };
                    assert_eq!(got, (total, i * 6, prefix));
                    prefix += u32::from(state[1]);
                }
            }
            if len < data.len() {
                // SAFETY: as above. The next group's first symbol is absent.
                let got = unsafe { encode_groups(states.as_ptr(), groups, &mask, data[len]) };
                assert_eq!(got, (total, len, 0));
            }
        }
    }

    #[test]
    fn grouped_sums_and_selection_match_scalar_states() {
        // An odd address and nonzero successor bytes exercise unaligned
        // loads and distinguish payload bytes from symbol/frequency pairs.
        let mut storage = [0xa5; 1 + 16 * GROUP_BYTES];
        let states = &mut storage[1..];
        for (i, state) in states.chunks_exact_mut(6).enumerate() {
            state[0] = (i * 71 + 13) as u8;
            state[1] = (i % 124 + 1) as u8;
        }
        for round in 0..=258 {
            let mask = core::array::from_fn(|sym| match round {
                256 => 0,
                257 => 0xff,
                258 => {
                    if sym % 5 < 3 {
                        0xff
                    } else {
                        0
                    }
                }
                _ => {
                    if sym == round {
                        0xff
                    } else {
                        0
                    }
                }
            });
            let mut sums = [0; 16];
            // SAFETY: states holds 16 complete groups of 16 records each.
            let total = unsafe { sum(states.as_ptr(), &mask, &mut sums) };
            let mut expected = 0;
            for (i, group) in states.chunks_exact(GROUP_BYTES).enumerate() {
                let subtotal: u32 = group
                    .chunks_exact(6)
                    .map(|state| u32::from(state[1] & mask[state[0] as usize]))
                    .sum();
                assert_eq!(u32::from(sums[i]), subtotal);
                if subtotal != 0 {
                    for k in [0, subtotal - 1] {
                        let mut count = expected + k;
                        assert_eq!(skip(&sums, &mut count), i * GROUP_BYTES);
                        assert_eq!(count, k);
                    }
                }
                expected += subtotal;
            }
            assert_eq!(total, expected);
            let mut count = total;
            assert_eq!(skip(&sums, &mut count), states.len());
            assert_eq!(count, 0);
        }
    }
}
