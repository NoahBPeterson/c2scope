//! Python's `random.Random(seed)`, as far as the hill search draws from it: the same seed tries the same variants as the
//! search did in Python (Mersenne Twister MT19937, `_randbelow_with_getrandbits`, `choice`, `sample`, `shuffle`).

pub struct Random {
    mt: [u32; 624],
    at: usize,
}

impl Random {
    pub fn new(seed: i64) -> Random {
        let mut mt = [0u32; 624];
        mt[0] = 19_650_218;
        for i in 1..624 {
            mt[i] = 1_812_433_253u32.wrapping_mul(mt[i - 1] ^ (mt[i - 1] >> 30)).wrapping_add(i as u32);
        }
        // init_by_array with the 32-bit words of abs(seed)
        let n = seed.unsigned_abs();
        let key: Vec<u32> = if n >> 32 == 0 { vec![n as u32] } else { vec![n as u32, (n >> 32) as u32] };
        let (mut i, mut j) = (1, 0);
        for _ in 0..624.max(key.len()) {
            mt[i] = (mt[i] ^ (mt[i - 1] ^ (mt[i - 1] >> 30)).wrapping_mul(1_664_525)).wrapping_add(key[j]).wrapping_add(j as u32);
            i += 1;
            j = (j + 1) % key.len();
            if i >= 624 {
                mt[0] = mt[623];
                i = 1;
            }
        }
        for _ in 0..623 {
            mt[i] = (mt[i] ^ (mt[i - 1] ^ (mt[i - 1] >> 30)).wrapping_mul(1_566_083_941)).wrapping_sub(i as u32);
            i += 1;
            if i >= 624 {
                mt[0] = mt[623];
                i = 1;
            }
        }
        mt[0] = 0x8000_0000;
        Random { mt, at: 624 }
    }

    fn next(&mut self) -> u32 {
        if self.at >= 624 {
            for i in 0..624 {
                let y = (self.mt[i] & 0x8000_0000) | (self.mt[(i + 1) % 624] & 0x7fff_ffff);
                self.mt[i] = self.mt[(i + 397) % 624] ^ (y >> 1) ^ if y & 1 != 0 { 0x9908_b0df } else { 0 };
            }
            self.at = 0;
        }
        let mut y = self.mt[self.at];
        self.at += 1;
        y ^= y >> 11;
        y ^= (y << 7) & 0x9d2c_5680;
        y ^= (y << 15) & 0xefc6_0000;
        y ^ (y >> 18)
    }

    /// 0 .. n (n: 1 .. 2^31)
    pub fn below(&mut self, n: usize) -> usize {
        let bits = usize::BITS - n.leading_zeros();
        loop {
            let r = (self.next() >> (32 - bits.clamp(1, 32))) as usize;
            if r < n {
                return r;
            }
        }
    }

    /// k of 0 .. n, k at most 5
    pub fn sample(&mut self, n: usize, k: usize) -> Vec<usize> {
        if n <= 21 {
            let mut pool: Vec<usize> = (0..n).collect();
            (0..k).map(|i| {
                let j = self.below(n - i);
                let got = pool[j];
                pool[j] = pool[n - i - 1];
                got
            }).collect()
        } else {
            let mut got: Vec<usize> = vec![];
            while got.len() < k {
                let j = self.below(n);
                if !got.contains(&j) {
                    got.push(j);
                }
            }
            got
        }
    }

    pub fn shuffle<T>(&mut self, x: &mut [T]) {
        for i in (1..x.len()).rev() {
            let j = self.below(i + 1);
            x.swap(i, j);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn as_python() {
        let mut r = Random::new(3);
        let a: Vec<usize> = (0..6).map(|_| r.below(100)).collect();
        let b = r.sample(9, 3);
        let mut c: Vec<usize> = (0..8).collect();
        r.shuffle(&mut c);
        assert_eq!((a, b, c), (vec![30, 75, 69, 16, 47, 77], vec![7, 1, 4], vec![4, 5, 7, 1, 2, 3, 6, 0]));
    }
}
