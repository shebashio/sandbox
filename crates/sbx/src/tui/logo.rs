//! The spinning SBX mark in the dashboard header: the three letters as a
//! slab turning about its upright axis, in braille-dot coordinates.

use std::f64::consts::TAU;
use std::time::Duration;

/// One full turn.
pub const TURN: Duration = Duration::from_secs(6);

/// The letters, five pixels square each, with a one-pixel gap between.
const GLYPHS: [[&str; 5]; 3] = [
    [".####", "#....", ".###.", "....#", "####."],
    ["####.", "#...#", "####.", "#...#", "####."],
    ["#...#", ".#.#.", "..#..", ".#.#.", "#...#"],
];

/// Half the slab's thickness, in letter pixels.
const DEPTH: f64 = 0.7;
/// How far the eye is from the slab's axis, in letter pixels: the nearer,
/// the stronger the perspective.
const EYE: f64 = 28.0;
/// Samples across each letter pixel, each way: enough to fill the dots.
const SAMPLES: usize = 3;

/// The lit pixels of the word, centred on the origin, y up.
fn pixels() -> impl Iterator<Item = (f64, f64)> {
    let width = (GLYPHS.len() * 6 - 1) as f64;
    GLYPHS.iter().enumerate().flat_map(move |(g, rows)| {
        rows.iter().enumerate().flat_map(move |(r, row)| {
            row.bytes()
                .enumerate()
                .filter(|(_, b)| *b == b'#')
                .map(move |(c, _)| {
                    let x = (g * 6 + c) as f64 + 0.5 - width / 2.0;
                    let y = 2.5 - (r as f64 + 0.5);
                    (x, y)
                })
        })
    })
}

/// Points on the canvas, in dots.
pub type Dots = Vec<(f64, f64)>;

/// The angle `elapsed` into the spin, in radians.
pub fn angle(elapsed: Duration) -> f64 {
    let turn = TURN.as_secs_f64();
    (elapsed.as_secs_f64() % turn) / turn * TAU
}

/// The slab turned by `theta` and projected, scaled so one letter pixel
/// is `scale` dots: the far points, then the near ones, so the near face
/// can be drawn over the far one in its own colour.
pub fn project(theta: f64, scale: f64) -> (Dots, Dots) {
    let (sin, cos) = theta.sin_cos();
    let step = 1.0 / SAMPLES as f64;
    let mut far = Vec::new();
    let mut near = Vec::new();
    for (px, py) in pixels() {
        for i in 0..SAMPLES {
            for j in 0..SAMPLES {
                let x = px - 0.5 + step * (i as f64 + 0.5);
                let y = py - 0.5 + step * (j as f64 + 0.5);
                for z in [-DEPTH, DEPTH] {
                    let xr = x * cos + z * sin;
                    let zr = z * cos - x * sin;
                    let s = EYE / (EYE + zr);
                    let p = (xr * s * scale, y * s * scale);
                    if zr < 0.0 { near.push(p) } else { far.push(p) }
                }
            }
        }
    }
    (far, near)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_spin_comes_back_to_the_start_each_turn() {
        assert!(angle(Duration::ZERO).abs() < 1e-9);
        assert!((angle(TURN / 4) - TAU / 4.0).abs() < 1e-9);
        assert!(angle(TURN).abs() < 1e-9);
    }

    #[test]
    fn face_on_the_word_reads_left_to_right_and_fits() {
        let (far, near) = project(0.0, 3.0);
        assert_eq!(far.len(), near.len());
        // Face on, both faces line up; the word spans its full width.
        let xs = || near.iter().map(|p| p.0);
        let (lo, hi) = (xs().fold(f64::MAX, f64::min), xs().fold(f64::MIN, f64::max));
        assert!(lo < -24.0 && hi > 24.0, "{lo}..{hi}");
        assert!(hi < 27.0 && lo > -27.0);
        // The S is on the left, the right way round: its first column is
        // lit in its second row but not its top one. Mirrored, the X's
        // top corner would be.
        let first: Vec<_> = near.iter().filter(|p| p.0 < -23.0).collect();
        assert!(first.iter().any(|p| (1.5..=4.5).contains(&p.1)));
        assert!(first.iter().all(|p| p.1 < 4.5), "{first:?}");
    }

    #[test]
    fn edge_on_the_word_is_thin() {
        let (far, near) = project(TAU / 4.0, 3.0);
        let all: Vec<_> = far.iter().chain(&near).collect();
        let width = all.iter().map(|p| p.0).fold(f64::MIN, f64::max)
            - all.iter().map(|p| p.0).fold(f64::MAX, f64::min);
        assert!(width < 6.0, "{width}");
    }
}
