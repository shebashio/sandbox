//! The SBX prompt cube and wordmark, in the same proportions as web/public/sbx.svg.
//! Only the cube turns, so the lettering never disappears or reads backwards.

use std::f64::consts::TAU;
use std::time::Duration;

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::Color;
use ratatui::symbols::braille::BRAILLE;
use ratatui::widgets::Widget;

const TURN: Duration = Duration::from_secs(8);
const CUBE: u16 = 10;
const FULL: u16 = 28;

/// Reserve enough space for the policy name and sandbox counts.
pub const FACTS_WIDTH: u16 = 38;

pub fn width(columns: u16) -> u16 {
    match columns.saturating_sub(FACTS_WIDTH) {
        FULL.. => FULL,
        CUBE.. => CUBE,
        _ => 0,
    }
}

const WORD: [&[u8; 32]; 12] = [
    b"  #######  ########   ###    ###",
    b" ########  #########  ###    ###",
    b"###        ###   ###   ###  ### ",
    b"###        ###   ###    ######  ",
    b"########   ########      ####   ",
    b" ########  #######       ####   ",
    b"  #######  ########      ####   ",
    b"      ###  ###   ###     ####   ",
    b"      ###  ###   ###    ######  ",
    b"      ###  ###   ###   ###  ### ",
    b"########   #########  ###    ###",
    b"#######    ########   ###    ###",
];

/// Draw a vertical slice through the rotated square. Its near edge is the
/// crease between lid and wall. u and v are local coordinates on that wall.
fn slice(corners: &[(f64, f64); 4], x: f64) -> [Option<Color>; 24] {
    let mut back = 0.0;
    let mut near = None;
    for (i, &(a, z)) in corners.iter().enumerate() {
        let (b, w) = corners[(i + 1) % 4];
        if x < a.min(b) || x >= a.max(b) {
            continue;
        }
        let t = (x - a) / (b - a);
        let y = 6.0 + 6.0 * (z + (w - z) * t);
        if b > a {
            near = Some((y, i, t, (w - z + 1.0) / 2.0));
        } else {
            back = y;
        }
    }
    let Some((front, face, u, shade)) = near else {
        return [None; 24];
    };
    let wall = Color::Rgb(
        (67.0 + 48.0 * shade) as u8,
        (184.0 + 55.0 * shade) as u8,
        (48.0 + 27.0 * shade) as u8,
    );
    std::array::from_fn(|row| {
        let y = row as f64 + 0.5;
        if y < back {
            return None;
        }
        if y < front {
            return Some(Color::Rgb(180, 255, 148));
        }
        let v = (y - front) / 12.0;
        let prompt = if face.is_multiple_of(2) {
            // '>' on alternate faces, with the cursor on their neighbours.
            let tip = u + (v - 0.5).abs() * 1.7;
            u > 0.19 && (0.45..0.88).contains(&tip)
        } else {
            (0.18..0.82).contains(&u) && (0.57..0.80).contains(&v)
        };
        (v < 1.0 && !prompt).then_some(wall)
    })
}

/// One empty cell between the cube and the lettering. Shift the top two
/// dots right to approximate the slant of the vector wordmark.
fn lettering(x: usize) -> [Option<Color>; 24] {
    let mut pixels = [None; 24];
    for (row, line) in WORD.iter().enumerate() {
        let start = usize::from(CUBE + 1) * 2 + (14 - row) / 6;
        if x >= start && line.get(x - start) == Some(&b'#') {
            pixels[row + 6] = Some(Color::White);
        }
    }
    pixels
}

pub struct Logo(pub Duration);

impl Widget for Logo {
    fn render(self, area: Rect, buf: &mut Buffer) {
        if area.width < CUBE || area.height < 6 {
            return;
        }
        let angle = TAU * (self.0.as_secs_f64() / TURN.as_secs_f64()).fract();
        let (s, c) = angle.sin_cos();
        let corners = [(-c, s), (s, c), (c, -s), (-s, -c)];
        let columns = if area.width >= FULL { FULL } else { CUBE };
        for col in 0..columns {
            let mut dots = [0usize; 6];
            let mut ink = [Color::White; 6];
            // Each braille cell packs two columns of four dots in row-major order.
            for dx in 0..2 {
                let x = usize::from(col) * 2 + dx;
                let pixels = if col < CUBE {
                    slice(&corners, (x as f64 + 0.5) / f64::from(CUBE) - 1.0)
                } else {
                    lettering(x)
                };
                for (y, color) in pixels.into_iter().enumerate() {
                    if let Some(color) = color {
                        dots[y / 4] |= 1 << (y % 4 * 2 + dx);
                        ink[y / 4] = color;
                    }
                }
            }
            for (y, bits) in dots.into_iter().enumerate() {
                if bits != 0 {
                    buf[(area.x + col, area.y + y as u16)]
                        .set_char(BRAILLE[bits])
                        .set_fg(ink[y]);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(elapsed: Duration, width: u16) -> Buffer {
        let area = Rect::new(3, 1, width, 6);
        let mut buf = Buffer::empty(area);
        Logo(elapsed).render(area, &mut buf);
        buf
    }

    #[test]
    fn only_the_cube_spins_and_the_turn_loops() {
        let start = frame(Duration::ZERO, FULL);
        assert_eq!(start, frame(TURN, FULL));
        assert_ne!(start, frame(TURN / 8, FULL));
        for tick in 0..100 {
            let current = frame(TURN * tick / 100, FULL);
            for (row, original) in current
                .content
                .chunks(usize::from(FULL))
                .zip(start.content.chunks(usize::from(FULL)))
            {
                assert_eq!(row[usize::from(CUBE)..], original[usize::from(CUBE)..]);
            }
            // Even when viewed square on, the cube has a substantial silhouette.
            assert!(
                current
                    .content
                    .iter()
                    .filter(|cell| matches!(cell.fg, Color::Rgb(..)))
                    .count()
                    > 25
            );
        }
    }

    #[test]
    fn narrow_headers_keep_the_cube_or_give_all_the_space_to_stats() {
        assert_eq!(width(80), FULL);
        assert_eq!(width(60), CUBE);
        assert_eq!(width(40), 0);
        let small = frame(Duration::ZERO, width(60));
        let full = frame(Duration::ZERO, FULL);
        for (row, original) in small
            .content
            .chunks(usize::from(CUBE))
            .zip(full.content.chunks(usize::from(FULL)))
        {
            assert_eq!(row, &original[..usize::from(CUBE)]);
        }
        assert!(frame(Duration::ZERO, width(40)).content.is_empty());
    }
}
