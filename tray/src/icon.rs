//! Draws the tray icon: a shield with a sign in it, so that the state shows without colour too.

use windows::Win32::Foundation::HINSTANCE;
use windows::Win32::UI::WindowsAndMessaging::{CreateIcon, HICON};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Look {
    /// For windows, whose icon does not follow the state.
    Plain,
    On,
    Paused,
    /// Starting, or partly working.
    Warning,
    Off,
}

type Line = [(f32, f32); 2];

impl Look {
    fn color(self) -> [u8; 3] {
        match self {
            Look::Plain => [0x1d, 0x4e, 0xd8],
            Look::On => [0x2f, 0x8a, 0x64],
            Look::Paused | Look::Warning => [0xc2, 0x6a, 0x05],
            Look::Off => [0xdc, 0x26, 0x26],
        }
    }

    /// On a field of 24 by 24, like the icons of the pages.
    fn sign(self) -> &'static [Line] {
        match self {
            Look::Plain => &[],
            Look::On => &[[(7.0, 12.0), (10.6, 15.6)], [(10.6, 15.6), (17.0, 8.6)]],
            Look::Paused => &[[(9.0, 8.0), (9.0, 15.5)], [(15.0, 8.0), (15.0, 15.5)]],
            Look::Warning | Look::Off => &[[(12.0, 6.5), (12.0, 12.5)], [(12.0, 17.0), (12.0, 17.0)]],
        }
    }
}

fn in_shield(x: f32, y: f32) -> bool {
    let side = (x - 12.0).abs();
    let half_width = if y <= 11.0 { 10.0 } else { 10.0 * (1.0 - ((y - 11.0) / 12.0).powi(2)).max(0.0).sqrt() };
    y >= 1.0 + 0.35 * side && side <= half_width
}

fn distance(x: f32, y: f32, [a, b]: Line) -> f32 {
    let (dx, dy) = (b.0 - a.0, b.1 - a.1);
    let length = dx * dx + dy * dy;
    let along = if length == 0.0 { 0.0 } else { (((x - a.0) * dx + (y - a.1) * dy) / length).clamp(0.0, 1.0) };
    (x - a.0 - along * dx).hypot(y - a.1 - along * dy)
}

/// Blue, green, red and opacity of every pixel, as Windows wants them.
fn pixels(look: Look, size: usize) -> Vec<u8> {
    const STEPS: usize = 4;
    let color = look.color();
    let mut out = Vec::with_capacity(size * size * 4);
    for i in 0..size * size {
        let (mut shield, mut sign) = (0, 0);
        for step in 0..STEPS * STEPS {
            let at = |pixel: usize, part: usize| (pixel as f32 + (part as f32 + 0.5) / STEPS as f32) * 24.0 / size as f32;
            let (x, y) = (at(i % size, step % STEPS), at(i / size, step / STEPS));
            if in_shield(x, y) {
                shield += 1;
                sign += look.sign().iter().any(|line| distance(x, y, *line) <= 1.5) as usize;
            }
        }
        let mix = |c: u8| ((c as usize * (shield - sign) + 255 * sign) / shield.max(1)) as u8;
        out.extend([mix(color[2]), mix(color[1]), mix(color[0]), (255 * shield / (STEPS * STEPS)) as u8]);
    }
    out
}

pub fn draw(look: Look, size: i32) -> HICON {
    let size = size.clamp(16, 256);
    let picture = pixels(look, size as usize);
    let mask = vec![0u8; (size as usize).div_ceil(16) * 2 * size as usize];
    unsafe { CreateIcon(HINSTANCE::default(), size, size, 1, 32, mask.as_ptr(), picture.as_ptr()) }.unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_state_has_its_own_picture_even_without_colour() {
        let shapes = [Look::Plain, Look::On, Look::Paused, Look::Off].map(|look| {
            let color = look.color();
            let picture = pixels(look, 16);
            assert_eq!(picture.len(), 16 * 16 * 4);
            assert_eq!(picture[3], 0, "the corner is clear");
            picture.chunks(4).map(|p| p[3] > 0 && p[..3] != [color[2], color[1], color[0]]).collect::<Vec<_>>()
        });
        for (i, shape) in shapes.iter().enumerate() {
            assert!(!shapes[..i].contains(shape), "{i}");
        }
        assert!(!draw(Look::On, 16).is_invalid());
    }
}
