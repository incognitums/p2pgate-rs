use qrcode::{Color, EcLevel, QrCode};

/// Renders a crisp monochrome SVG QR code with a 4-module quiet zone,
/// matching `qrSvg()` in `p2pgate/src/qr.js`.
pub fn qr_svg(text: &str) -> Result<String, String> {
    let code = QrCode::with_error_correction_level(text.as_bytes(), EcLevel::L)
        .map_err(|e| format!("qr encode: {}", e))?;
    let width = code.width();
    let quiet = 4usize;
    let total = width + quiet * 2;
    let colors = code.to_colors();

    let mut path_data = String::new();
    for y in 0..width {
        for x in 0..width {
            if colors[y * width + x] == Color::Dark {
                path_data.push_str(&format!("M{} {}h1v1h-1z", x + quiet, y + quiet));
            }
        }
    }

    Ok(format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total} {total}" shape-rendering="crispEdges"><rect width="{total}" height="{total}" fill="#fff"/><path d="{path_data}" fill="#000"/></svg>"##
    ))
}

/// Renders a compact UTF-8 half-block QR code suitable for terminals (2 vertical modules per row).
pub fn qr_ansi_utf8(text: &str) -> Result<String, String> {
    let code = QrCode::with_error_correction_level(text.as_bytes(), EcLevel::L)
        .map_err(|e| format!("qr encode: {}", e))?;
    let width = code.width();
    let quiet = 2usize;
    let total = width + quiet * 2;
    let colors = code.to_colors();

    let is_dark = |x: usize, y: usize| -> bool {
        if x < quiet || y < quiet || x >= quiet + width || y >= quiet + width {
            false
        } else {
            colors[(y - quiet) * width + (x - quiet)] == Color::Dark
        }
    };

    let mut out = String::new();
    let mut y = 0usize;
    while y < total {
        for x in 0..total {
            let top = is_dark(x, y);
            let bot = if y + 1 < total {
                is_dark(x, y + 1)
            } else {
                false
            };
            // White background = light module, Black foreground = dark module
            let ch = match (top, bot) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            };
            out.push(ch);
        }
        out.push('\n');
        y += 2;
    }
    Ok(out)
}
