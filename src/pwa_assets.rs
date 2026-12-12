use flate2::write::ZlibEncoder;
use flate2::Compression;
use std::io::Write;

pub const ICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">
<rect width="512" height="512" rx="96" fill="#0b1220"/>
<path d="M150 380V132h96c54 0 88 30 88 78s-34 78-88 78h-40v92z" fill="#60a5fa"/>
<circle cx="340" cy="352" r="34" fill="#22c55e"/>
</svg>"##;

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = 0xEDB8_8320 ^ (crc >> 1);
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn png_chunk(chunk_type: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + data.len());
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let mut crc_input = Vec::with_capacity(4 + data.len());
    crc_input.extend_from_slice(chunk_type);
    crc_input.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
    out
}

pub fn make_icon_png(size: u32) -> Vec<u8> {
    let s = size as usize;
    let stride = s * 4 + 1;
    let mut raw = vec![0u8; stride * s];

    let cx = (size as f32) / 2.0;
    let cy = (size as f32) / 2.0;
    let radius = (size as f32) * 0.30;
    let dot_x = (size as f32) * 0.66;
    let dot_y = (size as f32) * 0.70;
    let dot_r = (size as f32) * 0.075;

    for y in 0..s {
        let row = y * stride;
        raw[row] = 0;
        for x in 0..s {
            let offset = row + 1 + x * 4;
            let mut r = 11u8;
            let mut g = 18u8;
            let mut b = 32u8;

            let dx = (x as f32) - cx;
            let dy = (y as f32) - cy;
            if dx * dx + dy * dy <= radius * radius {
                r = 96;
                g = 165;
                b = 250;
            }

            let gx = (x as f32) - dot_x;
            let gy = (y as f32) - dot_y;
            if gx * gx + gy * gy <= dot_r * dot_r {
                r = 34;
                g = 197;
                b = 94;
            }

            raw[offset] = r;
            raw[offset + 1] = g;
            raw[offset + 2] = b;
            raw[offset + 3] = 255;
        }
    }

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&size.to_be_bytes());
    ihdr.extend_from_slice(&size.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);

    let mut enc = ZlibEncoder::new(Vec::new(), Compression::best());
    let _ = enc.write_all(&raw);
    let compressed = enc.finish().unwrap_or_default();

    let mut png = Vec::with_capacity(64 + compressed.len());
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    png.extend_from_slice(&png_chunk(b"IHDR", &ihdr));
    png.extend_from_slice(&png_chunk(b"IDAT", &compressed));
    png.extend_from_slice(&png_chunk(b"IEND", &[]));
    png
}

pub fn make_manifest(name: &str, description: &str) -> String {
    serde_json::json!({
        "name": name,
        "short_name": "p2pgate",
        "description": description,
        "start_url": "/",
        "scope": "/",
        "display": "standalone",
        "background_color": "#0b1220",
        "theme_color": "#0b1220",
        "icons": [
            { "src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any" },
            { "src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable" },
            { "src": "/icon.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "maskable" }
        ]
    })
    .to_string()
}

pub fn make_service_worker(cache_name: &str, shell: &[&str]) -> String {
    let shell_json = serde_json::to_string(shell).unwrap_or_else(|_| "[\"/\"]".into());
    format!(
        r#"'use strict'
const CACHE = {cache_json}
const SHELL = {shell_json}
self.addEventListener('install', (event) => {{
  event.waitUntil(caches.open(CACHE).then((cache) => cache.addAll(SHELL)))
  self.skipWaiting()
}})
self.addEventListener('activate', (event) => {{
  event.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))))
  self.clients.claim()
}})
self.addEventListener('fetch', (event) => {{
  const url = new URL(event.request.url)
  if (url.pathname.startsWith('/api/')) return
  const shellRequest = event.request.mode === 'navigate' || SHELL.indexOf(url.pathname) !== -1
  if (shellRequest) {{
    event.respondWith(
      fetch(event.request).then((response) => {{
        const copy = response.clone()
        caches.open(CACHE).then((cache) => cache.put(event.request, copy)).catch(() => {{}})
        return response
      }}).catch(() => caches.match(event.request))
    )
  }}
}})
"#,
        cache_json = serde_json::to_string(cache_name).unwrap_or_else(|_| "\"p2pgate-ui\"".into()),
        shell_json = shell_json
    )
}
