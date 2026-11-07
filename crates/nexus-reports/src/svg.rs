use nexus_core::models::{HostRecord, HostStatus};
use nexus_core::topology::sanitize_terminal_text;

pub fn render_status_donut_chart(
    trusted: usize,
    active: usize,
    rogue: usize,
    stale: usize,
) -> String {
    let total = (trusted + active + rogue + stale).max(1) as f64;
    let circumference = 2.0 * std::f64::consts::PI * 40.0; // r = 40

    let p_trusted = (trusted as f64 / total) * circumference;
    let p_active = (active as f64 / total) * circumference;
    let p_rogue = (rogue as f64 / total) * circumference;
    let p_stale = (stale as f64 / total) * circumference;

    let o_trusted = 0.0;
    let o_active = o_trusted + p_trusted;
    let o_rogue = o_active + p_active;
    let o_stale = o_rogue + p_rogue;

    format!(
        r##"<svg viewBox="0 0 120 120" width="120" height="120" xmlns="http://www.w3.org/2000/svg">
  <circle cx="60" cy="60" r="40" fill="transparent" stroke="#1e293b" stroke-width="16" />
  <circle cx="60" cy="60" r="40" fill="transparent" stroke="#10b981" stroke-width="16" stroke-dasharray="{:.1} {:.1}" stroke-dashoffset="-{:.1}" />
  <circle cx="60" cy="60" r="40" fill="transparent" stroke="#3b82f6" stroke-width="16" stroke-dasharray="{:.1} {:.1}" stroke-dashoffset="-{:.1}" />
  <circle cx="60" cy="60" r="40" fill="transparent" stroke="#ef4444" stroke-width="16" stroke-dasharray="{:.1} {:.1}" stroke-dashoffset="-{:.1}" />
  <circle cx="60" cy="60" r="40" fill="transparent" stroke="#64748b" stroke-width="16" stroke-dasharray="{:.1} {:.1}" stroke-dashoffset="-{:.1}" />
  <text x="60" y="65" fill="#f8fafc" font-size="14" font-weight="bold" text-anchor="middle" font-family="sans-serif">{}</text>
</svg>"##,
        p_trusted,
        circumference - p_trusted,
        o_trusted,
        p_active,
        circumference - p_active,
        o_active,
        p_rogue,
        circumference - p_rogue,
        o_rogue,
        p_stale,
        circumference - p_stale,
        o_stale,
        trusted + active + rogue + stale
    )
}

pub fn render_latency_sparkline(latencies: &[f64]) -> String {
    if latencies.is_empty() {
        return r##"<svg width="100" height="30"><line x1="0" y1="15" x2="100" y2="15" stroke="#475569" stroke-width="2"/></svg>"##
            .to_string();
    }

    let max = latencies.iter().cloned().fold(1.0, f64::max);
    let min = latencies.iter().cloned().fold(0.0, f64::min);
    let range = (max - min).max(0.1);

    let width = 120.0;
    let height = 30.0;
    let step = if latencies.len() > 1 {
        width / (latencies.len() - 1) as f64
    } else {
        width
    };

    let points: Vec<String> = latencies
        .iter()
        .enumerate()
        .map(|(i, &val)| {
            let x = i as f64 * step;
            let norm = (val - min) / range;
            let y = height - (norm * (height - 6.0)) - 3.0;
            format!("{:.1},{:.1}", x, y)
        })
        .collect();

    format!(
        r##"<svg viewBox="0 0 120 30" width="120" height="30" xmlns="http://www.w3.org/2000/svg">
  <polyline fill="none" stroke="#06b6d4" stroke-width="2" points="{}" />
</svg>"##,
        points.join(" ")
    )
}

fn escape_svg_xml(s: &str) -> String {
    sanitize_terminal_text(s)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Renders a zero-CDN radial SVG network topology map with the Subnet Core Hub at `(260, 140)`
/// and discovered host nodes arranged radially around the perimeter, color-coded by posture.
pub fn render_topology_radial_svg(subnet_cidr: &str, hosts: &[HostRecord]) -> String {
    let cx = 260.0_f64;
    let cy = 140.0_f64;
    let radius = 92.0_f64;

    let mut edges_svg = String::new();
    let mut nodes_svg = String::new();

    // Limit radial nodes rendered to 24 so the SVG remains crisp even on large sweeps
    let display_hosts: Vec<&HostRecord> = hosts.iter().take(24).collect();
    let count = display_hosts.len();

    for (idx, h) in display_hosts.iter().enumerate() {
        let angle = if count == 0 {
            0.0
        } else {
            (2.0 * std::f64::consts::PI * (idx as f64)) / (count as f64)
                - std::f64::consts::FRAC_PI_2
        };

        let nx = cx + radius * angle.cos();
        let ny = cy + radius * angle.sin();

        let stroke_color = match h.status {
            HostStatus::Trusted => "#10b981",
            HostStatus::Active => "#3b82f6",
            HostStatus::Rogue => "#ef4444",
            HostStatus::Stale => "#64748b",
        };

        edges_svg.push_str(&format!(
            r#"  <line x1="{:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{}" stroke-width="1.5" stroke-opacity="0.55" />"#,
            cx, cy, nx, ny, stroke_color
        ));
        edges_svg.push('\n');

        let label_y = if ny < cy { ny - 12.0 } else { ny + 18.0 };
        let ip_label = escape_svg_xml(&h.ip.to_string());

        nodes_svg.push_str(&format!(
            r##"  <circle cx="{:.1}" cy="{:.1}" r="7" fill="{}" stroke="#0f172a" stroke-width="2" />
  <text x="{:.1}" y="{:.1}" fill="#cbd5e1" font-size="9" text-anchor="middle" font-family="monospace">{}</text>"##,
            nx, ny, stroke_color, nx, label_y, ip_label
        ));
        nodes_svg.push('\n');
    }

    let safe_cidr = escape_svg_xml(subnet_cidr);

    format!(
        r##"<svg viewBox="0 0 520 280" width="520" height="280" xmlns="http://www.w3.org/2000/svg">
  <rect width="520" height="280" rx="8" fill="#0f172a" />
  <circle cx="260" cy="140" r="92" fill="none" stroke="#1e293b" stroke-width="1" stroke-dasharray="4 4" />
{}
  <circle cx="260" cy="140" r="22" fill="#0284c7" stroke="#38bdf8" stroke-width="2" />
  <text x="260" y="143" fill="#ffffff" font-size="9" font-weight="bold" text-anchor="middle" font-family="monospace">{}</text>
{}
</svg>"##,
        edges_svg, safe_cidr, nodes_svg
    )
}
