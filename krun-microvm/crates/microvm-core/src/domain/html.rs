// Copyright 2026, libkrun-sdk authors.
// SPDX-License-Identifier: Apache-2.0

//! HTML status and error page generators for the domain ingress router.

use super::discovery::DomainMapping;

/// Escapes special HTML characters to prevent XSS in error pages.
pub(crate) fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

/// Renders a minimal escaped HTML error page for router HTTP error responses.
pub(crate) fn generate_error_html(title: &str, heading: &str, detail: &str) -> String {
    format!(
        "<!doctype html><title>{}</title><h1>{}</h1><p>{}</p>",
        html_escape(title),
        html_escape(heading),
        html_escape(detail)
    )
}

/// Generates a clean HTML 404 response page detailing active microVMs and domains.
pub fn generate_404_html(host: &str, domains: &[DomainMapping], bind_port: u16) -> String {
    let port_suffix = if bind_port == 80 {
        String::new()
    } else {
        format!(":{}", bind_port)
    };

    let domain_rows = if domains.is_empty() {
        "<tr><td colspan=\"4\" style=\"text-align: center; color: #888; padding: 24px;\">No running microVMs with published web ports found.</td></tr>".to_string()
    } else {
        domains
            .iter()
            .map(|d| {
                format!(
                    "<tr>\
                      <td><a href=\"http://{}{}/\" style=\"color: #0366d6; font-weight: 600; text-decoration: none;\">{}</a></td>\
                      <td><code style=\"background: #f6f8fa; padding: 2px 6px; border-radius: 4px;\">127.0.0.1:{}</code></td>\
                      <td>{}</td>\
                      <td><span style=\"color: #28a745; font-weight: 500;\">● {}</span></td>\
                    </tr>",
                    html_escape(&d.domain),
                    port_suffix,
                    html_escape(&d.domain),
                    d.target_host_port,
                    html_escape(&d.image_or_service),
                    html_escape(&d.status)
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>cro: Domain Not Found</title>
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      background: #fafbfc;
      color: #24292e;
      margin: 0;
      padding: 40px 20px;
      display: flex;
      justify-content: center;
    }}
    .card {{
      max-width: 780px;
      width: 100%;
      background: #ffffff;
      border: 1px solid #e1e4e8;
      border-radius: 8px;
      box-shadow: 0 4px 12px rgba(0,0,0,0.05);
      padding: 32px;
    }}
    h1 {{
      font-size: 22px;
      margin-top: 0;
      color: #cb2431;
    }}
    p {{
      color: #586069;
      line-height: 1.5;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      margin-top: 24px;
      margin-bottom: 24px;
    }}
    th, td {{
      padding: 10px 12px;
      text-align: left;
      border-bottom: 1px solid #e1e4e8;
      font-size: 14px;
    }}
    th {{
      background: #f6f8fa;
      color: #24292e;
      font-weight: 600;
    }}
    code {{
      font-family: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace;
      font-size: 13px;
    }}
    .footer {{
      margin-top: 24px;
      font-size: 13px;
      color: #6a737d;
      border-top: 1px solid #eaecef;
      padding-top: 16px;
    }}
  </style>
</head>
<body>
  <div class="card">
    <h1>cro: Domain Not Found</h1>
    <p>No active microVM or Compose service was found matching requested domain: <code>{}</code></p>
    <h3>Active Local Domains</h3>
    <table>
      <thead>
        <tr>
          <th>Domain</th>
          <th>Host Target</th>
          <th>Service / Image</th>
          <th>Status</th>
        </tr>
      </thead>
      <tbody>
        {}
      </tbody>
    </table>
    <div class="footer">
      💡 Tip: Launch a container with <code>cro run -p 8080:80 &lt;image&gt;</code> to automatically route traffic here.
    </div>
  </div>
</body>
</html>"#,
        html_escape(host),
        domain_rows
    )
}
