// Package ui holds the shared look of Enclave's local web pages (fleet
// dashboard, first-boot setup). It follows the Enclave site's design: ink
// rules, 2px corners, expanded headings, mono only for data. No external
// requests: fonts fall back to what the machine has.
package ui

import (
	"fmt"
	"html/template"
	"strings"
)

const css = `
:root{--bg:#f5f7fa;--surface:#fbfcfd;--ink:#0b0f14;--mute:#4a5565;--line:#c6cfdb;--accent:#2447d6;--accent-text:#2447d6;--on-accent:#fff;--bad:#b42318;--warn:#8a5a00;--ok:#2447d6;--tint:#e8edfb}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#10151c;--surface:#171e28;--ink:#e6ebf2;--mute:#9aa6b6;--line:#2c3644;--accent:#7d9bff;--accent-text:#7d9bff;--on-accent:#0b0f14;--bad:#ff8a7a;--warn:#f0b54a;--ok:#7d9bff;--tint:#1b2538}}
:root[data-theme=dark]{--bg:#10151c;--surface:#171e28;--ink:#e6ebf2;--mute:#9aa6b6;--line:#2c3644;--accent:#7d9bff;--accent-text:#7d9bff;--on-accent:#0b0f14;--bad:#ff8a7a;--warn:#f0b54a;--ok:#7d9bff;--tint:#1b2538}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 "Geist","Geist Variable",system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1180px;margin:0 auto;padding:0 16px 64px}
header.top{border-bottom:2px solid var(--ink);margin-bottom:28px}
header.top .in{max-width:1180px;margin:0 auto;padding:14px 16px;display:flex;gap:16px;align-items:baseline;justify-content:space-between;flex-wrap:wrap}
.mark{font-family:"Archivo","Archivo Variable",system-ui,sans-serif;font-stretch:116%;font-weight:700;font-size:19px;letter-spacing:-.01em;color:var(--ink);text-decoration:none}
.mark small{font-weight:500;color:var(--mute);font-size:15px;margin-left:8px;font-stretch:100%}
h1,h2,h3{font-family:"Archivo","Archivo Variable",system-ui,sans-serif;font-stretch:116%;font-weight:700;letter-spacing:-.015em;line-height:1.15;margin:0}
h1{font-size:30px;margin:0 0 6px}h2{font-size:19px;margin:36px 0 12px;padding-top:12px;border-top:2px solid var(--ink)}h3{font-size:16px;margin:0 0 6px}
p{margin:0 0 12px}.mute{color:var(--mute)}a{color:var(--accent-text)}
code,.mono,td.num,.data{font-family:"IBM Plex Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));border-top:1px solid var(--line);border-left:1px solid var(--line)}
.tile{padding:14px 16px;border-right:1px solid var(--line);border-bottom:1px solid var(--line);background:var(--surface)}
.tile .n{font-family:"Archivo",system-ui,sans-serif;font-stretch:116%;font-weight:700;font-size:28px;line-height:1.1}
.tile .l{color:var(--mute);font-size:14px}
.wrap{overflow-x:auto;border:1px solid var(--line);border-radius:2px;background:var(--surface)}
table{width:100%;border-collapse:collapse}th,td{padding:9px 12px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{color:var(--mute);font-weight:500;font-size:14px;white-space:nowrap}tr:last-child td{border-bottom:0}
td a{color:var(--ink);font-weight:600;text-decoration:none}td a:hover{text-decoration:underline}
.st{display:inline-block;padding:1px 7px;border:1px solid currentColor;border-radius:2px;font-size:13px;font-weight:600;white-space:nowrap}
.st.healthy{color:var(--ok)}.st.degraded{color:var(--warn)}.st.offline,.st.wiped{color:var(--mute)}.st.locked{color:var(--bad)}.st.waiting{color:var(--mute)}
.meter{display:flex;align-items:center;gap:8px;min-width:120px}.meter .bar{flex:1;height:6px;border:1px solid var(--line);position:relative;border-radius:2px}
.meter .bar i{position:absolute;left:0;top:0;bottom:0;background:var(--ink)}.meter .bar i.hi{background:var(--bad)}.meter span{font-family:"IBM Plex Mono",monospace;font-size:12px;color:var(--mute);min-width:36px;text-align:right}
.why{color:var(--mute);font-size:13px;margin-top:2px}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:24px}
.kv{display:grid;grid-template-columns:max-content 1fr;gap:4px 16px;margin:0}.kv dt{color:var(--mute)}.kv dd{margin:0;overflow-wrap:anywhere}
.card{border:1px solid var(--line);border-radius:2px;background:var(--surface);padding:16px 18px}
.chart{display:block;width:100%;height:auto}.chart .ax{stroke:var(--line)}.chart .ln{fill:none;stroke:var(--ink);stroke-width:1.5}.chart text{fill:var(--mute);font:11px "IBM Plex Mono",monospace}
.btn,button{font:inherit;font-weight:600;padding:9px 16px;border-radius:2px;border:1px solid var(--ink);background:var(--surface);color:var(--ink);cursor:pointer}
.btn.primary,button.primary{background:var(--accent);border-color:var(--accent);color:var(--on-accent)}
.btn.primary:hover,button.primary:hover{background:var(--ink);border-color:var(--ink);color:var(--bg)}
button.danger{border-color:var(--bad);color:var(--bad)}button:active{transform:translateY(1px)}
button:focus-visible,a:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
input,select,textarea{font:inherit;padding:9px 11px;border:1px solid var(--line);border-radius:2px;background:var(--bg);color:var(--ink);width:100%}
label{display:block;font-weight:600;margin:14px 0 6px}label .mute{font-weight:400}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
.note{border-left:2px solid var(--accent);padding:8px 12px;background:var(--tint);margin:12px 0}
.note.bad{border-color:var(--bad)}
.filters{display:flex;gap:8px;flex-wrap:wrap;margin:0 0 12px}.filters a{padding:4px 10px;border:1px solid var(--line);border-radius:2px;text-decoration:none;color:var(--ink);font-size:14px}.filters a.on{border-color:var(--ink);background:var(--ink);color:var(--bg)}
@media (max-width:640px){h1{font-size:24px}th,td{padding:8px}.hide-sm{display:none}}
`

// CSS returns the shared stylesheet.
func CSS() template.CSS { return template.CSS(css) }

// Meter draws a small usage bar for a percentage.
func Meter(pct float64) template.HTML {
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	cls := ""
	if pct >= 90 {
		cls = ` class="hi"`
	}
	return template.HTML(fmt.Sprintf(`<div class="meter"><div class="bar"><i%s style="width:%.0f%%"></i></div><span>%.0f%%</span></div>`, cls, pct, pct))
}

// Chart draws a line chart of vals (oldest first) with a fixed or auto max.
func Chart(title string, vals []float64, max float64, unit string) template.HTML {
	const w, h, pad = 360.0, 110.0, 18.0
	if max <= 0 {
		for _, v := range vals {
			if v > max {
				max = v
			}
		}
		if max == 0 {
			max = 1
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<svg class="chart" viewBox="0 0 %.0f %.0f" role="img" aria-label="%s"><text x="0" y="11">%s</text>`, w, h, template.HTMLEscapeString(title), template.HTMLEscapeString(title))
	fmt.Fprintf(&b, `<line class="ax" x1="0" y1="%.0f" x2="%.0f" y2="%.0f"/><line class="ax" x1="0" y1="%.0f" x2="%.0f" y2="%.0f"/>`, pad, w, pad, h-pad, w, h-pad)
	fmt.Fprintf(&b, `<text x="%.0f" y="%.0f" text-anchor="end">%.4g%s</text>`, w, pad-4, max, unit)
	if len(vals) > 0 {
		b.WriteString(`<polyline class="ln" points="`)
		for i, v := range vals {
			x := w
			if len(vals) > 1 {
				x = w * float64(i) / float64(len(vals)-1)
			}
			if v > max {
				v = max
			}
			fmt.Fprintf(&b, "%.1f,%.1f ", x, h-pad-(h-2*pad)*v/max)
		}
		b.WriteString(`"/>`)
		fmt.Fprintf(&b, `<text x="%.0f" y="%.0f" text-anchor="end">now %.4g%s</text>`, w, h-4, vals[len(vals)-1], unit)
	} else {
		fmt.Fprintf(&b, `<text x="0" y="%.0f">no data yet</text>`, h-4)
	}
	b.WriteString(`</svg>`)
	return template.HTML(b.String())
}

// Head is the common <head> for a page.
func Head(title string) template.HTML {
	return template.HTML(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>` +
		template.HTMLEscapeString(title) + `</title><style>` + css + `</style></head>`)
}
