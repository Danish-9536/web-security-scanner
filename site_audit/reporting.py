"""Write portable JSON and HTML reports."""

import json
from html import escape
from pathlib import Path


def write_json(report, destination):
    Path(destination).write_text(json.dumps(report, indent=2), encoding="utf-8")
    return destination


def write_html(report, destination):
    target = report["target_info"]
    rating = report["security_score"]
    rows = "".join(
        "<li><strong>{}</strong> <span>{}</span><p>{}</p></li>".format(
            escape(item["severity"]), escape(item["name"]), escape(item["description"])
        )
        for item in rating["findings"]
    ) or "<li>No issues were found by these checks.</li>"
    positives = "".join("<li>{}</li>".format(escape(item)) for item in rating["positive_findings"])
    document = """<!doctype html><html lang="en"><meta charset="utf-8"><title>Site Audit report</title>
<style>body{{font:16px/1.5 system-ui;max-width:860px;margin:40px auto;padding:0 20px;color:#1d2b26}}li{{margin:10px 0;padding:12px;border:1px solid #dce6e0;border-radius:8px}}.score{{font-size:3rem;font-weight:800;color:#116b55}}span{{margin-left:12px}}p{{color:#52615c}}</style>
<h1>Site Audit report</h1><p>Website: {url}</p><p>HTTP {status} · {method}</p>
<div class="score">{score}/100</div><p>{risk}</p><h2>Findings</h2><ul>{rows}</ul>
<h2>Checks passed</h2><ul>{positives}</ul></html>""".format(
        url=escape(str(target["url"])), status=escape(str(target["status_code"])),
        method=escape(target["method"]), score=rating["score"], risk=escape(rating["risk_level"]),
        rows=rows, positives=positives,
    )
    Path(destination).write_text(document, encoding="utf-8")
    return destination
