"""The Environment report as a plugin: report.py makes the answer, this file writes it where Kashif reads it."""

import json

import report

with open('out/response.json', 'w', encoding='utf-8') as f:
    json.dump(report.build('in'), f, ensure_ascii=False)
