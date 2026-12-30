"""Every address of 1.1.0 is still there: links that people saved, forms of open pages, and scripts go on working."""

from kashif import main

GET = """
/
/api/core/datasource-names
/assess
/assess/example-threat.yaml
/assess/manual
/assess/new/{how}
/assess/{aid}
/assess/{aid}/detection
/assess/{aid}/logs
/assess/{aid}/results
/assess/{aid}/rules
/assess/{aid}/threat
/assessments
/coverage
/coverage/result/{run_id}
/datasources
/datasources/edit
/datasources/example.yaml
/datasources/new
/datasources/upload
/datasources/{name}
/datasources/{name}/download
/datasources/{name}/fill
/expert/export
/files/{folder}/{name}
/healthz
/items/{kind}/{name}/delete
/items/{kind}/{name}/file
/items/{kind}/{name}/rename
/reports
/reports/new
/reports/{name}
/reports/{name}/download
/reports/{name}/export.html
/reports/{name}/export.pdf
/reports/{name}/preview
/reports/{name}/print
/rules
/rules/add
/rules/checklist/{aid}.xlsx
/rules/download
/rules/example.csv
/rules/example.xlsx
/rules/form-ways
/rules/register.xlsx
/rules/review
/rules/review/public
/rules/start
/rules/upload
/rules/upload/left-out/{token}.xlsx
/rules/ways
/rules/ways.xlsx
/rules/{index}/delete
/rules/{index}/edit
/runs
/runs/compare
/runs/{run_id}
/runs/{run_id}/download/{rel:path}
/runs/{run_id}/raw/{rel:path}
/runs/{run_id}/view/{rel:path}
/settings
/sigma
/sigma/rule
/sigma/rule/raw
/techniques
/techniques/{name}
/techniques/{name}/download
/threats
/threats/new
/threats/{name}
/threats/{name}/download
/trash
"""
POST = """
/assess
/assess/new/{how}
/assess/{aid}/detection
/assess/{aid}/discard
/assess/{aid}/logs
/assess/{aid}/report
/assess/{aid}/results
/assess/{aid}/rules
/coverage
/datasources/new
/datasources/upload
/datasources/{name}/entries
/datasources/{name}/fill-product
/datasources/{name}/import
/datasources/{name}/import/{token}
/datasources/{name}/restore
/datasources/{name}/systems
/items/{kind}/{name}/delete
/items/{kind}/{name}/duplicate
/items/{kind}/{name}/rename
/reports/new
/reports/{name}
/reports/{name}/ai-draft/{key}
/reports/{name}/live-preview
/reports/{name}/reset/{key}
/rules/new
/rules/review
/rules/review/fits
/rules/review/undo
/rules/save
/rules/upload
/rules/upload/{token}
/rules/upload/{token}/new-ids
/rules/ways
/rules/ways/upload/{token}
/rules/{index}/delete
/rules/{index}/duplicate
/runs/{run_id}/again
/sample/load
/sample/remove
/settings/reports
/sigma/sources
/techniques/generate
/techniques/import
/techniques/{name}
/techniques/{name}/return
/techniques/{name}/return/{token}
/threats/import
/threats/save
/trash/purge
/trash/restore
"""


def test_every_address_of_1_1_0_is_there():
    routes = [*main.app.routes, *(r for x in main.ROUTERS for r in x.router.routes)]
    now = {(m, r.path) for r in routes if hasattr(r, 'path') for m in getattr(r, 'methods', None) or ()}
    before = {('GET', p) for p in GET.split()} | {('POST', p) for p in POST.split()}
    assert len(before) > 100 and before - now == set()
