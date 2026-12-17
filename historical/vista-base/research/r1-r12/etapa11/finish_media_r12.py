"""Resume ISO mastering from already verified r12 WIMs, without rebuilding them."""
import json
import build_media_r12
builder=build_media_r12.builder
if __name__=='__main__':
    report=json.loads((builder.RUN/'media-r12-integration.json').read_text())
    assert 'status' not in report and report['scope']==builder.SCOPE
    assert report['pit_fix']['status']==builder.FIX_STATUS
    builder.master_iso(report)
