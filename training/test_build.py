# SPDX-License-Identifier: Apache-2.0
"""Harmless format fixtures; no actual dataset is downloaded or sent over a network."""
import argparse, json, lzma, sqlite3, tempfile, zipfile
from pathlib import Path
import build

def main():
    with tempfile.TemporaryDirectory() as td:
        root=Path(td); db=root/'wamm.db'; xz=root/'wamm.db.xz'; legitimate=root/'legitimate.zip'; audit=root/'owasp.zip'; attack=root/'malicious.zip'; out=root/'result.zip'
        c=sqlite3.connect(db); c.execute('CREATE TABLE traffic(Full_HTTP_Request TEXT, Label TEXT)'); c.executemany('INSERT INTO traffic VALUES (?,?)',[
            ('GET /home\r\nHost: example.invalid\r\n\r\n','000 - Normal'),
            ('GET /home\nHost: example.invalid\n\n','000 - Normal'),
            ('GET /review\nHost: example.invalid\n\n','66 - SQL Injection'),
            ('GET /label-only HTTP/1.1\n\n','79 - Cross-Site Scripting (XSS)'),
        ]); c.commit(); c.close(); xz.write_bytes(lzma.compress(db.read_bytes()))
        with zipfile.ZipFile(legitimate,'w') as z:
            z.writestr('Legitimate/site.json',json.dumps([{'method':'GET','url':'/home','headers':{'Host':'example.invalid'},'data':''},{'method':'GET','url':'/review','headers':{'Host':'example.invalid'},'data':''}]))
        with zipfile.ZipFile(attack,'w') as z:
            z.writestr('Malicious/fixture.json',json.dumps([{'method':'GET','url':'/label-only','http_version':'HTTP/1.1','headers':{},'data':''}]))
        with zipfile.ZipFile(audit,'w') as z:
            z.writestr('01-Aug-2025/modsec_audit.anon.log',b'--abc-A--\nmetadata\n--abc-B--\nPOST /weak HTTP/1.1\nHost: example.invalid\n\n--abc-C--\nhello\xff\n\n--abc-F--\nHTTP/1.1 403 Forbidden\n\n--abc-H--\n[id "930130"]\n--abc-Z--\n\n--def-A--\nmetadata\n--def-B--\nGET /bot HTTP/1.1\n\n--def-H--\n[id "444444"]\n--def-Z--\n')
        args=argparse.Namespace(cache=str(root/'cache'),output=str(out),wamm=str(xz),legitimate=str(legitimate),modsecurity=str(audit),malicious=str(attack),include_openappsec_attacks=True)
        manifest=build.build(args,fixture=True)
        with zipfile.ZipFile(out) as z:
            assert z.testzip() is None
            rows=[json.loads(line) for line in z.read('waf_requests.jsonl').splitlines()]
            assert len(rows)==5
            assert manifest['input_occurrences']==9
            assert manifest['duplicate_occurrences_removed']==4
            home=next(r for r in rows if r['text'].startswith('GET /home'))
            assert home['label']==0 and sum(e['occurrences'] for e in home['provenance'])==3 and len(home['sources'])==2
            conflict=next(r for r in rows if '/review' in r['text']); assert conflict['label'] is None and conflict['status']=='conflict'
            weak=next(r for r in rows if '/weak' in r['text']); assert weak['status']=='weak_only' and weak['label']==1 and weak['request_bytes_b64'] and '403' not in weak['text']
            bot=next(r for r in rows if '/bot' in r['text']); assert bot['label'] is None and bot['status']=='unlabelled'
            label=next(r for r in rows if '/label-only' in r['text']); assert label['families']==['xss'] and len(label['sources'])==2
        assert build.canon(b'POST / HTTP/1.1\r\n\r\na\r\nb')==b'POST / HTTP/1.1\n\na\r\nb'
        # Published WAMM v2 uses combined_data(col1, col2), unlike named fixtures.
        published_db=root/'published.db'
        c=sqlite3.connect(published_db)
        c.execute('CREATE TABLE combined_data(col1 TEXT, col2 TEXT)')
        c.executemany('INSERT INTO combined_data VALUES (?,?)',[
            ('GET / HTTP/1.1\n\n','000 - Normal'),
            ('GET /search HTTP/1.1\n\n','66 - SQL Injection'),
        ])
        c.commit(); c.close()
        published_xz=root/'published.db.xz'
        published_xz.write_bytes(lzma.compress(published_db.read_bytes()))
        published_rows=list(build.wamm_rows(published_xz,root))
        assert [(r[1],r[2],r[5]) for r in published_rows]==[(0,'benign','combined_data'),(1,'sqli','combined_data')]
    print('PASS: three source formats, optional benchmark, duplicate provenance, binary conflict, weak label, bot-only unknown, invalid UTF-8, archive integrity, body line endings.')
if __name__=='__main__': main()
