#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Download public WAF datasets, normalise offline, and create one ZIP.
Does not send captured HTTP requests to any host. Python 3.10+; stdlib only.
"""
import argparse, base64, collections, hashlib, itertools, json, lzma, os, re, shutil, sqlite3, sys, tempfile, urllib.request, zipfile
from pathlib import Path

SOURCES = {
    'wamm_v2': {'file':'DS_Augmented_v2.db.xz','url':'https://raw.githubusercontent.com/CyShield-Security-R-D/WAMM-Dataset-Repository/main/DS_Augmented_v2.db.xz','expected':704665,'license':'CC BY 4.0','citation':'Osama et al. (2026), DOI 10.1109/ACCESS.2026.3685450'},
    'openappsec_benign': {'file':'legitimate.zip','url':'https://downloads.openappsec.io/waf-comparison-project/legitimate.zip','expected':1040242,'license':'Apache-2.0','citation':'https://github.com/openappsec/waf-comparison-project'},
    'modsecurity_2025': {'file':'owasp.zip','url':'https://zenodo.org/records/17178461/files/owasp.zip?download=1','expected':147205,'license':'CC BY 4.0','citation':'Lucz (2025), DOI 10.5281/zenodo.17178461; Lucz & Forstner, DOI 10.3390/data10110186','md5':'95b7a8237abc163d8ca31e49f7318efd'},
    'openappsec_attack': {'file':'malicious.zip','url':'https://downloads.openappsec.io/waf-comparison-project/malicious.zip','expected':None,'license':'Mixed upstream licenses; review before redistribution','citation':'https://github.com/openappsec/waf-comparison-project'},
}
FAMILIES = {'normal':'benign','sql injection':'sqli','path traversal':'path_traversal','os command injection':'os_command_injection','cross-site scripting':'xss','cross-site scripting (xss)':'xss','xss':'xss','command injection':'command_injection','ssrf':'ssrf','server-side request forgery':'ssrf','server-side request forgery (ssrf)':'ssrf','ssti':'ssti','server-side template injection':'ssti','server-side template injection (ssti)':'ssti','code injection':'code_injection'}

def hashes(path):
    a=hashlib.sha256(); b=hashlib.md5()
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''): a.update(chunk); b.update(chunk)
    return {'sha256':a.hexdigest(),'md5':b.hexdigest(),'bytes':path.stat().st_size}

def fetch(source, cache, local, fixture=False):
    s=SOURCES[source]; path=local or cache/s['file']
    if not path.exists():
        if local: raise FileNotFoundError(path)
        temp=path.with_suffix(path.suffix+'.part')
        print(f'Downloading {source} from publisher...',flush=True)
        try:
            with urllib.request.urlopen(urllib.request.Request(s['url'],headers={'User-Agent':'WAF-research-dataset-builder/1.0'}),timeout=120) as r, temp.open('wb') as f: shutil.copyfileobj(r,f,1024*1024)
            temp.replace(path)
        finally: temp.unlink(missing_ok=True)
    h=hashes(path)
    if s.get('md5') and not fixture and s['md5']!=h['md5']: raise ValueError(f'{source}: publisher MD5 mismatch: {h["md5"]}')
    return path,h

def canon(raw):
    # Normalize only HTTP header line endings, never body bytes, escapes, or case.
    m=re.search(rb'\r?\n\r?\n',raw)
    if m: return raw[:m.start()].replace(b'\r\n',b'\n')+b'\n\n'+raw[m.end():]
    return raw.replace(b'\r\n',b'\n')

def asbytes(v):
    if isinstance(v,bytes): return v
    if isinstance(v,str): return v.encode('utf-8','surrogatepass')
    raise ValueError(f'Expected string or bytes, received {type(v).__name__}')

def wammlabel(label):
    text=re.sub(r'^\s*(?:CWE[- ]?)?\d+\s*[-:]\s*','',str(label),flags=re.I).strip()
    text=re.sub(r'\s*\(CWE-\d+\)\s*$','',text,flags=re.I).strip().lower()
    if text not in FAMILIES: raise ValueError(f'Unknown WAMM label: {label!r}')
    family=FAMILIES[text]; return int(family!='benign'),family

def ident(s): return '"'+s.replace('"','""')+'"'

def wamm_rows(path, work):
    db=work/'wamm.sqlite'
    if path.suffix=='.xz':
        with lzma.open(path,'rb') as f, db.open('wb') as out: shutil.copyfileobj(f,out,1024*1024)
    else: db=path
    c=sqlite3.connect(db.as_uri()+'?mode=ro',uri=True)
    try:
        tables=[]; schemas={}
        for (name,) in c.execute("SELECT name FROM sqlite_master WHERE type='table'"):
            cols={r[1].lower():r[1] for r in c.execute(f'PRAGMA table_info({ident(name)})')}
            schemas[name]=list(cols)
            if {'full_http_request','label'}<=cols.keys(): tables.append((name,cols))
            elif name=='combined_data' and set(cols)=={'col1','col2'}:
                # The published DS_Augmented_v2 archive uses positional names.
                tables.append((name,{'full_http_request':cols['col1'],'label':cols['col2']}))
        if len(tables)!=1: raise ValueError(f'Expected exactly one WAMM request table, found {[t[0] for t in tables]}; database schemas: {schemas}')
        name,cols=tables[0]
        for request,label in c.execute(f'SELECT {ident(cols["full_http_request"])}, {ident(cols["label"])} FROM {ident(name)}'):
            binary,family=wammlabel(label)
            yield asbytes(request),binary,family,str(label),'curated',name,'reconstructed_text'
    finally: c.close()

def structured_http(row):
    if not isinstance(row,dict) or not all(k in row for k in ('method','url','headers','data')): raise ValueError('OpenAppSec row does not match documented schema')
    method=asbytes(row['method']); url=asbytes(row['url']); version=row.get('http_version',row.get('version'))
    # Do not invent an HTTP version if the source did not provide one.
    first=method+b' '+url+(b' '+asbytes(version) if isinstance(version,str) and version else b'')
    headers=row['headers'] or {}; pairs=headers.items() if isinstance(headers,dict) else headers
    lines=[]
    for k,v in pairs:
        for value in v if isinstance(v,list) else [v]: lines.append(asbytes(k)+b': '+asbytes(value))
    body=row['data']
    if body is None: body=b''
    elif isinstance(body,(dict,list)): body=json.dumps(body,ensure_ascii=False,separators=(',',':')).encode('utf-8')
    else: body=asbytes(body)
    return b'\n'.join([first,*lines])+b'\n\n'+body

def openappsec_rows(path, malicious=False):
    with zipfile.ZipFile(path) as z:
        members=sorted(n for n in z.namelist() if n.lower().endswith('.json') and not n.startswith('__MACOSX/'))
        if not members: raise ValueError('No JSON files in OpenAppSec archive')
        for n in members:
            with z.open(n) as f:
                rows=json.load(f) # one publisher file at a time
            if not isinstance(rows,list): raise ValueError(f'{n}: expected JSON array')
            for row in rows:
                yield structured_http(row),int(malicious),'unspecified' if malicious else 'benign','malicious' if malicious else 'legitimate','benchmark',n,'structured_reconstruction'

BOUNDARY=re.compile(rb'^--([A-Za-z0-9_-]+)-([A-Z])--\r?\n?$')
RULE=re.compile(rb'\[id\s+"(\d+)"\]')
def audit_records(f):
    tx=None; section=None; parts={}; active=False
    for line in f:
        m=BOUNDARY.fullmatch(line)
        if m and (m[2]==b'A' or m[1]==tx):
            tid,sec=m.groups()
            if sec==b'A':
                if active: raise ValueError('Incomplete ModSecurity record before next A section')
                tx=tid; active=True; parts={}; section=sec
            elif sec==b'Z':
                if not active or b'B' not in parts: raise ValueError('ModSecurity record lacks request headers')
                yield parts; active=False; section=None; tx=None; parts={}
            else: section=sec
            continue
        if active and section in (b'B',b'C',b'H'): parts.setdefault(section,bytearray()).extend(line)
    if active: raise ValueError('Unterminated ModSecurity transaction')

def modsec_rows(path):
    with zipfile.ZipFile(path) as z:
        names=sorted(n for n in z.namelist() if n.lower().endswith('.log'))
        if not names: raise ValueError('No audit .log members in ModSecurity archive')
        for n in names:
            with z.open(n) as f:
                for p in audit_records(f):
                    header=bytes(p[b'B']).rstrip(b'\r\n'); body=bytes(p.get(b'C',b''))
                    # Audit sections add framing newline(s); wire-level fidelity is not guaranteed.
                    if body.endswith(b'\r\n\r\n'): body=body[:-4]
                    elif body.endswith(b'\n\n'): body=body[:-2]
                    elif body.endswith(b'\r\n'): body=body[:-2]
                    elif body.endswith(b'\n'): body=body[:-1]
                    rules=set(RULE.findall(p.get(b'H',b'')))
                    # Custom bot-denial rule is not evidence of exploitation by itself.
                    bot=b'444444' in rules and not any(r.startswith((b'93',b'94')) for r in rules if r!=b'444444')
                    yield header+b'\n\n'+body,None if bot else 1,'unspecified','bot_or_policy_flagged' if bot else 'waf_flagged','weak_waf',n,'audit_reconstruction'

def compact(obj): return json.dumps(obj,ensure_ascii=True,separators=(',',':'))

def setup(db):
    c=sqlite3.connect(db)
    c.executescript('''PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;
    CREATE TABLE requests(id TEXT PRIMARY KEY, raw BLOB NOT NULL) WITHOUT ROWID;
    CREATE TABLE evidence(id TEXT, source TEXT, binary INTEGER NOT NULL, family TEXT, original_label TEXT, quality TEXT, source_group TEXT, representation TEXT, n INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY(id,source,binary,family,original_label,quality,source_group,representation)) WITHOUT ROWID;''')
    return c

def ingest(c,source,rows):
    counts=collections.Counter()
    for raw,binary,family,original,quality,group,rep in rows:
        if not raw.strip(): counts['empty']+=1; continue
        raw=canon(raw); key=hashlib.sha256(raw).hexdigest()
        c.execute('INSERT OR IGNORE INTO requests VALUES (?,?)',(key,raw))
        c.execute('''INSERT INTO evidence VALUES (?,?,?,?,?,?,?,?,1) ON CONFLICT DO UPDATE SET n=n+1''',(key,source,-1 if binary is None else binary,family,original,quality,group,rep))
        counts['rows']+=1; counts['label_'+str(binary)]+=1
        if counts['rows']%100000==0: c.commit(); print(f'{source}: {counts["rows"]:,} rows',flush=True)
    c.commit()
    if not counts['rows']: raise ValueError(f'{source}: zero usable rows')
    return dict(counts)

def output_record(key,raw,evidence):
    ev=[{'source':r[0],'label':None if r[1]==-1 else r[1],'family':r[2],'source_label':r[3],'quality':r[4],'source_group':r[5],'representation':r[6],'occurrences':r[7]} for r in evidence]
    strong={x['label'] for x in ev if x['quality']!='weak_waf' and x['label'] is not None}
    weak={x['label'] for x in ev if x['quality']=='weak_waf' and x['label'] is not None}
    all_labels=strong|weak
    if len(all_labels)>1: label=None; status='conflict'
    elif strong: label=next(iter(strong)); status='supervised_candidate'
    elif weak: label=next(iter(weak)); status='weak_only'
    else: label=None; status='unlabelled'
    fam=sorted({x['family'] for x in ev if x['label']==label and x['family']!='unspecified'}) if label is not None else []
    try: text=raw.decode('utf-8'); b64=None
    except UnicodeDecodeError: text=raw.decode('utf-8','replace'); b64=base64.b64encode(raw).decode('ascii')
    return {'id':key,'text':text,'request_bytes_b64':b64,'label':label,'families':fam,'status':status,'sources':sorted({x['source'] for x in ev}),'provenance':ev}

def export(c,out,manifest):
    counts=collections.Counter(); occurrences=0
    query='''SELECT r.id,r.raw,e.source,e.binary,e.family,e.original_label,e.quality,e.source_group,e.representation,e.n FROM requests r JOIN evidence e ON r.id=e.id ORDER BY r.id'''
    with zipfile.ZipFile(out,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=5,allowZip64=True) as z:
        with z.open('waf_requests.jsonl','w',force_zip64=True) as f:
            for key, group in itertools.groupby(c.execute(query),key=lambda x:x[0]):
                rows=list(group); rec=output_record(key,rows[0][1],[r[2:] for r in rows]); f.write((compact(rec)+'\n').encode('utf-8'))
                counts['unique']+=1; counts[rec['status']]+=1; counts['label_'+str(rec['label'])]+=1
                occurrences+=sum(e['occurrences'] for e in rec['provenance'])
        manifest['output_counts']=dict(counts); manifest['input_occurrences']=occurrences; manifest['duplicate_occurrences_removed']=occurrences-counts['unique']
        z.writestr('manifest.json',json.dumps(manifest,indent=2)); z.write(Path(__file__).with_name('SCHEMA.md'),'SCHEMA.md'); z.write(Path(__file__).with_name('SOURCES.md'),'SOURCES.md')
    return counts

def build(args, fixture=False):
    cache=Path(args.cache).resolve(); cache.mkdir(parents=True,exist_ok=True); out=Path(args.output).resolve(); out.parent.mkdir(parents=True,exist_ok=True)
    selected=['wamm_v2','openappsec_benign','modsecurity_2025']+(['openappsec_attack'] if args.include_openappsec_attacks else [])
    overrides={'wamm_v2':args.wamm,'openappsec_benign':args.legitimate,'modsecurity_2025':args.modsecurity,'openappsec_attack':args.malicious}
    manifest={'schema_version':'1.0','fixture':fixture,'sources':{},'scope':'three recommended sources; optional OpenAppSec attack benchmark','deduplication':'SHA-256 of reconstructed request with header CRLF normalised; no near-duplicate removal','split_policy':'No automatic split; group by source/application/template before training and hold out independent datasets.'}
    partial=out.with_suffix(out.suffix+'.part'); partial.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(prefix='waf-work-',dir=cache) as d:
        work=Path(d); c=setup(work/'merged.sqlite')
        try:
            for source in selected:
                path,h=fetch(source,cache,Path(overrides[source]).resolve() if overrides[source] else None,fixture)
                if source=='wamm_v2': rows=wamm_rows(path,work)
                elif source=='modsecurity_2025': rows=modsec_rows(path)
                else: rows=openappsec_rows(path,source=='openappsec_attack')
                counts=ingest(c,source,rows); expected=SOURCES[source]['expected']; observed=counts.get('rows',0)+counts.get('empty',0)
                manifest['sources'][source]={**SOURCES[source],'download':h,'input_counts':counts,'published_count_matches':observed==expected if expected is not None else None}
                if expected is not None and observed!=expected and not fixture: print(f'WARNING {source}: observed {observed:,} vs published {expected:,}; review manifest',file=sys.stderr)
            counts=export(c,partial,manifest); partial.replace(out)
        finally: c.close(); partial.unlink(missing_ok=True)
    print(f'Created {out}\n{json.dumps(dict(counts),indent=2)}',flush=True)
    return manifest

def parser():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--cache',default='waf_cache'); p.add_argument('--output',default='waf_merged.zip'); p.add_argument('--wamm'); p.add_argument('--legitimate'); p.add_argument('--modsecurity'); p.add_argument('--malicious'); p.add_argument('--include-openappsec-attacks',action='store_true'); return p
if __name__=='__main__': build(parser().parse_args())
