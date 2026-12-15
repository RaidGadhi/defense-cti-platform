"""Deterministic, offline analysis. No active network interaction."""
from __future__ import annotations
import csv
import hashlib
import ipaddress
import json
import re
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / 'data'
AS_OF = '2026-12-15T12:00:00Z'
TECHNIQUES = {'T1078': 'Valid Accounts', 'T1059.001': 'PowerShell', 'T1071.001': 'Web Protocols'}
TEST_NETS = tuple(ipaddress.ip_network(x) for x in ('192.0.2.0/24','198.51.100.0/24','203.0.113.0/24'))
RULES = ('AUTH-01','HOST-01','NET-01')


def read_json(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def write_json(path, obj):
    Path(path).write_text(json.dumps(obj, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')


def stamp(value):
    dt = datetime.fromisoformat(value.replace('Z','+00:00'))
    if dt.tzinfo is None:
        raise ValueError('Timestamp must include timezone')
    return dt.astimezone(timezone.utc)


def normalize(kind, value):
    if kind == 'domain-name':
        v = value.strip().lower().rstrip('.')
        if not v.endswith('.example') or not re.fullmatch(r'[a-z0-9.-]+', v):
            raise ValueError('Only reserved .example domains are permitted in this lab')
        return v
    if kind == 'ipv4-addr':
        ip = ipaddress.IPv4Address(value.strip())
        if not any(ip in net for net in TEST_NETS):
            raise ValueError('Only RFC 5737 documentation addresses are permitted')
        return str(ip)
    raise ValueError(f'Unsupported indicator type: {kind}')


def load_events(path):
    rows = []
    ids = set()
    for line in Path(path).read_text(encoding='utf-8').splitlines():
        if not line.strip():
            continue
        e = json.loads(line)
        for key in ('id','ts','host','kind'):
            if not isinstance(e.get(key), str) or not e[key]:
                raise ValueError(f'Missing or invalid {key}')
        if e['id'] in ids:
            raise ValueError(f'Duplicate event {e["id"]}')
        ids.add(e['id']); stamp(e['ts'])
        if e['kind'] not in ('auth','process','network'):
            raise ValueError('Unknown event kind')
        if e['kind'] == 'network':
            for key, typ in [('domain','domain-name'),('dest_ip','ipv4-addr')]:
                if e.get(key): normalize(typ,e[key])
        rows.append(e)
    return sorted(rows, key=lambda e:(stamp(e['ts']),e['id']))


def load_intel(path, as_of=AS_OF):
    active, rejected = {}, []
    now = stamp(as_of)
    for i in read_json(path):
        key = (i['type'],normalize(i['type'],i['value']))
        if not isinstance(i['confidence'],int) or not 0 <= i['confidence'] <= 100:
            raise ValueError('Invalid confidence')
        if stamp(i['valid_until']) <= stamp(i['valid_from']):
            raise ValueError('Invalid validity window')
        if not stamp(i['valid_from']) <= now < stamp(i['valid_until']):
            rejected.append({'id':i['id'],'reason':'outside validity window'}); continue
        if key in active:
            raise ValueError(f'Duplicate active indicator {key}')
        active[key] = dict(i,value=key[1])
    return active, rejected


def load_kev(path):
    """Read a CISA-format JSON snapshot; never treat KEV as compromise evidence."""
    obj = read_json(path)
    return {v['cveID']:v for v in obj['vulnerabilities']}


def analyze(data=DATA, as_of=AS_OF):
    data = Path(data)
    active, rejected = load_intel(data/'indicators.json',as_of)
    events = [e for e in load_events(data/'events.jsonl') if stamp(e['ts']) <= stamp(as_of)]
    assets = {a['host']:a for a in read_json(data/'assets.json')}
    alerts=[]; failures=defaultdict(list); matches=[]
    def alert(rule,e,technique,ids,why,confidence=None):
        row={'rule':rule,'host':e['host'],'ts':e['ts'],'technique':technique,'evidence':ids,'reason':why}
        if confidence is not None: row['source_confidence']=confidence
        alerts.append(row)
    for e in events:
        host=e['host']; t=stamp(e['ts']); kind=e['kind']
        if kind=='auth':
            key=(host,e.get('user'),e.get('src_ip'))
            failures[key]=[f for f in failures[key] if t-stamp(f['ts']) <= timedelta(minutes=10)]
            if e.get('outcome')=='failure': failures[key].append(e)
            elif e.get('outcome')=='success':
                if len(failures[key])>=3:
                    alert('AUTH-01',e,'T1078',[f['id'] for f in failures[key]]+[e['id']], 'At least 3 failures followed by success for same host, user and source in 10 minutes')
                failures[key]=[]
        elif kind=='process':
            if e.get('image','').lower().replace('\\','/').split('/')[-1] in ('powershell.exe','pwsh.exe') and e.get('encoded_command') is True:
                alert('HOST-01',e,'T1059.001',[e['id']],'PowerShell encoded-command flag observed; execution intent unknown')
        elif kind=='network':
            hit=[]
            for field,typ in [('domain','domain-name'),('dest_ip','ipv4-addr')]:
                if e.get(field):
                    i=active.get((typ,normalize(typ,e[field])))
                    if i and stamp(i['valid_from']) <= t < stamp(i['valid_until']):
                        hit.append(i); matches.append({'event':e['id'],'host':host,'indicator':i['id'],'value':i['value'],'confidence':i['confidence']})
            if hit and e.get('protocol','').lower() in ('http','https'):
                alert('NET-01',e,'T1071.001',[e['id']], 'Web traffic matched lab indicator(s): '+', '.join(i['id'] for i in hit),max(i['confidence'] for i in hit))
    # Host-local, ordered, 30-minute correlation; a lone signal is never a confirmed compromise.
    cases=[]
    for host in sorted({a['host'] for a in alerts}):
        aa=[a for a in alerts if a['host']==host]
        chain=None
        for n in [a for a in aa if a['rule']=='NET-01']:
            for p in [a for a in aa if a['rule']=='HOST-01' and stamp(a['ts']) <= stamp(n['ts'])]:
                for au in [a for a in aa if a['rule']=='AUTH-01' and stamp(a['ts']) <= stamp(p['ts'])]:
                    if stamp(n['ts'])-stamp(au['ts']) <= timedelta(minutes=30) and n['source_confidence']>=70:
                        chain=[au,p,n]; break
                if chain: break
            if chain: break
        asset=assets.get(host,{}); critical=asset.get('criticality','unknown')
        severity='high' if chain and critical in ('high','critical') else 'medium' if chain else 'low'
        cases.append({'id':f'CASE-{len(cases)+1:03d}','host':host,'severity':severity,'assessment':'suspected compromise; validate before containment' if chain else 'isolated signal; triage only','confidence':'moderate' if chain else 'low','criticality':critical,'alert_count':len(aa),'techniques':sorted({a['technique'] for a in aa}),'evidence':sorted({i for a in (chain or aa) for i in a['evidence']}),'correlated':bool(chain)})
    kev=load_kev(data/'kev_snapshot.json')
    exposures=[{'host':a['host'],'cve':c,'criticality':a['criticality'],'vendor':kev[c]['vendorProject'],'product':kev[c]['product'],'action':kev[c]['requiredAction'],'source':'CISA KEV excerpt','status':'inventory match; verify affected version'} for a in assets.values() for c in a['reported_cves'] if c in kev]
    return {'as_of':as_of,'dataset':'synthetic lab / public KEV excerpt','metrics':{'events':len(events),'active_indicators':len(active),'expired_or_future_indicators':len(rejected),'ioc_matches':len(matches),'alerts':len(alerts),'cases':len(cases),'high_priority_cases':sum(c['severity']=='high' for c in cases),'kev_inventory_matches':len(exposures)},'cases':cases,'alerts':alerts,'matches':matches,'excluded_indicators':rejected,'exposures':exposures,'events':events,'attack':dict(Counter(a['technique'] for a in alerts)),'indicators':list(active.values()),'provenance':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(data.iterdir()) if p.is_file()}}


def make_stix(indicators):
    # UUIDv4-shaped deterministic IDs derived from content, stable for this fixed lab fixture.
    def uid(typ,key):
        raw=hashlib.sha256(('defense-cti-lab:'+typ+':'+key).encode()).digest()[:16]
        return typ+'--'+str(uuid.UUID(bytes=raw,version=4))
    objects=[]
    for i in indicators:
        typ=i['type']; value=normalize(typ,i['value'])
        objects.append({'type':'indicator','spec_version':'2.1','id':uid('indicator',i['id']),'created':i['valid_from'],'modified':i['valid_from'],'name':'Synthetic '+i['id'],'description':'Training-only reserved indicator. Not operational threat intelligence.','indicator_types':['malicious-activity'],'pattern':f"[{typ}:value = '{value}']",'pattern_type':'stix','pattern_version':'2.1','valid_from':i['valid_from'],'valid_until':i['valid_until'],'confidence':i['confidence']})
    return {'type':'bundle','id':uid('bundle',','.join(o['id'] for o in objects)),'objects':objects}


def export(result, out):
    from .dashboard import render
    out=Path(out); out.mkdir(parents=True,exist_ok=True)
    write_json(out/'analysis.json',result)
    write_json(out/'indicators.stix.json',make_stix(result['indicators']))
    write_json(out/'attack-coverage.json',{'name':'Synthetic alert coverage','versions':{'layer':'4.5'},'domain':'enterprise-attack','description':'Observed candidate technique mappings; not proof of adversary behavior.','techniques':[{'techniqueID':k,'score':v,'comment':TECHNIQUES[k]} for k,v in sorted(result['attack'].items())]})
    with (out/'soc-alerts.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=['rule','host','ts','technique','evidence','reason','source_confidence']); w.writeheader(); w.writerows(dict(a,evidence=';'.join(a['evidence'])) for a in result['alerts'])
    (out/'index.html').write_text(render(result),encoding='utf-8')
