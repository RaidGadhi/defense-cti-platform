"""Local, read-only demo endpoints. TAXII-inspired subset, not a compliant server."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from urllib.parse import urlsplit

COLLECTION='e9ea4cc9-ccf0-438f-bf26-9dd03fe59d21'
ROOT='/taxii2/lab/'


def serve(out,host,port):
    out=Path(out)
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            path=urlsplit(self.path).path
            base=f'http://{host if host!="0.0.0.0" else "localhost"}:{self.server.server_port}'
            collection={'id':COLLECTION,'title':'Synthetic training indicators','can_read':True,'can_write':False,'media_types':['application/stix+json;version=2.1']}
            routes={'/taxii2/':{'title':'Defense CTI lab','api_roots':[base+ROOT]},ROOT:{'title':'Lab API root','versions':['application/taxii+json;version=2.1'],'max_content_length':1048576},ROOT+'collections/':{'collections':[collection]},ROOT+'collections/'+COLLECTION+'/':collection,ROOT+'collections/'+COLLECTION+'/objects/':{'objects':json.loads((out/'indicators.stix.json').read_text())['objects'],'more':False}}
            files={'/':'index.html','/analysis.json':'analysis.json','/indicators.stix.json':'indicators.stix.json','/soc-alerts.csv':'soc-alerts.csv','/attack-coverage.json':'attack-coverage.json'}
            if path in routes:
                payload=json.dumps(routes[path]).encode(); mime='application/taxii+json;version=2.1'
            elif path in files:
                filename=files[path]; payload=(out/filename).read_bytes(); mime='text/html; charset=utf-8' if filename.endswith('.html') else 'text/csv; charset=utf-8' if filename.endswith('.csv') else 'application/json'
            else: self.send_error(404); return
            self.send_response(200); self.send_header('Content-Type',mime); self.send_header('Content-Length',str(len(payload))); self.send_header('X-Content-Type-Options','nosniff'); self.end_headers(); self.wfile.write(payload)
    with ThreadingHTTPServer((host,port),Handler) as httpd:
        print(f'Dashboard: http://{host}:{httpd.server_port}',flush=True); httpd.serve_forever()
