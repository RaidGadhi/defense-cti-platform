import json
import tempfile
import unittest
from pathlib import Path
from shutil import copytree
from cti.engine import DATA, analyze, export, normalize, load_intel, make_stix

class EngineTests(unittest.TestCase):
    def setUp(self): self.r=analyze()
    def test_baseline(self):
        self.assertEqual(self.r['metrics'],dict(events=69,active_indicators=3,expired_or_future_indicators=1,ioc_matches=3,alerts=5,cases=3,high_priority_cases=1,kev_inventory_matches=1))
    def test_high_case_evidence(self):
        c=next(c for c in self.r['cases'] if c['host']=='WS-01'); self.assertEqual(c['severity'],'high');self.assertTrue(c['correlated']);self.assertEqual(c['evidence'],['E001','E002','E003','E004','E005','E006'])
    def test_isolated_signals_low(self):
        self.assertEqual({c['host']:c['severity'] for c in self.r['cases'] if c['host']!='WS-01'},{'WS-02':'low','WS-03':'low'})
    def test_retired_ioc(self): self.assertNotIn('E009',[m['event'] for m in self.r['matches']])
    def test_normalization(self): self.assertEqual(normalize('domain-name','Telemetry-Sync.Example.'),'telemetry-sync.example')
    def test_reject_real_iocs(self):
        for kind,value in [('domain-name','google.com'),('ipv4-addr','8.8.8.8')]:
            with self.assertRaises(ValueError): normalize(kind,value)
    def test_kev_not_compromise(self):
        self.assertEqual(self.r['exposures'][0]['host'],'APP-01');self.assertNotIn('APP-01',[c['host'] for c in self.r['cases']])
    def test_reproducibility(self): self.assertEqual(self.r,analyze());self.assertEqual(make_stix(self.r['indicators']),make_stix(self.r['indicators']))
    def test_stix(self):
        b=make_stix(self.r['indicators']);self.assertEqual(b['type'],'bundle');self.assertEqual(len(b['objects']),3);self.assertTrue(all(o['spec_version']=='2.1' for o in b['objects']))
    def test_cutoff(self): self.assertEqual(analyze(as_of='2026-12-15T09:04:00Z')['metrics']['alerts'],0)
    def mutate(self,fn):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'data';copytree(DATA,p);f=p/'events.jsonl';rows=[json.loads(x) for x in f.read_text().splitlines()];fn(rows);f.write_text(''.join(json.dumps(x)+'\n' for x in rows));return analyze(p)
    def test_no_cross_host_chain(self):
        r=self.mutate(lambda rows: rows[4].update(host='WS-02'));self.assertEqual(r['metrics']['high_priority_cases'],0)
    def test_outside_window(self):
        r=self.mutate(lambda rows: rows[5].update(ts='2026-12-15T10:00:00Z'));self.assertEqual(r['metrics']['high_priority_cases'],0)
    def test_duplicate_event_rejected(self):
        with self.assertRaises(ValueError): self.mutate(lambda rows: rows.append(rows[0]))
    def test_exports(self):
        with tempfile.TemporaryDirectory() as tmp:
            export(self.r,tmp);p=Path(tmp);self.assertEqual({x.name for x in p.iterdir()},{'analysis.json','index.html','indicators.stix.json','soc-alerts.csv','attack-coverage.json'});self.assertIn('TRAINING ONLY',(p/'index.html').read_text())
if __name__=='__main__':unittest.main()
