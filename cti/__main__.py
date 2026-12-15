import argparse
from pathlib import Path
from .engine import DATA, AS_OF, analyze, export
from .server import serve


def main():
    p=argparse.ArgumentParser(description='Synthetic defensive intelligence lab')
    p.add_argument('command',choices=['run','serve'])
    p.add_argument('--data',type=Path,default=DATA)
    p.add_argument('--out',type=Path,default=Path('output'))
    p.add_argument('--as-of',default=AS_OF)
    p.add_argument('--host',default='127.0.0.1')
    p.add_argument('--port',type=int,default=8080)
    a=p.parse_args()
    result=analyze(a.data,a.as_of); export(result,a.out)
    print(' | '.join(f'{k}: {v}' for k,v in result['metrics'].items()),flush=True)
    if a.command=='serve': serve(a.out,a.host,a.port)

if __name__=='__main__': main()
